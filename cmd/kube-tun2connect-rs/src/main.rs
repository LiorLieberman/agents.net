// Copyright 2026 The Kubernetes Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

mod capsule;
mod checksum;
mod dataplane;
mod dns;
mod h2;
mod h2_bridge;
mod ingress;
mod netlink;
mod packet;
mod sys;
mod tcp;
mod tun;

use std::ffi::c_int;
use std::os::unix::process::CommandExt;
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::dataplane::{run_dataplane_multi, DataplaneConfig};
use crate::dns::{
    VirtualDns, DEFAULT_DNS_TTL_SECS, DEFAULT_GUEST_ADDR4, DEFAULT_GUEST_ADDR6,
    DEFAULT_POOL4_PREFIX_LEN, DEFAULT_POOL6_PREFIX_LEN, DEFAULT_RESOLVER_ADDR,
};
use crate::ingress::{bind_ingress_listener, run_ingress_loop, IngressConfig, PortSet};
use crate::netlink::{NetlinkClient, IFF_LOOPBACK};
use crate::sys::{
    create_epoll, create_pipe, drop_net_admin, epoll_add, epoll_wait, ignore_sigpipe,
    install_signal_handler, is_would_block, kill_process_group, parse_boundary_endpoint,
    parse_ingress_listen, read_fd, set_child_pgid, soft_nofile_limit, wait_status_exit_code,
    waitpid_nohang, write_signal_byte, BoundaryEndpoint, EpollEvent, IngressListenEndpoint,
    EPOLLIN, SIGCHLD, SIGINT, SIGQUIT, SIGTERM,
};
use crate::tun::TunDevice;

static SIGNAL_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn signal_handler(sig: c_int) {
    let fd = SIGNAL_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        write_signal_byte(fd, sig as u8);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DaemonArgs {
    device: String,
    mtu: u16,
    proxy: String,
    udp: bool,
    h2: bool,
    doh: bool,
    dns_ttl_secs: u32,
    allow_literal_ips: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct RunArgs {
    device: String,
    mtu: u16,
    udp: bool,
    h2: bool,
    doh: bool,
    dns_ttl_secs: u32,
    allow_literal_ips: bool,
    ingress_socket: Option<String>,
    ingress_ports: String,
    ingress_via_tun: bool,
    boundary: String,
    command: Vec<String>,
}

fn main() {
    ignore_sigpipe();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("run") {
        let parsed = match parse_run_args(&args[1..]) {
            Ok(Some(cfg)) => cfg,
            Ok(None) => {
                print_run_usage();
                return;
            }
            Err(msg) => {
                eprintln!("kube-tun2connect-rs: {msg}");
                print_run_usage();
                process::exit(2);
            }
        };
        if let Err(err) = run_launcher(parsed) {
            eprintln!("kube-tun2connect-rs: {err}");
            process::exit(1);
        }
        return;
    }

    let parsed = match parse_daemon_args(&args) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            print_daemon_usage();
            return;
        }
        Err(msg) => {
            eprintln!("kube-tun2connect-rs: {msg}");
            print_daemon_usage();
            process::exit(2);
        }
    };
    if let Err(err) = run_daemon(parsed) {
        eprintln!("kube-tun2connect-rs: {err}");
        process::exit(1);
    }
}

fn default_tun_queues(use_h2: bool) -> usize {
    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    if cpus <= 1 {
        return 1;
    }
    let fd_cap = (soft_nofile_limit() / 16).clamp(1, 256);
    let target = if use_h2 { 128 } else { 256 };
    target.min(fd_cap)
}

fn run_daemon(cfg: DaemonArgs) -> Result<(), String> {
    let boundary = parse_boundary_endpoint(&cfg.proxy)?;
    let want_queues = default_tun_queues(cfg.h2);
    let tun_queues = TunDevice::open_queues(&cfg.device, want_queues, true).map_err(|e| {
        format!(
            "open /dev/net/tun ({}): {e} (need root or CAP_NET_ADMIN)",
            cfg.device
        )
    })?;
    let tun_name = tun_queues[0].name().to_string();
    let mut nl = NetlinkClient::open().map_err(|e| format!("netlink open: {e}"))?;
    let ifindex = nl
        .find_link_index(&tun_name)
        .map_err(|e| format!("find link {tun_name}: {e}"))?;
    nl.set_link_mtu(ifindex, cfg.mtu as u32)
        .map_err(|e| format!("set {tun_name} mtu {}: {e}", cfg.mtu))?;

    let (sig_rd, sig_wr) = create_pipe().map_err(|e| format!("signal pipe: {e}"))?;
    SIGNAL_PIPE_WR.store(sig_wr.raw(), Ordering::Release);
    install_signal_handler(SIGINT, signal_handler);
    install_signal_handler(SIGTERM, signal_handler);

    let stop = Arc::new(AtomicBool::new(false));
    let dns = Arc::new(Mutex::new(VirtualDns::new(cfg.dns_ttl_secs)));
    let dp_cfg = DataplaneConfig {
        mtu: cfg.mtu,
        boundary,
        enable_udp: cfg.udp,
        use_h2: cfg.h2,
        use_doh: cfg.doh,
        allow_literal_ips: cfg.allow_literal_ips,
        authority: "boundary".to_string(),
    };

    eprintln!(
        "engine up: device={tun_name} proxy={} udp={} h2={} doh={} vnet={} queues={}",
        cfg.proxy,
        cfg.udp,
        cfg.h2,
        cfg.doh,
        tun_queues[0].vnet_hdr(),
        tun_queues.len(),
    );
    println!(
        "route the synthetic pools through the device:\n\n\
         \x20 sudo ip link set {0} up\n\
         \x20 sudo ip addr add 10.255.255.2/32 dev {0}\n\
         \x20 sudo ip route add 198.18.0.0/15 dev {0} src 10.255.255.2\n\
         \x20 sudo ip -6 route add 100::/64 dev {0}\n\n\
         then point DNS at the virtual resolver:\n\n\
         \x20 echo \"nameserver {1}\" | sudo tee /etc/resolv.conf\n",
        tun_name, DEFAULT_RESOLVER_ADDR
    );

    let dp_stop = Arc::clone(&stop);
    let dp_dns = Arc::clone(&dns);
    let dp_handle = thread::spawn(move || {
        if let Err(e) = run_dataplane_multi(tun_queues, dp_dns, dp_cfg, dp_stop) {
            eprintln!("dataplane exited with error: {e}");
        }
    });

    wait_for_stop_signal(sig_rd.raw())?;
    stop.store(true, Ordering::Release);
    let _ = dp_handle.join();
    Ok(())
}

fn run_launcher(cfg: RunArgs) -> Result<(), String> {
    let boundary_spec = if cfg.boundary.contains("://") {
        cfg.boundary.clone()
    } else {
        format!("unix://{}", cfg.boundary)
    };
    let boundary: BoundaryEndpoint = parse_boundary_endpoint(&boundary_spec)?;

    let ingress_cfg = match &cfg.ingress_socket {
        Some(spec) => {
            let pinned = PortSet::parse(&cfg.ingress_ports)?;
            if pinned.is_empty() {
                return Err("-ingress-socket requires -ingress-port listing one or more ports in the range 1-65535".to_string());
            }
            let endpoint: IngressListenEndpoint = parse_ingress_listen(spec)?;
            Some(IngressConfig {
                endpoint,
                pinned,
                via_tun: cfg.ingress_via_tun,
            })
        }
        None => {
            if !cfg.ingress_ports.is_empty() {
                let _ = PortSet::parse(&cfg.ingress_ports)?;
            }
            None
        }
    };

    let mut nl = NetlinkClient::open().map_err(|e| format!("netlink open: {e}"))?;
    if std::env::var("AGENTS_NET_COMPAT_ISOLATED").as_deref() != Ok("1") {
        let links = nl
            .list_links()
            .map_err(|e| format!("listing interfaces: {e}"))?;
        for link in links {
            if (link.flags & IFF_LOOPBACK) != 0 || link.name == cfg.device {
                continue;
            }
            return Err(format!(
                "refusing to start: unexpected interface {:?} (the sandbox must have loopback only)",
                link.name
            ));
        }
    }

    // Bind ingress listener before opening TUN and dropping privileges so any bind
    // error fails fast and the listener is ready before the child starts.
    let ingress_listener = match &ingress_cfg {
        Some(icfg) => {
            let ln = bind_ingress_listener(&icfg.endpoint)
                .map_err(|e| format!("ingress listener {:?}: {e}", icfg.endpoint))?;
            Some(ln)
        }
        None => None,
    };

    let want_queues = default_tun_queues(cfg.h2);
    let tun_queues = TunDevice::open_queues(&cfg.device, want_queues, true).map_err(|e| {
        format!(
            "open /dev/net/tun ({}): {e} (need root or CAP_NET_ADMIN)",
            cfg.device
        )
    })?;
    let tun_name = tun_queues[0].name().to_string();
    nl.configure_tun(
        &tun_name,
        cfg.mtu as u32,
        DEFAULT_GUEST_ADDR4,
        DEFAULT_POOL4_PREFIX_LEN,
        Some((DEFAULT_GUEST_ADDR6, DEFAULT_POOL6_PREFIX_LEN)),
    )
    .map_err(|e| format!("configuring {tun_name}: {e}"))?;
    drop(nl);

    let resolv = format!("nameserver {DEFAULT_RESOLVER_ADDR}\n");
    if let Err(e) = std::fs::write("/etc/resolv.conf", resolv) {
        eprintln!("[!] writing /etc/resolv.conf: {e} (lookups may not reach the virtual DNS)");
    }

    // Drop CAP_NET_ADMIN while single-threaded so worker threads and the child process
    // inherit capability sets without network-admin privileges.
    drop_net_admin(false).map_err(|e| format!("dropping CAP_NET_ADMIN after TUN setup: {e}"))?;

    let (sig_rd, sig_wr) = create_pipe().map_err(|e| format!("signal pipe: {e}"))?;
    SIGNAL_PIPE_WR.store(sig_wr.raw(), Ordering::Release);
    install_signal_handler(SIGINT, signal_handler);
    install_signal_handler(SIGTERM, signal_handler);
    if !cfg.command.is_empty() {
        install_signal_handler(SIGQUIT, signal_handler);
        install_signal_handler(SIGCHLD, signal_handler);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let dns = Arc::new(Mutex::new(VirtualDns::new(cfg.dns_ttl_secs)));
    let dp_cfg = DataplaneConfig {
        mtu: cfg.mtu,
        boundary,
        enable_udp: cfg.udp,
        use_h2: cfg.h2,
        use_doh: cfg.doh,
        allow_literal_ips: cfg.allow_literal_ips,
        authority: "boundary".to_string(),
    };
    let dp_stop = Arc::clone(&stop);
    let dp_dns = Arc::clone(&dns);
    let dp_handle = thread::spawn(move || {
        if let Err(e) = run_dataplane_multi(tun_queues, dp_dns, dp_cfg, dp_stop) {
            eprintln!("dataplane exited with error: {e}");
        }
    });

    let ingress_handle = match (ingress_listener, ingress_cfg) {
        (Some(ln), Some(icfg)) => {
            let in_stop = Arc::clone(&stop);
            Some(thread::spawn(move || {
                if let Err(e) = run_ingress_loop(ln, icfg, in_stop) {
                    eprintln!("ingress exited with error: {e}");
                }
            }))
        }
        _ => None,
    };

    if cfg.command.is_empty() {
        eprintln!(
            "launcher up: device={tun_name} boundary={boundary_spec}, no agent: serving until SIGINT or SIGTERM"
        );
        wait_for_stop_signal(sig_rd.raw())?;
        stop.store(true, Ordering::Release);
        let _ = dp_handle.join();
        if let Some(h) = ingress_handle {
            let _ = h.join();
        }
        return Ok(());
    }

    eprintln!(
        "launcher up: device={tun_name} boundary={boundary_spec} agent={:?}",
        cfg.command
    );
    let exit_code = supervise_child(&cfg.command, sig_rd.raw())?;
    stop.store(true, Ordering::Release);
    let _ = dp_handle.join();
    if let Some(h) = ingress_handle {
        let _ = h.join();
    }
    process::exit(exit_code);
}

fn wait_for_stop_signal(sig_rd_fd: std::os::fd::RawFd) -> Result<(), String> {
    let epfd = create_epoll().map_err(|e| format!("epoll: {e}"))?;
    epoll_add(epfd.raw(), sig_rd_fd, EPOLLIN, 1).map_err(|e| format!("epoll_add: {e}"))?;
    let mut evs = [EpollEvent::default(); 4];
    let mut buf = [0u8; 32];
    loop {
        let n = epoll_wait(epfd.raw(), &mut evs, 500).map_err(|e| format!("epoll_wait: {e}"))?;
        if n > 0 {
            loop {
                match read_fd(sig_rd_fd, &mut buf) {
                    Ok(0) => break,
                    Ok(k) => {
                        if buf[..k]
                            .iter()
                            .any(|&b| b as c_int == SIGINT || b as c_int == SIGTERM)
                        {
                            return Ok(());
                        }
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(e) => return Err(format!("signal pipe read: {e}")),
                }
            }
        }
    }
}

fn supervise_child(argv: &[String], sig_rd_fd: std::os::fd::RawFd) -> Result<i32, String> {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    unsafe {
        cmd.pre_exec(set_child_pgid);
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("starting {:?}: {e}", argv[0]))?;
    let child_pid = child.id() as i32;
    // Keep the Child handle from double-reaping; waitpid(-1, WNOHANG) reaps all children.
    std::mem::forget(child);

    let epfd = create_epoll().map_err(|e| format!("epoll: {e}"))?;
    epoll_add(epfd.raw(), sig_rd_fd, EPOLLIN, 1).map_err(|e| format!("epoll_add: {e}"))?;
    let mut evs = [EpollEvent::default(); 4];
    let mut buf = [0u8; 64];

    loop {
        // Reap any exited children (both our agent and any reparented orphans).
        while let Some((pid, status)) = waitpid_nohang() {
            if pid == child_pid {
                return Ok(wait_status_exit_code(status));
            }
        }

        let n = epoll_wait(epfd.raw(), &mut evs, 200).map_err(|e| format!("epoll_wait: {e}"))?;
        if n > 0 {
            loop {
                match read_fd(sig_rd_fd, &mut buf) {
                    Ok(0) => break,
                    Ok(k) => {
                        for &b in &buf[..k] {
                            let sig = b as c_int;
                            if sig == SIGINT || sig == SIGTERM || sig == SIGQUIT {
                                kill_process_group(child_pid, sig);
                            }
                        }
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(e) => return Err(format!("signal pipe read: {e}")),
                }
            }
        }
    }
}

fn split_flag(arg: &str) -> Option<(&str, Option<&str>)> {
    if !arg.starts_with('-') || arg == "-" || arg == "--" {
        return None;
    }
    let stripped = arg.strip_prefix("--").unwrap_or_else(|| &arg[1..]);
    if let Some((k, v)) = stripped.split_once('=') {
        Some((k, Some(v)))
    } else {
        Some((stripped, None))
    }
}

fn parse_bool_flag(name: &str, inline: Option<&str>) -> Result<bool, String> {
    match inline {
        None => Ok(true),
        Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Ok(true),
        Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Ok(false),
        Some(v) => Err(format!("invalid boolean value {v:?} for -{name}")),
    }
}

fn next_flag_value<'a>(
    name: &str,
    inline: Option<&'a str>,
    args: &'a [String],
    idx: &mut usize,
) -> Result<&'a str, String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    if *idx < args.len() {
        let v = args[*idx].as_str();
        *idx += 1;
        Ok(v)
    } else {
        Err(format!("flag -{name} requires a value"))
    }
}

fn parse_mtu(val: &str) -> Result<u16, String> {
    let mtu = val
        .parse::<u16>()
        .map_err(|_| format!("invalid -mtu {val:?}"))?;
    if mtu < 576 {
        return Err(format!("-mtu must be at least 576 (got {mtu})"));
    }
    Ok(mtu)
}

/// Parses Go-style duration strings (e.g. "0", "30s", "1m30s", "500ms") into whole seconds.
fn parse_go_duration_secs(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty duration".to_string());
    }
    if s.starts_with('-') {
        return Err(format!("-dns-ttl must not be negative (got {raw:?})"));
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if s == "0" {
        return Ok(0);
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ns: u128 = 0;
    while i < bytes.len() {
        let num_start = i;
        let mut saw_dot = false;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || (!saw_dot && bytes[i] == b'.')) {
            if bytes[i] == b'.' {
                saw_dot = true;
            }
            i += 1;
        }
        if i == num_start {
            return Err(format!("invalid duration {raw:?}"));
        }
        let num_str = &s[num_start..i];
        let val: f64 = num_str
            .parse()
            .map_err(|_| format!("invalid duration number in {raw:?}"))?;

        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ns: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            _ => return Err(format!("unknown duration unit {unit:?} in {raw:?}")),
        };
        total_ns = total_ns.saturating_add((val * mult_ns) as u128);
    }

    let secs = total_ns / 1_000_000_000;
    u32::try_from(secs).map_err(|_| format!("duration {raw:?} overflows u32 seconds"))
}

fn parse_daemon_args(args: &[String]) -> Result<Option<DaemonArgs>, String> {
    let mut cfg = DaemonArgs {
        device: "tun2c0".to_string(),
        mtu: 1500,
        proxy: "unix:///tmp/boundary.sock".to_string(),
        udp: false,
        h2: false,
        doh: false,
        dns_ttl_secs: DEFAULT_DNS_TTL_SECS,
        allow_literal_ips: false,
    };

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        let Some((name, inline)) = split_flag(arg) else {
            return Err(format!("unexpected argument {arg:?}"));
        };
        i += 1;
        match name {
            "h" | "help" => return Ok(None),
            "device" => cfg.device = next_flag_value(name, inline, args, &mut i)?.to_string(),
            "mtu" => cfg.mtu = parse_mtu(next_flag_value(name, inline, args, &mut i)?)?,
            "proxy" => cfg.proxy = next_flag_value(name, inline, args, &mut i)?.to_string(),
            "udp" => cfg.udp = parse_bool_flag(name, inline)?,
            "h2" => cfg.h2 = parse_bool_flag(name, inline)?,
            "doh" => cfg.doh = parse_bool_flag(name, inline)?,
            "dns-ttl" => {
                cfg.dns_ttl_secs =
                    parse_go_duration_secs(next_flag_value(name, inline, args, &mut i)?)?;
            }
            "allow-literal-ips" => cfg.allow_literal_ips = parse_bool_flag(name, inline)?,
            _ => return Err(format!("unknown flag -{name}")),
        }
    }
    Ok(Some(cfg))
}

fn parse_run_args(args: &[String]) -> Result<Option<RunArgs>, String> {
    let mut device = "tun0".to_string();
    let mut mtu: u16 = 1500;
    let mut udp = false;
    let mut h2 = false;
    let mut doh = false;
    let mut dns_ttl_secs = DEFAULT_DNS_TTL_SECS;
    let mut allow_literal_ips = false;
    let mut ingress_socket: Option<String> = None;
    let mut ingress_ports = String::new();
    let mut ingress_via_tun = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        let Some((name, inline)) = split_flag(arg) else {
            // Flags stop at the first positional argument (<boundary-socket>).
            break;
        };
        i += 1;
        match name {
            "h" | "help" => return Ok(None),
            "device" => device = next_flag_value(name, inline, args, &mut i)?.to_string(),
            "mtu" => mtu = parse_mtu(next_flag_value(name, inline, args, &mut i)?)?,
            "udp" => udp = parse_bool_flag(name, inline)?,
            "h2" => h2 = parse_bool_flag(name, inline)?,
            "doh" => doh = parse_bool_flag(name, inline)?,
            "dns-ttl" => {
                dns_ttl_secs =
                    parse_go_duration_secs(next_flag_value(name, inline, args, &mut i)?)?;
            }
            "allow-literal-ips" => allow_literal_ips = parse_bool_flag(name, inline)?,
            "ingress-socket" => {
                let v = next_flag_value(name, inline, args, &mut i)?;
                ingress_socket = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }
            "ingress-port" => {
                ingress_ports = next_flag_value(name, inline, args, &mut i)?.to_string();
            }
            "ingress-target" => {
                let v = next_flag_value(name, inline, args, &mut i)?;
                match v {
                    "loopback" => ingress_via_tun = false,
                    "tun" => ingress_via_tun = true,
                    _ => {
                        return Err(format!(
                            "-ingress-target must be \"loopback\" or \"tun\" (got {v:?})"
                        ))
                    }
                }
            }
            _ => return Err(format!("unknown flag -{name}")),
        }
    }

    if i >= args.len() {
        return Err("missing <boundary-socket> argument".to_string());
    }
    let boundary = args[i].clone();
    let command = args[i + 1..].to_vec();

    Ok(Some(RunArgs {
        device,
        mtu,
        udp,
        h2,
        doh,
        dns_ttl_secs,
        allow_literal_ips,
        ingress_socket,
        ingress_ports,
        ingress_via_tun,
        boundary,
        command,
    }))
}

fn print_daemon_usage() {
    eprintln!(
        "Usage: kube-tun2connect-rs [flags]\n\
         \x20      kube-tun2connect-rs run [flags] <boundary-socket> [<command> [args...]]\n\n\
         Daemon flags:\n\
         \x20 -device string      TUN device name (default \"tun2c0\")\n\
         \x20 -mtu uint           TUN MTU (default 1500)\n\
         \x20 -proxy string       boundary address (unix:///path, tcp://host:port, vsock://cid:port)\n\
         \x20 -udp                tunnel UDP sessions via connect-udp\n\
         \x20 -h2                 multiplex flows over one HTTP/2 session\n\
         \x20 -doh                forward DNS queries via RFC 8484 DoH\n\
         \x20 -dns-ttl duration   TTL on synthetic DNS answers (default 30s)\n\
         \x20 -allow-literal-ips  permit forwarding non-synthetic literal IP destinations"
    );
}

fn print_run_usage() {
    eprintln!(
        "Usage: kube-tun2connect-rs run [flags] <boundary-socket> [<command> [args...]]\n\n\
         Launcher flags:\n\
         \x20 -device string          TUN device name (default \"tun0\")\n\
         \x20 -mtu uint               TUN MTU (default 1500)\n\
         \x20 -udp                    tunnel UDP sessions via connect-udp\n\
         \x20 -h2                     multiplex flows over one HTTP/2 session\n\
         \x20 -doh                    forward DNS queries via RFC 8484 DoH\n\
         \x20 -dns-ttl duration       TTL on synthetic DNS answers (default 30s)\n\
         \x20 -allow-literal-ips      permit forwarding non-synthetic literal IP destinations\n\
         \x20 -ingress-socket string  serve inbound HTTP CONNECT on Unix path or vsock://PORT\n\
         \x20 -ingress-port string    comma-separated allowed ingress ports/ranges (1-65535)\n\
         \x20 -ingress-target string  join target: \"loopback\" (default) or \"tun\""
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_go_durations() {
        assert_eq!(parse_go_duration_secs("0").unwrap(), 0);
        assert_eq!(parse_go_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_go_duration_secs("1m30s").unwrap(), 90);
        assert_eq!(parse_go_duration_secs("500ms").unwrap(), 0);
        assert_eq!(parse_go_duration_secs("2h").unwrap(), 7200);
        assert!(parse_go_duration_secs("-5s").is_err());
        assert!(parse_go_duration_secs("10x").is_err());
    }

    #[test]
    fn parses_run_args_and_preserves_child_flags() {
        let args = vec_s(&[
            "-udp",
            "-h2",
            "-doh",
            "-dns-ttl",
            "0",
            "-ingress-socket",
            "vsock://5000",
            "-ingress-port",
            "8080",
            "vsock://2:1024",
            "python3",
            "-u",
            "/usr/local/bin/guest-test.py",
        ]);
        let parsed = parse_run_args(&args).unwrap().unwrap();
        assert_eq!(parsed.device, "tun0");
        assert_eq!(parsed.mtu, 1500);
        assert!(parsed.udp);
        assert!(parsed.h2);
        assert!(parsed.doh);
        assert_eq!(parsed.dns_ttl_secs, 0);
        assert!(!parsed.allow_literal_ips);
        assert_eq!(parsed.ingress_socket.as_deref(), Some("vsock://5000"));
        assert_eq!(parsed.ingress_ports, "8080");
        assert!(!parsed.ingress_via_tun);
        assert_eq!(parsed.boundary, "vsock://2:1024");
        assert_eq!(
            parsed.command,
            vec_s(&["python3", "-u", "/usr/local/bin/guest-test.py"])
        );
    }

    #[test]
    fn rejects_invalid_ingress_target() {
        let args = vec_s(&["-ingress-target", "invalid", "/tmp/b.sock"]);
        assert!(parse_run_args(&args).is_err());
    }
}
