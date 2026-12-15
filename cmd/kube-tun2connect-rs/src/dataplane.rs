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

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::capsule::{encode_datagram_capsule, udp_proxy_path, CapsuleDecoder};
use crate::dns::{DnsPreparation, ParsedDnsQuestion, VirtualDns};
use crate::h2::{H2Client, H2Event};
use crate::packet::{
    build_icmpv4_echo_reply, build_icmpv6_echo_reply, build_udp_packet, parse_ip, parse_tcp,
    parse_udp, ICMPV4_ECHO_REQUEST, ICMPV6_ECHO_REQUEST, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP,
    PROTO_UDP,
};
use crate::sys::{
    close_fd, connect_boundary_nonblocking, create_epoll, epoll_add, epoll_del, epoll_mod,
    epoll_wait, get_so_error, is_disconnect_error, is_would_block, read_fd, shutdown_write,
    write_fd, writev_two, BoundaryEndpoint, EpollEvent, OwnedFd, EPOLLERR, EPOLLHUP, EPOLLIN,
    EPOLLOUT, EPOLLRDHUP,
};
use crate::tcp::{
    find_header_end, parse_http_status, EngineAction, FlowKey, TcpEngine, UpstreamMode,
    UpstreamState, MAX_CONN_BUF_BYTES, MAX_HANDSHAKE_RX_BYTES,
};
use crate::tun::TunDevice;

const TOKEN_TUN: u64 = 1;
const TOKEN_H2: u64 = 2;

const TAG_MASK: u64 = 0b11 << 62;
const TAG_TCP: u64 = 1 << 62;
const TAG_UDP: u64 = 2 << 62;
const TAG_DOH: u64 = 3 << 62;

const TUN_BATCH_LIMIT: usize = 64;
const MAX_UDP_SESSIONS: usize = 1024;
const MAX_UDP_PENDING_DATAGRAMS: usize = 64;
const MAX_DOH_INFLIGHT: usize = 64;
const MAX_DOH_BYTES: usize = 64 * 1024;
const MAX_H2_STREAM_QUEUED_TX: usize = 256 * 1024;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const H2_PING_INTERVAL: Duration = Duration::from_secs(30);

pub struct DataplaneConfig {
    pub mtu: u16,
    pub boundary: BoundaryEndpoint,
    pub enable_udp: bool,
    pub use_h2: bool,
    pub use_doh: bool,
    pub dns_ttl_secs: u32,
    pub allow_literal_ips: bool,
    pub authority: String,
}

#[derive(Clone, Copy)]
enum H2Owner {
    Tcp(u64),
    Udp(u64),
    Doh(u64),
}

struct H2Session {
    fd: Option<OwnedFd>,
    connecting: bool,
    registered_events: u32,
    client: H2Client,
    owners: HashMap<u32, H2Owner>,
    last_ping: Instant,
    ping_seq: u64,
}

impl H2Session {
    fn new(now: Instant) -> Self {
        Self {
            fd: None,
            connecting: false,
            registered_events: 0,
            client: H2Client::new(),
            owners: HashMap::new(),
            last_ping: now,
            ping_seq: 1,
        }
    }
}

struct UdpSession {
    id: u64,
    key: FlowKey,
    fd: Option<OwnedFd>,
    h2_stream_id: Option<u32>,
    connecting: bool,
    open: bool,
    registered_events: u32,
    handshake_tx: Vec<u8>,
    handshake_tx_off: usize,
    handshake_rx: Vec<u8>,
    tx_buf: VecDeque<u8>,
    pending_datagrams: VecDeque<Vec<u8>>,
    decoder: CapsuleDecoder,
    last_active: Instant,
    dial_deadline: Instant,
}

struct DohRequest {
    id: u64,
    guest_ip: IpAddr,
    resolver_ip: IpAddr,
    guest_port: u16,
    question: ParsedDnsQuestion,
    fd: Option<OwnedFd>,
    h2_stream_id: Option<u32>,
    connecting: bool,
    registered_events: u32,
    tx_buf: Vec<u8>,
    tx_off: usize,
    rx_buf: Vec<u8>,
    h2_status: u16,
    deadline: Instant,
}

struct Dataplane {
    cfg: DataplaneConfig,
    tun: TunDevice,
    epfd: OwnedFd,
    dns: VirtualDns,
    tcp: TcpEngine,
    tcp_events: HashMap<u64, u32>,
    h2: H2Session,
    udp_sessions: HashMap<u64, UdpSession>,
    udp_by_key: HashMap<FlowKey, u64>,
    next_udp_id: u64,
    doh_reqs: HashMap<u64, DohRequest>,
    next_doh_id: u64,
    actions: Vec<EngineAction>,
    h2_events: Vec<H2Event>,
    tun_rx_buf: Vec<u8>,
    tun_tx_buf: Vec<u8>,
    io_scratch: Vec<u8>,
}

pub fn run_dataplane(
    tun: TunDevice,
    cfg: DataplaneConfig,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let epfd = create_epoll()?;
    epoll_add(epfd.raw(), tun.raw_fd(), EPOLLIN, TOKEN_TUN)?;

    let now = Instant::now();
    let mode = if cfg.use_h2 {
        UpstreamMode::Http2
    } else {
        UpstreamMode::Http1
    };
    let dns = VirtualDns::new(cfg.dns_ttl_secs);
    let tcp = TcpEngine::new(cfg.mtu, mode, now);

    let mut dp = Dataplane {
        cfg,
        tun,
        epfd,
        dns,
        tcp,
        tcp_events: HashMap::with_capacity(64),
        h2: H2Session::new(now),
        udp_sessions: HashMap::new(),
        udp_by_key: HashMap::new(),
        next_udp_id: 1,
        doh_reqs: HashMap::new(),
        next_doh_id: 1,
        actions: Vec::with_capacity(64),
        h2_events: Vec::with_capacity(64),
        tun_rx_buf: vec![0u8; 65536],
        tun_tx_buf: vec![0u8; 65536],
        io_scratch: vec![0u8; 65536],
    };

    let mut events = [EpollEvent::default(); 64];
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let timeout_ms = dp.next_timeout_ms(now);
        let n = epoll_wait(dp.epfd.raw(), &mut events, timeout_ms)?;
        let now = Instant::now();

        for ev in &events[..n] {
            let token = ev.data();
            let flags = ev.events();
            match token {
                TOKEN_TUN => dp.handle_tun_readable(now),
                TOKEN_H2 => dp.handle_h2_event(flags, now),
                t if (t & TAG_MASK) == TAG_TCP => dp.handle_tcp_fd_event(t & !TAG_MASK, flags, now),
                t if (t & TAG_MASK) == TAG_UDP => dp.handle_udp_fd_event(t & !TAG_MASK, flags, now),
                t if (t & TAG_MASK) == TAG_DOH => dp.handle_doh_fd_event(t & !TAG_MASK, flags, now),
                _ => {}
            }
        }

        dp.tick(now);
    }

    Ok(())
}

fn write_tun_packet(tun_fd: RawFd, pkt: &[u8]) {
    let _ = write_fd(tun_fd, pkt);
}

impl Dataplane {
    fn next_timeout_ms(&self, now: Instant) -> i32 {
        let mut ms = self.tcp.next_timer_timeout_ms(now).min(250);
        if !self.doh_reqs.is_empty() || !self.udp_sessions.is_empty() {
            ms = ms.min(200);
        }
        ms.max(1)
    }

    fn handle_tun_readable(&mut self, now: Instant) {
        let tun_fd = self.tun.raw_fd();
        for _ in 0..TUN_BATCH_LIMIT {
            let n = match read_fd(tun_fd, &mut self.tun_rx_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if is_would_block(&e) => break,
                Err(_) => break,
            };
            self.handle_guest_packet(n, now);
        }

        self.tcp
            .flush_pending_acks(|pkt| write_tun_packet(tun_fd, pkt));
        self.process_tcp_actions(now);
        self.maybe_credit_h2_tcp_windows();
        if self.cfg.use_h2 {
            self.flush_h2_tx(now);
        }
    }

    fn handle_guest_packet(&mut self, len: usize, now: Instant) {
        let tun_fd = self.tun.raw_fd();
        let pkt = &self.tun_rx_buf[..len];
        let Some(ip) = parse_ip(pkt) else {
            return;
        };

        match ip.proto {
            PROTO_TCP => {
                let Some(seg) = parse_tcp(ip.payload) else {
                    return;
                };
                let allow_literal = self.cfg.allow_literal_ips;
                let dns = &mut self.dns;
                self.tcp.handle_guest_segment(
                    ip.src,
                    ip.dst,
                    &seg,
                    now,
                    |dst_ip, dst_port| dns.resolve_target(dst_ip, dst_port, allow_literal),
                    &mut self.actions,
                    |out| write_tun_packet(tun_fd, out),
                );
            }
            PROTO_UDP => {
                let Some(udp) = parse_udp(ip.payload) else {
                    return;
                };
                let src = ip.src;
                let dst = ip.dst;
                let src_port = udp.src_port;
                let dst_port = udp.dst_port;
                let payload = udp.payload.to_vec();
                if dst_port == 53 {
                    self.handle_dns_query(src, dst, src_port, &payload, now);
                } else if self.cfg.enable_udp {
                    self.handle_udp_datagram(src, dst, src_port, dst_port, &payload, now);
                }
            }
            PROTO_ICMP => {
                if let (IpAddr::V4(src4), IpAddr::V4(dst4)) = (ip.src, ip.dst) {
                    if ip.payload.first().copied() == Some(ICMPV4_ECHO_REQUEST) {
                        let n =
                            build_icmpv4_echo_reply(&mut self.tun_tx_buf, dst4, src4, ip.payload);
                        if n > 0 {
                            write_tun_packet(tun_fd, &self.tun_tx_buf[..n]);
                        }
                    }
                }
            }
            PROTO_ICMPV6 => {
                if let (IpAddr::V6(src6), IpAddr::V6(dst6)) = (ip.src, ip.dst) {
                    if ip.payload.first().copied() == Some(ICMPV6_ECHO_REQUEST) {
                        let n =
                            build_icmpv6_echo_reply(&mut self.tun_tx_buf, dst6, src6, ip.payload);
                        if n > 0 {
                            write_tun_packet(tun_fd, &self.tun_tx_buf[..n]);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn emit_udp_reply(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) {
        let n = build_udp_packet(
            &mut self.tun_tx_buf,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            payload,
        );
        if n > 0 {
            write_tun_packet(self.tun.raw_fd(), &self.tun_tx_buf[..n]);
        }
    }

    // ---- TCP actions & HTTP/1.1 per-flow upstream sockets ----

    fn process_tcp_actions(&mut self, now: Instant) {
        let tun_fd = self.tun.raw_fd();
        let mut idx = 0;
        while idx < self.actions.len() {
            let action = std::mem::replace(
                &mut self.actions[idx],
                EngineAction::FlushUpstream { conn_id: 0 },
            );
            idx += 1;

            match action {
                EngineAction::OpenUpstream {
                    conn_id,
                    host,
                    port,
                } => {
                    if self.cfg.use_h2 {
                        if self.ensure_h2_connected(now).is_err() {
                            self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                                write_tun_packet(tun_fd, p)
                            });
                            continue;
                        }
                        let sid = self.h2.client.open_connect_tcp(&host, port);
                        if self.tcp.set_h2_stream(conn_id, sid) {
                            self.h2.owners.insert(sid, H2Owner::Tcp(conn_id));
                            self.flush_h2_tx(now);
                        } else {
                            self.h2.client.reset_stream(sid, 0x8);
                        }
                    } else {
                        match connect_boundary_nonblocking(&self.cfg.boundary) {
                            Ok((fd, connected)) => {
                                let raw = fd.into_raw();
                                if !self.tcp.set_upstream_fd(conn_id, raw, connected) {
                                    close_fd(raw);
                                    continue;
                                }
                                let ev = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
                                if epoll_add(self.epfd.raw(), raw, ev, TAG_TCP | conn_id).is_err() {
                                    self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                                        write_tun_packet(tun_fd, p)
                                    });
                                    continue;
                                }
                                self.tcp_events.insert(conn_id, ev);
                                if connected {
                                    self.flush_tcp_http1_tx(conn_id, now);
                                }
                            }
                            Err(_) => {
                                self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                                    write_tun_packet(tun_fd, p)
                                });
                            }
                        }
                    }
                }
                EngineAction::FlushUpstream { conn_id } => {
                    if conn_id == 0 {
                        continue;
                    }
                    if self.cfg.use_h2 {
                        self.flush_tcp_h2_tx(conn_id, now);
                    } else {
                        self.flush_tcp_http1_tx(conn_id, now);
                    }
                }
                EngineAction::ShutdownUpstreamWrite { conn_id } => {
                    if self.cfg.use_h2 {
                        if let Some(sid) = self.tcp.get(conn_id).and_then(|c| c.h2_stream_id) {
                            self.h2.client.send_end_stream(sid);
                            self.flush_h2_tx(now);
                        }
                    } else if let Some(fd) = self.tcp.get(conn_id).and_then(|c| c.upstream_fd) {
                        let _ = shutdown_write(fd);
                        self.update_tcp_fd_events(conn_id);
                    }
                }
                EngineAction::ResumeUpstreamRead { conn_id } => {
                    if self.cfg.use_h2 {
                        if let Some(sid) = self.tcp.get(conn_id).and_then(|c| c.h2_stream_id) {
                            self.h2.client.credit_stream_window(sid);
                            self.flush_h2_tx(now);
                        }
                    } else {
                        self.update_tcp_fd_events(conn_id);
                    }
                }
                EngineAction::CloseUpstream {
                    conn_id,
                    fd,
                    h2_stream_id,
                } => {
                    if let Some(raw) = fd {
                        epoll_del(self.epfd.raw(), raw);
                        close_fd(raw);
                        self.tcp_events.remove(&conn_id);
                    }
                    if let Some(sid) = h2_stream_id {
                        self.h2.owners.remove(&sid);
                        self.h2.client.reset_stream(sid, 0x8);
                        self.flush_h2_tx(now);
                    }
                }
            }
        }
        self.actions.clear();
    }

    fn update_tcp_fd_events(&mut self, conn_id: u64) {
        let Some(c) = self.tcp.get(conn_id) else {
            return;
        };
        let Some(fd) = c.upstream_fd else {
            return;
        };
        let mut want = EPOLLRDHUP;
        if c.wants_upstream_read() {
            want |= EPOLLIN;
        }
        if c.wants_upstream_write() {
            want |= EPOLLOUT;
        }
        if self.tcp_events.get(&conn_id).copied() != Some(want) {
            let _ = epoll_mod(self.epfd.raw(), fd, want, TAG_TCP | conn_id);
            self.tcp_events.insert(conn_id, want);
        }
    }

    fn flush_tcp_http1_tx(&mut self, conn_id: u64, now: Instant) {
        let tun_fd = self.tun.raw_fd();
        loop {
            let (fd, connecting, has_hs, open) = match self.tcp.get(conn_id) {
                Some(c) => match c.upstream_fd {
                    Some(fd) => (
                        fd,
                        c.upstream_connecting,
                        c.has_pending_handshake_write(),
                        c.upstream_state == UpstreamState::Open,
                    ),
                    None => return,
                },
                None => return,
            };
            if connecting {
                break;
            }
            if has_hs {
                let n = {
                    let c = self.tcp.get(conn_id).unwrap();
                    write_fd(fd, &c.handshake_tx[c.handshake_tx_off..])
                };
                match n {
                    Ok(0) => {
                        self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                            write_tun_packet(tun_fd, p)
                        });
                        return;
                    }
                    Ok(written) => {
                        if let Some(c) = self.tcp.get_mut(conn_id) {
                            c.handshake_tx_off += written;
                            c.last_active = now;
                        }
                        continue;
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                            write_tun_packet(tun_fd, p)
                        });
                        return;
                    }
                }
            }
            if !open {
                break;
            }
            let write_res = {
                let c = self.tcp.get(conn_id).unwrap();
                if c.rx_buf.is_empty() {
                    break;
                }
                let (a, b) = c.rx_buf.readable_slices();
                writev_two(fd, a, b)
            };
            match write_res {
                Ok(0) => break,
                Ok(written) => {
                    self.tcp
                        .on_rx_drained(conn_id, written, now, &mut self.actions, |p| {
                            write_tun_packet(tun_fd, p)
                        });
                }
                Err(e) if is_would_block(&e) => break,
                Err(_) => {
                    self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                        write_tun_packet(tun_fd, p)
                    });
                    return;
                }
            }
        }
        self.update_tcp_fd_events(conn_id);
    }

    fn flush_tcp_h2_tx(&mut self, conn_id: u64, now: Instant) {
        let tun_fd = self.tun.raw_fd();
        let Some((sid, open)) = self.tcp.get(conn_id).and_then(|c| {
            c.h2_stream_id
                .map(|s| (s, c.upstream_state == UpstreamState::Open))
        }) else {
            return;
        };
        if !open {
            return;
        }
        let queued = self.h2.client.stream_pending_tx(sid);
        if queued >= MAX_H2_STREAM_QUEUED_TX {
            return;
        }
        let budget = MAX_H2_STREAM_QUEUED_TX - queued;
        let to_send = {
            let Some(c) = self.tcp.get(conn_id) else {
                return;
            };
            if c.rx_buf.is_empty() {
                return;
            }
            let n = c.rx_buf.len().min(budget);
            let mut tmp = vec![0u8; n];
            let copied = c.rx_buf.copy_from_offset(0, &mut tmp);
            tmp.truncate(copied);
            tmp
        };
        if to_send.is_empty() {
            return;
        }
        self.h2.client.send_data(sid, &to_send, false);
        self.tcp
            .on_rx_drained(conn_id, to_send.len(), now, &mut self.actions, |p| {
                write_tun_packet(tun_fd, p)
            });
        self.flush_h2_tx(now);
    }

    fn handle_tcp_fd_event(&mut self, conn_id: u64, flags: u32, now: Instant) {
        let tun_fd = self.tun.raw_fd();
        let Some((fd, connecting)) = self
            .tcp
            .get(conn_id)
            .and_then(|c| c.upstream_fd.map(|fd| (fd, c.upstream_connecting)))
        else {
            return;
        };

        if connecting {
            if (flags & (EPOLLOUT | EPOLLERR | EPOLLHUP)) != 0 {
                match get_so_error(fd) {
                    Ok(0) => {
                        if let Some(c) = self.tcp.get_mut(conn_id) {
                            c.upstream_connecting = false;
                            c.last_active = now;
                        }
                        self.flush_tcp_http1_tx(conn_id, now);
                    }
                    _ => {
                        self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                            write_tun_packet(tun_fd, p)
                        });
                        self.process_tcp_actions(now);
                        return;
                    }
                }
            }
            self.process_tcp_actions(now);
            return;
        }

        if (flags & EPOLLERR) != 0 {
            self.tcp
                .abort_with_rst(conn_id, &mut self.actions, |p| write_tun_packet(tun_fd, p));
            self.process_tcp_actions(now);
            return;
        }

        if (flags & EPOLLOUT) != 0 {
            self.flush_tcp_http1_tx(conn_id, now);
        }

        if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
            loop {
                let state = match self.tcp.get(conn_id) {
                    Some(c) if c.wants_upstream_read() => c.upstream_state,
                    _ => break,
                };
                let max_read = if state == UpstreamState::Connecting {
                    MAX_HANDSHAKE_RX_BYTES
                } else {
                    let allow = self.tcp.upstream_read_allowance(conn_id, now);
                    if allow == 0 {
                        if let Some(c) = self.tcp.get_mut(conn_id) {
                            c.upstream_read_paused = true;
                        }
                        break;
                    }
                    allow.min(self.io_scratch.len())
                };
                match read_fd(fd, &mut self.io_scratch[..max_read]) {
                    Ok(0) => {
                        self.tcp
                            .on_upstream_eof(conn_id, now, &mut self.actions, |p| {
                                write_tun_packet(tun_fd, p)
                            });
                        break;
                    }
                    Ok(n) => {
                        if state == UpstreamState::Connecting {
                            self.tcp.on_upstream_handshake_bytes(
                                conn_id,
                                &self.io_scratch[..n],
                                now,
                                &mut self.actions,
                                |p| write_tun_packet(tun_fd, p),
                            );
                        } else {
                            let ok =
                                self.tcp
                                    .queue_upstream_data(conn_id, &self.io_scratch[..n], now);
                            self.tcp
                                .flush_send_window(conn_id, now, |p| write_tun_packet(tun_fd, p));
                            if !ok {
                                break;
                            }
                        }
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(e) if is_disconnect_error(&e) => {
                        self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                            write_tun_packet(tun_fd, p)
                        });
                        break;
                    }
                    Err(_) => {
                        self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                            write_tun_packet(tun_fd, p)
                        });
                        break;
                    }
                }
            }
        }

        if (flags & EPOLLHUP) != 0 {
            self.tcp.on_upstream_hup(conn_id, &mut self.actions);
        }

        self.process_tcp_actions(now);
        self.update_tcp_fd_events(conn_id);
    }

    // ---- Shared HTTP/2 boundary session ----

    fn ensure_h2_connected(&mut self, now: Instant) -> io::Result<()> {
        if self.h2.fd.is_some() && self.h2.client.can_open_stream() {
            return Ok(());
        }
        if self.h2.fd.is_some() {
            self.reset_h2_session(now);
        }
        let (fd, connected) = connect_boundary_nonblocking(&self.cfg.boundary)?;
        let ev = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
        epoll_add(self.epfd.raw(), fd.raw(), ev, TOKEN_H2)?;
        self.h2.fd = Some(fd);
        self.h2.connecting = !connected;
        self.h2.registered_events = ev;
        self.h2.client = H2Client::new();
        self.h2.last_ping = now;
        Ok(())
    }

    fn reset_h2_session(&mut self, now: Instant) {
        let tun_fd = self.tun.raw_fd();
        if let Some(fd) = self.h2.fd.take() {
            epoll_del(self.epfd.raw(), fd.raw());
        }
        self.h2.connecting = false;
        self.h2.registered_events = 0;
        self.h2.client = H2Client::new();
        let owners: Vec<H2Owner> = self.h2.owners.drain().map(|(_, v)| v).collect();
        for owner in owners {
            match owner {
                H2Owner::Tcp(conn_id) => {
                    if let Some(c) = self.tcp.get_mut(conn_id) {
                        c.h2_stream_id = None;
                    }
                    self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                        write_tun_packet(tun_fd, p)
                    });
                }
                H2Owner::Udp(udp_id) => {
                    if let Some(mut s) = self.udp_sessions.remove(&udp_id) {
                        s.h2_stream_id = None;
                        self.udp_by_key.remove(&s.key);
                    }
                }
                H2Owner::Doh(doh_id) => {
                    self.complete_doh_request(doh_id, None);
                }
            }
        }
        self.process_tcp_actions(now);
    }

    fn update_h2_events(&mut self) {
        let Some(fd) = self.h2.fd.as_ref() else {
            return;
        };
        let mut want = EPOLLIN | EPOLLRDHUP;
        if self.h2.connecting || self.h2.client.has_pending_tx() {
            want |= EPOLLOUT;
        }
        if self.h2.registered_events != want {
            let _ = epoll_mod(self.epfd.raw(), fd.raw(), want, TOKEN_H2);
            self.h2.registered_events = want;
        }
    }

    fn flush_h2_tx(&mut self, now: Instant) {
        self.h2.client.flush_stream_data();
        if self.h2.connecting {
            self.update_h2_events();
            return;
        }
        let Some(fd_raw) = self.h2.fd.as_ref().map(|f| f.raw()) else {
            return;
        };
        loop {
            let (a, b) = self.h2.client.tx_slices();
            if a.is_empty() && b.is_empty() {
                break;
            }
            match writev_two(fd_raw, a, b) {
                Ok(0) => {
                    self.reset_h2_session(now);
                    return;
                }
                Ok(n) => {
                    self.h2.client.consume_tx(n);
                    self.h2.client.flush_stream_data();
                }
                Err(e) if is_would_block(&e) => break,
                Err(_) => {
                    self.reset_h2_session(now);
                    return;
                }
            }
        }
        self.update_h2_events();
    }

    fn handle_h2_event(&mut self, flags: u32, now: Instant) {
        let Some(fd_raw) = self.h2.fd.as_ref().map(|f| f.raw()) else {
            return;
        };

        if self.h2.connecting && (flags & (EPOLLOUT | EPOLLERR | EPOLLHUP)) != 0 {
            match get_so_error(fd_raw) {
                Ok(0) => {
                    self.h2.connecting = false;
                }
                _ => {
                    self.reset_h2_session(now);
                    return;
                }
            }
        }

        if (flags & EPOLLERR) != 0 {
            self.reset_h2_session(now);
            return;
        }

        if (flags & EPOLLOUT) != 0 {
            self.flush_h2_tx(now);
            self.drain_h2_tcp_uploads(now);
        }

        if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
            let mut failed = false;
            loop {
                match read_fd(fd_raw, &mut self.io_scratch) {
                    Ok(0) => {
                        failed = true;
                        break;
                    }
                    Ok(n) => {
                        if self
                            .h2
                            .client
                            .feed_bytes(&self.io_scratch[..n], &mut self.h2_events)
                            .is_err()
                        {
                            failed = true;
                            break;
                        }
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }

            self.dispatch_h2_events(now);
            self.drain_h2_tcp_uploads(now);
            if failed {
                self.reset_h2_session(now);
                return;
            }
        }

        if !self.h2.client.can_open_stream() && self.h2.owners.is_empty() && self.h2.fd.is_some() {
            self.reset_h2_session(now);
            return;
        }
        self.flush_h2_tx(now);
    }

    fn dispatch_h2_events(&mut self, now: Instant) {
        let tun_fd = self.tun.raw_fd();
        let mut events = std::mem::take(&mut self.h2_events);
        for ev in events.drain(..) {
            match ev {
                H2Event::Headers {
                    stream_id,
                    status,
                    end_stream,
                } => {
                    let Some(owner) = self.h2.owners.get(&stream_id).copied() else {
                        continue;
                    };
                    match owner {
                        H2Owner::Tcp(conn_id) => {
                            let is_connecting = self
                                .tcp
                                .get(conn_id)
                                .is_some_and(|c| c.upstream_state == UpstreamState::Connecting);
                            if is_connecting {
                                if (100..200).contains(&status) {
                                    // Skip interim 1xx headers.
                                } else if (200..300).contains(&status) {
                                    self.tcp.mark_upstream_open(
                                        conn_id,
                                        now,
                                        &mut self.actions,
                                        |p| write_tun_packet(tun_fd, p),
                                    );
                                    if end_stream {
                                        self.tcp.on_upstream_eof(
                                            conn_id,
                                            now,
                                            &mut self.actions,
                                            |p| write_tun_packet(tun_fd, p),
                                        );
                                    }
                                } else {
                                    self.h2.owners.remove(&stream_id);
                                    if let Some(c) = self.tcp.get_mut(conn_id) {
                                        c.h2_stream_id = None;
                                    }
                                    self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                                        write_tun_packet(tun_fd, p)
                                    });
                                }
                            } else if end_stream {
                                self.tcp
                                    .on_upstream_eof(conn_id, now, &mut self.actions, |p| {
                                        write_tun_packet(tun_fd, p)
                                    });
                            }
                        }
                        H2Owner::Udp(udp_id) => {
                            if (100..200).contains(&status) {
                                continue;
                            }
                            if (200..300).contains(&status) {
                                self.on_udp_h2_open(udp_id, stream_id, now);
                                if end_stream {
                                    self.close_udp_session(udp_id);
                                }
                            } else {
                                self.close_udp_session(udp_id);
                            }
                        }
                        H2Owner::Doh(doh_id) => {
                            if let Some(req) = self.doh_reqs.get_mut(&doh_id) {
                                if status != 0 {
                                    req.h2_status = status;
                                }
                            }
                            if end_stream {
                                let ok_body = self
                                    .doh_reqs
                                    .get(&doh_id)
                                    .and_then(|r| (r.h2_status == 200).then(|| r.rx_buf.clone()));
                                self.complete_doh_request(doh_id, ok_body.as_deref());
                            }
                        }
                    }
                }
                H2Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    let Some(owner) = self.h2.owners.get(&stream_id).copied() else {
                        continue;
                    };
                    match owner {
                        H2Owner::Tcp(conn_id) => {
                            if !data.is_empty() {
                                if !self.tcp.queue_upstream_data(conn_id, &data, now) {
                                    if let Some(c) = self.tcp.get_mut(conn_id) {
                                        c.pending_banner.extend_from_slice(&data);
                                        c.upstream_read_paused = true;
                                    }
                                }
                                self.tcp.flush_send_window(conn_id, now, |p| {
                                    write_tun_packet(tun_fd, p)
                                });
                            }
                            let low_pressure = self.tcp.get(conn_id).is_some_and(|c| {
                                c.tx_buf.len() + c.pending_banner.len() <= MAX_CONN_BUF_BYTES / 2
                            });
                            if low_pressure && !end_stream {
                                self.h2.client.credit_stream_window(stream_id);
                            }
                            if end_stream {
                                self.tcp
                                    .on_upstream_eof(conn_id, now, &mut self.actions, |p| {
                                        write_tun_packet(tun_fd, p)
                                    });
                            }
                        }
                        H2Owner::Udp(udp_id) => {
                            self.h2.client.credit_stream_window(stream_id);
                            if !data.is_empty() {
                                self.on_udp_capsule_bytes(udp_id, &data, now);
                            }
                            if end_stream {
                                self.close_udp_session(udp_id);
                            }
                        }
                        H2Owner::Doh(doh_id) => {
                            self.h2.client.credit_stream_window(stream_id);
                            let mut overflow = false;
                            if let Some(req) = self.doh_reqs.get_mut(&doh_id) {
                                if req.rx_buf.len() + data.len() > MAX_DOH_BYTES {
                                    overflow = true;
                                } else {
                                    req.rx_buf.extend_from_slice(&data);
                                }
                            }
                            if overflow {
                                self.complete_doh_request(doh_id, None);
                            } else if end_stream {
                                let ok_body = self
                                    .doh_reqs
                                    .get(&doh_id)
                                    .and_then(|r| (r.h2_status == 200).then(|| r.rx_buf.clone()));
                                self.complete_doh_request(doh_id, ok_body.as_deref());
                            }
                        }
                    }
                }
                H2Event::Reset { stream_id, .. } => {
                    if let Some(owner) = self.h2.owners.remove(&stream_id) {
                        match owner {
                            H2Owner::Tcp(conn_id) => {
                                if let Some(c) = self.tcp.get_mut(conn_id) {
                                    c.h2_stream_id = None;
                                }
                                self.tcp.abort_with_rst(conn_id, &mut self.actions, |p| {
                                    write_tun_packet(tun_fd, p)
                                });
                            }
                            H2Owner::Udp(udp_id) => {
                                if let Some(mut s) = self.udp_sessions.remove(&udp_id) {
                                    s.h2_stream_id = None;
                                    self.udp_by_key.remove(&s.key);
                                }
                            }
                            H2Owner::Doh(doh_id) => {
                                self.complete_doh_request(doh_id, None);
                            }
                        }
                    }
                }
                H2Event::GoAway { .. } => {}
            }
        }
        self.h2_events = events;
        self.h2_events.clear();
        self.process_tcp_actions(now);
    }

    fn drain_h2_tcp_uploads(&mut self, now: Instant) {
        let tcp_ids: Vec<u64> = self
            .h2
            .owners
            .values()
            .filter_map(|o| match *o {
                H2Owner::Tcp(id) => Some(id),
                _ => None,
            })
            .collect();
        for conn_id in tcp_ids {
            if self
                .tcp
                .get(conn_id)
                .is_some_and(|c| c.upstream_state == UpstreamState::Open && !c.rx_buf.is_empty())
            {
                self.flush_tcp_h2_tx(conn_id, now);
            }
        }
        self.process_tcp_actions(now);
    }

    fn maybe_credit_h2_tcp_windows(&mut self) {
        if !self.cfg.use_h2 {
            return;
        }
        let sids: Vec<u32> = self
            .h2
            .owners
            .iter()
            .filter_map(|(&sid, &owner)| match owner {
                H2Owner::Tcp(conn_id) => self
                    .tcp
                    .get(conn_id)
                    .is_some_and(|c| {
                        c.tx_buf.len() + c.pending_banner.len() <= MAX_CONN_BUF_BYTES / 2
                    })
                    .then_some(sid),
                _ => None,
            })
            .collect();
        for sid in sids {
            self.h2.client.credit_stream_window(sid);
        }
    }

    // ---- Virtual DNS & RFC 8484 DoH ----

    fn handle_dns_query(
        &mut self,
        guest_ip: IpAddr,
        resolver_ip: IpAddr,
        guest_port: u16,
        query: &[u8],
        now: Instant,
    ) {
        let Some(prep) = self.dns.prepare_query(query, self.cfg.use_doh) else {
            return;
        };
        match prep {
            DnsPreparation::ImmediateResponse(resp) => {
                self.emit_udp_reply(resolver_ip, guest_ip, 53, guest_port, &resp);
            }
            DnsPreparation::ForwardDoH {
                question,
                clean_wire_query,
            } => {
                if self.doh_reqs.len() >= MAX_DOH_INFLIGHT {
                    let resp = self.dns.finish_doh_response(&question, None);
                    self.emit_udp_reply(resolver_ip, guest_ip, 53, guest_port, &resp);
                    return;
                }
                let id = self.next_doh_id;
                self.next_doh_id = self.next_doh_id.wrapping_add(1);
                if self.cfg.use_h2 {
                    if self.ensure_h2_connected(now).is_err() {
                        let resp = self.dns.finish_doh_response(&question, None);
                        self.emit_udp_reply(resolver_ip, guest_ip, 53, guest_port, &resp);
                        return;
                    }
                    let sid = self
                        .h2
                        .client
                        .open_doh_post(&self.cfg.authority, &clean_wire_query);
                    self.h2.owners.insert(sid, H2Owner::Doh(id));
                    self.doh_reqs.insert(
                        id,
                        DohRequest {
                            id,
                            guest_ip,
                            resolver_ip,
                            guest_port,
                            question,
                            fd: None,
                            h2_stream_id: Some(sid),
                            connecting: false,
                            registered_events: 0,
                            tx_buf: Vec::new(),
                            tx_off: 0,
                            rx_buf: Vec::new(),
                            h2_status: 0,
                            deadline: now + DEFAULT_DIAL_TIMEOUT,
                        },
                    );
                    self.flush_h2_tx(now);
                } else {
                    let Ok((fd, connected)) = connect_boundary_nonblocking(&self.cfg.boundary)
                    else {
                        let resp = self.dns.finish_doh_response(&question, None);
                        self.emit_udp_reply(resolver_ip, guest_ip, 53, guest_port, &resp);
                        return;
                    };
                    let mut req_bytes = format!(
                        "POST /dns-query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        self.cfg.authority,
                        clean_wire_query.len()
                    )
                    .into_bytes();
                    req_bytes.extend_from_slice(&clean_wire_query);
                    let ev = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
                    if epoll_add(self.epfd.raw(), fd.raw(), ev, TAG_DOH | id).is_err() {
                        let resp = self.dns.finish_doh_response(&question, None);
                        self.emit_udp_reply(resolver_ip, guest_ip, 53, guest_port, &resp);
                        return;
                    }
                    self.doh_reqs.insert(
                        id,
                        DohRequest {
                            id,
                            guest_ip,
                            resolver_ip,
                            guest_port,
                            question,
                            fd: Some(fd),
                            h2_stream_id: None,
                            connecting: !connected,
                            registered_events: ev,
                            tx_buf: req_bytes,
                            tx_off: 0,
                            rx_buf: Vec::new(),
                            h2_status: 0,
                            deadline: now + DEFAULT_DIAL_TIMEOUT,
                        },
                    );
                    if connected {
                        self.flush_doh_http1_tx(id);
                    }
                }
            }
        }
    }

    fn flush_doh_http1_tx(&mut self, doh_id: u64) {
        let mut failed = false;
        if let Some(req) = self.doh_reqs.get_mut(&doh_id) {
            if let Some(fd) = req.fd.as_ref() {
                while req.tx_off < req.tx_buf.len() {
                    match write_fd(fd.raw(), &req.tx_buf[req.tx_off..]) {
                        Ok(0) => {
                            failed = true;
                            break;
                        }
                        Ok(n) => req.tx_off += n,
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                if !failed {
                    let want = if req.tx_off < req.tx_buf.len() {
                        EPOLLIN | EPOLLOUT | EPOLLRDHUP
                    } else {
                        EPOLLIN | EPOLLRDHUP
                    };
                    if req.registered_events != want {
                        let _ = epoll_mod(self.epfd.raw(), fd.raw(), want, TAG_DOH | doh_id);
                        req.registered_events = want;
                    }
                }
            }
        }
        if failed {
            self.complete_doh_request(doh_id, None);
        }
    }

    fn handle_doh_fd_event(&mut self, doh_id: u64, flags: u32, _now: Instant) {
        let Some((fd_raw, connecting)) = self
            .doh_reqs
            .get(&doh_id)
            .and_then(|r| r.fd.as_ref().map(|f| (f.raw(), r.connecting)))
        else {
            return;
        };

        if connecting {
            if (flags & (EPOLLOUT | EPOLLERR | EPOLLHUP)) != 0 {
                match get_so_error(fd_raw) {
                    Ok(0) => {
                        if let Some(r) = self.doh_reqs.get_mut(&doh_id) {
                            r.connecting = false;
                        }
                        self.flush_doh_http1_tx(doh_id);
                    }
                    _ => {
                        self.complete_doh_request(doh_id, None);
                    }
                }
            }
            return;
        }

        if (flags & EPOLLERR) != 0 {
            self.complete_doh_request(doh_id, None);
            return;
        }

        if (flags & EPOLLOUT) != 0 {
            self.flush_doh_http1_tx(doh_id);
        }

        if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
            let mut eof = false;
            let mut failed = false;
            loop {
                match read_fd(fd_raw, &mut self.io_scratch) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        if let Some(req) = self.doh_reqs.get_mut(&doh_id) {
                            if req.rx_buf.len() + n > MAX_DOH_BYTES + MAX_HANDSHAKE_RX_BYTES {
                                failed = true;
                                break;
                            }
                            req.rx_buf.extend_from_slice(&self.io_scratch[..n]);
                        } else {
                            return;
                        }
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                self.complete_doh_request(doh_id, None);
                return;
            }
            let parsed = self
                .doh_reqs
                .get(&doh_id)
                .and_then(|r| parse_http1_doh_response(&r.rx_buf, eof));
            match parsed {
                Some(Ok(body)) => self.complete_doh_request(doh_id, Some(&body)),
                Some(Err(())) => self.complete_doh_request(doh_id, None),
                None if eof => self.complete_doh_request(doh_id, None),
                None => {}
            }
        }
    }

    fn complete_doh_request(&mut self, doh_id: u64, raw_reply: Option<&[u8]>) {
        let Some(req) = self.doh_reqs.remove(&doh_id) else {
            return;
        };
        if let Some(fd) = req.fd {
            epoll_del(self.epfd.raw(), fd.raw());
        }
        if let Some(sid) = req.h2_stream_id {
            self.h2.owners.remove(&sid);
        }
        let resp = self.dns.finish_doh_response(&req.question, raw_reply);
        self.emit_udp_reply(req.resolver_ip, req.guest_ip, 53, req.guest_port, &resp);
    }

    // ---- UDP connect-udp (RFC 9298 + RFC 9297 capsules) ----

    fn handle_udp_datagram(
        &mut self,
        guest_ip: IpAddr,
        remote_ip: IpAddr,
        guest_port: u16,
        remote_port: u16,
        payload: &[u8],
        now: Instant,
    ) {
        let key = FlowKey {
            guest_ip,
            guest_port,
            remote_ip,
            remote_port,
        };

        if let Some(&udp_id) = self.udp_by_key.get(&key) {
            self.send_udp_session_datagram(udp_id, payload, now);
            return;
        }

        if self.udp_sessions.len() >= MAX_UDP_SESSIONS {
            return;
        }
        let Some(host) =
            self.dns
                .resolve_target(remote_ip, remote_port, self.cfg.allow_literal_ips)
        else {
            return;
        };

        let id = self.next_udp_id;
        self.next_udp_id = self.next_udp_id.wrapping_add(1);
        let mut pending = VecDeque::new();
        pending.push_back(payload.to_vec());

        if self.cfg.use_h2 {
            if self.ensure_h2_connected(now).is_err() {
                return;
            }
            let sid = self
                .h2
                .client
                .open_connect_udp(&self.cfg.authority, &host, remote_port);
            self.h2.owners.insert(sid, H2Owner::Udp(id));
            self.udp_by_key.insert(key, id);
            self.udp_sessions.insert(
                id,
                UdpSession {
                    id,
                    key,
                    fd: None,
                    h2_stream_id: Some(sid),
                    connecting: false,
                    open: false,
                    registered_events: 0,
                    handshake_tx: Vec::new(),
                    handshake_tx_off: 0,
                    handshake_rx: Vec::new(),
                    tx_buf: VecDeque::new(),
                    pending_datagrams: pending,
                    decoder: CapsuleDecoder::default(),
                    last_active: now,
                    dial_deadline: now + DEFAULT_DIAL_TIMEOUT,
                },
            );
            self.flush_h2_tx(now);
        } else {
            let Ok((fd, connected)) = connect_boundary_nonblocking(&self.cfg.boundary) else {
                return;
            };
            let path = udp_proxy_path(&host, remote_port);
            let hs = format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n",
                self.cfg.authority
            )
            .into_bytes();
            let ev = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
            if epoll_add(self.epfd.raw(), fd.raw(), ev, TAG_UDP | id).is_err() {
                return;
            }
            self.udp_by_key.insert(key, id);
            self.udp_sessions.insert(
                id,
                UdpSession {
                    id,
                    key,
                    fd: Some(fd),
                    h2_stream_id: None,
                    connecting: !connected,
                    open: false,
                    registered_events: ev,
                    handshake_tx: hs,
                    handshake_tx_off: 0,
                    handshake_rx: Vec::new(),
                    tx_buf: VecDeque::new(),
                    pending_datagrams: pending,
                    decoder: CapsuleDecoder::default(),
                    last_active: now,
                    dial_deadline: now + DEFAULT_DIAL_TIMEOUT,
                },
            );
            if connected {
                self.flush_udp_http1_tx(id, now);
            }
        }
    }

    fn send_udp_session_datagram(&mut self, udp_id: u64, payload: &[u8], now: Instant) {
        let Some(sess) = self.udp_sessions.get_mut(&udp_id) else {
            return;
        };
        sess.last_active = now;
        if !sess.open {
            if sess.pending_datagrams.len() < MAX_UDP_PENDING_DATAGRAMS {
                sess.pending_datagrams.push_back(payload.to_vec());
            }
            return;
        }
        let mut wire = Vec::with_capacity(payload.len() + 8);
        if encode_datagram_capsule(payload, &mut wire).is_err() {
            return;
        }
        if let Some(sid) = sess.h2_stream_id {
            self.h2.client.send_data(sid, &wire, false);
            self.flush_h2_tx(now);
        } else {
            if sess.tx_buf.len() + wire.len() <= 256 * 1024 {
                sess.tx_buf.extend(wire);
            }
            self.flush_udp_http1_tx(udp_id, now);
        }
    }

    fn on_udp_h2_open(&mut self, udp_id: u64, sid: u32, now: Instant) {
        let pending = match self.udp_sessions.get_mut(&udp_id) {
            Some(s) => {
                s.open = true;
                s.last_active = now;
                std::mem::take(&mut s.pending_datagrams)
            }
            None => return,
        };
        let mut wire = Vec::new();
        for dgram in pending {
            let _ = encode_datagram_capsule(&dgram, &mut wire);
        }
        if !wire.is_empty() {
            self.h2.client.send_data(sid, &wire, false);
            self.flush_h2_tx(now);
        }
    }

    fn on_udp_capsule_bytes(&mut self, udp_id: u64, bytes: &[u8], now: Instant) {
        let (key, datagrams, failed) = match self.udp_sessions.get_mut(&udp_id) {
            Some(s) => {
                s.last_active = now;
                s.decoder.push(bytes);
                let mut out = Vec::new();
                let mut err = false;
                loop {
                    match s.decoder.next_datagram() {
                        Ok(Some(d)) => out.push(d),
                        Ok(None) => break,
                        Err(_) => {
                            err = true;
                            break;
                        }
                    }
                }
                (s.key, out, err)
            }
            None => return,
        };
        for d in datagrams {
            self.emit_udp_reply(
                key.remote_ip,
                key.guest_ip,
                key.remote_port,
                key.guest_port,
                &d,
            );
        }
        if failed {
            self.close_udp_session(udp_id);
        }
    }

    fn flush_udp_http1_tx(&mut self, udp_id: u64, now: Instant) {
        let mut failed = false;
        if let Some(sess) = self.udp_sessions.get_mut(&udp_id) {
            if sess.connecting {
                return;
            }
            let Some(fd_raw) = sess.fd.as_ref().map(|f| f.raw()) else {
                return;
            };
            while sess.handshake_tx_off < sess.handshake_tx.len() {
                match write_fd(fd_raw, &sess.handshake_tx[sess.handshake_tx_off..]) {
                    Ok(0) => {
                        failed = true;
                        break;
                    }
                    Ok(n) => {
                        sess.handshake_tx_off += n;
                        sess.last_active = now;
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if !failed && sess.open {
                while !sess.tx_buf.is_empty() {
                    let (a, b) = sess.tx_buf.as_slices();
                    match writev_two(fd_raw, a, b) {
                        Ok(0) => {
                            failed = true;
                            break;
                        }
                        Ok(n) => {
                            sess.tx_buf.drain(..n);
                            sess.last_active = now;
                        }
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
            }
            if !failed {
                let mut want = EPOLLIN | EPOLLRDHUP;
                if sess.handshake_tx_off < sess.handshake_tx.len()
                    || (sess.open && !sess.tx_buf.is_empty())
                {
                    want |= EPOLLOUT;
                }
                if sess.registered_events != want {
                    let _ = epoll_mod(self.epfd.raw(), fd_raw, want, TAG_UDP | udp_id);
                    sess.registered_events = want;
                }
            }
        }
        if failed {
            self.close_udp_session(udp_id);
        }
    }

    fn handle_udp_fd_event(&mut self, udp_id: u64, flags: u32, now: Instant) {
        let Some((fd_raw, connecting)) = self
            .udp_sessions
            .get(&udp_id)
            .and_then(|s| s.fd.as_ref().map(|f| (f.raw(), s.connecting)))
        else {
            return;
        };

        if connecting {
            if (flags & (EPOLLOUT | EPOLLERR | EPOLLHUP)) != 0 {
                match get_so_error(fd_raw) {
                    Ok(0) => {
                        if let Some(s) = self.udp_sessions.get_mut(&udp_id) {
                            s.connecting = false;
                        }
                        self.flush_udp_http1_tx(udp_id, now);
                    }
                    _ => self.close_udp_session(udp_id),
                }
            }
            return;
        }

        if (flags & EPOLLERR) != 0 {
            self.close_udp_session(udp_id);
            return;
        }

        if (flags & EPOLLOUT) != 0 {
            self.flush_udp_http1_tx(udp_id, now);
        }

        if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
            loop {
                let is_open = match self.udp_sessions.get(&udp_id) {
                    Some(s) => s.open,
                    None => return,
                };
                match read_fd(fd_raw, &mut self.io_scratch) {
                    Ok(0) => {
                        self.close_udp_session(udp_id);
                        return;
                    }
                    Ok(n) => {
                        let chunk = self.io_scratch[..n].to_vec();
                        if !is_open {
                            if !self.process_udp_http1_handshake(udp_id, &chunk, now) {
                                return;
                            }
                        } else {
                            self.on_udp_capsule_bytes(udp_id, &chunk, now);
                        }
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        self.close_udp_session(udp_id);
                        return;
                    }
                }
            }
        }
    }

    fn process_udp_http1_handshake(&mut self, udp_id: u64, bytes: &[u8], now: Instant) -> bool {
        let mut became_open = false;
        let mut trailing = Vec::new();
        let mut rejected = false;

        if let Some(sess) = self.udp_sessions.get_mut(&udp_id) {
            if sess.handshake_rx.len() + bytes.len() > MAX_HANDSHAKE_RX_BYTES {
                rejected = true;
            } else {
                sess.handshake_rx.extend_from_slice(bytes);
                if let Some(hdr_end) = find_header_end(&sess.handshake_rx) {
                    let head = &sess.handshake_rx[..hdr_end];
                    let status = parse_http_status(head);
                    if status == Some(101) && has_upgrade_connect_udp(head) {
                        trailing = sess.handshake_rx[hdr_end + 4..].to_vec();
                        sess.handshake_rx.clear();
                        sess.handshake_tx.clear();
                        sess.handshake_tx_off = 0;
                        sess.open = true;
                        sess.last_active = now;
                        let pending = std::mem::take(&mut sess.pending_datagrams);
                        let mut wire = Vec::new();
                        for d in pending {
                            let _ = encode_datagram_capsule(&d, &mut wire);
                        }
                        sess.tx_buf.extend(wire);
                        became_open = true;
                    } else {
                        rejected = true;
                    }
                }
            }
        }

        if rejected {
            self.close_udp_session(udp_id);
            return false;
        }
        if became_open {
            self.flush_udp_http1_tx(udp_id, now);
            if !trailing.is_empty() {
                self.on_udp_capsule_bytes(udp_id, &trailing, now);
            }
        }
        self.udp_sessions.contains_key(&udp_id)
    }

    fn close_udp_session(&mut self, udp_id: u64) {
        let Some(sess) = self.udp_sessions.remove(&udp_id) else {
            return;
        };
        self.udp_by_key.remove(&sess.key);
        if let Some(fd) = sess.fd {
            epoll_del(self.epfd.raw(), fd.raw());
        }
        if let Some(sid) = sess.h2_stream_id {
            self.h2.owners.remove(&sid);
            self.h2.client.reset_stream(sid, 0x8);
        }
    }

    // ---- Periodic maintenance ----

    fn tick(&mut self, now: Instant) {
        let tun_fd = self.tun.raw_fd();
        self.tcp
            .tick(now, &mut self.actions, |p| write_tun_packet(tun_fd, p));
        self.process_tcp_actions(now);

        let expired_doh: Vec<u64> = self
            .doh_reqs
            .values()
            .filter(|r| now >= r.deadline)
            .map(|r| r.id)
            .collect();
        for id in expired_doh {
            if let Some(sid) = self.doh_reqs.get(&id).and_then(|r| r.h2_stream_id) {
                self.h2.client.reset_stream(sid, 0x8);
            }
            self.complete_doh_request(id, None);
        }

        let expired_udp: Vec<u64> = self
            .udp_sessions
            .values()
            .filter(|s| {
                (!s.open && now >= s.dial_deadline)
                    || now.duration_since(s.last_active) >= DEFAULT_UDP_IDLE_TIMEOUT
            })
            .map(|s| s.id)
            .collect();
        for id in expired_udp {
            self.close_udp_session(id);
        }

        if self.cfg.use_h2
            && self.h2.fd.is_some()
            && !self.h2.connecting
            && now.duration_since(self.h2.last_ping) >= H2_PING_INTERVAL
        {
            self.h2.last_ping = now;
            let seq = self.h2.ping_seq;
            self.h2.ping_seq = self.h2.ping_seq.wrapping_add(1);
            self.h2.client.send_ping(seq.to_be_bytes());
        }

        if self.cfg.use_h2 {
            self.maybe_credit_h2_tcp_windows();
            self.flush_h2_tx(now);
        }
    }
}

fn has_upgrade_connect_udp(headers: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(headers) else {
        return false;
    };
    for line in text.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("upgrade")
                && v.trim().eq_ignore_ascii_case("connect-udp")
            {
                return true;
            }
        }
    }
    false
}

fn parse_http1_doh_response(raw: &[u8], eof: bool) -> Option<Result<Vec<u8>, ()>> {
    let hdr_end = find_header_end(raw)?;
    let head = &raw[..hdr_end];
    if parse_http_status(head) != Some(200) {
        return Some(Err(()));
    }
    let body = &raw[hdr_end + 4..];

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    if let Ok(text) = std::str::from_utf8(head) {
        for line in text.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("content-length") {
                    content_length = val.parse::<usize>().ok();
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }
    }

    if chunked {
        return decode_chunked_body(body);
    }
    if let Some(cl) = content_length {
        if cl > MAX_DOH_BYTES {
            return Some(Err(()));
        }
        if body.len() >= cl {
            return Some(Ok(body[..cl].to_vec()));
        }
        if eof {
            return Some(Err(()));
        }
        return None;
    }
    if eof {
        if body.len() > MAX_DOH_BYTES {
            return Some(Err(()));
        }
        return Some(Ok(body.to_vec()));
    }
    None
}

fn decode_chunked_body(buf: &[u8]) -> Option<Result<Vec<u8>, ()>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        let crlf = buf[off..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&buf[off..off + crlf]).ok()?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            return Some(Err(()));
        };
        off += crlf + 2;
        if chunk_len == 0 {
            if buf[off..].len() < 2 {
                return None;
            }
            return Some(Ok(out));
        }
        if out.len() + chunk_len > MAX_DOH_BYTES {
            return Some(Err(()));
        }
        if buf.len() < off + chunk_len + 2 {
            return None;
        }
        if &buf[off + chunk_len..off + chunk_len + 2] != b"\r\n" {
            return Some(Err(()));
        }
        out.extend_from_slice(&buf[off..off + chunk_len]);
        off += chunk_len + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http1_doh_content_length_and_chunked() {
        let cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(
            parse_http1_doh_response(cl, false),
            Some(Ok(b"hello".to_vec()))
        );

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(
            parse_http1_doh_response(chunked, false),
            Some(Ok(b"abcde".to_vec()))
        );

        let deny = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(parse_http1_doh_response(deny, false), Some(Err(())));
    }

    #[test]
    fn validates_connect_udp_upgrade_header() {
        assert!(has_upgrade_connect_udp(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp"
        ));
        assert!(!has_upgrade_connect_udp(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket"
        ));
    }
}
