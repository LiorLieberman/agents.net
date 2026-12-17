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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::capsule::{
    encode_datagram_capsule, encode_datagram_capsule_header, udp_proxy_path, CapsuleDecoder,
};
use crate::dns::{DnsPreparation, ParsedDnsQuestion, VirtualDns};
use crate::h2::{DirectH2Write, H2Client, H2RxStep};
use crate::h2_bridge::{
    run_h2_io_thread, H2BridgeOwner, H2Hub, H2InitialState, H2ToWorkerMsg, WakeSignal,
    WorkerH2Chan, WorkerToH2Msg, MED_CHUNK_BYTES, SMALL_CHUNK_BYTES, TUN_UPLOAD_BUF_BYTES,
};
use crate::packet::{
    build_icmpv4_echo_reply, build_icmpv6_echo_reply, build_udp_header, parse_ip_maybe_gso,
    parse_tcp, parse_udp, ICMPV4_ECHO_REQUEST, ICMPV6_ECHO_REQUEST, MAX_UDP_HDR_BUF, PROTO_ICMP,
    PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_SYN,
};
use crate::sys::{
    close_fd, connect_boundary_nonblocking, create_epoll, epoll_add, epoll_del, epoll_mod,
    epoll_wait, get_so_error, is_disconnect_error, is_would_block, read_fd, shutdown_write,
    write_fd, writev_three, writev_two, BoundaryEndpoint, EpollEvent, OwnedFd, EPOLLERR, EPOLLHUP,
    EPOLLIN, EPOLLOUT, EPOLLRDHUP,
};
use crate::tcp::{
    find_header_end, parse_http_status, DirectWriteResult, EngineAction, FastBuildHasher, FlowKey,
    TcpEngine, UpstreamMode, UpstreamState, MAX_CONN_BUF_BYTES, MAX_H2_INFLIGHT_TX_BYTES,
    MAX_HANDSHAKE_RX_BYTES, MAX_INTERIM_RESPONSES,
};
use crate::tun::{TunDevice, VirtioNetHdr, VIRTIO_NET_HDR_GSO_NONE, VNET_HDR_LEN};

const TOKEN_WAKE: u64 = 1;
const TOKEN_INLINE_H2: u64 = 2;
const TOKEN_TUN_BASE: u64 = 1024;
const TOKEN_TUN_LIMIT: u64 = 1024 + 4096;

const TAG_MASK: u64 = 0b11 << 62;
const TAG_TCP: u64 = 1 << 62;
const TAG_UDP: u64 = 2 << 62;
const TAG_DOH: u64 = 3 << 62;

const TUN_BATCH_LIMIT: usize = 64;
const TUN_BUF_BYTES: usize = TUN_UPLOAD_BUF_BYTES;
const MAX_H1_READ_TURN_BYTES: usize = 1024 * 1024;
const H2_TCP_TX_QUANTUM: usize = 256 * 1024;
const ZERO_COPY_UPLOAD_MIN_BYTES: usize = 1024;
const MAX_UDP_SESSIONS: usize = 1024;
const MAX_UDP_PENDING_DATAGRAMS: usize = 64;
const MAX_DOH_INFLIGHT: usize = 64;
const MAX_DOH_BYTES: usize = 64 * 1024;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const H2_PING_INTERVAL: Duration = Duration::from_secs(30);
const STATELESS_QUEUE_IDLE: Duration = Duration::from_millis(20);

#[derive(Clone)]
pub struct DataplaneConfig {
    pub mtu: u16,
    pub boundary: BoundaryEndpoint,
    pub enable_udp: bool,
    pub use_h2: bool,
    pub use_doh: bool,
    pub allow_literal_ips: bool,
    pub authority: String,
}

#[derive(Clone, Copy)]
enum InlineH2Owner {
    Tcp(u64),
    Udp(u64),
    Doh(u64),
}

struct InlineH2Session {
    fd: Option<OwnedFd>,
    connecting: bool,
    need_reset: bool,
    registered_events: u32,
    client: H2Client,
    owners: HashMap<u32, InlineH2Owner, FastBuildHasher>,
    ready_tcp_tx: VecDeque<u64>,
    window_wait_tcp: Vec<u64>,
    last_ping: Instant,
    ping_seq: u64,
}

impl InlineH2Session {
    fn new(now: Instant) -> Self {
        Self {
            fd: None,
            connecting: false,
            need_reset: false,
            registered_events: 0,
            client: H2Client::empty(),
            owners: HashMap::with_hasher(FastBuildHasher::new()),
            ready_tcp_tx: VecDeque::new(),
            window_wait_tcp: Vec::new(),
            last_ping: now,
            ping_seq: 1,
        }
    }
}

struct UdpSession {
    id: u64,
    queue_idx: usize,
    tun_fd: RawFd,
    key: FlowKey,
    fd: Option<OwnedFd>,
    h2_stream_id: Option<u32>,
    using_h2: bool,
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
    queue_idx: usize,
    tun_fd: RawFd,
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

struct AssignedQueue {
    q: usize,
    fd: RawFd,
    had_flow: bool,
    idle_since: Option<Instant>,
}

struct QueueHandoff {
    wake: Arc<WakeSignal>,
    queue_inbox: Arc<Mutex<Vec<(usize, RawFd)>>>,
    active_queues: Arc<AtomicUsize>,
    disp_return_inbox: Arc<Mutex<Vec<usize>>>,
    disp_wake: Arc<WakeSignal>,
}

struct H2Remote {
    hub: Arc<H2Hub>,
    chan: Arc<WorkerH2Chan>,
    from_h2_scratch: VecDeque<H2ToWorkerMsg>,
    dirty_rx_conns: Vec<u64>,
}

struct PromoteTrigger {
    queue_idx: usize,
    tun_fd: RawFd,
    raw_pkt: Vec<u8>,
}

struct PromotedH2State {
    tcp: TcpEngine,
    udp_sessions: HashMap<u64, UdpSession, FastBuildHasher>,
    udp_by_key: HashMap<FlowKey, u64, FastBuildHasher>,
    next_udp_id: u64,
    doh_reqs: HashMap<u64, DohRequest, FastBuildHasher>,
    next_doh_id: u64,
    h2_initial: H2InitialState,
    trigger: PromoteTrigger,
}

struct CarriedWorkerState {
    tcp: TcpEngine,
    udp_sessions: HashMap<u64, UdpSession, FastBuildHasher>,
    udp_by_key: HashMap<FlowKey, u64, FastBuildHasher>,
    next_udp_id: u64,
    doh_reqs: HashMap<u64, DohRequest, FastBuildHasher>,
    next_doh_id: u64,
}

struct Dataplane {
    cfg: DataplaneConfig,
    vnet_hdr: bool,
    default_tun_fd: RawFd,
    epfd: OwnedFd,
    dns: Arc<Mutex<VirtualDns>>,
    tcp: TcpEngine,
    assigned_queues: Vec<AssignedQueue>,
    queue_handoff: Option<QueueHandoff>,
    inline_h2: Option<InlineH2Session>,
    can_promote_h2: bool,
    promote_trigger: Option<PromoteTrigger>,
    h2: Option<H2Remote>,
    udp_sessions: HashMap<u64, UdpSession, FastBuildHasher>,
    udp_by_key: HashMap<FlowKey, u64, FastBuildHasher>,
    next_udp_id: u64,
    doh_reqs: HashMap<u64, DohRequest, FastBuildHasher>,
    next_doh_id: u64,
    actions: Vec<EngineAction>,
    tun_rx_buf: Vec<u8>,
    icmp_tx_buf: Vec<u8>,
    udp_scratch: Vec<u8>,
    io_scratch: Vec<u8>,
    next_aux_tick: Instant,
    active_queue_idx: usize,
    active_tun_fd: RawFd,
}

struct WorkerHandle {
    wake: Arc<WakeSignal>,
    queue_inbox: Arc<Mutex<Vec<(usize, RawFd)>>>,
    active_queues: Arc<AtomicUsize>,
    join: JoinHandle<()>,
}

/// Runs the dataplane over one or more opened TUN queues.
///
/// - Single-queue H1 runs inline with zero thread/dispatcher overhead.
/// - Multi-queue H1 dynamically assigns active TUN queues to least-loaded lazy workers.
/// - H2 starts inline on a single thread (zero-copy direct I/O, minimum latency & idle RSS)
///   and seamlessly promotes the live HTTP/2 session to a pipelined multi-queue TUN +
///   dedicated single-session H2 I/O thread as soon as concurrent TCP flows appear.
pub fn run_dataplane_multi(
    tun_queues: Vec<TunDevice>,
    dns: Arc<Mutex<VirtualDns>>,
    cfg: DataplaneConfig,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    if tun_queues.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at least one TUN queue is required",
        ));
    }

    let vnet_hdr = tun_queues[0].vnet_hdr();
    let tun_fds: Vec<RawFd> = tun_queues.iter().map(|t| t.raw_fd()).collect();

    // Fast path: single-queue H1 runs directly on this thread with zero dispatcher overhead.
    if tun_fds.len() == 1 && !cfg.use_h2 {
        return run_worker_loop(
            vnet_hdr,
            tun_fds[0],
            vec![(0, tun_fds[0])],
            None,
            None,
            None,
            None,
            dns,
            cfg,
            stop,
        );
    }

    // H2 starts inline on this thread for minimal idle RSS, low RTT, and zero-copy 1-stream I/O,
    // promoting seamlessly to pipelined multi-queue mode on the 2nd concurrent TCP flow.
    let promoted = if cfg.use_h2 {
        match run_inline_h2_until_promote(
            vnet_hdr,
            &tun_fds,
            Arc::clone(&dns),
            cfg.clone(),
            Arc::clone(&stop),
        )? {
            None => {
                drop(tun_queues);
                return Ok(());
            }
            Some(state) => Some(state),
        }
    } else {
        None
    };

    let default_tun_fd = tun_fds[0];
    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let max_workers = if cfg.use_h2 {
        cpus.clamp(1, 12).min(tun_fds.len())
    } else {
        cpus.clamp(1, 16).min(tun_fds.len())
    };

    let disp_ep = create_epoll()?;
    let disp_wake = Arc::new(WakeSignal::new()?);
    let disp_return_inbox: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
    epoll_add(disp_ep.raw(), disp_wake.raw_fd(), EPOLLIN, TOKEN_WAKE)?;

    let h2_hub = if cfg.use_h2 {
        Some(Arc::new(H2Hub::new()?))
    } else {
        None
    };
    let mut h2_thread: Option<JoinHandle<()>> = None;
    let mut workers: Vec<WorkerHandle> = Vec::with_capacity(max_workers);
    let mut in_dispatcher = vec![true; tun_fds.len()];

    // Always wake and join all spawned threads before dropping `tun_queues`, even on early error.
    let run_res: io::Result<()> = (|| {
        if let Some(prom) = promoted {
            let hub = h2_hub.as_ref().unwrap();
            let mut w0_q_indices = prom.tcp.active_queue_indices();
            for s in prom.udp_sessions.values() {
                if !w0_q_indices.contains(&s.queue_idx) {
                    w0_q_indices.push(s.queue_idx);
                }
            }
            for r in prom.doh_reqs.values() {
                if !w0_q_indices.contains(&r.queue_idx) {
                    w0_q_indices.push(r.queue_idx);
                }
            }
            let trigger = prom.trigger;
            let trigger_on_w0 = w0_q_indices.contains(&trigger.queue_idx);
            for &q in &w0_q_indices {
                if q < in_dispatcher.len() {
                    in_dispatcher[q] = false;
                }
            }
            if !trigger_on_w0 && trigger.queue_idx < in_dispatcher.len() {
                in_dispatcher[trigger.queue_idx] = false;
            }

            // Register Worker 0 on H2Hub BEFORE spawning the H2 I/O thread so existing
            // remapped stream owners immediately resolve to Worker 0's channel.
            let w0_wake = Arc::new(WakeSignal::new()?);
            let w0_inbox = Arc::new(Mutex::new(Vec::new()));
            let w0_active = Arc::new(AtomicUsize::new(w0_q_indices.len()));
            let w0_chan = hub.register_worker(0, Arc::clone(&w0_wake));

            let h_boundary = cfg.boundary.clone();
            let h_authority = cfg.authority.clone();
            let h_hub = Arc::clone(hub);
            let h_stop = Arc::clone(&stop);
            let h_initial = prom.h2_initial;
            h2_thread = Some(thread::spawn(move || {
                if let Err(e) =
                    run_h2_io_thread(h_boundary, h_authority, h_hub, Some(h_initial), h_stop)
                {
                    eprintln!("h2 io thread exited with error: {e}");
                }
            }));

            let w0_initial_queues: Vec<(usize, RawFd)> =
                w0_q_indices.iter().map(|&q| (q, tun_fds[q])).collect();
            let w0_carried = CarriedWorkerState {
                tcp: prom.tcp,
                udp_sessions: prom.udp_sessions,
                udp_by_key: prom.udp_by_key,
                next_udp_id: prom.next_udp_id,
                doh_reqs: prom.doh_reqs,
                next_doh_id: prom.next_doh_id,
            };
            let (w0_pkt, w1_trigger) = if trigger_on_w0 {
                (Some(trigger), None)
            } else {
                (None, Some(trigger))
            };

            let w0_handoff = QueueHandoff {
                wake: Arc::clone(&w0_wake),
                queue_inbox: Arc::clone(&w0_inbox),
                active_queues: Arc::clone(&w0_active),
                disp_return_inbox: Arc::clone(&disp_return_inbox),
                disp_wake: Arc::clone(&disp_wake),
            };
            let w0_h2 = H2Remote {
                hub: Arc::clone(hub),
                chan: w0_chan,
                from_h2_scratch: VecDeque::new(),
                dirty_rx_conns: Vec::new(),
            };
            let w0_dns = Arc::clone(&dns);
            let w0_cfg = cfg.clone();
            let w0_stop = Arc::clone(&stop);
            let w0_join = thread::spawn(move || {
                if let Err(e) = run_worker_loop(
                    vnet_hdr,
                    default_tun_fd,
                    w0_initial_queues,
                    Some(w0_handoff),
                    Some(w0_h2),
                    Some(w0_carried),
                    w0_pkt,
                    w0_dns,
                    w0_cfg,
                    w0_stop,
                ) {
                    eprintln!("dataplane worker exited with error: {e}");
                }
            });
            workers.push(WorkerHandle {
                wake: w0_wake,
                queue_inbox: w0_inbox,
                active_queues: w0_active,
                join: w0_join,
            });

            // Hand the triggering 2nd TCP flow's queue directly to Worker 1 so flows 1 & 2 never share a core.
            if let Some(trig) = w1_trigger {
                let w1_wake = Arc::new(WakeSignal::new()?);
                let w1_inbox = Arc::new(Mutex::new(Vec::new()));
                let w1_active = Arc::new(AtomicUsize::new(1));
                let w1_chan = hub.register_worker(1, Arc::clone(&w1_wake));
                let w1_handoff = QueueHandoff {
                    wake: Arc::clone(&w1_wake),
                    queue_inbox: Arc::clone(&w1_inbox),
                    active_queues: Arc::clone(&w1_active),
                    disp_return_inbox: Arc::clone(&disp_return_inbox),
                    disp_wake: Arc::clone(&disp_wake),
                };
                let w1_h2 = H2Remote {
                    hub: Arc::clone(hub),
                    chan: w1_chan,
                    from_h2_scratch: VecDeque::new(),
                    dirty_rx_conns: Vec::new(),
                };
                let w1_q = vec![(trig.queue_idx, trig.tun_fd)];
                let w1_dns = Arc::clone(&dns);
                let w1_cfg = cfg.clone();
                let w1_stop = Arc::clone(&stop);
                let w1_join = thread::spawn(move || {
                    if let Err(e) = run_worker_loop(
                        vnet_hdr,
                        default_tun_fd,
                        w1_q,
                        Some(w1_handoff),
                        Some(w1_h2),
                        None,
                        Some(trig),
                        w1_dns,
                        w1_cfg,
                        w1_stop,
                    ) {
                        eprintln!("dataplane worker exited with error: {e}");
                    }
                });
                workers.push(WorkerHandle {
                    wake: w1_wake,
                    queue_inbox: w1_inbox,
                    active_queues: w1_active,
                    join: w1_join,
                });
            }
        }

        for (q, &fd) in tun_fds.iter().enumerate() {
            if in_dispatcher[q] {
                epoll_add(disp_ep.raw(), fd, EPOLLIN, TOKEN_TUN_BASE + q as u64)?;
            }
        }

        let mut rr_cursor = 0usize;
        let mut events = [EpollEvent::default(); 64];
        let mut returned_scratch: Vec<usize> = Vec::new();

        while !stop.load(Ordering::Relaxed) {
            disp_wake.clear_pending_atomic();
            {
                let mut g = disp_return_inbox.lock().unwrap();
                if !g.is_empty() {
                    std::mem::swap(&mut returned_scratch, &mut *g);
                }
            }
            for q in returned_scratch.drain(..) {
                if q < tun_fds.len()
                    && !in_dispatcher[q]
                    && epoll_add(
                        disp_ep.raw(),
                        tun_fds[q],
                        EPOLLIN,
                        TOKEN_TUN_BASE + q as u64,
                    )
                    .is_ok()
                {
                    in_dispatcher[q] = true;
                }
            }

            if stop.load(Ordering::Relaxed) {
                break;
            }

            if !disp_wake.prepare_sleep() {
                disp_wake.after_wake(false);
                continue;
            }
            let n = epoll_wait(disp_ep.raw(), &mut events, 50)?;
            let mut woke_from_efd = false;
            for ev in &events[..n] {
                if ev.data() == TOKEN_WAKE {
                    woke_from_efd = true;
                }
            }
            disp_wake.after_wake(woke_from_efd);

            for ev in &events[..n] {
                let tok = ev.data();
                if !(TOKEN_TUN_BASE..TOKEN_TUN_LIMIT).contains(&tok) {
                    continue;
                }
                let q = (tok - TOKEN_TUN_BASE) as usize;
                if q >= tun_fds.len() || !in_dispatcher[q] {
                    continue;
                }
                epoll_del(disp_ep.raw(), tun_fds[q]);
                in_dispatcher[q] = false;

                let worker_idx = select_or_spawn_worker(
                    &mut workers,
                    &mut rr_cursor,
                    max_workers,
                    vnet_hdr,
                    default_tun_fd,
                    &disp_return_inbox,
                    &disp_wake,
                    &h2_hub,
                    &mut h2_thread,
                    &dns,
                    &cfg,
                    &stop,
                );
                let w = &workers[worker_idx];
                w.active_queues.fetch_add(1, Ordering::Release);
                {
                    let mut inbox = w.queue_inbox.lock().unwrap();
                    inbox.push((q, tun_fds[q]));
                }
                w.wake.mark_and_wake();
            }
        }
        Ok(())
    })();

    stop.store(true, Ordering::Release);
    for w in &workers {
        w.wake.force_wake();
    }
    if let Some(hub) = &h2_hub {
        hub.wake_h2_for_stop();
    }
    for w in workers {
        let _ = w.join.join();
    }
    if let Some(h) = h2_thread {
        let _ = h.join();
    }
    drop(tun_queues);
    run_res
}

fn run_inline_h2_until_promote(
    vnet_hdr: bool,
    tun_fds: &[RawFd],
    dns: Arc<Mutex<VirtualDns>>,
    cfg: DataplaneConfig,
    stop: Arc<AtomicBool>,
) -> io::Result<Option<PromotedH2State>> {
    let epfd = create_epoll()?;
    let mut assigned_queues = Vec::with_capacity(tun_fds.len());
    for (q, &fd) in tun_fds.iter().enumerate() {
        epoll_add(epfd.raw(), fd, EPOLLIN, TOKEN_TUN_BASE + q as u64)?;
        assigned_queues.push(AssignedQueue {
            q,
            fd,
            had_flow: false,
            idle_since: None,
        });
    }

    let now = Instant::now();
    let tcp = TcpEngine::new_with_vnet(cfg.mtu, UpstreamMode::Http2, vnet_hdr, now);
    let default_tun_fd = tun_fds[0];
    let can_promote = tun_fds.len() > 1;

    let mut dp = Dataplane {
        cfg,
        vnet_hdr,
        default_tun_fd,
        epfd,
        dns,
        tcp,
        assigned_queues,
        queue_handoff: None,
        inline_h2: Some(InlineH2Session::new(now)),
        can_promote_h2: can_promote,
        promote_trigger: None,
        h2: None,
        udp_sessions: HashMap::with_hasher(FastBuildHasher::new()),
        udp_by_key: HashMap::with_hasher(FastBuildHasher::new()),
        next_udp_id: 1,
        doh_reqs: HashMap::with_hasher(FastBuildHasher::new()),
        next_doh_id: 1,
        actions: Vec::new(),
        tun_rx_buf: Vec::new(),
        icmp_tx_buf: Vec::new(),
        udp_scratch: Vec::new(),
        io_scratch: Vec::new(),
        next_aux_tick: now + Duration::from_millis(200),
        active_queue_idx: 0,
        active_tun_fd: default_tun_fd,
    };

    let mut events = [EpollEvent::default(); 64];
    let mut last_now = now;

    while !stop.load(Ordering::Relaxed) {
        let timeout_ms = dp.next_timeout_ms(last_now);
        let n = epoll_wait(dp.epfd.raw(), &mut events, timeout_ms)?;
        last_now = Instant::now();

        for ev in &events[..n] {
            let token = ev.data();
            let flags = ev.events();
            match token {
                TOKEN_INLINE_H2 => dp.handle_inline_h2_event(flags, last_now),
                t if (TOKEN_TUN_BASE..TOKEN_TUN_LIMIT).contains(&t) => {
                    let q = (t - TOKEN_TUN_BASE) as usize;
                    if q < tun_fds.len() {
                        dp.handle_tun_readable(q, tun_fds[q], last_now);
                    }
                }
                _ => {}
            }
            if dp.promote_trigger.is_some() {
                break;
            }
        }

        if let Some(trigger) = dp.promote_trigger.take() {
            // Ensure no pending reset is left unapplied before transferring the live H2 session.
            if dp.inline_h2.as_ref().is_some_and(|h| h.need_reset) {
                dp.reset_inline_h2_session(last_now);
            }
            for &fd in tun_fds {
                epoll_del(dp.epfd.raw(), fd);
            }
            let mut h2s = dp.inline_h2.take().unwrap();
            if let Some(ref fd) = h2s.fd {
                epoll_del(dp.epfd.raw(), fd.raw());
            }

            let mut owners = HashMap::with_hasher(FastBuildHasher::new());
            let mut tcp_open = HashMap::with_hasher(FastBuildHasher::new());
            let mut stream_interim = HashMap::with_hasher(FastBuildHasher::new());
            let mut udp_open = HashMap::with_hasher(FastBuildHasher::new());
            let mut udp_pending = HashMap::with_hasher(FastBuildHasher::new());
            let mut doh_rx = HashMap::with_hasher(FastBuildHasher::new());

            for (sid, owner) in h2s.owners.drain() {
                match owner {
                    InlineH2Owner::Tcp(conn_id) => {
                        owners.insert(
                            sid,
                            H2BridgeOwner::Tcp {
                                worker_id: 0,
                                conn_id,
                            },
                        );
                        if let Some(c) = dp.tcp.get(conn_id) {
                            let is_open = c.upstream_state != UpstreamState::Connecting;
                            tcp_open.insert(sid, is_open);
                            if !is_open && c.interim_count > 0 {
                                stream_interim
                                    .insert(sid, c.interim_count.min(u8::MAX as usize) as u8);
                            }
                        }
                    }
                    InlineH2Owner::Udp(udp_id) => {
                        owners.insert(
                            sid,
                            H2BridgeOwner::Udp {
                                worker_id: 0,
                                udp_id,
                            },
                        );
                        if let Some(s) = dp.udp_sessions.get_mut(&udp_id) {
                            udp_open.insert(sid, s.open);
                            let pend = std::mem::take(&mut s.pending_datagrams);
                            if !pend.is_empty() {
                                udp_pending.insert(sid, pend);
                            }
                            s.h2_stream_id = None;
                        }
                    }
                    InlineH2Owner::Doh(doh_id) => {
                        owners.insert(
                            sid,
                            H2BridgeOwner::Doh {
                                worker_id: 0,
                                doh_id,
                            },
                        );
                        if let Some(r) = dp.doh_reqs.get_mut(&doh_id) {
                            doh_rx.insert(sid, (r.h2_status, std::mem::take(&mut r.rx_buf)));
                            r.h2_stream_id = None;
                        }
                    }
                }
            }

            let h2_initial = H2InitialState {
                fd: h2s.fd,
                connecting: h2s.connecting,
                client: h2s.client,
                owners,
                tcp_open,
                stream_interim,
                udp_open,
                udp_pending,
                doh_rx,
                last_ping: h2s.last_ping,
                ping_seq: h2s.ping_seq,
            };

            return Ok(Some(PromotedH2State {
                tcp: dp.tcp,
                udp_sessions: dp.udp_sessions,
                udp_by_key: dp.udp_by_key,
                next_udp_id: dp.next_udp_id,
                doh_reqs: dp.doh_reqs,
                next_doh_id: dp.next_doh_id,
                h2_initial,
                trigger,
            }));
        }

        if last_now >= dp.tcp.next_tick_at || last_now >= dp.next_aux_tick {
            dp.tick(last_now);
        }
    }

    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn select_or_spawn_worker(
    workers: &mut Vec<WorkerHandle>,
    rr_cursor: &mut usize,
    max_workers: usize,
    vnet_hdr: bool,
    default_tun_fd: RawFd,
    disp_return_inbox: &Arc<Mutex<Vec<usize>>>,
    disp_wake: &Arc<WakeSignal>,
    h2_hub: &Option<Arc<H2Hub>>,
    h2_thread: &mut Option<JoinHandle<()>>,
    dns: &Arc<Mutex<VirtualDns>>,
    cfg: &DataplaneConfig,
    stop: &Arc<AtomicBool>,
) -> usize {
    for (i, w) in workers.iter().enumerate() {
        if w.active_queues.load(Ordering::Acquire) == 0 {
            return i;
        }
    }

    if workers.len() < max_workers {
        let worker_id = workers.len();
        let wake = Arc::new(WakeSignal::new().expect("create worker eventfd"));
        let queue_inbox = Arc::new(Mutex::new(Vec::new()));
        let active_queues = Arc::new(AtomicUsize::new(0));
        let handoff = QueueHandoff {
            wake: Arc::clone(&wake),
            queue_inbox: Arc::clone(&queue_inbox),
            active_queues: Arc::clone(&active_queues),
            disp_return_inbox: Arc::clone(disp_return_inbox),
            disp_wake: Arc::clone(disp_wake),
        };
        let h2_remote = h2_hub.as_ref().map(|hub| {
            let chan = hub.register_worker(worker_id, Arc::clone(&wake));
            H2Remote {
                hub: Arc::clone(hub),
                chan,
                from_h2_scratch: VecDeque::new(),
                dirty_rx_conns: Vec::new(),
            }
        });

        if let Some(hub) = h2_hub {
            if h2_thread.is_none() {
                let h_boundary = cfg.boundary.clone();
                let h_authority = cfg.authority.clone();
                let h_hub = Arc::clone(hub);
                let h_stop = Arc::clone(stop);
                *h2_thread = Some(thread::spawn(move || {
                    if let Err(e) = run_h2_io_thread(h_boundary, h_authority, h_hub, None, h_stop) {
                        eprintln!("h2 io thread exited with error: {e}");
                    }
                }));
            }
        }

        let w_dns = Arc::clone(dns);
        let w_cfg = cfg.clone();
        let w_stop = Arc::clone(stop);
        let join = thread::spawn(move || {
            if let Err(e) = run_worker_loop(
                vnet_hdr,
                default_tun_fd,
                Vec::new(),
                Some(handoff),
                h2_remote,
                None,
                None,
                w_dns,
                w_cfg,
                w_stop,
            ) {
                eprintln!("dataplane worker exited with error: {e}");
            }
        });
        workers.push(WorkerHandle {
            wake,
            queue_inbox,
            active_queues,
            join,
        });
        return worker_id;
    }

    let len = workers.len();
    let start = *rr_cursor % len;
    *rr_cursor = rr_cursor.wrapping_add(1);
    let mut best = start;
    let mut best_load = workers[start].active_queues.load(Ordering::Acquire);
    for off in 1..len {
        let idx = (start + off) % len;
        let load = workers[idx].active_queues.load(Ordering::Acquire);
        if load < best_load {
            best = idx;
            best_load = load;
            if best_load == 0 {
                break;
            }
        }
    }
    best
}

#[allow(clippy::too_many_arguments)]
fn run_worker_loop(
    vnet_hdr: bool,
    default_tun_fd: RawFd,
    initial_queues: Vec<(usize, RawFd)>,
    queue_handoff: Option<QueueHandoff>,
    h2_remote: Option<H2Remote>,
    carried: Option<CarriedWorkerState>,
    initial_trigger: Option<PromoteTrigger>,
    dns: Arc<Mutex<VirtualDns>>,
    cfg: DataplaneConfig,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let epfd = create_epoll()?;
    if let Some(ref ho) = queue_handoff {
        epoll_add(epfd.raw(), ho.wake.raw_fd(), EPOLLIN, TOKEN_WAKE)?;
    }

    let mut assigned_queues = Vec::with_capacity(initial_queues.len().max(1));
    for (q, fd) in initial_queues {
        epoll_add(epfd.raw(), fd, EPOLLIN, TOKEN_TUN_BASE + q as u64)?;
        assigned_queues.push(AssignedQueue {
            q,
            fd,
            had_flow: carried.is_some(),
            idle_since: None,
        });
    }

    let now = Instant::now();
    let mode = if cfg.use_h2 {
        UpstreamMode::Http2
    } else {
        UpstreamMode::Http1
    };
    let (tcp, udp_sessions, udp_by_key, next_udp_id, doh_reqs, next_doh_id) = match carried {
        Some(c) => (
            c.tcp,
            c.udp_sessions,
            c.udp_by_key,
            c.next_udp_id,
            c.doh_reqs,
            c.next_doh_id,
        ),
        None => (
            TcpEngine::new_with_vnet(cfg.mtu, mode, vnet_hdr, now),
            HashMap::with_hasher(FastBuildHasher::new()),
            HashMap::with_hasher(FastBuildHasher::new()),
            1,
            HashMap::with_hasher(FastBuildHasher::new()),
            1,
        ),
    };

    let mut dp = Dataplane {
        cfg,
        vnet_hdr,
        default_tun_fd,
        epfd,
        dns,
        tcp,
        assigned_queues,
        queue_handoff,
        inline_h2: None,
        can_promote_h2: false,
        promote_trigger: None,
        h2: h2_remote,
        udp_sessions,
        udp_by_key,
        next_udp_id,
        doh_reqs,
        next_doh_id,
        actions: Vec::new(),
        tun_rx_buf: Vec::new(),
        icmp_tx_buf: Vec::new(),
        udp_scratch: Vec::new(),
        io_scratch: Vec::new(),
        next_aux_tick: now + Duration::from_millis(200),
        active_queue_idx: 0,
        active_tun_fd: default_tun_fd,
    };

    // Enable in-flight upload backpressure accounting and flush any carried rx_buf on pipelined H2 workers.
    if dp.h2.is_some() {
        dp.tcp.enable_h2_inflight_tracking();
        for conn_id in dp.tcp.conns_with_pending_rx() {
            dp.flush_h2_rx_buf(conn_id, now);
        }
        if !dp.actions.is_empty() {
            dp.process_tcp_actions(now);
        }
    }

    // Process the triggering 2nd TCP SYN immediately upon worker startup.
    if let Some(trig) = initial_trigger {
        dp.active_queue_idx = trig.queue_idx;
        dp.active_tun_fd = trig.tun_fd;
        let len = trig.raw_pkt.len();
        if dp.tun_rx_buf.len() < TUN_BUF_BYTES {
            dp.tun_rx_buf.resize(TUN_BUF_BYTES, 0);
        }
        dp.tun_rx_buf[..len].copy_from_slice(&trig.raw_pkt);
        dp.handle_guest_packet(trig.queue_idx, trig.tun_fd, len, now);
        if !dp.actions.is_empty() {
            dp.process_tcp_actions(now);
        }
        dp.tcp.flush_pending_acks(|c_tun_fd, h, a, b| {
            let fd = if c_tun_fd >= 0 { c_tun_fd } else { trig.tun_fd };
            write_tun_iov(fd, h, a, b);
        });
        dp.handle_tun_readable(trig.queue_idx, trig.tun_fd, now);
    }

    let mut events = [EpollEvent::default(); 64];
    let mut last_now = now;
    let mut new_queues_scratch: Vec<(usize, RawFd)> = Vec::new();

    while !stop.load(Ordering::Relaxed) {
        if dp.queue_handoff.is_some() {
            dp.drain_worker_wakeups(last_now, &mut new_queues_scratch);
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if let Some(ref ho) = dp.queue_handoff {
                if !ho.wake.prepare_sleep() {
                    ho.wake.after_wake(false);
                    last_now = Instant::now();
                    continue;
                }
            }
        }

        let timeout_ms = dp.next_timeout_ms(last_now);
        let n = epoll_wait(dp.epfd.raw(), &mut events, timeout_ms)?;
        last_now = Instant::now();

        if dp.queue_handoff.is_some() {
            let mut woke_from_efd = false;
            for ev in &events[..n] {
                if ev.data() == TOKEN_WAKE {
                    woke_from_efd = true;
                    break;
                }
            }
            if let Some(ref ho) = dp.queue_handoff {
                ho.wake.after_wake(woke_from_efd);
            }
            if woke_from_efd {
                dp.drain_worker_wakeups(last_now, &mut new_queues_scratch);
            }
        }

        for ev in &events[..n] {
            let token = ev.data();
            let flags = ev.events();
            match token {
                TOKEN_WAKE => {}
                t if (TOKEN_TUN_BASE..TOKEN_TUN_LIMIT).contains(&t) => {
                    let q = (t - TOKEN_TUN_BASE) as usize;
                    if let Some(fd) = dp.tun_fd_for_queue(q) {
                        dp.handle_tun_readable(q, fd, last_now);
                    }
                }
                t if (t & TAG_MASK) == TAG_TCP => {
                    dp.handle_tcp_fd_event(t & !TAG_MASK, flags, last_now)
                }
                t if (t & TAG_MASK) == TAG_UDP => {
                    dp.handle_udp_fd_event(t & !TAG_MASK, flags, last_now)
                }
                t if (t & TAG_MASK) == TAG_DOH => {
                    dp.handle_doh_fd_event(t & !TAG_MASK, flags, last_now)
                }
                _ => {}
            }
        }

        if last_now >= dp.tcp.next_tick_at || last_now >= dp.next_aux_tick {
            dp.tick(last_now);
        }
        dp.maybe_return_idle_queues(last_now);
    }

    dp.return_all_queues();
    Ok(())
}

#[inline]
fn write_tun_iov(tun_fd: RawFd, hdr: &[u8], part_a: &[u8], part_b: &[u8]) {
    let _ = writev_three(tun_fd, hdr, part_a, part_b);
}

#[inline]
fn write_tun_packet(tun_fd: RawFd, pkt: &[u8]) {
    let _ = write_fd(tun_fd, pkt);
}

#[inline]
fn emit_udp_reply_raw(
    tun_fd: RawFd,
    vnet_hdr: bool,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) {
    let mut hdr = [0u8; MAX_UDP_HDR_BUF];
    let n = build_udp_header(
        &mut hdr, vnet_hdr, src_ip, dst_ip, src_port, dst_port, payload,
    );
    if n > 0 {
        let _ = writev_two(tun_fd, &hdr[..n], payload);
    }
}

impl Dataplane {
    #[inline]
    fn tun_fd_for_queue(&self, q: usize) -> Option<RawFd> {
        self.assigned_queues
            .iter()
            .find(|aq| aq.q == q)
            .map(|aq| aq.fd)
    }

    #[inline]
    fn tun_fd_for_conn(&self, conn_id: u64) -> RawFd {
        match self.tcp.get(conn_id) {
            Some(c) if c.tun_fd >= 0 => c.tun_fd,
            _ => self.default_tun_fd,
        }
    }

    fn next_timeout_ms(&self, now: Instant) -> i32 {
        let mut ms = self.tcp.next_timer_timeout_ms(now).min(250);
        if !self.doh_reqs.is_empty() || !self.udp_sessions.is_empty() {
            ms = ms.min(200);
        }
        if self.queue_handoff.is_some()
            && self
                .assigned_queues
                .iter()
                .any(|aq| aq.idle_since.is_some())
        {
            ms = ms.min(20);
        }
        ms.max(1)
    }

    fn drain_worker_wakeups(&mut self, now: Instant, new_queues: &mut Vec<(usize, RawFd)>) {
        if let Some(ref ho) = self.queue_handoff {
            ho.wake.clear_pending_atomic();
            let mut inbox = ho.queue_inbox.lock().unwrap();
            if !inbox.is_empty() {
                std::mem::swap(new_queues, &mut *inbox);
            }
        }
        for (q, fd) in new_queues.drain(..) {
            if self.assigned_queues.iter().all(|aq| aq.q != q) {
                if epoll_add(self.epfd.raw(), fd, EPOLLIN, TOKEN_TUN_BASE + q as u64).is_ok() {
                    self.assigned_queues.push(AssignedQueue {
                        q,
                        fd,
                        had_flow: false,
                        idle_since: None,
                    });
                    self.handle_tun_readable(q, fd, now);
                } else if let Some(ref ho) = self.queue_handoff {
                    ho.active_queues.fetch_sub(1, Ordering::Release);
                    ho.disp_return_inbox.lock().unwrap().push(q);
                    ho.disp_wake.mark_and_wake();
                }
            }
        }

        if self.h2.is_some() {
            self.drain_h2_inbox(now);
        }
    }

    fn maybe_return_idle_queues(&mut self, now: Instant) {
        if self.queue_handoff.is_none() || self.assigned_queues.is_empty() {
            return;
        }
        let mut to_return: Vec<(usize, RawFd)> = Vec::new();
        let mut i = 0;
        while i < self.assigned_queues.len() {
            let q = self.assigned_queues[i].q;
            let busy = self.tcp.has_conn_on_queue(q)
                || self.udp_sessions.values().any(|s| s.queue_idx == q)
                || self.doh_reqs.values().any(|r| r.queue_idx == q);
            if busy {
                self.assigned_queues[i].had_flow = true;
                self.assigned_queues[i].idle_since = None;
                i += 1;
            } else if self.assigned_queues[i].had_flow {
                let aq = self.assigned_queues.swap_remove(i);
                to_return.push((aq.q, aq.fd));
            } else {
                let since = *self.assigned_queues[i].idle_since.get_or_insert(now);
                if now.duration_since(since) >= STATELESS_QUEUE_IDLE {
                    let aq = self.assigned_queues.swap_remove(i);
                    to_return.push((aq.q, aq.fd));
                } else {
                    i += 1;
                }
            }
        }

        if !to_return.is_empty() {
            if let Some(ref ho) = self.queue_handoff {
                for &(_, fd) in &to_return {
                    epoll_del(self.epfd.raw(), fd);
                    ho.active_queues.fetch_sub(1, Ordering::Release);
                }
                {
                    let mut g = ho.disp_return_inbox.lock().unwrap();
                    for &(q, _) in &to_return {
                        g.push(q);
                    }
                }
                ho.disp_wake.mark_and_wake();
            }
        }
    }

    fn return_all_queues(&mut self) {
        let Some(ref ho) = self.queue_handoff else {
            return;
        };
        if self.assigned_queues.is_empty() {
            return;
        }
        let mut g = ho.disp_return_inbox.lock().unwrap();
        for aq in self.assigned_queues.drain(..) {
            epoll_del(self.epfd.raw(), aq.fd);
            ho.active_queues.fetch_sub(1, Ordering::Release);
            g.push(aq.q);
        }
        drop(g);
        ho.disp_wake.mark_and_wake();
    }

    fn handle_tun_readable(&mut self, queue_idx: usize, tun_fd: RawFd, now: Instant) {
        if self.tun_rx_buf.len() < TUN_BUF_BYTES {
            self.tun_rx_buf.resize(TUN_BUF_BYTES, 0);
        }
        self.active_queue_idx = queue_idx;
        self.active_tun_fd = tun_fd;

        let mut batch_bytes = 0usize;
        for _ in 0..TUN_BATCH_LIMIT {
            let n = match read_fd(tun_fd, &mut self.tun_rx_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if is_would_block(&e) => break,
                Err(_) => break,
            };
            batch_bytes += n;
            self.handle_guest_packet(queue_idx, tun_fd, n, now);
            if self.promote_trigger.is_some() {
                break;
            }
            if self.inline_h2.as_ref().is_some_and(|h| h.need_reset) {
                self.reset_inline_h2_session(now);
            }
            // Flush accumulated H1/inline-H2 upload bursts so rx_buf stays L2-resident
            // while coalescing 64 KiB GSO segments into 256-512 KiB upstream writes.
            if self.h2.is_none() {
                if self.inline_h2.is_some() && batch_bytes >= H2_TCP_TX_QUANTUM {
                    batch_bytes = 0;
                    if !self.actions.is_empty() {
                        self.process_tcp_actions(now);
                    }
                    self.drain_inline_h2_tcp_tx(now);
                } else if self.inline_h2.is_none() && batch_bytes >= 512 * 1024 {
                    batch_bytes = 0;
                    if !self.actions.is_empty() {
                        self.process_tcp_actions(now);
                    }
                }
            }
        }

        if !self.actions.is_empty() {
            self.process_tcp_actions(now);
        }
        self.tcp.flush_pending_acks(|c_tun_fd, h, a, b| {
            let fd = if c_tun_fd >= 0 { c_tun_fd } else { tun_fd };
            write_tun_iov(fd, h, a, b);
        });
        if self.inline_h2.is_some() && self.promote_trigger.is_none() {
            self.drain_inline_h2_tcp_tx(now);
        }
    }

    fn handle_guest_packet(&mut self, queue_idx: usize, tun_fd: RawFd, len: usize, now: Instant) {
        let vnet_hdr = self.vnet_hdr;
        let (pkt, is_gso) = if vnet_hdr {
            if len < VNET_HDR_LEN {
                return;
            }
            let vh = VirtioNetHdr::read_from(&self.tun_rx_buf[..VNET_HDR_LEN]);
            (
                &self.tun_rx_buf[VNET_HDR_LEN..len],
                vh.gso_type != VIRTIO_NET_HDR_GSO_NONE,
            )
        } else {
            (&self.tun_rx_buf[..len], false)
        };
        let Some(ip) = parse_ip_maybe_gso(pkt, is_gso) else {
            return;
        };

        match ip.proto {
            PROTO_TCP => {
                let Some(seg) = parse_tcp(ip.payload) else {
                    return;
                };

                // In inline H2 mode, promote seamlessly to pipelined multi-queue H2 when a
                // second concurrent TCP connection opens alongside an already-live connection.
                if self.can_promote_h2
                    && (seg.flags & TCP_SYN) != 0
                    && (seg.flags & TCP_ACK) == 0
                    && self.tcp.has_live_conn()
                {
                    self.promote_trigger = Some(PromoteTrigger {
                        queue_idx,
                        tun_fd,
                        raw_pkt: self.tun_rx_buf[..len].to_vec(),
                    });
                    return;
                }

                let buf_base = self.tun_rx_buf.as_ptr() as usize;
                let allow_literal = self.cfg.allow_literal_ips;
                let dns = &self.dns;
                let inline_h2 = &mut self.inline_h2;
                let h2_remote = &mut self.h2;
                let mut zero_copy_handoff: Option<(u64, u32, usize, usize)> = None;

                self.tcp.handle_guest_segment(
                    ip.src,
                    ip.dst,
                    &seg,
                    now,
                    |dst_ip, dst_port| {
                        dns.lock()
                            .unwrap()
                            .resolve_target(dst_ip, dst_port, allow_literal)
                    },
                    |conn_id, up_fd, h2_sid, data| {
                        if let Some(h2) = h2_remote.as_mut() {
                            let Some(sid) = h2_sid else {
                                return DirectWriteResult::Fallback;
                            };
                            if data.len() >= ZERO_COPY_UPLOAD_MIN_BYTES {
                                // Hand off `tun_rx_buf` directly with zero userspace memcpy.
                                let off = (data.as_ptr() as usize) - buf_base;
                                zero_copy_handoff = Some((conn_id, sid, off, data.len()));
                                DirectWriteResult::Written(data.len())
                            } else {
                                let mut buf = h2.chan.tx_pool.take_small();
                                let n = data.len();
                                buf[..n].copy_from_slice(data);
                                h2.hub.send_to_h2(
                                    &h2.chan,
                                    WorkerToH2Msg::TcpData {
                                        conn_id,
                                        stream_id: sid,
                                        buf,
                                        off: 0,
                                        len: n,
                                        end_stream: false,
                                    },
                                );
                                DirectWriteResult::Written(n)
                            }
                        } else if let Some(h2) = inline_h2.as_mut() {
                            let Some(sid) = h2_sid else {
                                return DirectWriteResult::Fallback;
                            };
                            // Direct-write small interactive packets immediately, while coalescing
                            // bulk GSO segments in rx_buf into 256 KiB H2 DATA frames.
                            if data.len() >= 8192 {
                                return DirectWriteResult::Fallback;
                            }
                            if h2.connecting || h2.need_reset {
                                return DirectWriteResult::Fallback;
                            }
                            let Some(h2_fd) = h2.fd.as_ref().map(|f| f.raw()) else {
                                return DirectWriteResult::Fallback;
                            };
                            if h2.client.has_pending_ctrl_tx() {
                                match h2.client.flush_ctrl_tx(h2_fd) {
                                    Ok(true) => {}
                                    Ok(false) => return DirectWriteResult::WouldBlock,
                                    Err(_) => {
                                        h2.need_reset = true;
                                        return DirectWriteResult::Fallback;
                                    }
                                }
                            }
                            let avail = h2.client.stream_send_allowance(sid);
                            if avail == 0 {
                                return DirectWriteResult::Fallback;
                            }
                            let send_len = data.len().min(avail);
                            match h2.client.write_tcp_data_frame_direct(
                                h2_fd,
                                sid,
                                &data[..send_len],
                                &[],
                                false,
                            ) {
                                Ok(DirectH2Write::Full | DirectH2Write::PartialQueued) => {
                                    DirectWriteResult::Written(send_len)
                                }
                                Ok(DirectH2Write::WouldBlock) => DirectWriteResult::WouldBlock,
                                Err(_) => {
                                    h2.need_reset = true;
                                    DirectWriteResult::Fallback
                                }
                            }
                        } else {
                            let Some(fd) = up_fd else {
                                return DirectWriteResult::Fallback;
                            };
                            // Direct-write small interactive packets (e.g. RTT) immediately,
                            // while coalescing bulk GSO segments in rx_buf for larger writev bursts.
                            if data.len() >= 8192 {
                                return DirectWriteResult::Fallback;
                            }
                            match write_fd(fd, data) {
                                Ok(n) => DirectWriteResult::Written(n),
                                Err(e) if is_would_block(&e) => DirectWriteResult::WouldBlock,
                                Err(_) => DirectWriteResult::Error,
                            }
                        }
                    },
                    &mut self.actions,
                    |h, a, b| write_tun_iov(tun_fd, h, a, b),
                );

                if let Some((conn_id, sid, off, dlen)) = zero_copy_handoff {
                    if let Some(ref h2) = self.h2 {
                        let fresh = h2.chan.tx_pool.take_tun();
                        let owned = std::mem::replace(&mut self.tun_rx_buf, fresh);
                        h2.hub.send_to_h2(
                            &h2.chan,
                            WorkerToH2Msg::TcpData {
                                conn_id,
                                stream_id: sid,
                                buf: owned,
                                off,
                                len: dlen,
                                end_stream: false,
                            },
                        );
                    }
                }
            }
            PROTO_UDP => {
                let Some(udp) = parse_udp(ip.payload) else {
                    return;
                };
                let src = ip.src;
                let dst = ip.dst;
                let src_port = udp.src_port;
                let dst_port = udp.dst_port;
                self.udp_scratch.clear();
                self.udp_scratch.extend_from_slice(udp.payload);
                if dst_port == 53 {
                    let payload = std::mem::take(&mut self.udp_scratch);
                    self.handle_dns_query(queue_idx, tun_fd, src, dst, src_port, &payload, now);
                    self.udp_scratch = payload;
                } else if self.cfg.enable_udp {
                    let payload = std::mem::take(&mut self.udp_scratch);
                    self.handle_udp_datagram(
                        queue_idx, tun_fd, src, dst, src_port, dst_port, &payload, now,
                    );
                    self.udp_scratch = payload;
                }
            }
            PROTO_ICMP => {
                if let (IpAddr::V4(src4), IpAddr::V4(dst4)) = (ip.src, ip.dst) {
                    if ip.payload.first().copied() == Some(ICMPV4_ECHO_REQUEST) {
                        if self.icmp_tx_buf.len() < TUN_BUF_BYTES {
                            self.icmp_tx_buf.resize(TUN_BUF_BYTES, 0);
                        }
                        let n = build_icmpv4_echo_reply(
                            &mut self.icmp_tx_buf,
                            vnet_hdr,
                            dst4,
                            src4,
                            ip.payload,
                        );
                        if n > 0 {
                            write_tun_packet(tun_fd, &self.icmp_tx_buf[..n]);
                        }
                    }
                }
            }
            PROTO_ICMPV6 => {
                if let (IpAddr::V6(src6), IpAddr::V6(dst6)) = (ip.src, ip.dst) {
                    if ip.payload.first().copied() == Some(ICMPV6_ECHO_REQUEST) {
                        if self.icmp_tx_buf.len() < TUN_BUF_BYTES {
                            self.icmp_tx_buf.resize(TUN_BUF_BYTES, 0);
                        }
                        let n = build_icmpv6_echo_reply(
                            &mut self.icmp_tx_buf,
                            vnet_hdr,
                            dst6,
                            src6,
                            ip.payload,
                        );
                        if n > 0 {
                            write_tun_packet(tun_fd, &self.icmp_tx_buf[..n]);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // ---- TCP actions & HTTP/1.1 / inline H2 / pipelined H2 upstream ----

    fn enqueue_inline_h2_tcp_tx(&mut self, conn_id: u64) {
        if let Some(ref mut h2) = self.inline_h2 {
            if let Some(c) = self.tcp.get_mut(conn_id) {
                if !c.in_h2_tx_queue
                    && c.upstream_state == UpstreamState::Open
                    && !c.rx_buf.is_empty()
                {
                    c.in_h2_tx_queue = true;
                    h2.ready_tcp_tx.push_back(conn_id);
                }
            }
        }
    }

    fn flush_h2_rx_buf(&mut self, conn_id: u64, now: Instant) {
        let tun_fd = self.tun_fd_for_conn(conn_id);
        loop {
            let (sid, send_len) = match self.tcp.get(conn_id) {
                Some(c) if c.upstream_state == UpstreamState::Open && !c.rx_buf.is_empty() => {
                    let Some(sid) = c.h2_stream_id else {
                        return;
                    };
                    let space = MAX_H2_INFLIGHT_TX_BYTES.saturating_sub(c.h2_inflight_tx_bytes);
                    if space == 0 {
                        return;
                    }
                    (sid, c.rx_buf.len().min(space).min(128 * 1024))
                }
                _ => return,
            };
            if send_len == 0 {
                return;
            }
            let Some(ref h2) = self.h2 else {
                return;
            };
            let mut buf = if send_len <= SMALL_CHUNK_BYTES {
                h2.chan.tx_pool.take_small()
            } else if send_len <= MED_CHUNK_BYTES {
                h2.chan.tx_pool.take_med()
            } else {
                h2.chan.tx_pool.take_large()
            };
            let copy_len = send_len.min(buf.len());
            {
                let c = self.tcp.get(conn_id).unwrap();
                let (a, b) = c.rx_buf.readable_slices_from(0, copy_len);
                buf[..a.len()].copy_from_slice(a);
                if !b.is_empty() {
                    buf[a.len()..a.len() + b.len()].copy_from_slice(b);
                }
            }
            if let Some(c) = self.tcp.get_mut(conn_id) {
                c.h2_inflight_tx_bytes = c.h2_inflight_tx_bytes.saturating_add(copy_len);
            }
            if let Some(ref h2) = self.h2 {
                h2.hub.send_to_h2(
                    &h2.chan,
                    WorkerToH2Msg::TcpData {
                        conn_id,
                        stream_id: sid,
                        buf,
                        off: 0,
                        len: copy_len,
                        end_stream: false,
                    },
                );
            }
            self.tcp
                .on_rx_drained(conn_id, copy_len, now, &mut self.actions, |h, a, b| {
                    write_tun_iov(tun_fd, h, a, b)
                });
        }
    }

    fn process_tcp_actions(&mut self, now: Instant) {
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
                    let q = self.active_queue_idx;
                    let tun_fd = self.active_tun_fd;
                    self.tcp.set_conn_queue(conn_id, q, tun_fd);

                    if let Some(ref h2) = self.h2 {
                        h2.hub.send_to_h2(
                            &h2.chan,
                            WorkerToH2Msg::OpenTcp {
                                conn_id,
                                host,
                                port,
                            },
                        );
                    } else if self.inline_h2.is_some() {
                        if self.ensure_inline_h2_connected(now).is_err() {
                            self.tcp
                                .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                            continue;
                        }
                        let sid = self
                            .inline_h2
                            .as_mut()
                            .unwrap()
                            .client
                            .open_connect_tcp(&host, port);
                        if self.tcp.set_h2_stream(conn_id, sid) {
                            self.inline_h2
                                .as_mut()
                                .unwrap()
                                .owners
                                .insert(sid, InlineH2Owner::Tcp(conn_id));
                            self.drain_inline_h2_tcp_tx(now);
                        } else {
                            self.inline_h2
                                .as_mut()
                                .unwrap()
                                .client
                                .reset_stream(sid, 0x8);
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
                                    self.tcp.abort_with_rst(
                                        conn_id,
                                        &mut self.actions,
                                        |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                    );
                                    continue;
                                }
                                if let Some(c) = self.tcp.get_mut(conn_id) {
                                    c.registered_events = ev;
                                }
                                if connected {
                                    self.flush_tcp_http1_tx(conn_id, now);
                                }
                            }
                            Err(_) => {
                                self.tcp
                                    .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                        write_tun_iov(tun_fd, h, a, b)
                                    });
                            }
                        }
                    }
                }
                EngineAction::FlushUpstream { conn_id } => {
                    if conn_id == 0 {
                        continue;
                    }
                    if self.h2.is_some() {
                        self.flush_h2_rx_buf(conn_id, now);
                    } else if self.inline_h2.is_some() {
                        self.enqueue_inline_h2_tcp_tx(conn_id);
                    } else {
                        self.flush_tcp_http1_tx(conn_id, now);
                    }
                }
                EngineAction::ArmUpstreamWrite { conn_id } => {
                    if self.h2.is_some() {
                        self.flush_h2_rx_buf(conn_id, now);
                    } else if self.inline_h2.is_some() {
                        self.enqueue_inline_h2_tcp_tx(conn_id);
                    } else {
                        self.update_tcp_fd_events(conn_id);
                    }
                }
                EngineAction::ShutdownUpstreamWrite { conn_id } => {
                    if let Some(ref h2) = self.h2 {
                        if let Some(sid) = self.tcp.get(conn_id).and_then(|c| c.h2_stream_id) {
                            h2.hub.send_to_h2(
                                &h2.chan,
                                WorkerToH2Msg::TcpEndStream {
                                    conn_id,
                                    stream_id: sid,
                                },
                            );
                        }
                    } else if self.inline_h2.is_some() {
                        if let Some(sid) = self.tcp.get(conn_id).and_then(|c| c.h2_stream_id) {
                            self.inline_h2.as_mut().unwrap().client.send_end_stream(sid);
                            self.drain_inline_h2_tcp_tx(now);
                        }
                    } else if let Some(fd) = self.tcp.get(conn_id).and_then(|c| c.upstream_fd) {
                        let _ = shutdown_write(fd);
                        self.update_tcp_fd_events(conn_id);
                    }
                }
                EngineAction::ResumeUpstreamRead { conn_id } => {
                    if let Some(ref h2) = self.h2 {
                        let credit = self.tcp.get_mut(conn_id).and_then(|c| {
                            let sid = c.h2_stream_id?;
                            let n = c.h2_tx_acked_since_credit;
                            if n > 0 {
                                c.h2_tx_acked_since_credit = 0;
                                Some((sid, n))
                            } else {
                                None
                            }
                        });
                        if let Some((stream_id, bytes)) = credit {
                            h2.hub.send_to_h2(
                                &h2.chan,
                                WorkerToH2Msg::TcpCredit { stream_id, bytes },
                            );
                        }
                    } else if let Some(ref mut h2) = self.inline_h2 {
                        let credit = self.tcp.get_mut(conn_id).and_then(|c| {
                            let sid = c.h2_stream_id?;
                            let n = c.h2_tx_acked_since_credit;
                            if n > 0 {
                                c.h2_tx_acked_since_credit = 0;
                                Some((sid, n))
                            } else {
                                None
                            }
                        });
                        if let Some((sid, n)) = credit {
                            h2.client.add_stream_recv_credit(sid, n);
                        }
                    } else {
                        self.update_tcp_fd_events(conn_id);
                    }
                }
                EngineAction::CloseUpstream {
                    conn_id,
                    fd,
                    h2_stream_id,
                    graceful,
                } => {
                    if let Some(raw) = fd {
                        epoll_del(self.epfd.raw(), raw);
                        close_fd(raw);
                    }
                    if let Some(ref h2) = self.h2 {
                        h2.hub.send_to_h2(
                            &h2.chan,
                            WorkerToH2Msg::CloseTcp {
                                conn_id,
                                stream_id: h2_stream_id,
                                graceful,
                            },
                        );
                    } else if let Some(ref mut h2) = self.inline_h2 {
                        if let Some(sid) = h2_stream_id {
                            h2.owners.remove(&sid);
                            h2.client.reset_stream(sid, 0x8);
                        }
                    }
                }
            }
        }
        self.actions.clear();
    }

    // ---- Inline single-threaded H2 fast path (0-1 concurrent flows) ----

    fn ensure_inline_h2_connected(&mut self, now: Instant) -> io::Result<()> {
        let need_new = match self.inline_h2.as_ref() {
            Some(h) if h.fd.is_some() && !h.need_reset && h.client.can_open_stream() => {
                return Ok(());
            }
            Some(h) => h.fd.is_some() || h.need_reset,
            None => return Err(io::Error::new(io::ErrorKind::Other, "inline h2 inactive")),
        };
        if need_new {
            self.reset_inline_h2_session(now);
        }
        let (fd, connected) = connect_boundary_nonblocking(&self.cfg.boundary)?;
        let ev = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
        epoll_add(self.epfd.raw(), fd.raw(), ev, TOKEN_INLINE_H2)?;
        let h2 = self.inline_h2.as_mut().unwrap();
        h2.fd = Some(fd);
        h2.connecting = !connected;
        h2.need_reset = false;
        h2.registered_events = ev;
        h2.client = H2Client::new();
        h2.last_ping = now;
        Ok(())
    }

    fn reset_inline_h2_session(&mut self, now: Instant) {
        let owners = {
            let Some(ref mut h2) = self.inline_h2 else {
                return;
            };
            if let Some(fd) = h2.fd.take() {
                epoll_del(self.epfd.raw(), fd.raw());
            }
            h2.connecting = false;
            h2.need_reset = false;
            h2.registered_events = 0;
            h2.client = H2Client::empty();
            h2.ready_tcp_tx.clear();
            h2.window_wait_tcp.clear();
            h2.owners.drain().map(|(_, v)| v).collect::<Vec<_>>()
        };

        for owner in owners {
            match owner {
                InlineH2Owner::Tcp(conn_id) => {
                    let tun_fd = self.tun_fd_for_conn(conn_id);
                    if let Some(c) = self.tcp.get_mut(conn_id) {
                        c.h2_stream_id = None;
                        c.in_h2_tx_queue = false;
                    }
                    self.tcp
                        .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                            write_tun_iov(tun_fd, h, a, b)
                        });
                }
                InlineH2Owner::Udp(udp_id) => {
                    if let Some(mut s) = self.udp_sessions.remove(&udp_id) {
                        s.h2_stream_id = None;
                        self.udp_by_key.remove(&s.key);
                    }
                }
                InlineH2Owner::Doh(doh_id) => {
                    self.complete_doh_request(doh_id, None);
                }
            }
        }
        if !self.actions.is_empty() {
            self.process_tcp_actions(now);
        }
    }

    fn update_inline_h2_events(&mut self) {
        let Some(ref mut h2) = self.inline_h2 else {
            return;
        };
        let Some(fd) = h2.fd.as_ref() else {
            return;
        };
        let mut want = EPOLLIN | EPOLLRDHUP;
        if h2.connecting || h2.client.has_pending_ctrl_tx() || !h2.ready_tcp_tx.is_empty() {
            want |= EPOLLOUT;
        }
        if h2.registered_events != want {
            let _ = epoll_mod(self.epfd.raw(), fd.raw(), want, TOKEN_INLINE_H2);
            h2.registered_events = want;
        }
    }

    fn drain_inline_h2_tcp_tx(&mut self, now: Instant) {
        let fd_raw = match self.inline_h2.as_mut() {
            Some(h2) if h2.need_reset => {
                self.reset_inline_h2_session(now);
                return;
            }
            Some(h2) if h2.connecting => {
                self.update_inline_h2_events();
                return;
            }
            Some(h2) => match h2.fd.as_ref().map(|f| f.raw()) {
                Some(fd) => fd,
                None => return,
            },
            None => return,
        };

        {
            let h2 = self.inline_h2.as_mut().unwrap();
            if h2.client.send_window_increased {
                h2.client.send_window_increased = false;
                for conn_id in h2.window_wait_tcp.drain(..) {
                    h2.ready_tcp_tx.push_back(conn_id);
                }
            }
            match h2.client.flush_ctrl_tx(fd_raw) {
                Ok(true) => {}
                Ok(false) => {
                    self.update_inline_h2_events();
                    return;
                }
                Err(_) => {
                    self.reset_inline_h2_session(now);
                    return;
                }
            }
        }

        while let Some(conn_id) = self.inline_h2.as_mut().unwrap().ready_tcp_tx.pop_front() {
            let (sid, rx_len, guest_fin, tun_fd) = match self.tcp.get_mut(conn_id) {
                Some(c) => {
                    c.in_h2_tx_queue = false;
                    if c.upstream_state != UpstreamState::Open || c.rx_buf.is_empty() {
                        continue;
                    }
                    let Some(sid) = c.h2_stream_id else {
                        continue;
                    };
                    let tfd = if c.tun_fd >= 0 {
                        c.tun_fd
                    } else {
                        self.default_tun_fd
                    };
                    (sid, c.rx_buf.len(), c.guest_fin_received, tfd)
                }
                None => continue,
            };

            let avail = self
                .inline_h2
                .as_ref()
                .unwrap()
                .client
                .stream_send_allowance(sid);
            if avail == 0 {
                if let Some(c) = self.tcp.get_mut(conn_id) {
                    c.in_h2_tx_queue = true;
                }
                self.inline_h2
                    .as_mut()
                    .unwrap()
                    .window_wait_tcp
                    .push(conn_id);
                continue;
            }

            let send_len = rx_len.min(avail).min(H2_TCP_TX_QUANTUM);
            let send_fin = send_len == rx_len && guest_fin;
            let write_res = {
                let c = self.tcp.get(conn_id).unwrap();
                let (a, b) = c.rx_buf.readable_slices_from(0, send_len);
                self.inline_h2
                    .as_mut()
                    .unwrap()
                    .client
                    .write_tcp_data_frame_direct(fd_raw, sid, a, b, send_fin)
            };

            match write_res {
                Ok(DirectH2Write::Full) => {
                    self.tcp
                        .on_rx_drained(conn_id, send_len, now, &mut self.actions, |h, a, b| {
                            write_tun_iov(tun_fd, h, a, b)
                        });
                    if let Some(c) = self.tcp.get_mut(conn_id) {
                        if !c.rx_buf.is_empty() && c.upstream_state == UpstreamState::Open {
                            c.in_h2_tx_queue = true;
                            self.inline_h2
                                .as_mut()
                                .unwrap()
                                .ready_tcp_tx
                                .push_back(conn_id);
                        }
                    }
                }
                Ok(DirectH2Write::PartialQueued) => {
                    self.tcp
                        .on_rx_drained(conn_id, send_len, now, &mut self.actions, |h, a, b| {
                            write_tun_iov(tun_fd, h, a, b)
                        });
                    if let Some(c) = self.tcp.get_mut(conn_id) {
                        if !c.rx_buf.is_empty() && c.upstream_state == UpstreamState::Open {
                            c.in_h2_tx_queue = true;
                            self.inline_h2
                                .as_mut()
                                .unwrap()
                                .ready_tcp_tx
                                .push_back(conn_id);
                        }
                    }
                    break;
                }
                Ok(DirectH2Write::WouldBlock) => {
                    if let Some(c) = self.tcp.get_mut(conn_id) {
                        c.in_h2_tx_queue = true;
                    }
                    self.inline_h2
                        .as_mut()
                        .unwrap()
                        .ready_tcp_tx
                        .push_front(conn_id);
                    break;
                }
                Err(_) => {
                    self.reset_inline_h2_session(now);
                    return;
                }
            }
        }

        if !self.actions.is_empty() {
            self.process_tcp_actions(now);
        }
        if let Some(ref mut h2) = self.inline_h2 {
            if h2.client.has_pending_ctrl_tx() {
                if let Some(fd_raw) = h2.fd.as_ref().map(|f| f.raw()) {
                    if h2.client.flush_ctrl_tx(fd_raw).is_err() {
                        self.reset_inline_h2_session(now);
                        return;
                    }
                }
            }
        }
        self.update_inline_h2_events();
    }

    fn handle_inline_h2_event(&mut self, flags: u32, now: Instant) {
        let (fd_raw, connecting) = match self.inline_h2.as_ref() {
            Some(h2) => match h2.fd.as_ref().map(|f| f.raw()) {
                Some(fd) => (fd, h2.connecting),
                None => return,
            },
            None => return,
        };

        if connecting && (flags & (EPOLLOUT | EPOLLERR | EPOLLHUP)) != 0 {
            match get_so_error(fd_raw) {
                Ok(0) => {
                    self.inline_h2.as_mut().unwrap().connecting = false;
                }
                _ => {
                    self.reset_inline_h2_session(now);
                    return;
                }
            }
        }

        if (flags & EPOLLERR) != 0 {
            self.reset_inline_h2_session(now);
            return;
        }

        if (flags & EPOLLOUT) != 0 {
            self.drain_inline_h2_tcp_tx(now);
            if self.inline_h2.as_ref().is_none_or_closed() {
                return;
            }
        }

        if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
            let vnet_hdr = self.vnet_hdr;
            let mut failed = false;
            let mut dirty_tcp: Vec<u64> = Vec::new();

            loop {
                // Zero-copy fast path: read large unpadded TCP DATA frame payloads straight into tx_buf.
                let direct = self
                    .inline_h2
                    .as_ref()
                    .and_then(|h2| h2.client.active_direct_data_stream())
                    .and_then(|(sid, rem)| {
                        self.inline_h2
                            .as_ref()
                            .unwrap()
                            .owners
                            .get(&sid)
                            .and_then(|&o| match o {
                                InlineH2Owner::Tcp(cid) => Some((sid, rem, cid)),
                                _ => None,
                            })
                    });
                if let Some((sid, data_rem, conn_id)) = direct {
                    let tun_fd = self.tun_fd_for_conn(conn_id);
                    match self
                        .tcp
                        .read_upstream_direct_into_tx(conn_id, fd_raw, data_rem, now)
                    {
                        Ok(Some(0)) => {
                            failed = true;
                            break;
                        }
                        Ok(Some(n)) => {
                            let finished = self
                                .inline_h2
                                .as_mut()
                                .unwrap()
                                .client
                                .consume_direct_data_bytes(n);
                            self.tcp
                                .flush_send_window_full_only(conn_id, now, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                            if !dirty_tcp.contains(&conn_id) {
                                dirty_tcp.push(conn_id);
                            }
                            if finished == Some((sid, true)) {
                                self.tcp.flush_send_window(conn_id, now, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                                self.tcp.on_upstream_eof(
                                    conn_id,
                                    now,
                                    &mut self.actions,
                                    |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                );
                            }
                            continue;
                        }
                        Ok(None) => {}
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }

                if !self.inline_h2.as_ref().unwrap().client.has_rx_buffered() {
                    match self
                        .inline_h2
                        .as_mut()
                        .unwrap()
                        .client
                        .read_socket_into_rx(fd_raw)
                    {
                        Ok(0) => {
                            failed = true;
                            break;
                        }
                        Ok(_) => {}
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }

                let mut need_more = false;
                let mut h2 = self.inline_h2.take().unwrap();
                loop {
                    let step = match h2.client.next_event() {
                        Ok(s) => s,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    };
                    match step {
                        H2RxStep::NeedMore => {
                            need_more = true;
                            break;
                        }
                        H2RxStep::DataChunk {
                            stream_id,
                            data,
                            end_stream,
                        } => {
                            let Some(&owner) = h2.owners.get(&stream_id) else {
                                continue;
                            };
                            match owner {
                                InlineH2Owner::Tcp(conn_id) => {
                                    let tun_fd = self.tun_fd_for_conn(conn_id);
                                    if !data.is_empty() {
                                        self.tcp
                                            .queue_upstream_data_or_overflow(conn_id, data, now);
                                        self.tcp.flush_send_window_full_only(
                                            conn_id,
                                            now,
                                            |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                        );
                                        if !dirty_tcp.contains(&conn_id) {
                                            dirty_tcp.push(conn_id);
                                        }
                                    }
                                    if end_stream {
                                        self.tcp.flush_send_window(conn_id, now, |h, a, b| {
                                            write_tun_iov(tun_fd, h, a, b)
                                        });
                                        self.tcp.on_upstream_eof(
                                            conn_id,
                                            now,
                                            &mut self.actions,
                                            |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                        );
                                    }
                                }
                                InlineH2Owner::Udp(udp_id) => {
                                    let data_len = data.len() as u32;
                                    let mut close_udp = end_stream;
                                    if !data.is_empty() {
                                        if let Some(sess) = self.udp_sessions.get_mut(&udp_id) {
                                            sess.last_active = now;
                                            sess.decoder.push(data);
                                            let key = sess.key;
                                            let tfd = sess.tun_fd;
                                            loop {
                                                match sess.decoder.next_datagram_slice() {
                                                    Ok(Some(dgram)) => {
                                                        emit_udp_reply_raw(
                                                            tfd,
                                                            vnet_hdr,
                                                            key.remote_ip,
                                                            key.guest_ip,
                                                            key.remote_port,
                                                            key.guest_port,
                                                            dgram,
                                                        );
                                                    }
                                                    Ok(None) => break,
                                                    Err(_) => {
                                                        close_udp = true;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    h2.client.add_stream_recv_credit(stream_id, data_len);
                                    if close_udp {
                                        if let Some(sess) = self.udp_sessions.remove(&udp_id) {
                                            self.udp_by_key.remove(&sess.key);
                                        }
                                        h2.owners.remove(&stream_id);
                                        h2.client.reset_stream(stream_id, 0x8);
                                    }
                                }
                                InlineH2Owner::Doh(doh_id) => {
                                    let data_len = data.len() as u32;
                                    let mut overflow = false;
                                    if let Some(req) = self.doh_reqs.get_mut(&doh_id) {
                                        if req.rx_buf.len() + data.len() > MAX_DOH_BYTES {
                                            overflow = true;
                                        } else {
                                            req.rx_buf.extend_from_slice(data);
                                        }
                                    }
                                    h2.client.add_stream_recv_credit(stream_id, data_len);
                                    if overflow {
                                        h2.owners.remove(&stream_id);
                                        self.complete_doh_request(doh_id, None);
                                    } else if end_stream {
                                        h2.owners.remove(&stream_id);
                                        let ok_body = self.doh_reqs.get(&doh_id).and_then(|r| {
                                            (r.h2_status == 200).then(|| r.rx_buf.clone())
                                        });
                                        self.complete_doh_request(doh_id, ok_body.as_deref());
                                    }
                                }
                            }
                        }
                        H2RxStep::Headers {
                            stream_id,
                            status,
                            end_stream,
                        } => {
                            let Some(&owner) = h2.owners.get(&stream_id) else {
                                continue;
                            };
                            match owner {
                                InlineH2Owner::Tcp(conn_id) => {
                                    let tun_fd = self.tun_fd_for_conn(conn_id);
                                    let is_connecting = self.tcp.get(conn_id).is_some_and(|c| {
                                        c.upstream_state == UpstreamState::Connecting
                                    });
                                    if is_connecting {
                                        if (100..200).contains(&status) && !end_stream {
                                            let exceeded =
                                                self.tcp.get_mut(conn_id).is_some_and(|c| {
                                                    c.interim_count += 1;
                                                    c.interim_count > MAX_INTERIM_RESPONSES
                                                });
                                            if exceeded {
                                                h2.owners.remove(&stream_id);
                                                if let Some(c) = self.tcp.get_mut(conn_id) {
                                                    c.h2_stream_id = None;
                                                }
                                                h2.client.reset_stream(stream_id, 0x8);
                                                self.tcp.abort_with_rst(
                                                    conn_id,
                                                    &mut self.actions,
                                                    |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                                );
                                            }
                                        } else if (200..300).contains(&status) {
                                            self.tcp.mark_upstream_open(
                                                conn_id,
                                                now,
                                                &mut self.actions,
                                                |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                            );
                                            if end_stream {
                                                self.tcp.on_upstream_eof(
                                                    conn_id,
                                                    now,
                                                    &mut self.actions,
                                                    |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                                );
                                            }
                                        } else {
                                            h2.owners.remove(&stream_id);
                                            if let Some(c) = self.tcp.get_mut(conn_id) {
                                                c.h2_stream_id = None;
                                            }
                                            self.tcp.abort_with_rst(
                                                conn_id,
                                                &mut self.actions,
                                                |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                            );
                                        }
                                    } else if end_stream {
                                        self.tcp.on_upstream_eof(
                                            conn_id,
                                            now,
                                            &mut self.actions,
                                            |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                        );
                                    }
                                }
                                InlineH2Owner::Udp(udp_id) => {
                                    if (100..200).contains(&status) {
                                        continue;
                                    }
                                    if (200..300).contains(&status) && !end_stream {
                                        if let Some(s) = self.udp_sessions.get_mut(&udp_id) {
                                            s.open = true;
                                            s.last_active = now;
                                            let pend = std::mem::take(&mut s.pending_datagrams);
                                            let mut wire = Vec::new();
                                            for d in pend {
                                                let _ = encode_datagram_capsule(&d, &mut wire);
                                            }
                                            if !wire.is_empty() {
                                                h2.client.send_small_data_parts(
                                                    stream_id,
                                                    &wire,
                                                    &[],
                                                    false,
                                                );
                                            }
                                        }
                                    } else {
                                        if let Some(s) = self.udp_sessions.remove(&udp_id) {
                                            self.udp_by_key.remove(&s.key);
                                        }
                                        h2.owners.remove(&stream_id);
                                        h2.client.reset_stream(stream_id, 0x8);
                                    }
                                }
                                InlineH2Owner::Doh(doh_id) => {
                                    if let Some(req) = self.doh_reqs.get_mut(&doh_id) {
                                        if status != 0 {
                                            req.h2_status = status;
                                        }
                                    }
                                    if end_stream {
                                        h2.owners.remove(&stream_id);
                                        let ok_body = self.doh_reqs.get(&doh_id).and_then(|r| {
                                            (r.h2_status == 200).then(|| r.rx_buf.clone())
                                        });
                                        self.complete_doh_request(doh_id, ok_body.as_deref());
                                    }
                                }
                            }
                        }
                        H2RxStep::Reset { stream_id, .. } => {
                            if let Some(owner) = h2.owners.remove(&stream_id) {
                                match owner {
                                    InlineH2Owner::Tcp(conn_id) => {
                                        let tun_fd = self.tun_fd_for_conn(conn_id);
                                        let already_eof = self.tcp.get_mut(conn_id).map(|c| {
                                            c.h2_stream_id = None;
                                            c.in_h2_tx_queue = false;
                                            if c.host_eof {
                                                c.upstream_state = UpstreamState::Closed;
                                                true
                                            } else {
                                                false
                                            }
                                        });
                                        if already_eof == Some(false) {
                                            self.tcp.abort_with_rst(
                                                conn_id,
                                                &mut self.actions,
                                                |h, a, b| write_tun_iov(tun_fd, h, a, b),
                                            );
                                        }
                                    }
                                    InlineH2Owner::Udp(udp_id) => {
                                        if let Some(s) = self.udp_sessions.remove(&udp_id) {
                                            self.udp_by_key.remove(&s.key);
                                        }
                                    }
                                    InlineH2Owner::Doh(doh_id) => {
                                        self.complete_doh_request(doh_id, None);
                                    }
                                }
                            }
                        }
                        H2RxStep::GoAway { .. } => {}
                    }
                }
                self.inline_h2 = Some(h2);

                if failed {
                    break;
                }
                if need_more && self.inline_h2.as_ref().unwrap().client.has_rx_buffered() {
                    match self
                        .inline_h2
                        .as_mut()
                        .unwrap()
                        .client
                        .read_socket_into_rx(fd_raw)
                    {
                        Ok(0) => {
                            failed = true;
                            break;
                        }
                        Ok(_) => continue,
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
            }

            for conn_id in dirty_tcp {
                let tun_fd = self.tun_fd_for_conn(conn_id);
                self.tcp
                    .flush_send_window(conn_id, now, |h, a, b| write_tun_iov(tun_fd, h, a, b));
            }
            if !self.actions.is_empty() {
                self.process_tcp_actions(now);
            }
            if failed {
                self.reset_inline_h2_session(now);
                return;
            }
        }

        let should_reset = self.inline_h2.as_ref().is_some_and(|h2| {
            !h2.client.can_open_stream() && h2.owners.is_empty() && h2.fd.is_some()
        });
        if should_reset {
            self.reset_inline_h2_session(now);
            return;
        }
        self.drain_inline_h2_tcp_tx(now);
    }

    // ---- Promoted pipelined H2 worker inbox ----

    fn drain_h2_inbox(&mut self, now: Instant) {
        let mut msgs = {
            let Some(ref mut h2) = self.h2 else {
                return;
            };
            let mut scratch = std::mem::take(&mut h2.from_h2_scratch);
            h2.chan.drain_from_h2(&mut scratch);
            scratch
        };
        if msgs.is_empty() {
            if let Some(ref mut h2) = self.h2 {
                h2.from_h2_scratch = msgs;
            }
            return;
        }

        let mut dirty_conns = self
            .h2
            .as_mut()
            .map(|h| std::mem::take(&mut h.dirty_rx_conns))
            .unwrap_or_default();
        dirty_conns.clear();

        while let Some(msg) = msgs.pop_front() {
            match msg {
                H2ToWorkerMsg::TcpOpened { conn_id, stream_id } => {
                    let tun_fd = self.tun_fd_for_conn(conn_id);
                    if self.tcp.set_h2_stream(conn_id, stream_id) {
                        self.tcp
                            .mark_upstream_open(conn_id, now, &mut self.actions, |h, a, b| {
                                write_tun_iov(tun_fd, h, a, b)
                            });
                    } else if let Some(ref h2) = self.h2 {
                        h2.hub.send_to_h2(
                            &h2.chan,
                            WorkerToH2Msg::CloseTcp {
                                conn_id,
                                stream_id: Some(stream_id),
                                graceful: false,
                            },
                        );
                    }
                }
                H2ToWorkerMsg::TcpData {
                    conn_id,
                    buf,
                    len,
                    end_stream,
                } => {
                    let tun_fd = self.tun_fd_for_conn(conn_id);
                    if len > 0 {
                        self.tcp
                            .queue_upstream_data_or_overflow(conn_id, &buf[..len], now);
                        self.tcp
                            .flush_send_window_full_only(conn_id, now, |h, a, b| {
                                write_tun_iov(tun_fd, h, a, b)
                            });
                        if !dirty_conns.contains(&conn_id) {
                            dirty_conns.push(conn_id);
                        }
                    }
                    if !buf.is_empty() {
                        if let Some(ref h2) = self.h2 {
                            h2.chan.rx_pool.put(buf);
                        }
                    }
                    if end_stream {
                        self.tcp
                            .on_upstream_eof(conn_id, now, &mut self.actions, |h, a, b| {
                                write_tun_iov(tun_fd, h, a, b)
                            });
                    }
                }
                H2ToWorkerMsg::TcpTxAcked { conn_id, bytes } => {
                    let tun_fd = self.tun_fd_for_conn(conn_id);
                    self.tcp
                        .on_h2_tx_acked(conn_id, bytes, now, &mut self.actions, |h, a, b| {
                            write_tun_iov(tun_fd, h, a, b)
                        });
                    if self.tcp.get(conn_id).is_some_and(|c| !c.rx_buf.is_empty()) {
                        self.flush_h2_rx_buf(conn_id, now);
                    }
                }
                H2ToWorkerMsg::TcpReset { conn_id } => {
                    let tun_fd = self.tun_fd_for_conn(conn_id);
                    // Per RFC 9113 §8.1, preserve buffered response bytes if host_eof was already received.
                    let already_eof = self.tcp.get_mut(conn_id).map(|c| {
                        c.h2_stream_id = None;
                        c.in_h2_tx_queue = false;
                        if c.host_eof {
                            c.upstream_state = UpstreamState::Closed;
                            true
                        } else {
                            false
                        }
                    });
                    if already_eof == Some(false) {
                        self.tcp
                            .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                write_tun_iov(tun_fd, h, a, b)
                            });
                    }
                }
                H2ToWorkerMsg::UdpOpened { udp_id } => {
                    if let Some(s) = self.udp_sessions.get_mut(&udp_id) {
                        s.open = true;
                        s.last_active = now;
                    }
                }
                H2ToWorkerMsg::UdpData {
                    udp_id,
                    data,
                    end_stream,
                } => {
                    if !data.is_empty() {
                        self.on_udp_capsule_bytes(udp_id, &data, now);
                    }
                    if end_stream {
                        self.close_udp_session_local(udp_id);
                    }
                }
                H2ToWorkerMsg::UdpClosed { udp_id } => {
                    self.close_udp_session_local(udp_id);
                }
                H2ToWorkerMsg::DohComplete { doh_id, response } => {
                    self.complete_doh_request(doh_id, response.as_deref());
                }
            }
        }

        for conn_id in dirty_conns.drain(..) {
            let tun_fd = self.tun_fd_for_conn(conn_id);
            self.tcp
                .flush_send_window(conn_id, now, |h, a, b| write_tun_iov(tun_fd, h, a, b));
        }
        if !self.actions.is_empty() {
            self.process_tcp_actions(now);
        }

        if let Some(ref mut h2) = self.h2 {
            h2.from_h2_scratch = msgs;
            h2.dirty_rx_conns = dirty_conns;
        }
    }

    // ---- HTTP/1.1 per-flow upstream sockets ----

    fn update_tcp_fd_events(&mut self, conn_id: u64) {
        let Some(c) = self.tcp.get_mut(conn_id) else {
            return;
        };
        let Some(fd) = c.upstream_fd else {
            return;
        };
        let mut want = 0u32;
        if c.wants_upstream_read() {
            want |= EPOLLIN | EPOLLRDHUP;
        }
        if c.wants_upstream_write() {
            want |= EPOLLOUT;
        }
        if c.registered_events != want {
            if want == 0 {
                // Remove from epoll while paused so Linux does not busy-spin on unconditional EPOLLHUP/EPOLLERR.
                epoll_del(self.epfd.raw(), fd);
                c.registered_events = 0;
            } else if c.registered_events == 0 {
                if epoll_add(self.epfd.raw(), fd, want, TAG_TCP | conn_id).is_ok() {
                    c.registered_events = want;
                }
            } else if epoll_mod(self.epfd.raw(), fd, want, TAG_TCP | conn_id).is_ok() {
                c.registered_events = want;
            }
        }
    }

    fn flush_tcp_http1_tx(&mut self, conn_id: u64, now: Instant) {
        let tun_fd = self.tun_fd_for_conn(conn_id);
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
                        self.tcp
                            .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                write_tun_iov(tun_fd, h, a, b)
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
                        self.tcp
                            .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                write_tun_iov(tun_fd, h, a, b)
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
                        .on_rx_drained(conn_id, written, now, &mut self.actions, |h, a, b| {
                            write_tun_iov(tun_fd, h, a, b)
                        });
                }
                Err(e) if is_would_block(&e) => break,
                Err(_) => {
                    self.tcp
                        .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                            write_tun_iov(tun_fd, h, a, b)
                        });
                    return;
                }
            }
        }
        self.update_tcp_fd_events(conn_id);
    }

    fn handle_tcp_fd_event(&mut self, conn_id: u64, flags: u32, now: Instant) {
        let tun_fd = self.tun_fd_for_conn(conn_id);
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
                        self.tcp
                            .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                write_tun_iov(tun_fd, h, a, b)
                            });
                        self.process_tcp_actions(now);
                        return;
                    }
                }
            }
            if !self.actions.is_empty() {
                self.process_tcp_actions(now);
            }
            return;
        }

        if (flags & EPOLLERR) != 0 {
            self.tcp
                .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                    write_tun_iov(tun_fd, h, a, b)
                });
            self.process_tcp_actions(now);
            return;
        }

        if (flags & EPOLLOUT) != 0 {
            self.flush_tcp_http1_tx(conn_id, now);
        }

        if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
            let mut did_read = false;
            let mut total_read = 0usize;
            loop {
                let state = match self.tcp.get(conn_id) {
                    Some(c) if c.wants_upstream_read() => c.upstream_state,
                    _ => break,
                };
                if state == UpstreamState::Connecting {
                    if self.io_scratch.len() < MAX_HANDSHAKE_RX_BYTES {
                        self.io_scratch.resize(MAX_HANDSHAKE_RX_BYTES, 0);
                    }
                    match read_fd(fd, &mut self.io_scratch[..MAX_HANDSHAKE_RX_BYTES]) {
                        Ok(0) => {
                            self.tcp
                                .on_upstream_eof(conn_id, now, &mut self.actions, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                            break;
                        }
                        Ok(n) => {
                            self.tcp.on_upstream_handshake_bytes(
                                conn_id,
                                &self.io_scratch[..n],
                                now,
                                &mut self.actions,
                                |h, a, b| write_tun_iov(tun_fd, h, a, b),
                            );
                        }
                        Err(e) if is_would_block(&e) => break,
                        Err(e) if is_disconnect_error(&e) => {
                            self.tcp
                                .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                            break;
                        }
                        Err(_) => {
                            self.tcp
                                .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                            break;
                        }
                    }
                } else {
                    match self.tcp.read_upstream_direct_into_tx(
                        conn_id,
                        fd,
                        MAX_CONN_BUF_BYTES,
                        now,
                    ) {
                        Ok(Some(0)) => {
                            if did_read {
                                self.tcp.flush_send_window(conn_id, now, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                                did_read = false;
                            }
                            self.tcp
                                .on_upstream_eof(conn_id, now, &mut self.actions, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                            break;
                        }
                        Ok(Some(n)) => {
                            did_read = true;
                            total_read += n;
                            if total_read == n && n < 32 * 1024 {
                                break;
                            }
                            self.tcp
                                .flush_send_window_full_only(conn_id, now, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                            if total_read >= MAX_H1_READ_TURN_BYTES {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) if is_would_block(&e) => break,
                        Err(e) if is_disconnect_error(&e) => {
                            did_read = false;
                            self.tcp
                                .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                            break;
                        }
                        Err(_) => {
                            did_read = false;
                            self.tcp
                                .abort_with_rst(conn_id, &mut self.actions, |h, a, b| {
                                    write_tun_iov(tun_fd, h, a, b)
                                });
                            break;
                        }
                    }
                }
            }
            if did_read {
                self.tcp
                    .flush_send_window(conn_id, now, |h, a, b| write_tun_iov(tun_fd, h, a, b));
            }
        }

        if (flags & EPOLLHUP) != 0 {
            self.tcp.on_upstream_hup(conn_id, &mut self.actions);
        }

        if !self.actions.is_empty() {
            self.process_tcp_actions(now);
        }
        self.update_tcp_fd_events(conn_id);
    }

    // ---- Virtual DNS & RFC 8484 DoH ----

    #[allow(clippy::too_many_arguments)]
    fn handle_dns_query(
        &mut self,
        queue_idx: usize,
        tun_fd: RawFd,
        guest_ip: IpAddr,
        resolver_ip: IpAddr,
        guest_port: u16,
        query: &[u8],
        now: Instant,
    ) {
        let Some(prep) = self
            .dns
            .lock()
            .unwrap()
            .prepare_query(query, self.cfg.use_doh)
        else {
            return;
        };
        match prep {
            DnsPreparation::ImmediateResponse(resp) => {
                emit_udp_reply_raw(
                    tun_fd,
                    self.vnet_hdr,
                    resolver_ip,
                    guest_ip,
                    53,
                    guest_port,
                    &resp,
                );
            }
            DnsPreparation::ForwardDoH {
                question,
                clean_wire_query,
            } => {
                if self.doh_reqs.len() >= MAX_DOH_INFLIGHT {
                    let resp = self
                        .dns
                        .lock()
                        .unwrap()
                        .finish_doh_response(&question, None);
                    emit_udp_reply_raw(
                        tun_fd,
                        self.vnet_hdr,
                        resolver_ip,
                        guest_ip,
                        53,
                        guest_port,
                        &resp,
                    );
                    return;
                }
                let id = self.next_doh_id;
                self.next_doh_id = self.next_doh_id.wrapping_add(1);
                if let Some(ref h2) = self.h2 {
                    h2.hub.send_to_h2(
                        &h2.chan,
                        WorkerToH2Msg::OpenDoh {
                            doh_id: id,
                            query: clean_wire_query,
                        },
                    );
                    self.doh_reqs.insert(
                        id,
                        DohRequest {
                            id,
                            queue_idx,
                            tun_fd,
                            guest_ip,
                            resolver_ip,
                            guest_port,
                            question,
                            fd: None,
                            h2_stream_id: None,
                            connecting: false,
                            registered_events: 0,
                            tx_buf: Vec::new(),
                            tx_off: 0,
                            rx_buf: Vec::new(),
                            h2_status: 0,
                            deadline: now + DEFAULT_DIAL_TIMEOUT,
                        },
                    );
                } else if self.inline_h2.is_some() {
                    if self.ensure_inline_h2_connected(now).is_err() {
                        let resp = self
                            .dns
                            .lock()
                            .unwrap()
                            .finish_doh_response(&question, None);
                        emit_udp_reply_raw(
                            tun_fd,
                            self.vnet_hdr,
                            resolver_ip,
                            guest_ip,
                            53,
                            guest_port,
                            &resp,
                        );
                        return;
                    }
                    let sid = self
                        .inline_h2
                        .as_mut()
                        .unwrap()
                        .client
                        .open_doh_post(&self.cfg.authority, &clean_wire_query);
                    self.inline_h2
                        .as_mut()
                        .unwrap()
                        .owners
                        .insert(sid, InlineH2Owner::Doh(id));
                    self.doh_reqs.insert(
                        id,
                        DohRequest {
                            id,
                            queue_idx,
                            tun_fd,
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
                    self.drain_inline_h2_tcp_tx(now);
                } else {
                    let Ok((fd, connected)) = connect_boundary_nonblocking(&self.cfg.boundary)
                    else {
                        let resp = self
                            .dns
                            .lock()
                            .unwrap()
                            .finish_doh_response(&question, None);
                        emit_udp_reply_raw(
                            tun_fd,
                            self.vnet_hdr,
                            resolver_ip,
                            guest_ip,
                            53,
                            guest_port,
                            &resp,
                        );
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
                        let resp = self
                            .dns
                            .lock()
                            .unwrap()
                            .finish_doh_response(&question, None);
                        emit_udp_reply_raw(
                            tun_fd,
                            self.vnet_hdr,
                            resolver_ip,
                            guest_ip,
                            53,
                            guest_port,
                            &resp,
                        );
                        return;
                    }
                    self.doh_reqs.insert(
                        id,
                        DohRequest {
                            id,
                            queue_idx,
                            tun_fd,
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
            if self.io_scratch.len() < 16384 {
                self.io_scratch.resize(16384, 0);
            }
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
            if let Some(ref mut h2) = self.inline_h2 {
                h2.owners.remove(&sid);
            }
        }
        let resp = self
            .dns
            .lock()
            .unwrap()
            .finish_doh_response(&req.question, raw_reply);
        emit_udp_reply_raw(
            req.tun_fd,
            self.vnet_hdr,
            req.resolver_ip,
            req.guest_ip,
            53,
            req.guest_port,
            &resp,
        );
    }

    // ---- UDP connect-udp (RFC 9298 + RFC 9297 capsules) ----

    #[allow(clippy::too_many_arguments)]
    fn handle_udp_datagram(
        &mut self,
        queue_idx: usize,
        tun_fd: RawFd,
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
        let Some(host) = self.dns.lock().unwrap().resolve_target(
            remote_ip,
            remote_port,
            self.cfg.allow_literal_ips,
        ) else {
            return;
        };

        let id = self.next_udp_id;
        self.next_udp_id = self.next_udp_id.wrapping_add(1);

        if let Some(ref h2) = self.h2 {
            h2.hub.send_to_h2(
                &h2.chan,
                WorkerToH2Msg::OpenUdp {
                    udp_id: id,
                    host,
                    port: remote_port,
                },
            );
            h2.hub.send_to_h2(
                &h2.chan,
                WorkerToH2Msg::UdpDatagram {
                    udp_id: id,
                    data: payload.to_vec(),
                },
            );
            self.udp_by_key.insert(key, id);
            self.udp_sessions.insert(
                id,
                UdpSession {
                    id,
                    queue_idx,
                    tun_fd,
                    key,
                    fd: None,
                    h2_stream_id: None,
                    using_h2: true,
                    connecting: false,
                    open: false,
                    registered_events: 0,
                    handshake_tx: Vec::new(),
                    handshake_tx_off: 0,
                    handshake_rx: Vec::new(),
                    tx_buf: VecDeque::new(),
                    pending_datagrams: VecDeque::new(),
                    decoder: CapsuleDecoder::default(),
                    last_active: now,
                    dial_deadline: now + DEFAULT_DIAL_TIMEOUT,
                },
            );
        } else if self.inline_h2.is_some() {
            if self.ensure_inline_h2_connected(now).is_err() {
                return;
            }
            let sid = self.inline_h2.as_mut().unwrap().client.open_connect_udp(
                &self.cfg.authority,
                &host,
                remote_port,
            );
            self.inline_h2
                .as_mut()
                .unwrap()
                .owners
                .insert(sid, InlineH2Owner::Udp(id));
            let mut pending = VecDeque::new();
            pending.push_back(payload.to_vec());
            self.udp_by_key.insert(key, id);
            self.udp_sessions.insert(
                id,
                UdpSession {
                    id,
                    queue_idx,
                    tun_fd,
                    key,
                    fd: None,
                    h2_stream_id: Some(sid),
                    using_h2: true,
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
            self.drain_inline_h2_tcp_tx(now);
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
            let mut pending = VecDeque::new();
            pending.push_back(payload.to_vec());
            self.udp_by_key.insert(key, id);
            self.udp_sessions.insert(
                id,
                UdpSession {
                    id,
                    queue_idx,
                    tun_fd,
                    key,
                    fd: Some(fd),
                    h2_stream_id: None,
                    using_h2: false,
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
        let (is_h2, inline_sid, is_open) = match self.udp_sessions.get_mut(&udp_id) {
            Some(sess) => {
                sess.last_active = now;
                (sess.using_h2, sess.h2_stream_id, sess.open)
            }
            None => return,
        };

        if is_h2 && self.h2.is_some() {
            if let Some(ref h2) = self.h2 {
                h2.hub.send_to_h2(
                    &h2.chan,
                    WorkerToH2Msg::UdpDatagram {
                        udp_id,
                        data: payload.to_vec(),
                    },
                );
            }
            return;
        }

        let mut cap_hdr = [0u8; 16];
        let Ok(hdr_n) = encode_datagram_capsule_header(payload.len(), &mut cap_hdr) else {
            return;
        };

        if !is_open {
            if let Some(sess) = self.udp_sessions.get_mut(&udp_id) {
                if sess.pending_datagrams.len() < MAX_UDP_PENDING_DATAGRAMS {
                    sess.pending_datagrams.push_back(payload.to_vec());
                }
            }
            return;
        }

        if let Some(sid) = inline_sid {
            if let Some(ref mut h2) = self.inline_h2 {
                h2.client
                    .send_small_data_parts(sid, &cap_hdr[..hdr_n], payload, false);
            }
            self.drain_inline_h2_tcp_tx(now);
            return;
        }

        let Some(sess) = self.udp_sessions.get_mut(&udp_id) else {
            return;
        };
        let mut failed = false;
        if sess.tx_buf.is_empty() && sess.handshake_tx_off >= sess.handshake_tx.len() {
            if let Some(fd) = sess.fd.as_ref() {
                let total = hdr_n + payload.len();
                match writev_two(fd.raw(), &cap_hdr[..hdr_n], payload) {
                    Ok(n) if n == total => return,
                    Ok(0) => failed = true,
                    Ok(n) => {
                        if n < hdr_n {
                            sess.tx_buf.extend(&cap_hdr[n..hdr_n]);
                            sess.tx_buf.extend(payload);
                        } else {
                            sess.tx_buf.extend(&payload[n - hdr_n..]);
                        }
                    }
                    Err(e) if is_would_block(&e) => {
                        sess.tx_buf.extend(&cap_hdr[..hdr_n]);
                        sess.tx_buf.extend(payload);
                    }
                    Err(_) => failed = true,
                }
            }
        } else if sess.tx_buf.len() + hdr_n + payload.len() <= 256 * 1024 {
            sess.tx_buf.extend(&cap_hdr[..hdr_n]);
            sess.tx_buf.extend(payload);
        }
        if failed {
            self.close_udp_session(udp_id);
        } else {
            self.flush_udp_http1_tx(udp_id, now);
        }
    }

    fn on_udp_capsule_bytes(&mut self, udp_id: u64, bytes: &[u8], now: Instant) {
        let vnet_hdr = self.vnet_hdr;
        let mut failed = false;
        if let Some(s) = self.udp_sessions.get_mut(&udp_id) {
            s.last_active = now;
            s.decoder.push(bytes);
            let key = s.key;
            let tun_fd = s.tun_fd;
            loop {
                match s.decoder.next_datagram_slice() {
                    Ok(Some(dgram)) => {
                        emit_udp_reply_raw(
                            tun_fd,
                            vnet_hdr,
                            key.remote_ip,
                            key.guest_ip,
                            key.remote_port,
                            key.guest_port,
                            dgram,
                        );
                    }
                    Ok(None) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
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
            if self.io_scratch.len() < 65536 {
                self.io_scratch.resize(65536, 0);
            }
            loop {
                let is_open = match self.udp_sessions.get(&udp_id) {
                    Some(s) => s.open,
                    None => return,
                };
                let mut scratch = std::mem::take(&mut self.io_scratch);
                let res = read_fd(fd_raw, &mut scratch);
                match res {
                    Ok(0) => {
                        self.io_scratch = scratch;
                        self.close_udp_session(udp_id);
                        return;
                    }
                    Ok(n) => {
                        if !is_open {
                            let ok = self.process_udp_http1_handshake(udp_id, &scratch[..n], now);
                            self.io_scratch = scratch;
                            if !ok {
                                return;
                            }
                        } else {
                            self.on_udp_capsule_bytes(udp_id, &scratch[..n], now);
                            self.io_scratch = scratch;
                        }
                    }
                    Err(e) if is_would_block(&e) => {
                        self.io_scratch = scratch;
                        break;
                    }
                    Err(_) => {
                        self.io_scratch = scratch;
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

    fn close_udp_session_local(&mut self, udp_id: u64) {
        let Some(sess) = self.udp_sessions.remove(&udp_id) else {
            return;
        };
        self.udp_by_key.remove(&sess.key);
        if let Some(fd) = sess.fd {
            epoll_del(self.epfd.raw(), fd.raw());
        }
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
            if let Some(ref mut h2) = self.inline_h2 {
                h2.owners.remove(&sid);
                h2.client.reset_stream(sid, 0x8);
            }
        } else if sess.using_h2 {
            if let Some(ref h2) = self.h2 {
                h2.hub
                    .send_to_h2(&h2.chan, WorkerToH2Msg::CloseUdp { udp_id });
            }
        }
    }

    // ---- Periodic maintenance ----

    fn tick(&mut self, now: Instant) {
        let default_tun_fd = self.default_tun_fd;
        if now >= self.tcp.next_tick_at {
            self.tcp.tick(now, &mut self.actions, |c_tun_fd, h, a, b| {
                let fd = if c_tun_fd >= 0 {
                    c_tun_fd
                } else {
                    default_tun_fd
                };
                write_tun_iov(fd, h, a, b);
            });
            if !self.actions.is_empty() {
                self.process_tcp_actions(now);
            }
        }

        if now < self.next_aux_tick {
            return;
        }
        self.next_aux_tick = now + Duration::from_millis(200);

        if !self.doh_reqs.is_empty() {
            let expired_doh: Vec<u64> = self
                .doh_reqs
                .values()
                .filter(|r| now >= r.deadline)
                .map(|r| r.id)
                .collect();
            for id in expired_doh {
                if let Some(sid) = self.doh_reqs.get(&id).and_then(|r| r.h2_stream_id) {
                    if let Some(ref mut h2) = self.inline_h2 {
                        h2.client.reset_stream(sid, 0x8);
                    }
                }
                self.complete_doh_request(id, None);
            }
        }

        if !self.udp_sessions.is_empty() {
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
        }

        if let Some(ref mut h2) = self.inline_h2 {
            if h2.fd.is_some()
                && !h2.connecting
                && now.duration_since(h2.last_ping) >= H2_PING_INTERVAL
            {
                h2.last_ping = now;
                let seq = h2.ping_seq;
                h2.ping_seq = h2.ping_seq.wrapping_add(1);
                h2.client.send_ping(seq.to_be_bytes());
            }
        }
        if self.inline_h2.is_some() {
            self.drain_inline_h2_tcp_tx(now);
        }
    }
}

trait InlineH2OptExt {
    fn is_none_or_closed(&self) -> bool;
}

impl InlineH2OptExt for Option<&InlineH2Session> {
    fn is_none_or_closed(&self) -> bool {
        match self {
            Some(h) => h.fd.is_none(),
            None => true,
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

    #[test]
    fn update_tcp_fd_events_detaches_on_zero_mask_to_avoid_epollhup_spin() {
        use std::io::Write;
        use std::net::Ipv4Addr;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;

        let now = Instant::now();
        let epfd = create_epoll().unwrap();
        let mut tcp = TcpEngine::new_with_vnet(1500, UpstreamMode::Http1, false, now);
        let mut actions = Vec::new();
        let syn = crate::packet::ParsedTcp {
            src_port: 47000,
            dst_port: 8080,
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            payload: &[],
        };
        tcp.handle_guest_segment(
            IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            &syn,
            now,
            |_, _| Some("slow.test".to_string()),
            |_, _, _, _| DirectWriteResult::Fallback,
            &mut actions,
            |_, _, _| {},
        );
        let conn_id = match actions.pop() {
            Some(EngineAction::OpenUpstream { conn_id, .. }) => conn_id,
            other => panic!("expected OpenUpstream, got {other:?}"),
        };

        let (client_sock, mut peer_sock) = UnixStream::pair().unwrap();
        client_sock.set_nonblocking(true).unwrap();
        let raw_fd = client_sock.into_raw_fd();
        tcp.set_upstream_fd(conn_id, raw_fd, true);
        tcp.on_upstream_handshake_bytes(
            conn_id,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            now,
            &mut actions,
            |_, _, _| {},
        );

        let init_ev = EPOLLIN | EPOLLRDHUP;
        epoll_add(epfd.raw(), raw_fd, init_ev, TAG_TCP | conn_id).unwrap();
        tcp.get_mut(conn_id).unwrap().registered_events = init_ev;

        // Peer writes unread tail bytes and closes completely so kernel asserts EPOLLHUP.
        peer_sock.write_all(b"buffered-tail").unwrap();
        drop(peer_sock);

        let mut dp = Dataplane {
            cfg: DataplaneConfig {
                mtu: 1500,
                boundary: BoundaryEndpoint::Unix("/tmp/unused-dp-test.sock".to_string()),
                authority: "boundary.test".to_string(),
                enable_udp: false,
                use_h2: false,
                use_doh: false,
                allow_literal_ips: false,
            },
            vnet_hdr: false,
            default_tun_fd: -1,
            epfd,
            dns: Arc::new(Mutex::new(VirtualDns::new(30))),
            tcp,
            assigned_queues: Vec::new(),
            queue_handoff: None,
            inline_h2: None,
            can_promote_h2: false,
            promote_trigger: None,
            h2: None,
            udp_sessions: HashMap::with_hasher(FastBuildHasher::new()),
            udp_by_key: HashMap::with_hasher(FastBuildHasher::new()),
            next_udp_id: 1,
            doh_reqs: HashMap::with_hasher(FastBuildHasher::new()),
            next_doh_id: 1,
            actions: Vec::new(),
            tun_rx_buf: Vec::new(),
            icmp_tx_buf: Vec::new(),
            udp_scratch: Vec::new(),
            io_scratch: Vec::new(),
            next_aux_tick: now + Duration::from_millis(200),
            active_queue_idx: 0,
            active_tun_fd: -1,
        };

        // Simulate full tx_buf backpressure: want == 0 must detach fd so EPOLLHUP cannot spin.
        dp.tcp.get_mut(conn_id).unwrap().upstream_read_paused = true;
        dp.update_tcp_fd_events(conn_id);
        assert_eq!(dp.tcp.get(conn_id).unwrap().registered_events, 0);

        let mut events = [EpollEvent::default(); 4];
        let n = epoll_wait(dp.epfd.raw(), &mut events, 25).unwrap();
        assert_eq!(
            n, 0,
            "detached paused fd must not wake epoll on EPOLLHUP while tx_buf is full"
        );

        // Once guest drains tx_buf, re-arming must re-add fd and immediately deliver tail + EOF.
        dp.tcp.get_mut(conn_id).unwrap().upstream_read_paused = false;
        dp.update_tcp_fd_events(conn_id);
        assert_eq!(
            dp.tcp.get(conn_id).unwrap().registered_events,
            EPOLLIN | EPOLLRDHUP
        );

        let n = epoll_wait(dp.epfd.raw(), &mut events, 200).unwrap();
        assert_eq!(n, 1);
        assert_eq!(events[0].data(), TAG_TCP | conn_id);
        assert_ne!(events[0].events() & (EPOLLIN | EPOLLHUP), 0);

        let mut buf = [0u8; 64];
        let r1 = read_fd(raw_fd, &mut buf).unwrap();
        assert_eq!(&buf[..r1], b"buffered-tail");
        let r2 = read_fd(raw_fd, &mut buf).unwrap();
        assert_eq!(r2, 0);

        epoll_del(dp.epfd.raw(), raw_fd);
        close_fd(raw_fd);
    }
}
