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
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::capsule::encode_datagram_capsule_header;
use crate::h2::{H2Client, H2RxStep};
use crate::sys::{
    connect_boundary_nonblocking, create_epoll, create_eventfd, drain_eventfd, epoll_add,
    epoll_del, epoll_mod, epoll_wait, get_so_error, is_would_block, read_fd, signal_eventfd,
    writev_slices, BoundaryEndpoint, EpollEvent, OwnedFd, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT,
    EPOLLRDHUP, MAX_WRITEV_IOVS,
};
use crate::tcp::{FastBuildHasher, MAX_INTERIM_RESPONSES};

pub const SMALL_CHUNK_BYTES: usize = 4 * 1024;
pub const MED_CHUNK_BYTES: usize = 32 * 1024;
pub const LARGE_CHUNK_BYTES: usize = 256 * 1024;
pub const TUN_UPLOAD_BUF_BYTES: usize = 65536 + 128;

const MAX_SMALL_POOL: usize = 32;
const MAX_MED_POOL: usize = 128;
const MAX_LARGE_POOL: usize = 24;
const MAX_TUN_POOL: usize = 24;

const MAX_H2_WORKERS: usize = 64;
const MAX_BATCH_FRAMES: usize = 16;
const MAX_CHUNKS_PER_FRAME: usize = 4;
const MAX_FRAME_COALESCE_BYTES: usize = 256 * 1024;
const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024;
const MAX_TX_TURN_BYTES: usize = 4 * 1024 * 1024;
const MAX_RX_TURN_BYTES: usize = 4 * 1024 * 1024;
const MAX_DOH_BYTES: usize = 64 * 1024;
const H2_PING_INTERVAL: Duration = Duration::from_secs(30);

const TOKEN_WAKE: u64 = 1;
const TOKEN_H2: u64 = 2;

/// Eventfd wake helper that skips kernel writes whenever the receiver is already awake.
pub struct WakeSignal {
    efd: OwnedFd,
    sleeping: AtomicBool,
    pending: AtomicUsize,
}

impl WakeSignal {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            efd: create_eventfd()?,
            sleeping: AtomicBool::new(false),
            pending: AtomicUsize::new(0),
        })
    }

    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.efd.raw()
    }

    #[inline]
    pub fn clear_pending_atomic(&self) {
        self.pending.store(0, Ordering::SeqCst);
    }

    #[inline]
    pub fn mark_and_wake(&self) {
        self.pending.store(1, Ordering::SeqCst);
        if self.sleeping.load(Ordering::SeqCst) && self.sleeping.swap(false, Ordering::AcqRel) {
            signal_eventfd(self.efd.raw());
        }
    }

    #[inline]
    pub fn force_wake(&self) {
        self.pending.store(1, Ordering::SeqCst);
        self.sleeping.store(false, Ordering::SeqCst);
        signal_eventfd(self.efd.raw());
    }

    /// Returns `true` if safe to block in `epoll_wait`, `false` if work arrived before sleep.
    #[inline]
    pub fn prepare_sleep(&self) -> bool {
        self.sleeping.store(true, Ordering::SeqCst);
        if self.pending.load(Ordering::SeqCst) != 0 {
            self.sleeping.store(false, Ordering::Relaxed);
            return false;
        }
        true
    }

    #[inline]
    pub fn after_wake(&self, woke_from_efd: bool) {
        self.sleeping.store(false, Ordering::Relaxed);
        if woke_from_efd {
            drain_eventfd(self.efd.raw());
        }
    }
}

/// Multi-tier reusable buffer pool to avoid steady-state allocations and oversized copies.
pub struct BufPool {
    small: Mutex<Vec<Vec<u8>>>,
    med: Mutex<Vec<Vec<u8>>>,
    large: Mutex<Vec<Vec<u8>>>,
    tun: Mutex<Vec<Vec<u8>>>,
}

impl BufPool {
    pub fn new() -> Self {
        Self {
            small: Mutex::new(Vec::new()),
            med: Mutex::new(Vec::new()),
            large: Mutex::new(Vec::new()),
            tun: Mutex::new(Vec::new()),
        }
    }

    pub fn take_small(&self) -> Vec<u8> {
        if let Some(buf) = self.small.lock().unwrap().pop() {
            return buf;
        }
        vec![0u8; SMALL_CHUNK_BYTES]
    }

    pub fn take_med(&self) -> Vec<u8> {
        if let Some(buf) = self.med.lock().unwrap().pop() {
            return buf;
        }
        vec![0u8; MED_CHUNK_BYTES]
    }

    pub fn take_large(&self) -> Vec<u8> {
        if let Some(buf) = self.large.lock().unwrap().pop() {
            return buf;
        }
        vec![0u8; LARGE_CHUNK_BYTES]
    }

    pub fn take_tun(&self) -> Vec<u8> {
        if let Some(buf) = self.tun.lock().unwrap().pop() {
            return buf;
        }
        vec![0u8; TUN_UPLOAD_BUF_BYTES]
    }

    pub fn put(&self, buf: Vec<u8>) {
        match buf.len() {
            SMALL_CHUNK_BYTES => {
                let mut g = self.small.lock().unwrap();
                if g.len() < MAX_SMALL_POOL {
                    g.push(buf);
                }
            }
            MED_CHUNK_BYTES => {
                let mut g = self.med.lock().unwrap();
                if g.len() < MAX_MED_POOL {
                    g.push(buf);
                }
            }
            LARGE_CHUNK_BYTES => {
                let mut g = self.large.lock().unwrap();
                if g.len() < MAX_LARGE_POOL {
                    g.push(buf);
                }
            }
            TUN_UPLOAD_BUF_BYTES => {
                let mut g = self.tun.lock().unwrap();
                if g.len() < MAX_TUN_POOL {
                    g.push(buf);
                }
            }
            _ => {}
        }
    }
}

pub enum WorkerToH2Msg {
    OpenTcp {
        conn_id: u64,
        host: String,
        port: u16,
    },
    TcpData {
        conn_id: u64,
        stream_id: u32,
        buf: Vec<u8>,
        off: usize,
        len: usize,
        end_stream: bool,
    },
    TcpEndStream {
        conn_id: u64,
        stream_id: u32,
    },
    TcpCredit {
        stream_id: u32,
        bytes: u32,
    },
    CloseTcp {
        conn_id: u64,
        stream_id: Option<u32>,
        graceful: bool,
    },
    OpenUdp {
        udp_id: u64,
        host: String,
        port: u16,
    },
    UdpDatagram {
        udp_id: u64,
        data: Vec<u8>,
    },
    CloseUdp {
        udp_id: u64,
    },
    OpenDoh {
        doh_id: u64,
        query: Vec<u8>,
    },
}

pub enum H2ToWorkerMsg {
    TcpOpened {
        conn_id: u64,
        stream_id: u32,
    },
    TcpData {
        conn_id: u64,
        buf: Vec<u8>,
        len: usize,
        end_stream: bool,
    },
    TcpTxAcked {
        conn_id: u64,
        bytes: usize,
    },
    TcpReset {
        conn_id: u64,
    },
    UdpOpened {
        udp_id: u64,
    },
    UdpData {
        udp_id: u64,
        data: Vec<u8>,
        end_stream: bool,
    },
    UdpClosed {
        udp_id: u64,
    },
    DohComplete {
        doh_id: u64,
        response: Option<Vec<u8>>,
    },
}

pub struct WorkerH2Chan {
    pub worker_id: usize,
    to_h2: Mutex<VecDeque<WorkerToH2Msg>>,
    from_h2: Mutex<VecDeque<H2ToWorkerMsg>>,
    worker_wake: Arc<WakeSignal>,
    pub tx_pool: BufPool,
    pub rx_pool: BufPool,
}

impl WorkerH2Chan {
    pub fn new(worker_id: usize, worker_wake: Arc<WakeSignal>) -> Self {
        Self {
            worker_id,
            to_h2: Mutex::new(VecDeque::new()),
            from_h2: Mutex::new(VecDeque::new()),
            worker_wake,
            tx_pool: BufPool::new(),
            rx_pool: BufPool::new(),
        }
    }

    pub fn push_from_h2(&self, msg: H2ToWorkerMsg) {
        {
            let mut g = self.from_h2.lock().unwrap();
            g.push_back(msg);
        }
        self.worker_wake.mark_and_wake();
    }

    pub fn drain_from_h2(&self, dst: &mut VecDeque<H2ToWorkerMsg>) {
        let mut g = self.from_h2.lock().unwrap();
        if !g.is_empty() {
            if dst.is_empty() {
                std::mem::swap(dst, &mut *g);
            } else {
                dst.extend(g.drain(..));
            }
        }
    }
}

pub struct H2Hub {
    channels: Mutex<Vec<Option<Arc<WorkerH2Chan>>>>,
    dirty_workers: AtomicU64,
    h2_wake: Arc<WakeSignal>,
}

impl H2Hub {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            channels: Mutex::new(vec![None; MAX_H2_WORKERS]),
            dirty_workers: AtomicU64::new(0),
            h2_wake: Arc::new(WakeSignal::new()?),
        })
    }

    pub fn register_worker(
        &self,
        worker_id: usize,
        worker_wake: Arc<WakeSignal>,
    ) -> Arc<WorkerH2Chan> {
        debug_assert!(worker_id < MAX_H2_WORKERS);
        let chan = Arc::new(WorkerH2Chan::new(worker_id, worker_wake));
        self.channels.lock().unwrap()[worker_id] = Some(Arc::clone(&chan));
        chan
    }

    pub fn send_to_h2(&self, chan: &WorkerH2Chan, msg: WorkerToH2Msg) {
        {
            let mut g = chan.to_h2.lock().unwrap();
            g.push_back(msg);
        }
        self.dirty_workers
            .fetch_or(1u64 << chan.worker_id, Ordering::SeqCst);
        self.h2_wake.mark_and_wake();
    }

    pub fn wake_h2_for_stop(&self) {
        self.h2_wake.force_wake();
    }
}

#[derive(Clone, Copy)]
pub enum H2BridgeOwner {
    Tcp { worker_id: usize, conn_id: u64 },
    Udp { worker_id: usize, udp_id: u64 },
    Doh { worker_id: usize, doh_id: u64 },
}

/// Live HTTP/2 session state transferred seamlessly when promoting from inline single-thread
/// mode to pipelined multi-queue mode without breaking the single HTTP/2 session invariant.
pub struct H2InitialState {
    pub fd: Option<OwnedFd>,
    pub connecting: bool,
    pub client: H2Client,
    pub owners: HashMap<u32, H2BridgeOwner, FastBuildHasher>,
    pub tcp_open: HashMap<u32, bool, FastBuildHasher>,
    pub stream_interim: HashMap<u32, u8, FastBuildHasher>,
    pub udp_open: HashMap<u32, bool, FastBuildHasher>,
    pub udp_pending: HashMap<u32, VecDeque<Vec<u8>>, FastBuildHasher>,
    pub doh_rx: HashMap<u32, (u16, Vec<u8>), FastBuildHasher>,
    pub last_ping: Instant,
    pub ping_seq: u64,
}

struct TxChunk {
    buf: Vec<u8>,
    off: usize,
    end: usize,
    end_stream: bool,
}

struct TcpTxQueue {
    worker_id: usize,
    conn_id: u64,
    chunks: VecDeque<TxChunk>,
    queued_end_stream: bool,
    in_ready: bool,
    close_after_end_stream: bool,
}

impl TcpTxQueue {
    fn has_pending_end_stream(&self) -> bool {
        self.queued_end_stream || self.chunks.back().is_some_and(|c| c.end_stream)
    }
}

struct PlannedSlice {
    chunk_idx: usize,
    off: usize,
    len: usize,
}

struct PlannedFrame {
    sid: u32,
    worker_id: usize,
    conn_id: u64,
    hdr: [u8; 9],
    slices: [PlannedSlice; MAX_CHUNKS_PER_FRAME],
    slice_cnt: usize,
    send_len: usize,
    frame_end_stream: bool,
}

struct PendingRxCoalesce {
    worker_id: usize,
    conn_id: u64,
    buf: Vec<u8>,
    used: usize,
}

struct H2IoRunner {
    boundary: BoundaryEndpoint,
    authority: String,
    hub: Arc<H2Hub>,
    epfd: OwnedFd,
    fd: Option<OwnedFd>,
    connecting: bool,
    need_reset: bool,
    registered_events: u32,
    client: H2Client,
    owners: HashMap<u32, H2BridgeOwner, FastBuildHasher>,
    tcp_sid: HashMap<(usize, u64), u32, FastBuildHasher>,
    udp_sid: HashMap<(usize, u64), u32, FastBuildHasher>,
    tcp_tx: HashMap<u32, TcpTxQueue, FastBuildHasher>,
    ready_tx: VecDeque<u32>,
    window_wait_tx: Vec<u32>,
    tcp_open: HashMap<u32, bool, FastBuildHasher>,
    stream_interim: HashMap<u32, u8, FastBuildHasher>,
    udp_open: HashMap<u32, bool, FastBuildHasher>,
    udp_pending: HashMap<u32, VecDeque<Vec<u8>>, FastBuildHasher>,
    doh_rx: HashMap<u32, (u16, Vec<u8>), FastBuildHasher>,
    worker_chans: Vec<Option<Arc<WorkerH2Chan>>>,
    inbox_scratch: VecDeque<WorkerToH2Msg>,
    last_ping: Instant,
    ping_seq: u64,
}

pub fn run_h2_io_thread(
    boundary: BoundaryEndpoint,
    authority: String,
    hub: Arc<H2Hub>,
    initial: Option<H2InitialState>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let epfd = create_epoll()?;
    epoll_add(epfd.raw(), hub.h2_wake.raw_fd(), EPOLLIN, TOKEN_WAKE)?;

    let now = Instant::now();
    let mut tcp_sid = HashMap::with_hasher(FastBuildHasher::new());
    let mut udp_sid = HashMap::with_hasher(FastBuildHasher::new());
    let (
        fd,
        connecting,
        client,
        owners,
        tcp_open,
        stream_interim,
        udp_open,
        udp_pending,
        doh_rx,
        last_ping,
        ping_seq,
    ) = match initial {
        Some(init) => {
            for (&sid, &owner) in &init.owners {
                match owner {
                    H2BridgeOwner::Tcp { worker_id, conn_id } => {
                        tcp_sid.insert((worker_id, conn_id), sid);
                    }
                    H2BridgeOwner::Udp { worker_id, udp_id } => {
                        udp_sid.insert((worker_id, udp_id), sid);
                    }
                    H2BridgeOwner::Doh { .. } => {}
                }
            }
            (
                init.fd,
                init.connecting,
                init.client,
                init.owners,
                init.tcp_open,
                init.stream_interim,
                init.udp_open,
                init.udp_pending,
                init.doh_rx,
                init.last_ping,
                init.ping_seq,
            )
        }
        None => (
            None,
            false,
            H2Client::empty(),
            HashMap::with_hasher(FastBuildHasher::new()),
            HashMap::with_hasher(FastBuildHasher::new()),
            HashMap::with_hasher(FastBuildHasher::new()),
            HashMap::with_hasher(FastBuildHasher::new()),
            HashMap::with_hasher(FastBuildHasher::new()),
            HashMap::with_hasher(FastBuildHasher::new()),
            now,
            1,
        ),
    };

    let mut registered_events = 0u32;
    if let Some(ref existing_fd) = fd {
        let ev = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
        epoll_add(epfd.raw(), existing_fd.raw(), ev, TOKEN_H2)?;
        registered_events = ev;
    }

    let mut worker_chans = vec![None; MAX_H2_WORKERS];
    {
        let chans = hub.channels.lock().unwrap();
        for (i, c) in chans.iter().enumerate() {
            if let Some(c) = c {
                worker_chans[i] = Some(Arc::clone(c));
            }
        }
    }

    let mut runner = H2IoRunner {
        boundary,
        authority,
        hub,
        epfd,
        fd,
        connecting,
        need_reset: false,
        registered_events,
        client,
        owners,
        tcp_sid,
        udp_sid,
        tcp_tx: HashMap::with_hasher(FastBuildHasher::new()),
        ready_tx: VecDeque::new(),
        window_wait_tx: Vec::new(),
        tcp_open,
        stream_interim,
        udp_open,
        udp_pending,
        doh_rx,
        worker_chans,
        inbox_scratch: VecDeque::new(),
        last_ping,
        ping_seq,
    };

    // If promoted with buffered unread bytes in `client.rx_buf`, drain them right away.
    if runner.fd.is_some() && runner.client.has_rx_buffered() {
        runner.handle_h2_event(EPOLLIN);
    }

    let mut events = [EpollEvent::default(); 8];
    let mut last_now = now;

    while !stop.load(Ordering::Relaxed) {
        runner.drain_worker_inboxes(last_now);
        if runner.need_reset {
            runner.reset_session();
        }
        runner.drain_tx();
        if runner.need_reset {
            runner.reset_session();
        }
        runner.update_h2_events();

        if stop.load(Ordering::Relaxed) {
            break;
        }

        let can_sleep = runner.hub.h2_wake.prepare_sleep();
        if !can_sleep || runner.hub.dirty_workers.load(Ordering::SeqCst) != 0 {
            runner.hub.h2_wake.after_wake(false);
            last_now = Instant::now();
            continue;
        }

        let timeout_ms = if runner.fd.is_some() { 1000 } else { 250 };
        let n = epoll_wait(runner.epfd.raw(), &mut events, timeout_ms)?;
        last_now = Instant::now();

        let mut woke_from_efd = false;
        let mut h2_flags = 0u32;
        for ev in &events[..n] {
            match ev.data() {
                TOKEN_WAKE => woke_from_efd = true,
                TOKEN_H2 => h2_flags |= ev.events(),
                _ => {}
            }
        }
        runner.hub.h2_wake.after_wake(woke_from_efd);

        if h2_flags != 0 {
            runner.handle_h2_event(h2_flags);
        }

        if runner.fd.is_some()
            && !runner.connecting
            && last_now >= runner.last_ping + H2_PING_INTERVAL
        {
            runner.last_ping = last_now;
            let seq = runner.ping_seq;
            runner.ping_seq = runner.ping_seq.wrapping_add(1);
            runner.client.send_ping(seq.to_be_bytes());
        }
    }

    runner.reset_session();
    Ok(())
}

impl H2IoRunner {
    fn worker_chan(&mut self, worker_id: usize) -> Option<Arc<WorkerH2Chan>> {
        if worker_id >= self.worker_chans.len() {
            return None;
        }
        if let Some(c) = &self.worker_chans[worker_id] {
            return Some(Arc::clone(c));
        }
        let fetched = self.hub.channels.lock().unwrap()[worker_id].clone();
        if let Some(c) = fetched {
            self.worker_chans[worker_id] = Some(Arc::clone(&c));
            return Some(c);
        }
        None
    }

    fn send_worker(&mut self, worker_id: usize, msg: H2ToWorkerMsg) {
        if let Some(chan) = self.worker_chan(worker_id) {
            chan.push_from_h2(msg);
        }
    }

    fn return_tx_buf(&mut self, worker_id: usize, buf: Vec<u8>) {
        if let Some(chan) = self.worker_chan(worker_id) {
            chan.tx_pool.put(buf);
        }
    }

    fn ensure_connected(&mut self, now: Instant) -> io::Result<()> {
        if self.fd.is_some() && !self.need_reset && self.client.can_open_stream() {
            return Ok(());
        }
        if self.fd.is_some() || self.need_reset {
            self.reset_session();
        }
        let (fd, connected) = connect_boundary_nonblocking(&self.boundary)?;
        let ev = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
        epoll_add(self.epfd.raw(), fd.raw(), ev, TOKEN_H2)?;
        self.fd = Some(fd);
        self.connecting = !connected;
        self.need_reset = false;
        self.registered_events = ev;
        self.client = H2Client::new();
        self.last_ping = now;
        Ok(())
    }

    fn reset_session(&mut self) {
        if let Some(fd) = self.fd.take() {
            epoll_del(self.epfd.raw(), fd.raw());
        }
        self.connecting = false;
        self.need_reset = false;
        self.registered_events = 0;
        self.client = H2Client::empty();
        self.tcp_sid.clear();
        self.udp_sid.clear();
        self.ready_tx.clear();
        self.window_wait_tx.clear();
        self.tcp_open.clear();
        self.stream_interim.clear();
        self.udp_open.clear();
        self.udp_pending.clear();
        self.doh_rx.clear();

        let tx_queues: Vec<TcpTxQueue> = self.tcp_tx.drain().map(|(_, q)| q).collect();
        for mut q in tx_queues {
            while let Some(chunk) = q.chunks.pop_front() {
                self.return_tx_buf(q.worker_id, chunk.buf);
            }
        }

        let owners: Vec<H2BridgeOwner> = self.owners.drain().map(|(_, o)| o).collect();
        for owner in owners {
            match owner {
                H2BridgeOwner::Tcp { worker_id, conn_id } => {
                    self.send_worker(worker_id, H2ToWorkerMsg::TcpReset { conn_id });
                }
                H2BridgeOwner::Udp { worker_id, udp_id } => {
                    self.send_worker(worker_id, H2ToWorkerMsg::UdpClosed { udp_id });
                }
                H2BridgeOwner::Doh { worker_id, doh_id } => {
                    self.send_worker(
                        worker_id,
                        H2ToWorkerMsg::DohComplete {
                            doh_id,
                            response: None,
                        },
                    );
                }
            }
        }
    }

    fn update_h2_events(&mut self) {
        let Some(fd) = self.fd.as_ref() else {
            return;
        };
        let mut want = EPOLLIN | EPOLLRDHUP;
        if self.connecting || self.client.has_pending_ctrl_tx() || !self.ready_tx.is_empty() {
            want |= EPOLLOUT;
        }
        if self.registered_events != want {
            let _ = epoll_mod(self.epfd.raw(), fd.raw(), want, TOKEN_H2);
            self.registered_events = want;
        }
    }

    fn drain_worker_inboxes(&mut self, now: Instant) {
        self.hub.h2_wake.clear_pending_atomic();
        let mut mask = self.hub.dirty_workers.swap(0, Ordering::SeqCst);
        while mask != 0 {
            let w = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let Some(chan) = self.worker_chan(w) else {
                continue;
            };
            {
                let mut g = chan.to_h2.lock().unwrap();
                if g.is_empty() {
                    continue;
                }
                std::mem::swap(&mut self.inbox_scratch, &mut *g);
            }
            while let Some(msg) = self.inbox_scratch.pop_front() {
                self.handle_worker_msg(w, msg, now);
            }
        }
    }

    fn handle_worker_msg(&mut self, worker_id: usize, msg: WorkerToH2Msg, now: Instant) {
        match msg {
            WorkerToH2Msg::OpenTcp {
                conn_id,
                host,
                port,
            } => {
                if self.ensure_connected(now).is_err() {
                    self.send_worker(worker_id, H2ToWorkerMsg::TcpReset { conn_id });
                    return;
                }
                let sid = self.client.open_connect_tcp(&host, port);
                self.owners
                    .insert(sid, H2BridgeOwner::Tcp { worker_id, conn_id });
                self.tcp_sid.insert((worker_id, conn_id), sid);
                self.tcp_open.insert(sid, false);
            }
            WorkerToH2Msg::TcpData {
                conn_id,
                stream_id,
                buf,
                off,
                len,
                end_stream,
            } => {
                let valid = matches!(
                    self.owners.get(&stream_id),
                    Some(&H2BridgeOwner::Tcp {
                        worker_id: w,
                        conn_id: c,
                    }) if w == worker_id && c == conn_id
                );
                if !valid {
                    self.return_tx_buf(worker_id, buf);
                    return;
                }
                let mut return_buf = None;
                {
                    let q = self.tcp_tx.entry(stream_id).or_insert_with(|| TcpTxQueue {
                        worker_id,
                        conn_id,
                        chunks: VecDeque::new(),
                        queued_end_stream: false,
                        in_ready: false,
                        close_after_end_stream: false,
                    });
                    if len > 0 {
                        q.chunks.push_back(TxChunk {
                            buf,
                            off,
                            end: off + len,
                            end_stream,
                        });
                    } else {
                        return_buf = Some(buf);
                        if end_stream {
                            q.queued_end_stream = true;
                        }
                    }
                    if !q.in_ready && (!q.chunks.is_empty() || q.queued_end_stream) {
                        q.in_ready = true;
                        self.ready_tx.push_back(stream_id);
                    }
                }
                if let Some(b) = return_buf {
                    self.return_tx_buf(worker_id, b);
                }
            }
            WorkerToH2Msg::TcpEndStream { conn_id, stream_id } => {
                let valid = matches!(
                    self.owners.get(&stream_id),
                    Some(&H2BridgeOwner::Tcp {
                        worker_id: w,
                        conn_id: c,
                    }) if w == worker_id && c == conn_id
                );
                if !valid {
                    return;
                }
                if let Some(q) = self.tcp_tx.get_mut(&stream_id) {
                    if !q.chunks.is_empty() {
                        q.queued_end_stream = true;
                        if !q.in_ready {
                            q.in_ready = true;
                            self.ready_tx.push_back(stream_id);
                        }
                        return;
                    }
                }
                self.client.send_end_stream(stream_id);
            }
            WorkerToH2Msg::TcpCredit { stream_id, bytes } => {
                self.client.add_stream_recv_credit(stream_id, bytes);
            }
            WorkerToH2Msg::CloseTcp {
                conn_id,
                stream_id,
                graceful,
            } => {
                let sid = stream_id.or_else(|| self.tcp_sid.get(&(worker_id, conn_id)).copied());
                self.tcp_sid.remove(&(worker_id, conn_id));
                if let Some(sid) = sid {
                    self.owners.remove(&sid);
                    self.tcp_open.remove(&sid);
                    self.stream_interim.remove(&sid);
                    if graceful {
                        // Finish flushing already-queued DATA + END_STREAM on clean half-close
                        // rather than discarding upload bytes and sending RST_STREAM.
                        if let Some(q) = self.tcp_tx.get_mut(&sid) {
                            if q.has_pending_end_stream()
                                && (!q.chunks.is_empty() || q.queued_end_stream)
                            {
                                q.close_after_end_stream = true;
                                if !q.in_ready {
                                    q.in_ready = true;
                                    self.ready_tx.push_back(sid);
                                }
                                return;
                            }
                        }
                    }
                    if let Some(mut q) = self.tcp_tx.remove(&sid) {
                        while let Some(chunk) = q.chunks.pop_front() {
                            self.return_tx_buf(q.worker_id, chunk.buf);
                        }
                    }
                    self.client.reset_stream(sid, 0x8);
                }
            }
            WorkerToH2Msg::OpenUdp { udp_id, host, port } => {
                if self.ensure_connected(now).is_err() {
                    self.send_worker(worker_id, H2ToWorkerMsg::UdpClosed { udp_id });
                    return;
                }
                let sid = self.client.open_connect_udp(&self.authority, &host, port);
                self.owners
                    .insert(sid, H2BridgeOwner::Udp { worker_id, udp_id });
                self.udp_sid.insert((worker_id, udp_id), sid);
                self.udp_open.insert(sid, false);
            }
            WorkerToH2Msg::UdpDatagram { udp_id, data } => {
                let Some(&sid) = self.udp_sid.get(&(worker_id, udp_id)) else {
                    return;
                };
                if self.udp_open.get(&sid).copied().unwrap_or(false) {
                    let mut hdr = [0u8; 16];
                    if let Ok(hdr_len) = encode_datagram_capsule_header(data.len(), &mut hdr) {
                        self.client
                            .send_small_data_parts(sid, &hdr[..hdr_len], &data, false);
                    }
                } else {
                    let q = self.udp_pending.entry(sid).or_default();
                    if q.len() < 64 {
                        q.push_back(data);
                    }
                }
            }
            WorkerToH2Msg::CloseUdp { udp_id } => {
                if let Some(sid) = self.udp_sid.remove(&(worker_id, udp_id)) {
                    self.owners.remove(&sid);
                    self.udp_open.remove(&sid);
                    self.udp_pending.remove(&sid);
                    self.stream_interim.remove(&sid);
                    self.client.reset_stream(sid, 0x8);
                }
            }
            WorkerToH2Msg::OpenDoh { doh_id, query } => {
                if self.ensure_connected(now).is_err() {
                    self.send_worker(
                        worker_id,
                        H2ToWorkerMsg::DohComplete {
                            doh_id,
                            response: None,
                        },
                    );
                    return;
                }
                let sid = self.client.open_doh_post(&self.authority, &query);
                self.owners
                    .insert(sid, H2BridgeOwner::Doh { worker_id, doh_id });
                self.doh_rx.insert(sid, (0, Vec::new()));
            }
        }
    }

    fn drain_tx(&mut self) {
        if self.connecting || self.need_reset {
            return;
        }
        let Some(fd_raw) = self.fd.as_ref().map(|f| f.raw()) else {
            return;
        };

        if self.client.send_window_increased {
            self.client.send_window_increased = false;
            for sid in self.window_wait_tx.drain(..) {
                self.ready_tx.push_back(sid);
            }
        }

        let mut total_turn_bytes = 0usize;
        let mut acks: Vec<(usize, u64, usize)> = Vec::new();
        let mut returned_bufs: Vec<(usize, Vec<u8>)> = Vec::new();

        while total_turn_bytes < MAX_TX_TURN_BYTES {
            match self.client.flush_ctrl_tx(fd_raw) {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => {
                    self.need_reset = true;
                    break;
                }
            }

            if self.ready_tx.is_empty() {
                break;
            }

            let mut planned: Vec<PlannedFrame> = Vec::with_capacity(MAX_BATCH_FRAMES);
            let mut rem_conn_win = self.client.conn_send_window();
            let max_frame = self.client.peer_max_frame_size();
            let mut batch_payload_bytes = 0usize;
            let mut batch_wire_bytes = 0usize;
            let mut planned_iovs = 0usize;

            while planned.len() < MAX_BATCH_FRAMES
                && batch_payload_bytes < MAX_BATCH_BYTES
                && planned_iovs + 2 <= MAX_WRITEV_IOVS
                && !self.ready_tx.is_empty()
            {
                let Some(sid) = self.ready_tx.pop_front() else {
                    break;
                };
                let Some(q) = self.tcp_tx.get_mut(&sid) else {
                    continue;
                };
                q.in_ready = false;

                if q.chunks.is_empty() {
                    if q.queued_end_stream {
                        if !planned.is_empty() {
                            // Defer zero-len END_STREAM until planned frames flush so ctrl_tx stays empty.
                            q.in_ready = true;
                            self.ready_tx.push_front(sid);
                            break;
                        }
                        q.queued_end_stream = false;
                        let remove_queue = q.close_after_end_stream;
                        self.client.send_end_stream(sid);
                        if remove_queue {
                            self.tcp_tx.remove(&sid);
                        }
                        if self.client.has_pending_ctrl_tx() {
                            break;
                        }
                    } else if q.close_after_end_stream {
                        self.tcp_tx.remove(&sid);
                    }
                    continue;
                }

                let stream_win = self.client.stream_send_window(sid);
                if stream_win <= 0 {
                    q.in_ready = true;
                    self.window_wait_tx.push(sid);
                    continue;
                }
                if rem_conn_win <= 0 {
                    if !planned.is_empty() {
                        // Only park in window_wait_tx once committed conn_send_window is exhausted.
                        q.in_ready = true;
                        self.ready_tx.push_front(sid);
                        break;
                    }
                    q.in_ready = true;
                    self.window_wait_tx.push(sid);
                    continue;
                }
                let avail = (rem_conn_win.min(stream_win) as usize)
                    .min(max_frame)
                    .min(MAX_FRAME_COALESCE_BYTES);

                // Coalesce up to MAX_CHUNKS_PER_FRAME contiguous upload chunks into one H2 DATA frame
                // using writev scatter-gather with zero intermediate copies.
                let max_slices = (MAX_WRITEV_IOVS - planned_iovs - 1).min(MAX_CHUNKS_PER_FRAME);
                let mut slices = [
                    PlannedSlice {
                        chunk_idx: 0,
                        off: 0,
                        len: 0,
                    },
                    PlannedSlice {
                        chunk_idx: 0,
                        off: 0,
                        len: 0,
                    },
                    PlannedSlice {
                        chunk_idx: 0,
                        off: 0,
                        len: 0,
                    },
                    PlannedSlice {
                        chunk_idx: 0,
                        off: 0,
                        len: 0,
                    },
                ];
                let mut slice_cnt = 0usize;
                let mut send_len = 0usize;
                let mut frame_end_stream = false;

                for (ci, ch) in q.chunks.iter().enumerate() {
                    if slice_cnt >= max_slices || send_len >= avail {
                        break;
                    }
                    let rem_ch = ch.end - ch.off;
                    let take = rem_ch.min(avail - send_len);
                    slices[slice_cnt] = PlannedSlice {
                        chunk_idx: ci,
                        off: ch.off,
                        len: take,
                    };
                    slice_cnt += 1;
                    send_len += take;
                    if take == rem_ch {
                        let is_last_chunk = ci + 1 == q.chunks.len();
                        if ch.end_stream || (is_last_chunk && q.queued_end_stream) {
                            frame_end_stream = true;
                            break;
                        }
                    } else {
                        break;
                    }
                }

                let hdr = H2Client::encode_data_frame_header(sid, send_len, frame_end_stream);
                planned.push(PlannedFrame {
                    sid,
                    worker_id: q.worker_id,
                    conn_id: q.conn_id,
                    hdr,
                    slices,
                    slice_cnt,
                    send_len,
                    frame_end_stream,
                });
                rem_conn_win -= send_len as i64;
                batch_payload_bytes += send_len;
                batch_wire_bytes += 9 + send_len;
                planned_iovs += 1 + slice_cnt;
            }

            if planned.is_empty() {
                if self.client.has_pending_ctrl_tx() {
                    continue;
                }
                break;
            }

            debug_assert!(!self.client.has_pending_ctrl_tx());
            let write_res = {
                let mut iovs: [&[u8]; MAX_WRITEV_IOVS] = [&[]; MAX_WRITEV_IOVS];
                let mut iov_cnt = 0usize;
                for p in &planned {
                    let q = self.tcp_tx.get(&p.sid).unwrap();
                    iovs[iov_cnt] = &p.hdr;
                    iov_cnt += 1;
                    for s in &p.slices[..p.slice_cnt] {
                        let ch = &q.chunks[s.chunk_idx];
                        iovs[iov_cnt] = &ch.buf[s.off..s.off + s.len];
                        iov_cnt += 1;
                    }
                }
                writev_slices(fd_raw, &iovs[..iov_cnt])
            };

            acks.clear();
            returned_bufs.clear();

            match write_res {
                Ok(0) => {
                    self.need_reset = true;
                    break;
                }
                Ok(written) => {
                    total_turn_bytes += written;
                    let mut rem = written;
                    let mut hit_partial = false;

                    for p in &planned {
                        let frame_wire = 9 + p.send_len;
                        if rem == 0 {
                            if let Some(q) = self.tcp_tx.get_mut(&p.sid) {
                                if !q.in_ready && (!q.chunks.is_empty() || q.queued_end_stream) {
                                    q.in_ready = true;
                                    self.ready_tx.push_front(p.sid);
                                }
                            }
                            continue;
                        }

                        self.client.commit_external_data_sent(
                            p.sid,
                            p.send_len,
                            p.frame_end_stream,
                        );

                        if let Some(q) = self.tcp_tx.get_mut(&p.sid) {
                            if rem < frame_wire {
                                // Copy only the unwritten tail of this partial frame into ctrl_tx.
                                let mut skip = rem;
                                if skip < 9 {
                                    self.client.queue_partial_external_frame(&p.hdr, &[], skip);
                                    skip = 0;
                                } else {
                                    skip -= 9;
                                }
                                for s in &p.slices[..p.slice_cnt] {
                                    let ch = &q.chunks[s.chunk_idx];
                                    let bytes = &ch.buf[s.off..s.off + s.len];
                                    if skip >= bytes.len() {
                                        skip -= bytes.len();
                                    } else {
                                        self.client.queue_partial_external_frame(
                                            &[0u8; 9],
                                            &bytes[skip..],
                                            9,
                                        );
                                        skip = 0;
                                    }
                                }
                                rem = 0;
                                hit_partial = true;
                            } else {
                                rem -= frame_wire;
                            }

                            let mut consume = p.send_len;
                            while consume > 0 {
                                let head = q.chunks.front_mut().unwrap();
                                let avail_ch = head.end - head.off;
                                let step = consume.min(avail_ch);
                                head.off += step;
                                consume -= step;
                                if head.off == head.end {
                                    let done = q.chunks.pop_front().unwrap();
                                    returned_bufs.push((p.worker_id, done.buf));
                                }
                            }
                            if p.frame_end_stream {
                                q.queued_end_stream = false;
                            }
                            let done_graceful = q.close_after_end_stream
                                && q.chunks.is_empty()
                                && !q.queued_end_stream;
                            if !done_graceful
                                && !q.in_ready
                                && (!q.chunks.is_empty() || q.queued_end_stream)
                            {
                                q.in_ready = true;
                                self.ready_tx.push_back(p.sid);
                            }
                            if done_graceful {
                                self.tcp_tx.remove(&p.sid);
                            }
                        }

                        if p.send_len > 0 {
                            if let Some(entry) = acks
                                .iter_mut()
                                .find(|e| e.0 == p.worker_id && e.1 == p.conn_id)
                            {
                                entry.2 += p.send_len;
                            } else {
                                acks.push((p.worker_id, p.conn_id, p.send_len));
                            }
                        }
                    }

                    for (w, buf) in returned_bufs.drain(..) {
                        self.return_tx_buf(w, buf);
                    }
                    for (w, conn_id, bytes) in acks.drain(..) {
                        self.send_worker(w, H2ToWorkerMsg::TcpTxAcked { conn_id, bytes });
                    }

                    if hit_partial || written < batch_wire_bytes {
                        break;
                    }
                }
                Err(e) if is_would_block(&e) => {
                    for p in planned.iter().rev() {
                        if let Some(q) = self.tcp_tx.get_mut(&p.sid) {
                            if !q.in_ready {
                                q.in_ready = true;
                                self.ready_tx.push_front(p.sid);
                            }
                        }
                    }
                    break;
                }
                Err(_) => {
                    self.need_reset = true;
                    break;
                }
            }
        }
    }

    fn handle_h2_event(&mut self, flags: u32) {
        let Some(fd_raw) = self.fd.as_ref().map(|f| f.raw()) else {
            return;
        };

        if self.connecting && (flags & (EPOLLOUT | EPOLLERR | EPOLLHUP)) != 0 {
            match get_so_error(fd_raw) {
                Ok(0) => {
                    self.connecting = false;
                }
                _ => {
                    self.reset_session();
                    return;
                }
            }
        }

        if (flags & EPOLLERR) != 0 {
            self.reset_session();
            return;
        }

        if (flags & EPOLLOUT) != 0 {
            self.drain_tx();
            if self.need_reset || self.fd.is_none() {
                self.reset_session();
                return;
            }
        }

        if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 {
            let mut failed = false;
            let mut rx_turn_bytes = 0usize;
            let mut pending_rx: Option<PendingRxCoalesce> = None;
            let mut parse_buffered_only = false;

            loop {
                if !parse_buffered_only && rx_turn_bytes >= MAX_RX_TURN_BYTES {
                    break;
                }
                if !parse_buffered_only {
                    // Fast path: direct-read large unpadded TCP DATA frame payloads straight into pooled worker buffer.
                    if let Some((sid, data_rem)) = self.client.active_direct_data_stream() {
                        if let Some(&H2BridgeOwner::Tcp { worker_id, conn_id }) =
                            self.owners.get(&sid)
                        {
                            flush_pending_rx(&self.worker_chans, &mut pending_rx);
                            let Some(chan) = self.worker_chan(worker_id) else {
                                break;
                            };
                            let mut buf = chan.rx_pool.take_large();
                            let to_read = data_rem.min(buf.len());
                            match read_fd(fd_raw, &mut buf[..to_read]) {
                                Ok(0) => {
                                    chan.rx_pool.put(buf);
                                    failed = true;
                                    break;
                                }
                                Ok(n) => {
                                    rx_turn_bytes += n;
                                    let finished = self.client.consume_direct_data_bytes(n);
                                    let end_stream = finished == Some((sid, true));
                                    chan.push_from_h2(H2ToWorkerMsg::TcpData {
                                        conn_id,
                                        buf,
                                        len: n,
                                        end_stream,
                                    });
                                    continue;
                                }
                                Err(e) if is_would_block(&e) => {
                                    chan.rx_pool.put(buf);
                                    break;
                                }
                                Err(_) => {
                                    chan.rx_pool.put(buf);
                                    failed = true;
                                    break;
                                }
                            }
                        }
                    }

                    if !self.client.has_rx_buffered() {
                        match self.client.read_socket_into_rx(fd_raw) {
                            Ok(0) => {
                                failed = true;
                                break;
                            }
                            Ok(n) => {
                                rx_turn_bytes += n;
                            }
                            Err(e) if is_would_block(&e) => break,
                            Err(_) => {
                                failed = true;
                                break;
                            }
                        }
                    }
                }
                parse_buffered_only = false;

                let mut need_more = false;
                loop {
                    let step = match self.client.next_event() {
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
                            let Some(&owner) = self.owners.get(&stream_id) else {
                                continue;
                            };
                            match owner {
                                H2BridgeOwner::Tcp { worker_id, conn_id } => {
                                    let Some(chan) = self
                                        .worker_chans
                                        .get(worker_id)
                                        .and_then(|o| o.as_ref())
                                        .cloned()
                                    else {
                                        continue;
                                    };
                                    let data_len = data.len();
                                    if data_len == 0 {
                                        if end_stream {
                                            flush_pending_rx(&self.worker_chans, &mut pending_rx);
                                            chan.push_from_h2(H2ToWorkerMsg::TcpData {
                                                conn_id,
                                                buf: Vec::new(),
                                                len: 0,
                                                end_stream: true,
                                            });
                                        }
                                        continue;
                                    }

                                    // Coalesce consecutive chunks for the same stream (e.g. 16 KiB kube-pep frames).
                                    if let Some(ref mut p) = pending_rx {
                                        if p.worker_id == worker_id
                                            && p.conn_id == conn_id
                                            && p.used + data_len <= p.buf.len()
                                        {
                                            p.buf[p.used..p.used + data_len].copy_from_slice(data);
                                            p.used += data_len;
                                            if end_stream || p.used == p.buf.len() {
                                                let done = pending_rx.take().unwrap();
                                                chan.push_from_h2(H2ToWorkerMsg::TcpData {
                                                    conn_id,
                                                    buf: done.buf,
                                                    len: done.used,
                                                    end_stream,
                                                });
                                            }
                                            continue;
                                        }
                                    }
                                    flush_pending_rx(&self.worker_chans, &mut pending_rx);

                                    if data_len <= SMALL_CHUNK_BYTES {
                                        let mut buf = chan.rx_pool.take_small();
                                        buf[..data_len].copy_from_slice(data);
                                        if end_stream {
                                            chan.push_from_h2(H2ToWorkerMsg::TcpData {
                                                conn_id,
                                                buf,
                                                len: data_len,
                                                end_stream: true,
                                            });
                                        } else {
                                            pending_rx = Some(PendingRxCoalesce {
                                                worker_id,
                                                conn_id,
                                                buf,
                                                used: data_len,
                                            });
                                        }
                                    } else if data_len <= MED_CHUNK_BYTES {
                                        let mut buf = chan.rx_pool.take_med();
                                        buf[..data_len].copy_from_slice(data);
                                        if end_stream || data_len == buf.len() {
                                            chan.push_from_h2(H2ToWorkerMsg::TcpData {
                                                conn_id,
                                                buf,
                                                len: data_len,
                                                end_stream,
                                            });
                                        } else {
                                            pending_rx = Some(PendingRxCoalesce {
                                                worker_id,
                                                conn_id,
                                                buf,
                                                used: data_len,
                                            });
                                        }
                                    } else if data_len <= LARGE_CHUNK_BYTES {
                                        let mut buf = chan.rx_pool.take_large();
                                        buf[..data_len].copy_from_slice(data);
                                        let mut used = data_len;
                                        let mut end_now = end_stream;

                                        // `data` borrow ended; top up this pooled buffer directly if more
                                        // of the same DATA frame sits unread on the socket.
                                        if !end_now && used < buf.len() {
                                            if let Some((dsid, drem)) =
                                                self.client.active_direct_data_stream()
                                            {
                                                if dsid == stream_id {
                                                    let to_read = drem.min(buf.len() - used);
                                                    match read_fd(
                                                        fd_raw,
                                                        &mut buf[used..used + to_read],
                                                    ) {
                                                        Ok(0) => {
                                                            failed = true;
                                                        }
                                                        Ok(n) => {
                                                            used += n;
                                                            rx_turn_bytes += n;
                                                            if self
                                                                .client
                                                                .consume_direct_data_bytes(n)
                                                                == Some((stream_id, true))
                                                            {
                                                                end_now = true;
                                                            }
                                                        }
                                                        Err(e) if is_would_block(&e) => {}
                                                        Err(_) => {
                                                            failed = true;
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        chan.push_from_h2(H2ToWorkerMsg::TcpData {
                                            conn_id,
                                            buf,
                                            len: used,
                                            end_stream: end_now,
                                        });
                                        if failed {
                                            break;
                                        }
                                    } else {
                                        let mut off = 0usize;
                                        while off < data_len {
                                            let mut buf = chan.rx_pool.take_large();
                                            let copy_n = (data_len - off).min(buf.len());
                                            buf[..copy_n].copy_from_slice(&data[off..off + copy_n]);
                                            off += copy_n;
                                            let chunk_end = off == data_len && end_stream;
                                            chan.push_from_h2(H2ToWorkerMsg::TcpData {
                                                conn_id,
                                                buf,
                                                len: copy_n,
                                                end_stream: chunk_end,
                                            });
                                        }
                                    }
                                }
                                H2BridgeOwner::Udp { worker_id, udp_id } => {
                                    let len = data.len() as u32;
                                    let owned = data.to_vec();
                                    self.client.add_stream_recv_credit(stream_id, len);
                                    self.send_worker(
                                        worker_id,
                                        H2ToWorkerMsg::UdpData {
                                            udp_id,
                                            data: owned,
                                            end_stream,
                                        },
                                    );
                                    if end_stream {
                                        self.owners.remove(&stream_id);
                                        self.udp_sid.remove(&(worker_id, udp_id));
                                        self.udp_open.remove(&stream_id);
                                        self.udp_pending.remove(&stream_id);
                                        self.stream_interim.remove(&stream_id);
                                    }
                                }
                                H2BridgeOwner::Doh { worker_id, doh_id } => {
                                    let len = data.len() as u32;
                                    let mut overflow = false;
                                    if let Some((_, body)) = self.doh_rx.get_mut(&stream_id) {
                                        if body.len() + data.len() > MAX_DOH_BYTES {
                                            overflow = true;
                                        } else {
                                            body.extend_from_slice(data);
                                        }
                                    }
                                    self.client.add_stream_recv_credit(stream_id, len);
                                    if overflow {
                                        self.owners.remove(&stream_id);
                                        self.doh_rx.remove(&stream_id);
                                        self.stream_interim.remove(&stream_id);
                                        self.client.reset_stream(stream_id, 0x8);
                                        self.send_worker(
                                            worker_id,
                                            H2ToWorkerMsg::DohComplete {
                                                doh_id,
                                                response: None,
                                            },
                                        );
                                    } else if end_stream {
                                        self.owners.remove(&stream_id);
                                        self.stream_interim.remove(&stream_id);
                                        let resp = self
                                            .doh_rx
                                            .remove(&stream_id)
                                            .and_then(|(st, body)| (st == 200).then_some(body));
                                        self.send_worker(
                                            worker_id,
                                            H2ToWorkerMsg::DohComplete {
                                                doh_id,
                                                response: resp,
                                            },
                                        );
                                    }
                                }
                            }
                        }
                        H2RxStep::Headers {
                            stream_id,
                            status,
                            end_stream,
                        } => {
                            let Some(&owner) = self.owners.get(&stream_id) else {
                                continue;
                            };
                            match owner {
                                H2BridgeOwner::Tcp { worker_id, conn_id } => {
                                    let is_open =
                                        self.tcp_open.get(&stream_id).copied().unwrap_or(false);
                                    if !is_open {
                                        if (100..200).contains(&status) && !end_stream {
                                            let cnt =
                                                self.stream_interim.entry(stream_id).or_insert(0);
                                            *cnt = cnt.saturating_add(1);
                                            if *cnt <= MAX_INTERIM_RESPONSES as u8 {
                                                continue;
                                            }
                                        } else if (200..300).contains(&status) {
                                            self.tcp_open.insert(stream_id, true);
                                            self.stream_interim.remove(&stream_id);
                                            self.send_worker(
                                                worker_id,
                                                H2ToWorkerMsg::TcpOpened { conn_id, stream_id },
                                            );
                                            if end_stream {
                                                self.send_worker(
                                                    worker_id,
                                                    H2ToWorkerMsg::TcpData {
                                                        conn_id,
                                                        buf: Vec::new(),
                                                        len: 0,
                                                        end_stream: true,
                                                    },
                                                );
                                            }
                                            continue;
                                        }
                                        flush_pending_rx(&self.worker_chans, &mut pending_rx);
                                        self.owners.remove(&stream_id);
                                        self.tcp_sid.remove(&(worker_id, conn_id));
                                        self.tcp_open.remove(&stream_id);
                                        self.stream_interim.remove(&stream_id);
                                        if let Some(mut q) = self.tcp_tx.remove(&stream_id) {
                                            while let Some(chunk) = q.chunks.pop_front() {
                                                self.return_tx_buf(q.worker_id, chunk.buf);
                                            }
                                        }
                                        self.client.reset_stream(stream_id, 0x8);
                                        self.send_worker(
                                            worker_id,
                                            H2ToWorkerMsg::TcpReset { conn_id },
                                        );
                                    } else if end_stream {
                                        flush_pending_rx(&self.worker_chans, &mut pending_rx);
                                        self.send_worker(
                                            worker_id,
                                            H2ToWorkerMsg::TcpData {
                                                conn_id,
                                                buf: Vec::new(),
                                                len: 0,
                                                end_stream: true,
                                            },
                                        );
                                    }
                                }
                                H2BridgeOwner::Udp { worker_id, udp_id } => {
                                    let is_open =
                                        self.udp_open.get(&stream_id).copied().unwrap_or(false);
                                    if !is_open {
                                        if (100..200).contains(&status) && !end_stream {
                                            let cnt =
                                                self.stream_interim.entry(stream_id).or_insert(0);
                                            *cnt = cnt.saturating_add(1);
                                            if *cnt <= MAX_INTERIM_RESPONSES as u8 {
                                                continue;
                                            }
                                        } else if (200..300).contains(&status) && !end_stream {
                                            self.udp_open.insert(stream_id, true);
                                            self.stream_interim.remove(&stream_id);
                                            if let Some(mut pending) =
                                                self.udp_pending.remove(&stream_id)
                                            {
                                                while let Some(dgram) = pending.pop_front() {
                                                    let mut hdr = [0u8; 16];
                                                    if let Ok(hdr_len) =
                                                        encode_datagram_capsule_header(
                                                            dgram.len(),
                                                            &mut hdr,
                                                        )
                                                    {
                                                        self.client.send_small_data_parts(
                                                            stream_id,
                                                            &hdr[..hdr_len],
                                                            &dgram,
                                                            false,
                                                        );
                                                    }
                                                }
                                            }
                                            self.send_worker(
                                                worker_id,
                                                H2ToWorkerMsg::UdpOpened { udp_id },
                                            );
                                            continue;
                                        }
                                        self.owners.remove(&stream_id);
                                        self.udp_sid.remove(&(worker_id, udp_id));
                                        self.udp_open.remove(&stream_id);
                                        self.udp_pending.remove(&stream_id);
                                        self.stream_interim.remove(&stream_id);
                                        self.client.reset_stream(stream_id, 0x8);
                                        self.send_worker(
                                            worker_id,
                                            H2ToWorkerMsg::UdpClosed { udp_id },
                                        );
                                    } else if end_stream {
                                        self.owners.remove(&stream_id);
                                        self.udp_sid.remove(&(worker_id, udp_id));
                                        self.udp_open.remove(&stream_id);
                                        self.udp_pending.remove(&stream_id);
                                        self.stream_interim.remove(&stream_id);
                                        self.send_worker(
                                            worker_id,
                                            H2ToWorkerMsg::UdpClosed { udp_id },
                                        );
                                    }
                                }
                                H2BridgeOwner::Doh { worker_id, doh_id } => {
                                    if (100..200).contains(&status) && !end_stream {
                                        let cnt = self.stream_interim.entry(stream_id).or_insert(0);
                                        *cnt = cnt.saturating_add(1);
                                        if *cnt <= MAX_INTERIM_RESPONSES as u8 {
                                            continue;
                                        }
                                        self.owners.remove(&stream_id);
                                        self.doh_rx.remove(&stream_id);
                                        self.stream_interim.remove(&stream_id);
                                        self.client.reset_stream(stream_id, 0x8);
                                        self.send_worker(
                                            worker_id,
                                            H2ToWorkerMsg::DohComplete {
                                                doh_id,
                                                response: None,
                                            },
                                        );
                                        continue;
                                    }
                                    if status != 0 {
                                        if let Some((st, _)) = self.doh_rx.get_mut(&stream_id) {
                                            *st = status;
                                        }
                                    }
                                    if end_stream {
                                        self.owners.remove(&stream_id);
                                        self.stream_interim.remove(&stream_id);
                                        let resp = self
                                            .doh_rx
                                            .remove(&stream_id)
                                            .and_then(|(st, body)| (st == 200).then_some(body));
                                        self.send_worker(
                                            worker_id,
                                            H2ToWorkerMsg::DohComplete {
                                                doh_id,
                                                response: resp,
                                            },
                                        );
                                    }
                                }
                            }
                        }
                        H2RxStep::Reset { stream_id, .. } => {
                            flush_pending_rx(&self.worker_chans, &mut pending_rx);
                            self.tcp_open.remove(&stream_id);
                            self.stream_interim.remove(&stream_id);
                            if let Some(mut q) = self.tcp_tx.remove(&stream_id) {
                                while let Some(chunk) = q.chunks.pop_front() {
                                    self.return_tx_buf(q.worker_id, chunk.buf);
                                }
                            }
                            let Some(owner) = self.owners.remove(&stream_id) else {
                                continue;
                            };
                            match owner {
                                H2BridgeOwner::Tcp { worker_id, conn_id } => {
                                    self.tcp_sid.remove(&(worker_id, conn_id));
                                    self.send_worker(
                                        worker_id,
                                        H2ToWorkerMsg::TcpReset { conn_id },
                                    );
                                }
                                H2BridgeOwner::Udp { worker_id, udp_id } => {
                                    self.udp_sid.remove(&(worker_id, udp_id));
                                    self.udp_open.remove(&stream_id);
                                    self.udp_pending.remove(&stream_id);
                                    self.send_worker(
                                        worker_id,
                                        H2ToWorkerMsg::UdpClosed { udp_id },
                                    );
                                }
                                H2BridgeOwner::Doh { worker_id, doh_id } => {
                                    self.doh_rx.remove(&stream_id);
                                    self.send_worker(
                                        worker_id,
                                        H2ToWorkerMsg::DohComplete {
                                            doh_id,
                                            response: None,
                                        },
                                    );
                                }
                            }
                        }
                        H2RxStep::GoAway { .. } => {
                            if self.owners.is_empty() && self.tcp_tx.is_empty() {
                                failed = true;
                                break;
                            }
                        }
                    }
                }
                flush_pending_rx(&self.worker_chans, &mut pending_rx);
                if failed {
                    break;
                }
                if rx_turn_bytes >= MAX_RX_TURN_BYTES {
                    break;
                }
                // If rx_buf holds a partial frame header/body, read more bytes and always parse
                // them before exiting so complete frames are never stranded across turns.
                if need_more && self.client.has_rx_buffered() {
                    match self.client.read_socket_into_rx(fd_raw) {
                        Ok(0) => {
                            failed = true;
                            break;
                        }
                        Ok(n) => {
                            rx_turn_bytes += n;
                            parse_buffered_only = true;
                            continue;
                        }
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
            }

            if failed || (flags & EPOLLHUP) != 0 {
                self.reset_session();
                return;
            }
        }

        self.drain_tx();
        if self.need_reset {
            self.reset_session();
            return;
        }
        self.update_h2_events();
    }
}

fn flush_pending_rx(
    worker_chans: &[Option<Arc<WorkerH2Chan>>],
    pending: &mut Option<PendingRxCoalesce>,
) {
    if let Some(p) = pending.take() {
        if let Some(chan) = worker_chans.get(p.worker_id).and_then(|o| o.as_ref()) {
            chan.push_from_h2(H2ToWorkerMsg::TcpData {
                conn_id: p.conn_id,
                buf: p.buf,
                len: p.used,
                end_stream: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, IntoRawFd};
    use std::os::unix::net::UnixStream;
    use std::thread;

    use crate::sys::tune_stream_buffers;

    fn make_frame(ftype: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(9 + len);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
        out.push(ftype);
        out.push(flags);
        out.extend_from_slice(&(sid & 0x7FFF_FFFF).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn encode_literal_hdr(name: &str, value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x00); // Literal Header Field without Indexing, new name
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
        out
    }

    fn make_headers_frame(sid: u32, status: Option<&str>, end_stream: bool) -> Vec<u8> {
        let mut block = Vec::new();
        if let Some(st) = status {
            block.extend_from_slice(&encode_literal_hdr(":status", st));
        } else {
            block.extend_from_slice(&encode_literal_hdr("x-trailer", "ok"));
        }
        let mut flags = 0x4u8; // END_HEADERS
        if end_stream {
            flags |= 0x1; // END_STREAM
        }
        make_frame(0x1, flags, sid, &block)
    }

    fn make_test_runner(
        small_bufs: bool,
    ) -> (H2IoRunner, Arc<H2Hub>, Arc<WorkerH2Chan>, UnixStream) {
        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        client_sock.set_nonblocking(true).unwrap();
        server_sock.set_nonblocking(true).unwrap();
        if small_bufs {
            tune_stream_buffers(client_sock.as_raw_fd(), 4096);
            tune_stream_buffers(server_sock.as_raw_fd(), 4096);
        }
        let epfd = create_epoll().unwrap();
        let client_fd = OwnedFd::from_raw(client_sock.into_raw_fd());
        let ev = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
        epoll_add(epfd.raw(), client_fd.raw(), ev, TOKEN_H2).unwrap();

        let hub = Arc::new(H2Hub::new().unwrap());
        let wake = Arc::new(WakeSignal::new().unwrap());
        let chan = hub.register_worker(0, wake);
        let mut worker_chans = vec![None; MAX_H2_WORKERS];
        worker_chans[0] = Some(Arc::clone(&chan));

        let mut client = H2Client::new();
        // Drain client preface + initial SETTINGS so tests inspect clean stream frames.
        let mut server_drain = server_sock;
        client.flush_ctrl_tx(client_fd.raw()).unwrap();
        let mut tmp = [0u8; 4096];
        let _ = server_drain.read(&mut tmp);

        let runner = H2IoRunner {
            boundary: BoundaryEndpoint::Unix("/tmp/unused-test.sock".to_string()),
            authority: "boundary.test".to_string(),
            hub: Arc::clone(&hub),
            epfd,
            fd: Some(client_fd),
            connecting: false,
            need_reset: false,
            registered_events: ev,
            client,
            owners: HashMap::with_hasher(FastBuildHasher::new()),
            tcp_sid: HashMap::with_hasher(FastBuildHasher::new()),
            udp_sid: HashMap::with_hasher(FastBuildHasher::new()),
            tcp_tx: HashMap::with_hasher(FastBuildHasher::new()),
            ready_tx: VecDeque::new(),
            window_wait_tx: Vec::new(),
            tcp_open: HashMap::with_hasher(FastBuildHasher::new()),
            stream_interim: HashMap::with_hasher(FastBuildHasher::new()),
            udp_open: HashMap::with_hasher(FastBuildHasher::new()),
            udp_pending: HashMap::with_hasher(FastBuildHasher::new()),
            doh_rx: HashMap::with_hasher(FastBuildHasher::new()),
            worker_chans,
            inbox_scratch: VecDeque::new(),
            last_ping: Instant::now(),
            ping_seq: 1,
        };
        (runner, hub, chan, server_drain)
    }

    fn drain_available(sock: &mut UnixStream, dst: &mut Vec<u8>) {
        let mut buf = [0u8; 16384];
        loop {
            match sock.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => dst.extend_from_slice(&buf[..n]),
                Err(e) if is_would_block(&e) => break,
                Err(e) => panic!("read failed: {e}"),
            }
        }
    }

    fn parse_wire_frames(raw: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < raw.len() {
            assert!(
                off + 9 <= raw.len(),
                "truncated frame header at offset {off} of {}",
                raw.len()
            );
            let len = ((raw[off] as usize) << 16)
                | ((raw[off + 1] as usize) << 8)
                | (raw[off + 2] as usize);
            let ftype = raw[off + 3];
            let flags = raw[off + 4];
            let sid = u32::from_be_bytes([
                raw[off + 5] & 0x7f,
                raw[off + 6],
                raw[off + 7],
                raw[off + 8],
            ]);
            off += 9;
            assert!(
                off + len <= raw.len(),
                "truncated frame body (type={ftype} sid={sid} len={len}) at {off}/{}",
                raw.len()
            );
            out.push((ftype, flags, sid, raw[off..off + len].to_vec()));
            off += len;
        }
        out
    }

    #[test]
    fn rx_turn_boundary_does_not_strand_buffered_frames() {
        let (mut runner, _hub, chan, server_sock) = make_test_runner(false);
        let now = Instant::now();
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenTcp {
                conn_id: 1,
                host: "example.com".to_string(),
                port: 80,
            },
            now,
        );
        let sid = *runner.tcp_sid.get(&(0, 1)).unwrap();
        runner.drain_tx();

        // Feed > MAX_RX_TURN_BYTES (4 MiB) of 16 KiB DATA frames + final END_STREAM while
        // keeping the peer socket open so nothing can wake epoll if frames get stranded in rx_buf.
        let frame_count = (MAX_RX_TURN_BYTES / 16384) + 6;
        let expected_bytes = frame_count * 16384;
        let writer = thread::spawn(move || {
            let mut s = server_sock;
            s.set_nonblocking(false).unwrap();
            let mut drain = [0u8; 4096];
            s.set_nonblocking(true).unwrap();
            let _ = s.read(&mut drain);
            s.set_nonblocking(false).unwrap();
            s.write_all(&make_headers_frame(sid, Some("200"), false))
                .unwrap();
            let payload = vec![0x5Au8; 16384];
            for i in 0..frame_count {
                let end = i + 1 == frame_count;
                let frame = make_frame(0x0, if end { 0x1 } else { 0x0 }, sid, &payload);
                s.write_all(&frame).unwrap();
            }
            s
        });

        let mut got_opened = false;
        let mut got_bytes = 0usize;
        let mut got_eof = false;
        let mut events = [EpollEvent::default(); 8];
        let mut inbox = VecDeque::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        while !got_eof && Instant::now() < deadline {
            let n = epoll_wait(runner.epfd.raw(), &mut events, 200).unwrap();
            assert!(
                n > 0,
                "epoll_wait timed out with stranded frames: got_bytes={got_bytes}/{expected_bytes}"
            );
            for ev in &events[..n] {
                if ev.data() == TOKEN_H2 {
                    runner.handle_h2_event(ev.events() & !EPOLLOUT);
                }
            }
            chan.drain_from_h2(&mut inbox);
            while let Some(msg) = inbox.pop_front() {
                match msg {
                    H2ToWorkerMsg::TcpOpened { conn_id: 1, .. } => got_opened = true,
                    H2ToWorkerMsg::TcpData {
                        conn_id: 1,
                        len,
                        end_stream,
                        ..
                    } => {
                        got_bytes += len;
                        if end_stream {
                            got_eof = true;
                        }
                    }
                    other => panic!("unexpected msg: {:?}", std::mem::discriminant(&other)),
                }
            }
        }
        let _keep_open = writer.join().unwrap();
        assert!(got_opened);
        assert_eq!(got_bytes, expected_bytes);
        assert!(got_eof);
    }

    #[test]
    fn close_tcp_after_end_stream_flushes_queued_data_without_rst() {
        let (mut runner, hub, chan, mut server_sock) = make_test_runner(false);
        let now = Instant::now();
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenTcp {
                conn_id: 7,
                host: "example.com".to_string(),
                port: 443,
            },
            now,
        );
        let sid = *runner.tcp_sid.get(&(0, 7)).unwrap();
        runner.drain_tx();
        let mut ignored = Vec::new();
        drain_available(&mut server_sock, &mut ignored);

        // Server opens stream and immediately half-closes with END_STREAM.
        let mut srv_frames = make_headers_frame(sid, Some("200"), true);
        server_sock.write_all(&srv_frames).unwrap();
        srv_frames.clear();
        runner.handle_h2_event(EPOLLIN);

        // Worker queues upload data + TcpEndStream + graceful CloseTcp in one batch.
        let payload = vec![0x3Cu8; 12_345];
        hub.send_to_h2(
            &chan,
            WorkerToH2Msg::TcpData {
                conn_id: 7,
                stream_id: sid,
                buf: payload.clone(),
                off: 0,
                len: payload.len(),
                end_stream: false,
            },
        );
        hub.send_to_h2(
            &chan,
            WorkerToH2Msg::TcpEndStream {
                conn_id: 7,
                stream_id: sid,
            },
        );
        hub.send_to_h2(
            &chan,
            WorkerToH2Msg::CloseTcp {
                conn_id: 7,
                stream_id: Some(sid),
                graceful: true,
            },
        );

        runner.drain_worker_inboxes(now);
        runner.drain_tx();

        let mut wire = Vec::new();
        drain_available(&mut server_sock, &mut wire);
        let frames = parse_wire_frames(&wire);
        assert!(
            !frames.iter().any(|f| f.0 == 0x3),
            "must not emit RST_STREAM on graceful half-close: {frames:?}"
        );
        let mut sent_data = Vec::new();
        let mut saw_end_stream = false;
        for (ftype, flags, fsid, body) in frames {
            if ftype == 0x0 && fsid == sid {
                sent_data.extend_from_slice(&body);
                if (flags & 0x1) != 0 {
                    saw_end_stream = true;
                }
            }
        }
        assert_eq!(sent_data, payload);
        assert!(saw_end_stream);
        assert!(runner.tcp_tx.is_empty());
        assert!(runner.owners.is_empty());
    }

    #[test]
    fn partial_writev_with_pending_zero_len_end_stream_preserves_framing() {
        let (mut runner, _hub, _chan, mut server_sock) = make_test_runner(true);
        let now = Instant::now();
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenTcp {
                conn_id: 1,
                host: "a.example".to_string(),
                port: 80,
            },
            now,
        );
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenTcp {
                conn_id: 2,
                host: "b.example".to_string(),
                port: 80,
            },
            now,
        );
        let sid_a = *runner.tcp_sid.get(&(0, 1)).unwrap();
        let sid_b = *runner.tcp_sid.get(&(0, 2)).unwrap();
        runner.drain_tx();
        let mut ignored = Vec::new();
        drain_available(&mut server_sock, &mut ignored);

        // Enqueue a 32 KiB DATA payload on stream A (larger than the 4 KiB SO_SNDBUF so writev is partial,
        // and within the 65535-byte default HTTP/2 window) followed by a zero-len queued_end_stream on stream B.
        let body_a = vec![0xAAu8; 32 * 1024];
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::TcpData {
                conn_id: 1,
                stream_id: sid_a,
                buf: body_a.clone(),
                off: 0,
                len: body_a.len(),
                end_stream: false,
            },
            now,
        );
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::TcpData {
                conn_id: 2,
                stream_id: sid_b,
                buf: Vec::new(),
                off: 0,
                len: 0,
                end_stream: true,
            },
            now,
        );

        let mut wire = Vec::new();
        let mut saw_partial = false;
        for _ in 0..64 {
            runner.drain_tx();
            if runner.client.has_pending_ctrl_tx() {
                saw_partial = true;
            }
            drain_available(&mut server_sock, &mut wire);
            if !runner.client.has_pending_ctrl_tx() && runner.ready_tx.is_empty() {
                break;
            }
        }
        assert!(
            saw_partial,
            "expected partial writev to exercise ctrl_tx tail queueing"
        );
        let frames = parse_wire_frames(&wire);
        let mut got_a = Vec::new();
        let mut got_b_end = false;
        for (ftype, flags, fsid, body) in frames {
            assert_eq!(ftype, 0x0, "unexpected non-DATA frame type {ftype}");
            if fsid == sid_a {
                got_a.extend_from_slice(&body);
            } else if fsid == sid_b {
                assert!(body.is_empty());
                assert_ne!(flags & 0x1, 0);
                got_b_end = true;
            } else {
                panic!("corrupted stream id {fsid}");
            }
        }
        assert_eq!(got_a, body_a);
        assert!(got_b_end);
    }

    #[test]
    fn speculative_conn_window_wouldblock_does_not_deadlock_sibling_stream() {
        let (mut runner, _hub, _chan, mut server_sock) = make_test_runner(true);
        let now = Instant::now();
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenTcp {
                conn_id: 1,
                host: "a.example".to_string(),
                port: 80,
            },
            now,
        );
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenTcp {
                conn_id: 2,
                host: "b.example".to_string(),
                port: 80,
            },
            now,
        );
        let sid_a = *runner.tcp_sid.get(&(0, 1)).unwrap();
        let sid_b = *runner.tcp_sid.get(&(0, 2)).unwrap();
        runner.drain_tx();
        let mut ignored = Vec::new();
        drain_available(&mut server_sock, &mut ignored);

        // Fill client socket send buffer so the next writev hits WouldBlock deterministically.
        let fd_raw = runner.fd.as_ref().unwrap().raw();
        let mut filler_written = 0usize;
        let filler = [0xEEu8; 4096];
        loop {
            match crate::sys::write_fd(fd_raw, &filler) {
                Ok(n) if n > 0 => filler_written += n,
                Err(e) if is_would_block(&e) => break,
                other => panic!("unexpected fill result: {other:?}"),
            }
        }

        // Stream A consumes the entire 65535-byte conn_send_window speculatively; stream B has 256 B.
        let body_a = vec![0x11u8; 65535];
        let body_b = vec![0x22u8; 256];
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::TcpData {
                conn_id: 1,
                stream_id: sid_a,
                buf: body_a,
                off: 0,
                len: 65535,
                end_stream: false,
            },
            now,
        );
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::TcpData {
                conn_id: 2,
                stream_id: sid_b,
                buf: body_b.clone(),
                off: 0,
                len: body_b.len(),
                end_stream: true,
            },
            now,
        );

        runner.drain_tx();
        assert!(
            runner.window_wait_tx.is_empty(),
            "stream B must not be parked in window_wait_tx when committed conn_send_window > 0"
        );

        // Abort stream A, drain filler bytes, and verify stream B transmits with no WINDOW_UPDATE.
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::CloseTcp {
                conn_id: 1,
                stream_id: Some(sid_a),
                graceful: false,
            },
            now,
        );
        let mut drained = Vec::new();
        drain_available(&mut server_sock, &mut drained);
        assert_eq!(drained.len(), filler_written);

        let mut wire = Vec::new();
        for _ in 0..16 {
            runner.drain_tx();
            drain_available(&mut server_sock, &mut wire);
            if !runner.client.has_pending_ctrl_tx() && runner.ready_tx.is_empty() {
                break;
            }
        }
        let frames = parse_wire_frames(&wire);
        let mut got_b = Vec::new();
        let mut got_b_end = false;
        for (ftype, flags, fsid, body) in frames {
            if ftype == 0x0 && fsid == sid_b {
                got_b.extend_from_slice(&body);
                if (flags & 0x1) != 0 {
                    got_b_end = true;
                }
            }
        }
        assert_eq!(got_b, body_b);
        assert!(got_b_end);
    }

    #[test]
    fn handles_1xx_interim_and_trailing_headers_for_tcp_udp_and_doh() {
        let (mut runner, _hub, chan, mut server_sock) = make_test_runner(false);
        let now = Instant::now();

        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenTcp {
                conn_id: 10,
                host: "tcp.example".to_string(),
                port: 443,
            },
            now,
        );
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenUdp {
                udp_id: 20,
                host: "udp.example".to_string(),
                port: 5353,
            },
            now,
        );
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenDoh {
                doh_id: 30,
                query: b"\x12\x34dns".to_vec(),
            },
            now,
        );
        runner.handle_worker_msg(
            0,
            WorkerToH2Msg::OpenTcp {
                conn_id: 11,
                host: "too-many-1xx.example".to_string(),
                port: 443,
            },
            now,
        );
        let tcp_sid = *runner.tcp_sid.get(&(0, 10)).unwrap();
        let udp_sid = *runner.udp_sid.get(&(0, 20)).unwrap();
        let doh_sid = runner
            .owners
            .iter()
            .find_map(|(&sid, o)| matches!(o, H2BridgeOwner::Doh { doh_id: 30, .. }).then_some(sid))
            .unwrap();
        let bad_tcp_sid = *runner.tcp_sid.get(&(0, 11)).unwrap();

        runner.drain_tx();
        let mut ignored = Vec::new();
        drain_available(&mut server_sock, &mut ignored);

        let mut srv = Vec::new();
        // TCP: two 1xx interim headers -> 200 OK -> DATA -> trailing HEADERS(END_STREAM).
        srv.extend_from_slice(&make_headers_frame(tcp_sid, Some("100"), false));
        srv.extend_from_slice(&make_headers_frame(tcp_sid, Some("102"), false));
        srv.extend_from_slice(&make_headers_frame(tcp_sid, Some("200"), false));
        srv.extend_from_slice(&make_frame(0x0, 0x0, tcp_sid, b"hello-tcp"));
        srv.extend_from_slice(&make_headers_frame(tcp_sid, None, true));

        // UDP: 102 interim -> 200 OK -> trailing HEADERS(END_STREAM).
        srv.extend_from_slice(&make_headers_frame(udp_sid, Some("102"), false));
        srv.extend_from_slice(&make_headers_frame(udp_sid, Some("200"), false));
        srv.extend_from_slice(&make_headers_frame(udp_sid, None, true));

        // DoH: 100 interim -> 200 OK -> DATA -> trailing HEADERS(status=0, END_STREAM).
        srv.extend_from_slice(&make_headers_frame(doh_sid, Some("100"), false));
        srv.extend_from_slice(&make_headers_frame(doh_sid, Some("200"), false));
        srv.extend_from_slice(&make_frame(0x0, 0x0, doh_sid, b"dns-reply-bytes"));
        srv.extend_from_slice(&make_headers_frame(doh_sid, None, true));

        // Second TCP stream: 9 interim 1xx headers (> MAX_INTERIM_RESPONSES=8) -> must reset.
        for _ in 0..=MAX_INTERIM_RESPONSES {
            srv.extend_from_slice(&make_headers_frame(bad_tcp_sid, Some("102"), false));
        }

        server_sock.write_all(&srv).unwrap();
        runner.handle_h2_event(EPOLLIN);

        let mut msgs = VecDeque::new();
        chan.drain_from_h2(&mut msgs);

        let mut tcp_events = Vec::new();
        let mut udp_opened = false;
        let mut udp_closed = false;
        let mut doh_reply: Option<Option<Vec<u8>>> = None;
        let mut bad_tcp_reset = false;

        for m in msgs {
            match m {
                H2ToWorkerMsg::TcpOpened {
                    conn_id: 10,
                    stream_id,
                } => {
                    assert_eq!(stream_id, tcp_sid);
                    tcp_events.push("open".to_string());
                }
                H2ToWorkerMsg::TcpData {
                    conn_id: 10,
                    buf,
                    len,
                    end_stream,
                } => {
                    tcp_events.push(format!(
                        "data:{}:{end_stream}",
                        std::str::from_utf8(&buf[..len]).unwrap()
                    ));
                }
                H2ToWorkerMsg::TcpReset { conn_id: 10 } => {
                    panic!("open TCP stream must not reset on 1xx or trailing HEADERS");
                }
                H2ToWorkerMsg::TcpReset { conn_id: 11 } => {
                    bad_tcp_reset = true;
                }
                H2ToWorkerMsg::UdpOpened { udp_id: 20 } => udp_opened = true,
                H2ToWorkerMsg::UdpClosed { udp_id: 20 } => udp_closed = true,
                H2ToWorkerMsg::DohComplete {
                    doh_id: 30,
                    response,
                } => doh_reply = Some(response),
                _ => {}
            }
        }

        assert_eq!(
            tcp_events,
            vec!["open", "data:hello-tcp:false", "data::true"]
        );
        assert!(udp_opened);
        assert!(udp_closed);
        assert_eq!(doh_reply, Some(Some(b"dns-reply-bytes".to_vec())));
        assert!(bad_tcp_reset);

        let mut wire = Vec::new();
        drain_available(&mut server_sock, &mut wire);
        let frames = parse_wire_frames(&wire);
        assert!(
            frames.iter().any(|f| f.0 == 0x3 && f.2 == bad_tcp_sid),
            "expected RST_STREAM for >8 interim responses"
        );
        assert!(
            !frames.iter().any(|f| f.0 == 0x3 && f.2 == tcp_sid),
            "must not emit RST_STREAM for valid TCP stream"
        );
    }
}
