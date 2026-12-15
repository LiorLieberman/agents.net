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

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use crate::packet::{build_tcp_packet, ParsedTcp, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN};
use crate::sys::{format_host_port_str, random_u32};

pub const MAX_TCP_CONNS: usize = 1024;
pub const MAX_TOTAL_BUFFER_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CONN_BUF_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_OOO_SEGMENTS: usize = 32;
pub const MAX_OOO_BYTES: usize = 256 * 1024;
pub const MAX_HANDSHAKE_RX_BYTES: usize = 8192;
pub const LOCAL_WSCALE: u8 = 7;

const INITIAL_RTO: Duration = Duration::from_millis(100);
const MAX_RTO: Duration = Duration::from_secs(4);
const MAX_RETRIES: u8 = 8;
const INITIAL_PERSIST_RTO: Duration = Duration::from_millis(250);
const MAX_PERSIST_RTO: Duration = Duration::from_secs(4);
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const FIN_WAIT_2_TIMEOUT: Duration = Duration::from_secs(60);
const TIME_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_BUF_RECLAIM_AGE: Duration = Duration::from_secs(1);
const MAX_INTERIM_RESPONSES: usize = 8;

const BUF_TIERS: [usize; 5] = [
    16 * 1024,
    64 * 1024,
    256 * 1024,
    1024 * 1024,
    MAX_CONN_BUF_BYTES,
];

#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
pub fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub guest_ip: IpAddr,
    pub guest_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    SynPending,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamState {
    Connecting,
    Open,
    ShutWr,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamMode {
    Http1,
    Http2,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EngineAction {
    OpenUpstream {
        conn_id: u64,
        host: String,
        port: u16,
    },
    FlushUpstream {
        conn_id: u64,
    },
    ShutdownUpstreamWrite {
        conn_id: u64,
    },
    ResumeUpstreamRead {
        conn_id: u64,
    },
    CloseUpstream {
        conn_id: u64,
        fd: Option<RawFd>,
        h2_stream_id: Option<u32>,
    },
}

#[derive(Debug)]
pub struct BufferBudget {
    used: usize,
    limit: usize,
}

impl BufferBudget {
    pub fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.used)
    }

    fn try_reserve(&mut self, delta: usize) -> bool {
        if self.used.saturating_add(delta) > self.limit {
            return false;
        }
        self.used += delta;
        true
    }

    fn release(&mut self, amount: usize) {
        self.used = self.used.saturating_sub(amount);
    }
}

#[derive(Default)]
pub struct RingBuf {
    data: Vec<u8>,
    head: usize,
    len: usize,
}

impl RingBuf {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn capacity(&self) -> usize {
        self.data.len()
    }

    pub fn free_space(&self) -> usize {
        self.data.len().saturating_sub(self.len)
    }

    pub fn ensure_space(&mut self, additional: usize, budget: &mut BufferBudget) -> bool {
        if additional == 0 || self.free_space() >= additional {
            return true;
        }
        let needed = self.len.saturating_add(additional);
        let Some(&target_cap) = BUF_TIERS.iter().find(|&&tier| tier >= needed) else {
            return false;
        };
        let old_cap = self.data.len();
        let delta = target_cap.saturating_sub(old_cap);
        if !budget.try_reserve(delta) {
            return false;
        }
        let mut new_data = vec![0u8; target_cap];
        let (a, b) = self.readable_slices();
        new_data[..a.len()].copy_from_slice(a);
        new_data[a.len()..a.len() + b.len()].copy_from_slice(b);
        self.data = new_data;
        self.head = 0;
        true
    }

    pub fn push(&mut self, bytes: &[u8], budget: &mut BufferBudget) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if !self.ensure_space(bytes.len(), budget) {
            return false;
        }
        let cap = self.data.len();
        let mask = cap - 1;
        let tail = (self.head + self.len) & mask;
        let first_len = bytes.len().min(cap - tail);
        self.data[tail..tail + first_len].copy_from_slice(&bytes[..first_len]);
        let rem = bytes.len() - first_len;
        if rem > 0 {
            self.data[..rem].copy_from_slice(&bytes[first_len..]);
        }
        self.len += bytes.len();
        true
    }

    pub fn readable_slices(&self) -> (&[u8], &[u8]) {
        if self.len == 0 || self.data.is_empty() {
            return (&[], &[]);
        }
        let cap = self.data.len();
        let first_len = self.len.min(cap - self.head);
        let first = &self.data[self.head..self.head + first_len];
        let second = &self.data[..self.len - first_len];
        (first, second)
    }

    pub fn copy_from_offset(&self, offset: usize, dst: &mut [u8]) -> usize {
        if offset >= self.len || dst.is_empty() || self.data.is_empty() {
            return 0;
        }
        let avail = (self.len - offset).min(dst.len());
        let cap = self.data.len();
        let mask = cap - 1;
        let start = (self.head + offset) & mask;
        let first_len = avail.min(cap - start);
        dst[..first_len].copy_from_slice(&self.data[start..start + first_len]);
        let rem = avail - first_len;
        if rem > 0 {
            dst[first_len..avail].copy_from_slice(&self.data[..rem]);
        }
        avail
    }

    pub fn consume(&mut self, n: usize) {
        let drop_n = n.min(self.len);
        if drop_n == 0 {
            return;
        }
        let mask = self.data.len() - 1;
        self.head = (self.head + drop_n) & mask;
        self.len -= drop_n;
        if self.len == 0 {
            self.head = 0;
        }
    }

    pub fn release_if_empty(&mut self, budget: &mut BufferBudget) -> bool {
        if self.len == 0 && !self.data.is_empty() {
            let cap = self.data.len();
            self.data = Vec::new();
            self.head = 0;
            budget.release(cap);
            return true;
        }
        false
    }

    pub fn release_all(&mut self, budget: &mut BufferBudget) {
        if !self.data.is_empty() {
            budget.release(self.data.len());
            self.data = Vec::new();
        }
        self.head = 0;
        self.len = 0;
    }
}

struct OooSegment {
    data: Vec<u8>,
    fin: bool,
}

pub struct TcpConn {
    pub key: FlowKey,
    pub state: TcpState,
    pub upstream_state: UpstreamState,
    pub upstream_fd: Option<RawFd>,
    pub h2_stream_id: Option<u32>,
    pub upstream_connecting: bool,
    pub upstream_read_paused: bool,

    pub handshake_tx: Vec<u8>,
    pub handshake_tx_off: usize,
    pub handshake_rx: Vec<u8>,
    pub interim_count: usize,
    pub pending_banner: Vec<u8>,

    pub iss: u32,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub snd_wnd: u32,
    pub rcv_nxt: u32,
    pub rcv_adv_edge: u32,
    pub last_advertised_win: u16,

    pub peer_mss: u16,
    pub local_mss: u16,
    pub peer_wscale: u8,
    pub local_wscale: u8,
    pub peer_sent_wscale: bool,

    pub rx_buf: RingBuf,
    pub tx_buf: RingBuf,

    ooo: BTreeMap<u32, OooSegment>,
    ooo_bytes: usize,

    pub guest_fin_received: bool,
    pub host_eof: bool,
    pub fin_sent: bool,
    pub fin_seq: u32,
    pub ack_pending: bool,
    pub unacked_segs: u16,

    pub dup_acks: u8,
    pub rto: Duration,
    pub rto_deadline: Option<Instant>,
    pub retries: u8,
    pub persist_rto: Duration,
    pub persist_deadline: Option<Instant>,
    pub persist_probe_sent: bool,

    pub state_deadline: Option<Instant>,
    pub last_active: Instant,
}

impl TcpConn {
    pub fn in_flight_data(&self) -> usize {
        let diff = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        if self.fin_sent && diff > 0 {
            diff - 1
        } else {
            diff
        }
    }

    pub fn unsent_data(&self) -> usize {
        self.tx_buf.len().saturating_sub(self.in_flight_data())
    }

    pub fn wants_upstream_write(&self) -> bool {
        if self.upstream_connecting {
            return true;
        }
        if self.handshake_tx_off < self.handshake_tx.len() {
            return true;
        }
        self.upstream_state == UpstreamState::Open && !self.rx_buf.is_empty()
    }

    pub fn wants_upstream_read(&self) -> bool {
        if self.upstream_connecting || self.host_eof || self.upstream_state == UpstreamState::Closed
        {
            return false;
        }
        if self.upstream_state == UpstreamState::Connecting {
            return true;
        }
        !self.upstream_read_paused && self.pending_banner.is_empty()
    }

    pub fn has_pending_handshake_write(&self) -> bool {
        self.handshake_tx_off < self.handshake_tx.len()
    }

    fn compute_receive_window(&self, budget_avail: usize) -> u16 {
        let allowed_cap =
            MAX_CONN_BUF_BYTES.min(self.rx_buf.capacity().saturating_add(budget_avail));
        let mut raw_avail = allowed_cap.saturating_sub(self.rx_buf.len());
        if self.local_wscale == 0 {
            raw_avail = raw_avail.min(65535);
        }
        let desired_edge = self.rcv_nxt.wrapping_add(raw_avail as u32);
        let right_edge = if seq_gt(desired_edge, self.rcv_adv_edge) {
            desired_edge
        } else {
            self.rcv_adv_edge
        };
        let eff_wnd = right_edge
            .wrapping_sub(self.rcv_nxt)
            .min(MAX_CONN_BUF_BYTES as u32);
        let scaled = if self.local_wscale == 0 {
            eff_wnd.min(65535)
        } else {
            (eff_wnd >> self.local_wscale).min(65535)
        };
        scaled as u16
    }

    fn record_advertised_window(&mut self, win_field: u16) {
        self.last_advertised_win = win_field;
        let bytes = (win_field as u32) << self.local_wscale;
        let edge = self.rcv_nxt.wrapping_add(bytes);
        if seq_gt(edge, self.rcv_adv_edge) {
            self.rcv_adv_edge = edge;
        }
    }
}

pub struct TcpEngine {
    mtu: u16,
    mode: UpstreamMode,
    next_id: u64,
    conns: HashMap<u64, TcpConn>,
    flow_to_id: HashMap<FlowKey, u64>,
    pub budget: BufferBudget,
    pkt_buf: Vec<u8>,
    payload_scratch: Vec<u8>,
    ack_pending_ids: Vec<u64>,
    timer_ids: Vec<u64>,
    next_tick_at: Instant,
    last_periodic_reclaim: Instant,
}

impl TcpEngine {
    pub fn new(mtu: u16, mode: UpstreamMode, now: Instant) -> Self {
        Self {
            mtu,
            mode,
            next_id: 1,
            conns: HashMap::with_capacity(64),
            flow_to_id: HashMap::with_capacity(64),
            budget: BufferBudget::new(MAX_TOTAL_BUFFER_BYTES),
            pkt_buf: vec![0u8; 65536],
            payload_scratch: vec![0u8; 65536],
            ack_pending_ids: Vec::with_capacity(32),
            timer_ids: Vec::with_capacity(64),
            next_tick_at: now + IDLE_BUF_RECLAIM_AGE,
            last_periodic_reclaim: now,
        }
    }

    #[inline]
    fn note_deadline(&mut self, deadline: Instant) {
        if deadline < self.next_tick_at {
            self.next_tick_at = deadline;
        }
    }

    pub fn get(&self, id: u64) -> Option<&TcpConn> {
        self.conns.get(&id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut TcpConn> {
        self.conns.get_mut(&id)
    }

    pub fn set_upstream_fd(&mut self, conn_id: u64, fd: RawFd, connected: bool) -> bool {
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.upstream_fd = Some(fd);
            c.upstream_connecting = !connected;
            true
        } else {
            false
        }
    }

    pub fn set_h2_stream(&mut self, conn_id: u64, stream_id: u32) -> bool {
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.h2_stream_id = Some(stream_id);
            c.upstream_connecting = false;
            true
        } else {
            false
        }
    }

    pub fn mark_upstream_open<F: FnMut(&[u8])>(
        &mut self,
        conn_id: u64,
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        let mut send_synack = None;
        let (has_rx, guest_fin) = match self.conns.get_mut(&conn_id) {
            Some(c) => {
                c.last_active = now;
                c.upstream_connecting = false;
                c.upstream_state = UpstreamState::Open;
                if c.state == TcpState::SynPending {
                    // Complete the guest 3-way handshake only after the boundary accepts CONNECT.
                    c.state = TcpState::SynReceived;
                    c.snd_nxt = c.iss.wrapping_add(1);
                    c.state_deadline = None;
                    let rto_dl = now + INITIAL_RTO;
                    c.rto_deadline = Some(rto_dl);
                    let syn_wscale = if c.peer_sent_wscale {
                        Some(c.local_wscale)
                    } else {
                        None
                    };
                    send_synack = Some((c.key, c.iss, c.rcv_nxt, c.local_mss, syn_wscale, rto_dl));
                }
                (!c.rx_buf.is_empty(), c.guest_fin_received)
            }
            None => return,
        };
        if let Some((key, iss, rcv_nxt, local_mss, syn_wscale, rto_dl)) = send_synack {
            self.note_deadline(rto_dl);
            let n = build_tcp_packet(
                &mut self.pkt_buf,
                key.remote_ip,
                key.guest_ip,
                key.remote_port,
                key.guest_port,
                iss,
                rcv_nxt,
                TCP_SYN | TCP_ACK,
                65535,
                Some((local_mss, syn_wscale)),
                &[],
            );
            if n > 0 {
                emit(&self.pkt_buf[..n]);
            }
        }
        if has_rx {
            actions.push(EngineAction::FlushUpstream { conn_id });
        } else if guest_fin {
            let mut close_now = false;
            if let Some(c) = self.conns.get_mut(&conn_id) {
                c.upstream_state = UpstreamState::ShutWr;
                close_now = c.host_eof;
            }
            actions.push(EngineAction::ShutdownUpstreamWrite { conn_id });
            if close_now {
                self.close_upstream_now(conn_id, actions);
            }
        }
    }

    fn close_upstream_now(&mut self, conn_id: u64, actions: &mut Vec<EngineAction>) {
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.upstream_state = UpstreamState::Closed;
            c.upstream_connecting = false;
            c.upstream_read_paused = false;
            c.handshake_tx = Vec::new();
            c.handshake_tx_off = 0;
            c.handshake_rx = Vec::new();
            let fd = c.upstream_fd.take();
            let h2_stream_id = c.h2_stream_id.take();
            if fd.is_some() || h2_stream_id.is_some() {
                actions.push(EngineAction::CloseUpstream {
                    conn_id,
                    fd,
                    h2_stream_id,
                });
            }
        }
    }

    pub fn on_upstream_hup(&mut self, conn_id: u64, actions: &mut Vec<EngineAction>) {
        let should_close = self
            .conns
            .get(&conn_id)
            .is_some_and(|c| c.host_eof || c.state == TcpState::TimeWait);
        if should_close {
            self.close_upstream_now(conn_id, actions);
        }
    }

    fn local_mss_for(&self, ip: IpAddr) -> u16 {
        let hdrs = match ip {
            IpAddr::V4(_) => 40u16,
            IpAddr::V6(_) => 60u16,
        };
        self.mtu.saturating_sub(hdrs).max(536)
    }

    pub fn reclaim_idle_buffers(&mut self, now: Instant, force_all: bool) -> usize {
        let mut freed = 0usize;
        for conn in self.conns.values_mut() {
            if !force_all && now.duration_since(conn.last_active) < IDLE_BUF_RECLAIM_AGE {
                continue;
            }
            let before = self.budget.used();
            conn.rx_buf.release_if_empty(&mut self.budget);
            conn.tx_buf.release_if_empty(&mut self.budget);
            freed += before.saturating_sub(self.budget.used());
        }
        freed
    }

    fn push_rx_with_reclaim(&mut self, conn_id: u64, bytes: &[u8], now: Instant) -> bool {
        if bytes.is_empty() {
            return true;
        }
        let ok = self
            .conns
            .get_mut(&conn_id)
            .is_some_and(|c| c.rx_buf.push(bytes, &mut self.budget));
        if ok {
            return true;
        }
        self.reclaim_idle_buffers(now, true);
        self.conns
            .get_mut(&conn_id)
            .is_some_and(|c| c.rx_buf.push(bytes, &mut self.budget))
    }

    fn push_tx_with_reclaim(&mut self, conn_id: u64, bytes: &[u8], now: Instant) -> bool {
        if bytes.is_empty() {
            return true;
        }
        let ok = self
            .conns
            .get_mut(&conn_id)
            .is_some_and(|c| c.tx_buf.push(bytes, &mut self.budget));
        if ok {
            return true;
        }
        self.reclaim_idle_buffers(now, true);
        self.conns
            .get_mut(&conn_id)
            .is_some_and(|c| c.tx_buf.push(bytes, &mut self.budget))
    }

    pub fn upstream_read_allowance(&mut self, conn_id: u64, now: Instant) -> usize {
        let (tx_len, tx_cap) = match self.conns.get(&conn_id) {
            Some(c) => (c.tx_buf.len(), c.tx_buf.capacity()),
            None => return 0,
        };
        let mut max_cap = self.max_reachable_tier(tx_cap);
        if max_cap.saturating_sub(tx_len) < 65536 && max_cap < MAX_CONN_BUF_BYTES {
            self.reclaim_idle_buffers(now, true);
            max_cap = self.max_reachable_tier(tx_cap);
        }
        max_cap.saturating_sub(tx_len)
    }

    fn max_reachable_tier(&self, current_cap: usize) -> usize {
        let limit = current_cap.saturating_add(self.budget.available());
        let mut best = current_cap;
        for &tier in &BUF_TIERS {
            if tier <= limit && tier > best {
                best = tier;
            }
        }
        best.min(MAX_CONN_BUF_BYTES)
    }

    pub fn queue_upstream_data(&mut self, conn_id: u64, bytes: &[u8], now: Instant) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if !self.push_tx_with_reclaim(conn_id, bytes, now) {
            if let Some(c) = self.conns.get_mut(&conn_id) {
                c.upstream_read_paused = true;
            }
            self.note_deadline(now + Duration::from_millis(20));
            return false;
        }
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.last_active = now;
            if c.tx_buf.len() >= MAX_CONN_BUF_BYTES {
                c.upstream_read_paused = true;
                self.note_deadline(now + Duration::from_millis(20));
            }
        }
        true
    }

    pub fn flush_send_window<F: FnMut(&[u8])>(&mut self, conn_id: u64, now: Instant, mut emit: F) {
        self.emit_send_window(conn_id, now, &mut emit);
    }

    pub fn send_stateless_rst<F: FnMut(&[u8])>(
        &mut self,
        guest_ip: IpAddr,
        remote_ip: IpAddr,
        seg: &ParsedTcp<'_>,
        mut emit: F,
    ) {
        if (seg.flags & TCP_RST) != 0 {
            return;
        }
        let (seq, ack, flags) = if (seg.flags & TCP_ACK) != 0 {
            (seg.ack, 0, TCP_RST)
        } else {
            let mut seg_len = seg.payload.len() as u32;
            if (seg.flags & TCP_SYN) != 0 {
                seg_len = seg_len.wrapping_add(1);
            }
            if (seg.flags & TCP_FIN) != 0 {
                seg_len = seg_len.wrapping_add(1);
            }
            (0, seg.seq.wrapping_add(seg_len), TCP_RST | TCP_ACK)
        };
        let n = build_tcp_packet(
            &mut self.pkt_buf,
            remote_ip,
            guest_ip,
            seg.dst_port,
            seg.src_port,
            seq,
            ack,
            flags,
            0,
            None,
            &[],
        );
        if n > 0 {
            emit(&self.pkt_buf[..n]);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_guest_segment<F, R>(
        &mut self,
        guest_ip: IpAddr,
        remote_ip: IpAddr,
        seg: &ParsedTcp<'_>,
        now: Instant,
        resolve_target: R,
        actions: &mut Vec<EngineAction>,
        emit: F,
    ) where
        F: FnMut(&[u8]),
        R: FnOnce(IpAddr, u16) -> Option<String>,
    {
        let key = FlowKey {
            guest_ip,
            guest_port: seg.src_port,
            remote_ip,
            remote_port: seg.dst_port,
        };

        let is_syn_only = (seg.flags & TCP_SYN) != 0 && (seg.flags & TCP_ACK) == 0;
        let existing_id = self.flow_to_id.get(&key).copied();

        if let Some(conn_id) = existing_id {
            let (state, rcv_nxt, old_snd_nxt) = {
                let c = &self.conns[&conn_id];
                (c.state, c.rcv_nxt, c.snd_nxt)
            };

            if state == TcpState::TimeWait
                && is_syn_only
                && (seq_gt(seg.seq, rcv_nxt.wrapping_sub(1)) || seg.seq != rcv_nxt.wrapping_sub(1))
            {
                self.remove_conn(conn_id, actions);
                let Some(host) = resolve_target(remote_ip, seg.dst_port) else {
                    self.send_stateless_rst(guest_ip, remote_ip, seg, emit);
                    return;
                };
                let min_iss = old_snd_nxt.wrapping_add(65536);
                self.accept_syn(key, seg, host, Some(min_iss), now, actions, emit);
                return;
            }

            self.handle_existing_segment(conn_id, seg, now, actions, emit);
            return;
        }

        if is_syn_only {
            let Some(host) = resolve_target(remote_ip, seg.dst_port) else {
                self.send_stateless_rst(guest_ip, remote_ip, seg, emit);
                return;
            };
            self.accept_syn(key, seg, host, None, now, actions, emit);
        } else {
            self.send_stateless_rst(guest_ip, remote_ip, seg, emit);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_syn<F: FnMut(&[u8])>(
        &mut self,
        key: FlowKey,
        seg: &ParsedTcp<'_>,
        target_host: String,
        min_iss: Option<u32>,
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        if self.conns.len() >= MAX_TCP_CONNS && !self.evict_oldest_time_wait(actions) {
            self.send_stateless_rst(key.guest_ip, key.remote_ip, seg, emit);
            return;
        }

        let local_mss = self.local_mss_for(key.remote_ip);
        let peer_mss = seg.mss.unwrap_or(536).clamp(536, local_mss);
        let peer_sent_wscale = seg.wscale.is_some();
        let (local_wscale, peer_wscale) = match seg.wscale {
            Some(ws) => (LOCAL_WSCALE, ws.min(14)),
            None => (0, 0),
        };

        let mut iss = random_u32();
        if let Some(floor) = min_iss {
            if seq_le(iss, floor) {
                iss = floor.wrapping_add(1);
            }
        }

        let conn_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);

        let handshake_tx = match self.mode {
            UpstreamMode::Http1 => {
                let authority = format_host_port_str(&target_host, key.remote_port);
                format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes()
            }
            UpstreamMode::Http2 => Vec::new(),
        };

        let rcv_nxt = seg.seq.wrapping_add(1);
        let init_win: u16 = 65535;
        let dial_dl = now + DIAL_TIMEOUT;
        let conn = TcpConn {
            key,
            state: TcpState::SynPending,
            upstream_state: UpstreamState::Connecting,
            upstream_fd: None,
            h2_stream_id: None,
            upstream_connecting: true,
            upstream_read_paused: false,
            handshake_tx,
            handshake_tx_off: 0,
            handshake_rx: Vec::new(),
            interim_count: 0,
            pending_banner: Vec::new(),
            iss,
            snd_una: iss,
            snd_nxt: iss,
            snd_wnd: seg.window as u32,
            rcv_nxt,
            rcv_adv_edge: rcv_nxt.wrapping_add(init_win as u32),
            last_advertised_win: init_win >> local_wscale,
            peer_mss,
            local_mss,
            peer_wscale,
            local_wscale,
            peer_sent_wscale,
            rx_buf: RingBuf::default(),
            tx_buf: RingBuf::default(),
            ooo: BTreeMap::new(),
            ooo_bytes: 0,
            guest_fin_received: false,
            host_eof: false,
            fin_sent: false,
            fin_seq: 0,
            ack_pending: false,
            unacked_segs: 0,
            dup_acks: 0,
            rto: INITIAL_RTO,
            rto_deadline: None,
            retries: 0,
            persist_rto: INITIAL_PERSIST_RTO,
            persist_deadline: None,
            persist_probe_sent: false,
            state_deadline: Some(dial_dl),
            last_active: now,
        };

        self.flow_to_id.insert(key, conn_id);
        self.conns.insert(conn_id, conn);
        self.note_deadline(dial_dl);
        let _ = &mut emit;

        actions.push(EngineAction::OpenUpstream {
            conn_id,
            host: target_host,
            port: key.remote_port,
        });
    }

    fn handle_existing_segment<F: FnMut(&[u8])>(
        &mut self,
        conn_id: u64,
        seg: &ParsedTcp<'_>,
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        conn.last_active = now;

        if conn.state == TcpState::SynPending {
            if (seg.flags & TCP_RST) != 0 {
                self.remove_conn(conn_id, actions);
            }
            return;
        }

        if conn.state == TcpState::SynReceived
            && (seg.flags & TCP_SYN) != 0
            && (seg.flags & TCP_ACK) == 0
        {
            if seg.seq == conn.rcv_nxt.wrapping_sub(1) {
                let syn_wscale = if conn.peer_sent_wscale {
                    Some(conn.local_wscale)
                } else {
                    None
                };
                let n = build_tcp_packet(
                    &mut self.pkt_buf,
                    conn.key.remote_ip,
                    conn.key.guest_ip,
                    conn.key.remote_port,
                    conn.key.guest_port,
                    conn.iss,
                    conn.rcv_nxt,
                    TCP_SYN | TCP_ACK,
                    65535,
                    Some((conn.local_mss, syn_wscale)),
                    &[],
                );
                if n > 0 {
                    emit(&self.pkt_buf[..n]);
                }
            }
            return;
        }

        if (seg.flags & TCP_RST) != 0 {
            let max_edge = conn.rcv_adv_edge.wrapping_add(1);
            if seq_ge(seg.seq, conn.rcv_nxt.wrapping_sub(1)) && seq_le(seg.seq, max_edge) {
                self.remove_conn(conn_id, actions);
            }
            return;
        }

        if conn.state == TcpState::TimeWait {
            if (seg.flags & TCP_FIN) != 0 {
                let tw_dl = now + TIME_WAIT_TIMEOUT;
                conn.state_deadline = Some(tw_dl);
                self.note_deadline(tw_dl);
                self.emit_ack(conn_id, &mut emit);
            }
            return;
        }

        let mut trigger_fast_retransmit = false;
        let mut need_resume_read = false;
        let mut close_now = false;
        let mut close_upstream = false;
        let mut invalid_future_ack = false;
        let mut new_deadline: Option<Instant> = None;

        if (seg.flags & TCP_ACK) != 0 {
            let new_wnd = (seg.window as u32) << conn.peer_wscale;
            let prev_wnd = conn.snd_wnd;

            if conn.state == TcpState::SynPending {
                if (seg.flags & TCP_RST) != 0 {
                    self.remove_conn(conn_id, actions);
                }
                return;
            }

            if conn.state == TcpState::SynReceived {
                if seg.ack == conn.iss.wrapping_add(1) {
                    conn.snd_una = seg.ack;
                    conn.snd_wnd = new_wnd;
                    conn.state = TcpState::Established;
                    conn.retries = 0;
                    conn.rto = INITIAL_RTO;
                    conn.rto_deadline = None;
                } else {
                    let key = conn.key;
                    let n = build_tcp_packet(
                        &mut self.pkt_buf,
                        key.remote_ip,
                        key.guest_ip,
                        key.remote_port,
                        key.guest_port,
                        seg.ack,
                        0,
                        TCP_RST,
                        0,
                        None,
                        &[],
                    );
                    if n > 0 {
                        emit(&self.pkt_buf[..n]);
                    }
                    return;
                }
            } else {
                if conn.persist_probe_sent && seg.ack == conn.snd_nxt.wrapping_add(1) {
                    conn.snd_nxt = seg.ack;
                    conn.persist_probe_sent = false;
                }

                if seq_gt(seg.ack, conn.snd_nxt) {
                    invalid_future_ack = true;
                } else if seq_gt(seg.ack, conn.snd_una) {
                    let total_acked = seg.ack.wrapping_sub(conn.snd_una) as usize;
                    let fin_acked = conn.fin_sent && seg.ack == conn.fin_seq.wrapping_add(1);
                    let data_acked = if fin_acked {
                        total_acked.saturating_sub(1)
                    } else {
                        total_acked
                    };
                    conn.tx_buf.consume(data_acked);
                    conn.snd_una = seg.ack;
                    conn.snd_wnd = new_wnd;
                    conn.dup_acks = 0;
                    conn.retries = 0;
                    conn.rto = INITIAL_RTO;
                    conn.persist_probe_sent = false;

                    if conn.snd_una == conn.snd_nxt {
                        conn.rto_deadline = None;
                    } else {
                        let dl = now + conn.rto;
                        conn.rto_deadline = Some(dl);
                        new_deadline = Some(dl);
                    }

                    if conn.upstream_read_paused
                        && conn.pending_banner.is_empty()
                        && conn.tx_buf.len() <= MAX_CONN_BUF_BYTES / 2
                    {
                        conn.upstream_read_paused = false;
                        need_resume_read = true;
                    }

                    if fin_acked {
                        conn.fin_sent = false;
                        match conn.state {
                            TcpState::FinWait1 => {
                                conn.state = TcpState::FinWait2;
                                let dl = now + FIN_WAIT_2_TIMEOUT;
                                conn.state_deadline = Some(dl);
                                new_deadline = Some(new_deadline.map_or(dl, |d| d.min(dl)));
                            }
                            TcpState::Closing => {
                                conn.state = TcpState::TimeWait;
                                let dl = now + TIME_WAIT_TIMEOUT;
                                conn.state_deadline = Some(dl);
                                new_deadline = Some(new_deadline.map_or(dl, |d| d.min(dl)));
                                close_upstream = true;
                            }
                            TcpState::LastAck => {
                                close_now = true;
                            }
                            _ => {}
                        }
                    }
                } else if seg.ack == conn.snd_una {
                    conn.snd_wnd = new_wnd;
                    let pure_dup_ack = seg.payload.is_empty()
                        && (seg.flags & (TCP_FIN | TCP_SYN)) == 0
                        && conn.in_flight_data() > 0
                        && new_wnd == prev_wnd;
                    if pure_dup_ack {
                        conn.dup_acks = conn.dup_acks.saturating_add(1);
                        if conn.dup_acks == 3 {
                            trigger_fast_retransmit = true;
                        }
                    } else if new_wnd != prev_wnd {
                        conn.dup_acks = 0;
                    }
                }

                if !invalid_future_ack && conn.snd_wnd > 0 {
                    conn.persist_deadline = None;
                    conn.persist_rto = INITIAL_PERSIST_RTO;
                    conn.persist_probe_sent = false;
                }
            }
        }

        if let Some(dl) = new_deadline {
            self.note_deadline(dl);
        }
        if invalid_future_ack {
            self.emit_ack(conn_id, &mut emit);
            return;
        }
        if close_now {
            self.remove_conn(conn_id, actions);
            return;
        }
        if close_upstream {
            self.close_upstream_now(conn_id, actions);
        }
        if self
            .conns
            .get(&conn_id)
            .is_some_and(|c| !c.pending_banner.is_empty())
            && self.try_flush_pending_banner(conn_id, now, &mut emit)
        {
            need_resume_read = true;
        }
        if need_resume_read {
            actions.push(EngineAction::ResumeUpstreamRead { conn_id });
        }
        if trigger_fast_retransmit {
            self.retransmit_first_segment(conn_id, now, &mut emit);
        }

        let mut received_new_data = false;
        let mut immediate_dup_ack = false;
        let mut immediate_fin_ack = false;
        let seg_fin = (seg.flags & TCP_FIN) != 0;

        if !seg.payload.is_empty() || seg_fin {
            let (rcv_nxt, state, guest_fin) = {
                let c = &self.conns[&conn_id];
                (c.rcv_nxt, c.state, c.guest_fin_received)
            };

            if !guest_fin
                && matches!(
                    state,
                    TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
                )
            {
                let seg_end = seg.seq.wrapping_add(seg.payload.len() as u32);
                if seq_le(seg.seq, rcv_nxt) && seq_ge(seg_end, rcv_nxt) {
                    let trim = rcv_nxt.wrapping_sub(seg.seq) as usize;
                    let new_bytes = &seg.payload[trim..];
                    if !new_bytes.is_empty() {
                        if self.push_rx_with_reclaim(conn_id, new_bytes, now) {
                            let c = self.conns.get_mut(&conn_id).unwrap();
                            c.rcv_nxt = c.rcv_nxt.wrapping_add(new_bytes.len() as u32);
                            c.unacked_segs = c.unacked_segs.saturating_add(1);
                            if !c.ack_pending {
                                c.ack_pending = true;
                                self.ack_pending_ids.push(conn_id);
                            }
                            received_new_data = true;
                        } else {
                            immediate_dup_ack = true;
                        }
                    }

                    let mut fin_now = seg_fin && seq_le(seg_end, self.conns[&conn_id].rcv_nxt);

                    loop {
                        let next_seq = self.conns[&conn_id].rcv_nxt;
                        let candidate = self.conns.get(&conn_id).and_then(|c| {
                            c.ooo
                                .keys()
                                .copied()
                                .filter(|&k| seq_le(k, next_seq))
                                .min_by(|a, b| (a.wrapping_sub(*b) as i32).cmp(&0))
                        });
                        let Some(k) = candidate else { break };
                        let entry = self
                            .conns
                            .get_mut(&conn_id)
                            .unwrap()
                            .ooo
                            .remove(&k)
                            .unwrap();
                        self.conns.get_mut(&conn_id).unwrap().ooo_bytes = self.conns[&conn_id]
                            .ooo_bytes
                            .saturating_sub(entry.data.len());
                        let entry_end = k.wrapping_add(entry.data.len() as u32);
                        if seq_gt(entry_end, next_seq) {
                            let trim_ooo = next_seq.wrapping_sub(k) as usize;
                            let slice = &entry.data[trim_ooo..];
                            if self.push_rx_with_reclaim(conn_id, slice, now) {
                                let c = self.conns.get_mut(&conn_id).unwrap();
                                c.rcv_nxt = c.rcv_nxt.wrapping_add(slice.len() as u32);
                                received_new_data = true;
                            } else {
                                let rem = slice.to_vec();
                                let rem_len = rem.len();
                                let c = self.conns.get_mut(&conn_id).unwrap();
                                c.ooo_bytes += rem_len;
                                c.ooo.insert(
                                    next_seq,
                                    OooSegment {
                                        data: rem,
                                        fin: entry.fin,
                                    },
                                );
                                break;
                            }
                        }
                        if entry.fin {
                            fin_now = true;
                            let c = self.conns.get_mut(&conn_id).unwrap();
                            c.ooo.clear();
                            c.ooo_bytes = 0;
                            break;
                        }
                    }

                    if fin_now {
                        self.accept_guest_fin(conn_id, now, actions);
                        immediate_fin_ack = true;
                    }
                } else if seq_gt(seg.seq, rcv_nxt) {
                    let c = self.conns.get_mut(&conn_id).unwrap();
                    let within_wnd = seq_le(seg_end, c.rcv_adv_edge.wrapping_add(65536));
                    if within_wnd
                        && c.ooo.len() < MAX_OOO_SEGMENTS
                        && c.ooo_bytes + seg.payload.len() <= MAX_OOO_BYTES
                    {
                        let replace = match c.ooo.get(&seg.seq) {
                            Some(existing) => {
                                seg.payload.len() > existing.data.len()
                                    || (seg_fin && !existing.fin)
                            }
                            None => true,
                        };
                        if replace {
                            if let Some(old) = c.ooo.insert(
                                seg.seq,
                                OooSegment {
                                    data: seg.payload.to_vec(),
                                    fin: seg_fin,
                                },
                            ) {
                                c.ooo_bytes = c.ooo_bytes.saturating_sub(old.data.len());
                            }
                            c.ooo_bytes += seg.payload.len();
                        }
                    }
                    immediate_dup_ack = true;
                } else {
                    immediate_dup_ack = true;
                }
            } else {
                immediate_dup_ack = true;
            }
        }

        if received_new_data {
            let can_flush = self.conns.get(&conn_id).is_some_and(|c| {
                c.upstream_state == UpstreamState::Open
                    && !c.upstream_connecting
                    && !c.has_pending_handshake_write()
            });
            if can_flush {
                actions.push(EngineAction::FlushUpstream { conn_id });
            }
        }

        self.emit_send_window(conn_id, now, &mut emit);

        if immediate_fin_ack || immediate_dup_ack {
            self.emit_ack(conn_id, &mut emit);
        } else if let Some(c) = self.conns.get(&conn_id) {
            if c.unacked_segs >= 8 {
                self.emit_ack(conn_id, &mut emit);
            }
        }
    }

    fn accept_guest_fin(&mut self, conn_id: u64, now: Instant, actions: &mut Vec<EngineAction>) {
        let mut tw_deadline = None;
        let mut close_upstream = false;
        let mut do_shut_wr = false;

        if let Some(c) = self.conns.get_mut(&conn_id) {
            if c.guest_fin_received {
                return;
            }
            c.guest_fin_received = true;
            c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
            if !c.ack_pending {
                c.ack_pending = true;
                self.ack_pending_ids.push(conn_id);
            }

            match c.state {
                TcpState::Established => c.state = TcpState::CloseWait,
                TcpState::FinWait1 => c.state = TcpState::Closing,
                TcpState::FinWait2 => {
                    c.state = TcpState::TimeWait;
                    let dl = now + TIME_WAIT_TIMEOUT;
                    c.state_deadline = Some(dl);
                    tw_deadline = Some(dl);
                }
                _ => {}
            }

            let ready_for_shut_wr = c.upstream_state == UpstreamState::Open
                && !c.upstream_connecting
                && !c.has_pending_handshake_write()
                && c.rx_buf.is_empty();
            if ready_for_shut_wr {
                c.upstream_state = UpstreamState::ShutWr;
                do_shut_wr = true;
            }
            if c.rx_buf.is_empty()
                && (c.state == TcpState::TimeWait
                    || (c.host_eof
                        && matches!(
                            c.upstream_state,
                            UpstreamState::ShutWr | UpstreamState::Closed
                        )))
            {
                close_upstream = true;
            }
        }

        if let Some(dl) = tw_deadline {
            self.note_deadline(dl);
        }
        if do_shut_wr {
            actions.push(EngineAction::ShutdownUpstreamWrite { conn_id });
        }
        if close_upstream {
            self.close_upstream_now(conn_id, actions);
        }
    }

    pub fn flush_pending_acks<F: FnMut(&[u8])>(&mut self, mut emit: F) {
        let mut i = 0;
        while i < self.ack_pending_ids.len() {
            let id = self.ack_pending_ids[i];
            i += 1;
            if self.conns.get(&id).is_some_and(|c| c.ack_pending) {
                self.emit_ack(id, &mut emit);
            }
        }
        self.ack_pending_ids.clear();
    }

    pub fn on_rx_drained<F: FnMut(&[u8])>(
        &mut self,
        conn_id: u64,
        bytes_written: usize,
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        let mut emit_win_update = false;
        let mut do_shut_wr = false;
        let mut close_upstream = false;

        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.rx_buf.consume(bytes_written);
            c.last_active = now;

            if c.guest_fin_received
                && c.rx_buf.is_empty()
                && c.upstream_state == UpstreamState::Open
                && !c.upstream_connecting
                && !c.has_pending_handshake_write()
            {
                c.upstream_state = UpstreamState::ShutWr;
                do_shut_wr = true;
            }

            if c.rx_buf.is_empty()
                && (c.state == TcpState::TimeWait
                    || (c.host_eof
                        && matches!(
                            c.upstream_state,
                            UpstreamState::ShutWr | UpstreamState::Closed
                        )))
            {
                close_upstream = true;
            }

            let budget_avail = self.budget.available();
            let allowed_cap =
                MAX_CONN_BUF_BYTES.min(c.rx_buf.capacity().saturating_add(budget_avail));
            let new_win = c.compute_receive_window(budget_avail);
            let old_bytes = (c.last_advertised_win as usize) << c.local_wscale;
            let new_bytes = (new_win as usize) << c.local_wscale;
            let mss = c.peer_mss as usize;
            if (c.last_advertised_win == 0
                && new_win > 0
                && (new_bytes >= mss || c.rx_buf.is_empty() || new_bytes >= allowed_cap / 2))
                || (old_bytes < 2 * mss && new_bytes >= old_bytes + 2 * mss)
                || new_bytes >= old_bytes + (MAX_CONN_BUF_BYTES / 2)
            {
                emit_win_update = true;
            }
        }

        if do_shut_wr {
            actions.push(EngineAction::ShutdownUpstreamWrite { conn_id });
        }
        if close_upstream {
            self.close_upstream_now(conn_id, actions);
        }
        if emit_win_update {
            self.emit_ack(conn_id, &mut emit);
        }
    }

    fn try_flush_pending_banner<F: FnMut(&[u8])>(
        &mut self,
        conn_id: u64,
        now: Instant,
        emit: &mut F,
    ) -> bool {
        let banner = match self.conns.get_mut(&conn_id) {
            Some(c) if !c.pending_banner.is_empty() => std::mem::take(&mut c.pending_banner),
            _ => return false,
        };
        if self.push_tx_with_reclaim(conn_id, &banner, now) {
            if let Some(c) = self.conns.get_mut(&conn_id) {
                c.last_active = now;
                if c.tx_buf.len() < MAX_CONN_BUF_BYTES {
                    c.upstream_read_paused = false;
                }
            }
            self.emit_send_window(conn_id, now, emit);
            true
        } else {
            if let Some(c) = self.conns.get_mut(&conn_id) {
                c.pending_banner = banner;
                c.upstream_read_paused = true;
            }
            self.note_deadline(now + Duration::from_millis(20));
            false
        }
    }

    pub fn on_upstream_handshake_bytes<F: FnMut(&[u8])>(
        &mut self,
        conn_id: u64,
        bytes: &[u8],
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        let mut trailing: Option<Vec<u8>> = None;
        let mut rejected = false;
        let mut became_open = false;

        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.last_active = now;
            if c.handshake_rx.len() + bytes.len() > MAX_HANDSHAKE_RX_BYTES {
                rejected = true;
            } else {
                c.handshake_rx.extend_from_slice(bytes);
                while let Some(hdr_end) = find_header_end(&c.handshake_rx) {
                    let status = parse_http_status(&c.handshake_rx[..hdr_end]);
                    match status {
                        Some(code) if (100..200).contains(&code) => {
                            c.interim_count += 1;
                            if c.interim_count > MAX_INTERIM_RESPONSES {
                                rejected = true;
                                break;
                            }
                            c.handshake_rx.drain(..hdr_end + 4);
                        }
                        Some(code) if (200..300).contains(&code) => {
                            let extra = &c.handshake_rx[hdr_end + 4..];
                            if !extra.is_empty() {
                                trailing = Some(extra.to_vec());
                            }
                            c.handshake_rx = Vec::new();
                            c.handshake_tx = Vec::new();
                            c.handshake_tx_off = 0;
                            c.upstream_state = UpstreamState::Open;
                            became_open = true;
                            break;
                        }
                        _ => {
                            rejected = true;
                            break;
                        }
                    }
                }
            }
        }

        if rejected {
            self.abort_with_rst(conn_id, actions, emit);
            return;
        }

        if became_open {
            if let Some(extra) = trailing {
                if !self.queue_upstream_data(conn_id, &extra, now) {
                    if let Some(c) = self.conns.get_mut(&conn_id) {
                        c.pending_banner = extra;
                        c.upstream_read_paused = true;
                    }
                }
            }
            self.mark_upstream_open(conn_id, now, actions, &mut emit);
            self.emit_send_window(conn_id, now, &mut emit);
        }
    }

    pub fn on_upstream_eof<F: FnMut(&[u8])>(
        &mut self,
        conn_id: u64,
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        let is_connecting = self
            .conns
            .get(&conn_id)
            .is_some_and(|c| c.upstream_state == UpstreamState::Connecting);
        if is_connecting {
            self.abort_with_rst(conn_id, actions, emit);
            return;
        }

        let mut close_upstream = false;
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.host_eof = true;
            c.last_active = now;
            if c.rx_buf.is_empty()
                && (c.state == TcpState::TimeWait
                    || matches!(
                        c.upstream_state,
                        UpstreamState::ShutWr | UpstreamState::Closed
                    ))
            {
                close_upstream = true;
            }
        }
        if close_upstream {
            self.close_upstream_now(conn_id, actions);
        }
        self.emit_send_window(conn_id, now, &mut emit);
    }

    pub fn abort_with_rst<F: FnMut(&[u8])>(
        &mut self,
        conn_id: u64,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        if let Some(c) = self.conns.get(&conn_id) {
            let seq = if c.state == TcpState::SynPending {
                0
            } else {
                c.snd_nxt
            };
            let n = build_tcp_packet(
                &mut self.pkt_buf,
                c.key.remote_ip,
                c.key.guest_ip,
                c.key.remote_port,
                c.key.guest_port,
                seq,
                c.rcv_nxt,
                TCP_RST | TCP_ACK,
                0,
                None,
                &[],
            );
            if n > 0 {
                emit(&self.pkt_buf[..n]);
            }
        }
        self.remove_conn(conn_id, actions);
    }

    pub fn tick<F: FnMut(&[u8])>(
        &mut self,
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        if now < self.next_tick_at {
            return;
        }
        if now.duration_since(self.last_periodic_reclaim) >= IDLE_BUF_RECLAIM_AGE {
            self.reclaim_idle_buffers(now, false);
            self.last_periodic_reclaim = now;
        }

        self.timer_ids.clear();
        self.timer_ids.extend(self.conns.keys().copied());
        let mut idx = 0;
        while idx < self.timer_ids.len() {
            let conn_id = self.timer_ids[idx];
            idx += 1;

            let has_banner = self
                .conns
                .get(&conn_id)
                .is_some_and(|c| !c.pending_banner.is_empty());
            if has_banner {
                if self.try_flush_pending_banner(conn_id, now, &mut emit) {
                    actions.push(EngineAction::ResumeUpstreamRead { conn_id });
                }
            } else {
                let was_paused = self
                    .conns
                    .get(&conn_id)
                    .is_some_and(|c| c.upstream_read_paused && !c.host_eof);
                if was_paused && self.upstream_read_allowance(conn_id, now) >= 16 * 1024 {
                    if let Some(c) = self.conns.get_mut(&conn_id) {
                        c.upstream_read_paused = false;
                    }
                    actions.push(EngineAction::ResumeUpstreamRead { conn_id });
                }
            }

            let (expired_state, rto_due, persist_due) = match self.conns.get(&conn_id) {
                Some(c) => (
                    c.state_deadline.is_some_and(|d| now >= d),
                    c.rto_deadline.is_some_and(|d| now >= d),
                    c.persist_deadline.is_some_and(|d| now >= d),
                ),
                None => continue,
            };

            if expired_state {
                let state = self.conns[&conn_id].state;
                if matches!(state, TcpState::FinWait2 | TcpState::SynPending) {
                    self.abort_with_rst(conn_id, actions, &mut emit);
                } else {
                    self.remove_conn(conn_id, actions);
                }
                continue;
            }

            if rto_due {
                let exhausted = {
                    let c = self.conns.get_mut(&conn_id).unwrap();
                    c.retries = c.retries.saturating_add(1);
                    c.retries > MAX_RETRIES
                };
                if exhausted {
                    self.abort_with_rst(conn_id, actions, &mut emit);
                    continue;
                }
                let state = self.conns[&conn_id].state;
                if state == TcpState::SynReceived {
                    let c = self.conns.get_mut(&conn_id).unwrap();
                    c.rto = (c.rto * 2).min(MAX_RTO);
                    c.rto_deadline = Some(now + c.rto);
                    let syn_wscale = if c.peer_sent_wscale {
                        Some(c.local_wscale)
                    } else {
                        None
                    };
                    let n = build_tcp_packet(
                        &mut self.pkt_buf,
                        c.key.remote_ip,
                        c.key.guest_ip,
                        c.key.remote_port,
                        c.key.guest_port,
                        c.iss,
                        c.rcv_nxt,
                        TCP_SYN | TCP_ACK,
                        65535,
                        Some((c.local_mss, syn_wscale)),
                        &[],
                    );
                    if n > 0 {
                        emit(&self.pkt_buf[..n]);
                    }
                } else {
                    {
                        let c = self.conns.get_mut(&conn_id).unwrap();
                        c.rto = (c.rto * 2).min(MAX_RTO);
                        c.rto_deadline = Some(now + c.rto);
                    }
                    self.retransmit_first_segment(conn_id, now, &mut emit);
                }
                continue;
            }

            if persist_due {
                self.send_persist_probe(conn_id, now, &mut emit);
            }
        }

        let mut next = self.last_periodic_reclaim + IDLE_BUF_RECLAIM_AGE;
        for c in self.conns.values() {
            for dl in [c.rto_deadline, c.persist_deadline, c.state_deadline]
                .into_iter()
                .flatten()
            {
                if dl < next {
                    next = dl;
                }
            }
            if (c.upstream_read_paused && !c.host_eof) || !c.pending_banner.is_empty() {
                let wake = now + Duration::from_millis(20);
                if wake < next {
                    next = wake;
                }
            }
        }
        self.next_tick_at = next;
    }

    pub fn next_timer_timeout_ms(&self, now: Instant) -> i32 {
        let rem = self.next_tick_at.saturating_duration_since(now);
        (rem.as_millis() as i32).clamp(1, 500)
    }

    fn emit_send_window<F: FnMut(&[u8])>(&mut self, conn_id: u64, now: Instant, emit: &mut F) {
        let budget_avail = self.budget.available();
        loop {
            let Some(c) = self.conns.get_mut(&conn_id) else {
                return;
            };
            if !matches!(c.state, TcpState::Established | TcpState::CloseWait) {
                return;
            }
            let in_flight = c.in_flight_data();
            let unsent = c.tx_buf.len().saturating_sub(in_flight);
            let wnd_rem = (c.snd_wnd as usize).saturating_sub(in_flight);

            if unsent > 0 && wnd_rem > 0 {
                let seg_len = unsent.min(wnd_rem).min(c.peer_mss as usize);
                let copied = c
                    .tx_buf
                    .copy_from_offset(in_flight, &mut self.payload_scratch[..seg_len]);
                let is_last_unsent = copied == unsent;
                let send_fin_now =
                    is_last_unsent && c.host_eof && c.pending_banner.is_empty() && !c.fin_sent;

                let mut flags = TCP_ACK;
                if is_last_unsent {
                    flags |= TCP_PSH;
                }
                if send_fin_now {
                    flags |= TCP_FIN;
                }

                let win = c.compute_receive_window(budget_avail);
                c.record_advertised_window(win);
                let seq = c.snd_nxt;
                let ack = c.rcv_nxt;
                let key = c.key;

                c.snd_nxt = c.snd_nxt.wrapping_add(copied as u32);
                if send_fin_now {
                    c.fin_sent = true;
                    c.fin_seq = c.snd_nxt;
                    c.snd_nxt = c.snd_nxt.wrapping_add(1);
                    c.state = if c.state == TcpState::CloseWait {
                        TcpState::LastAck
                    } else {
                        TcpState::FinWait1
                    };
                }
                c.ack_pending = false;
                c.unacked_segs = 0;
                let mut armed_rto = None;
                if c.rto_deadline.is_none() {
                    let dl = now + c.rto;
                    c.rto_deadline = Some(dl);
                    armed_rto = Some(dl);
                }
                c.persist_deadline = None;
                c.persist_probe_sent = false;
                if let Some(dl) = armed_rto {
                    self.note_deadline(dl);
                }

                let n = build_tcp_packet(
                    &mut self.pkt_buf,
                    key.remote_ip,
                    key.guest_ip,
                    key.remote_port,
                    key.guest_port,
                    seq,
                    ack,
                    flags,
                    win,
                    None,
                    &self.payload_scratch[..copied],
                );
                if n > 0 {
                    emit(&self.pkt_buf[..n]);
                }
                continue;
            }

            if unsent == 0 && c.host_eof && c.pending_banner.is_empty() && !c.fin_sent {
                let win = c.compute_receive_window(budget_avail);
                c.record_advertised_window(win);
                let seq = c.snd_nxt;
                let ack = c.rcv_nxt;
                let key = c.key;

                c.fin_sent = true;
                c.fin_seq = seq;
                c.snd_nxt = seq.wrapping_add(1);
                c.state = if c.state == TcpState::CloseWait {
                    TcpState::LastAck
                } else {
                    TcpState::FinWait1
                };
                c.ack_pending = false;
                c.unacked_segs = 0;
                let mut armed_rto = None;
                if c.rto_deadline.is_none() {
                    let dl = now + c.rto;
                    c.rto_deadline = Some(dl);
                    armed_rto = Some(dl);
                }
                if let Some(dl) = armed_rto {
                    self.note_deadline(dl);
                }

                let n = build_tcp_packet(
                    &mut self.pkt_buf,
                    key.remote_ip,
                    key.guest_ip,
                    key.remote_port,
                    key.guest_port,
                    seq,
                    ack,
                    TCP_FIN | TCP_ACK,
                    win,
                    None,
                    &[],
                );
                if n > 0 {
                    emit(&self.pkt_buf[..n]);
                }
                return;
            }

            if unsent > 0 && c.snd_wnd == 0 && in_flight == 0 && c.persist_deadline.is_none() {
                let dl = now + c.persist_rto;
                c.persist_deadline = Some(dl);
                self.note_deadline(dl);
            }
            return;
        }
    }

    fn retransmit_first_segment<F: FnMut(&[u8])>(
        &mut self,
        conn_id: u64,
        _now: Instant,
        emit: &mut F,
    ) {
        let budget_avail = self.budget.available();
        let Some(c) = self.conns.get_mut(&conn_id) else {
            return;
        };
        let in_flight = c.in_flight_data();
        let win = c.compute_receive_window(budget_avail);
        c.record_advertised_window(win);
        let key = c.key;
        let seq = c.snd_una;
        let ack = c.rcv_nxt;

        if in_flight > 0 {
            let seg_len = in_flight.min(c.peer_mss as usize);
            let copied = c
                .tx_buf
                .copy_from_offset(0, &mut self.payload_scratch[..seg_len]);
            let mut flags = TCP_ACK;
            if c.fin_sent && copied == in_flight {
                flags |= TCP_FIN;
            }
            let n = build_tcp_packet(
                &mut self.pkt_buf,
                key.remote_ip,
                key.guest_ip,
                key.remote_port,
                key.guest_port,
                seq,
                ack,
                flags,
                win,
                None,
                &self.payload_scratch[..copied],
            );
            if n > 0 {
                emit(&self.pkt_buf[..n]);
            }
        } else if c.fin_sent {
            let n = build_tcp_packet(
                &mut self.pkt_buf,
                key.remote_ip,
                key.guest_ip,
                key.remote_port,
                key.guest_port,
                c.fin_seq,
                ack,
                TCP_FIN | TCP_ACK,
                win,
                None,
                &[],
            );
            if n > 0 {
                emit(&self.pkt_buf[..n]);
            }
        }
    }

    fn send_persist_probe<F: FnMut(&[u8])>(&mut self, conn_id: u64, now: Instant, emit: &mut F) {
        let budget_avail = self.budget.available();
        let Some(c) = self.conns.get_mut(&conn_id) else {
            return;
        };
        if c.snd_wnd > 0 || c.unsent_data() == 0 {
            c.persist_deadline = None;
            return;
        }
        let in_flight = c.in_flight_data();
        let copied = c
            .tx_buf
            .copy_from_offset(in_flight, &mut self.payload_scratch[..1]);
        if copied == 0 {
            c.persist_deadline = None;
            return;
        }
        let win = c.compute_receive_window(budget_avail);
        c.record_advertised_window(win);
        c.persist_probe_sent = true;
        c.persist_rto = (c.persist_rto * 2).min(MAX_PERSIST_RTO);
        c.persist_deadline = Some(now + c.persist_rto);

        let n = build_tcp_packet(
            &mut self.pkt_buf,
            c.key.remote_ip,
            c.key.guest_ip,
            c.key.remote_port,
            c.key.guest_port,
            c.snd_nxt,
            c.rcv_nxt,
            TCP_ACK,
            win,
            None,
            &self.payload_scratch[..1],
        );
        if n > 0 {
            emit(&self.pkt_buf[..n]);
        }
    }

    fn emit_ack<F: FnMut(&[u8])>(&mut self, conn_id: u64, emit: &mut F) {
        let budget_avail = self.budget.available();
        let Some(c) = self.conns.get_mut(&conn_id) else {
            return;
        };
        let win = c.compute_receive_window(budget_avail);
        c.record_advertised_window(win);
        c.ack_pending = false;
        c.unacked_segs = 0;

        let n = build_tcp_packet(
            &mut self.pkt_buf,
            c.key.remote_ip,
            c.key.guest_ip,
            c.key.remote_port,
            c.key.guest_port,
            c.snd_nxt,
            c.rcv_nxt,
            TCP_ACK,
            win,
            None,
            &[],
        );
        if n > 0 {
            emit(&self.pkt_buf[..n]);
        }
    }

    fn evict_oldest_time_wait(&mut self, actions: &mut Vec<EngineAction>) -> bool {
        let oldest = self
            .conns
            .iter()
            .filter(|(_, c)| c.state == TcpState::TimeWait)
            .min_by_key(|(_, c)| c.last_active)
            .map(|(&id, _)| id);
        if let Some(id) = oldest {
            self.remove_conn(id, actions);
            true
        } else {
            false
        }
    }

    pub fn remove_conn(&mut self, conn_id: u64, actions: &mut Vec<EngineAction>) {
        if let Some(mut c) = self.conns.remove(&conn_id) {
            self.flow_to_id.remove(&c.key);
            c.rx_buf.release_all(&mut self.budget);
            c.tx_buf.release_all(&mut self.budget);
            let fd = c.upstream_fd.take();
            let h2_stream_id = c.h2_stream_id.take();
            if fd.is_some() || h2_stream_id.is_some() {
                actions.push(EngineAction::CloseUpstream {
                    conn_id,
                    fd,
                    h2_stream_id,
                });
            }
        }
    }
}

pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub fn parse_http_status(headers: &[u8]) -> Option<u16> {
    let first_line = headers
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .unwrap_or(&[]);
    let rest = first_line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| first_line.strip_prefix(b"HTTP/1.0 "))?;
    if rest.len() < 3 {
        return None;
    }
    let code_str = std::str::from_utf8(&rest[..3]).ok()?;
    let code = code_str.parse::<u16>().ok()?;
    if rest.len() == 3 || rest[3] == b' ' {
        Some(code)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse_ip, parse_tcp};
    use std::net::Ipv4Addr;

    const GUEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254));
    const REMOTE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));

    #[test]
    fn resolves_hostname_for_connect_and_skips_interim_1xx() {
        let now = Instant::now();
        let mut engine = TcpEngine::new(1500, UpstreamMode::Http1, now);
        let mut actions = Vec::new();
        let mut out = Vec::new();

        let syn = ParsedTcp {
            src_port: 40000,
            dst_port: 443,
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            mss: Some(1460),
            wscale: Some(7),
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| Some("api.example.com".to_string()),
            &mut actions,
            |pkt| out.push(pkt.to_vec()),
        );
        // SYN+ACK is deferred until the boundary accepts CONNECT.
        assert!(out.is_empty());
        assert_eq!(
            actions,
            vec![EngineAction::OpenUpstream {
                conn_id: 1,
                host: "api.example.com".to_string(),
                port: 443
            }]
        );
        let req = std::str::from_utf8(&engine.get(1).unwrap().handshake_tx).unwrap();
        assert_eq!(
            req,
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n"
        );

        // 102 Processing followed by 200 OK + trailing banner bytes emits SYN+ACK first.
        actions.clear();
        engine.on_upstream_handshake_bytes(
            1,
            b"HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 200 Connection Established\r\n\r\nbanner",
            now,
            &mut actions,
            |pkt| out.push(pkt.to_vec()),
        );
        assert_eq!(engine.get(1).unwrap().upstream_state, UpstreamState::Open);
        assert_eq!(out.len(), 1);

        let ip = parse_ip(&out[0]).unwrap();
        let synack = parse_tcp(ip.payload).unwrap();
        assert_eq!(synack.flags, TCP_SYN | TCP_ACK);
        let ack = ParsedTcp {
            src_port: 40000,
            dst_port: 443,
            seq: 1001,
            ack: synack.seq.wrapping_add(1),
            flags: TCP_ACK,
            window: 512,
            mss: None,
            wscale: None,
            payload: b"hello",
        };
        actions.clear();
        let mut emitted = Vec::new();
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &ack,
            now,
            |_, _| None,
            &mut actions,
            |pkt| emitted.push(pkt.to_vec()),
        );
        assert!(actions.contains(&EngineAction::FlushUpstream { conn_id: 1 }));
        assert!(emitted.iter().any(|p| {
            let ip = parse_ip(p).unwrap();
            let t = parse_tcp(ip.payload).unwrap();
            t.payload == b"banner"
        }));
    }

    #[test]
    fn unmapped_target_sends_stateless_rst() {
        let now = Instant::now();
        let mut engine = TcpEngine::new(1500, UpstreamMode::Http1, now);
        let mut actions = Vec::new();
        let mut out = Vec::new();

        let syn = ParsedTcp {
            src_port: 40000,
            dst_port: 80,
            seq: 500,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            mss: Some(1460),
            wscale: None,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| None,
            &mut actions,
            |pkt| out.push(pkt.to_vec()),
        );
        assert!(actions.is_empty());
        assert_eq!(out.len(), 1);
        let ip = parse_ip(&out[0]).unwrap();
        let tcp = parse_tcp(ip.payload).unwrap();
        assert_eq!(tcp.flags, TCP_RST | TCP_ACK);
    }

    #[test]
    fn boundary_refusal_before_synack_sends_rst_ack_for_connect_failure() {
        let now = Instant::now();
        let mut engine = TcpEngine::new(1500, UpstreamMode::Http1, now);
        let mut actions = Vec::new();
        let mut out = Vec::new();

        let syn = ParsedTcp {
            src_port: 40001,
            dst_port: 9999,
            seq: 2000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            mss: Some(1460),
            wscale: None,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| Some("echo.microvm.local".to_string()),
            &mut actions,
            |pkt| out.push(pkt.to_vec()),
        );
        assert!(out.is_empty());

        actions.clear();
        engine.on_upstream_handshake_bytes(
            1,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            now,
            &mut actions,
            |pkt| out.push(pkt.to_vec()),
        );
        assert!(engine.get(1).is_none());
        assert_eq!(out.len(), 1);
        let ip = parse_ip(&out[0]).unwrap();
        let tcp = parse_tcp(ip.payload).unwrap();
        assert_eq!(tcp.flags, TCP_RST | TCP_ACK);
        assert_eq!(tcp.seq, 0);
        assert_eq!(tcp.ack, 2001);
    }
}
