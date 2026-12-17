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

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use crate::packet::{
    build_tcp_header, ParsedTcp, MAX_TCP_HDR_BUF, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN,
};
use crate::sys::{format_host_port_str, random_u32, random_u64, readv_two_uninit};

pub const MAX_TCP_CONNS: usize = 1024;
pub const MAX_TOTAL_BUFFER_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CONN_BUF_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_H2_INFLIGHT_TX_BYTES: usize = 1024 * 1024;
pub const MAX_OOO_SEGMENTS: usize = 512;
pub const MAX_OOO_BYTES: usize = 2 * 1024 * 1024;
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
pub const MAX_INTERIM_RESPONSES: usize = 8;
const MAX_DIRECT_READ_BYTES: usize = 512 * 1024;

const BUF_TIERS: [usize; 5] = [
    16 * 1024,
    64 * 1024,
    256 * 1024,
    1024 * 1024,
    MAX_CONN_BUF_BYTES,
];

// Fast keyed non-cryptographic hasher (FxHash seeded per instance via getrandom).
#[derive(Clone, Copy)]
pub struct FastBuildHasher {
    seed: u64,
}

impl FastBuildHasher {
    pub fn new() -> Self {
        Self { seed: random_u64() }
    }
}

impl Default for FastBuildHasher {
    fn default() -> Self {
        Self::new()
    }
}

pub struct FastHasher {
    hash: u64,
}

impl FastHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    fn add_word(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            self.add_word(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64;
            self.add_word(word);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as u64;
            self.add_word(word);
            bytes = &bytes[2..];
        }
        if !bytes.is_empty() {
            self.add_word(bytes[0] as u64);
        }
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_word(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_word(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_word(i as u64);
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher { hash: self.seed }
    }
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectWriteResult {
    Written(usize),
    WouldBlock,
    Fallback,
    Error,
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
    ArmUpstreamWrite {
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
        graceful: bool,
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

/// Power-of-two ring buffer backed by `MaybeUninit<u8>` to avoid zero-filling multi-MiB buffers on growth.
#[derive(Default)]
pub struct RingBuf {
    data: Vec<MaybeUninit<u8>>,
    head: usize,
    len: usize,
}

impl RingBuf {
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.data.len()
    }

    #[inline]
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
        self.grow_to(target_cap, budget)
    }

    fn grow_to(&mut self, target_cap: usize, budget: &mut BufferBudget) -> bool {
        let old_cap = self.data.len();
        if target_cap <= old_cap {
            return true;
        }
        let delta = target_cap - old_cap;
        if !budget.try_reserve(delta) {
            return false;
        }
        let mut new_data: Vec<MaybeUninit<u8>> = Vec::with_capacity(target_cap);
        // SAFETY: `MaybeUninit<u8>` requires no initialization; we only read bytes within `head..head+len`.
        unsafe {
            new_data.set_len(target_cap);
        }
        let (a, b) = self.readable_slices();
        if !a.is_empty() {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    a.as_ptr(),
                    new_data.as_mut_ptr().cast::<u8>(),
                    a.len(),
                );
            }
        }
        if !b.is_empty() {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    b.as_ptr(),
                    new_data.as_mut_ptr().add(a.len()).cast::<u8>(),
                    b.len(),
                );
            }
        }
        self.data = new_data;
        self.head = 0;
        true
    }

    /// Ensures at least one tier of writable space is available without over-allocating small flows.
    pub fn ensure_read_space(&mut self, desired_min: usize, budget: &mut BufferBudget) -> usize {
        if self.data.is_empty() {
            let _ = self.grow_to(BUF_TIERS[0], budget);
            return self.free_space();
        }
        if self.free_space() < desired_min && self.data.len() < MAX_CONN_BUF_BYTES {
            let next_tier = BUF_TIERS
                .iter()
                .copied()
                .find(|&t| t > self.data.len() && t.saturating_sub(self.len) >= desired_min)
                .or_else(|| BUF_TIERS.iter().copied().find(|&t| t > self.data.len()));
            if let Some(target) = next_tier {
                let _ = self.grow_to(target, budget);
            }
        }
        self.free_space()
    }

    pub fn push(&mut self, bytes: &[u8], budget: &mut BufferBudget) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if !self.ensure_space(bytes.len(), budget) {
            return false;
        }
        self.push_unchecked(bytes);
        true
    }

    /// Pushes as many bytes as fit into current or grown capacity, returning the count accepted.
    pub fn push_partial(&mut self, bytes: &[u8], budget: &mut BufferBudget) -> usize {
        if bytes.is_empty() {
            return 0;
        }
        if self.free_space() < bytes.len() {
            let _ = self.ensure_space(bytes.len(), budget);
            if self.free_space() < bytes.len() {
                // Grow to the largest tier the budget allows.
                let max_cap = self.data.len().saturating_add(budget.available());
                if let Some(&best) = BUF_TIERS.iter().rev().find(|&&t| t <= max_cap) {
                    let _ = self.grow_to(best, budget);
                }
            }
        }
        let take = bytes.len().min(self.free_space());
        if take > 0 {
            self.push_unchecked(&bytes[..take]);
        }
        take
    }

    #[inline]
    fn push_unchecked(&mut self, bytes: &[u8]) {
        let cap = self.data.len();
        let mask = cap - 1;
        let tail = (self.head + self.len) & mask;
        let first_len = bytes.len().min(cap - tail);
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.data.as_mut_ptr().add(tail).cast::<u8>(),
                first_len,
            );
            let rem = bytes.len() - first_len;
            if rem > 0 {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(first_len),
                    self.data.as_mut_ptr().cast::<u8>(),
                    rem,
                );
            }
        }
        self.len += bytes.len();
    }

    #[inline]
    pub fn writable_slices(
        &mut self,
        max_len: usize,
    ) -> (&mut [MaybeUninit<u8>], &mut [MaybeUninit<u8>]) {
        let free = self.free_space().min(max_len);
        if free == 0 || self.data.is_empty() {
            return (&mut [], &mut []);
        }
        let cap = self.data.len();
        let mask = cap - 1;
        let tail = (self.head + self.len) & mask;
        let first_len = free.min(cap - tail);
        let second_len = free - first_len;
        if second_len == 0 {
            (&mut self.data[tail..tail + first_len], &mut [])
        } else {
            let (left, right) = self.data.split_at_mut(tail);
            (&mut right[..first_len], &mut left[..second_len])
        }
    }

    /// Marks `n` bytes written into the slices returned by `writable_slices` as initialized.
    ///
    /// # Safety
    /// Caller must have initialized the first `n` bytes of the slices returned by `writable_slices`.
    #[inline]
    pub unsafe fn advance_write(&mut self, n: usize) {
        debug_assert!(n <= self.free_space());
        self.len += n;
    }

    #[inline]
    pub fn readable_slices(&self) -> (&[u8], &[u8]) {
        self.readable_slices_from(0, self.len)
    }

    #[inline]
    pub fn readable_slices_from(&self, offset: usize, max_len: usize) -> (&[u8], &[u8]) {
        if offset >= self.len || max_len == 0 || self.data.is_empty() {
            return (&[], &[]);
        }
        let avail = (self.len - offset).min(max_len);
        let cap = self.data.len();
        let mask = cap - 1;
        let start = (self.head + offset) & mask;
        let first_len = avail.min(cap - start);
        let second_len = avail - first_len;
        // SAFETY: All `self.len` bytes starting at `self.head` (wrapping mod `cap`) are initialized.
        unsafe {
            let first =
                std::slice::from_raw_parts(self.data.as_ptr().add(start).cast::<u8>(), first_len);
            let second = if second_len > 0 {
                std::slice::from_raw_parts(self.data.as_ptr().cast::<u8>(), second_len)
            } else {
                &[]
            };
            (first, second)
        }
    }

    #[inline]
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
    pub queue_idx: usize,
    pub tun_fd: RawFd,
    pub state: TcpState,
    pub upstream_state: UpstreamState,
    pub upstream_fd: Option<RawFd>,
    pub registered_events: u32,
    pub h2_stream_id: Option<u32>,
    pub in_h2_tx_queue: bool,
    pub h2_inflight_tx_bytes: usize,
    pub upstream_connecting: bool,
    pub upstream_read_paused: bool,

    pub handshake_tx: Vec<u8>,
    pub handshake_tx_off: usize,
    pub handshake_rx: Vec<u8>,
    pub interim_count: usize,
    /// Strict FIFO overflow queue when `tx_buf` is full; new data never bypasses it.
    pub overflow_tx: VecDeque<u8>,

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
    pub peer_sack_perm: bool,

    pub rx_buf: RingBuf,
    pub tx_buf: RingBuf,

    ooo: BTreeMap<u32, OooSegment>,
    ooo_bytes: usize,
    last_ooo_block: Option<(u32, u32)>,

    pub guest_fin_received: bool,
    pub host_eof: bool,
    pub fin_sent: bool,
    pub fin_seq: u32,
    pub ack_pending: bool,
    pub unacked_bytes: usize,
    pub h2_tx_acked_since_credit: u32,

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
    #[inline]
    pub fn in_flight_data(&self) -> usize {
        let diff = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        if self.fin_sent && diff > 0 {
            diff - 1
        } else {
            diff
        }
    }

    #[inline]
    pub fn unsent_data(&self) -> usize {
        self.tx_buf.len().saturating_sub(self.in_flight_data())
    }

    #[inline]
    fn all_upload_sent(&self) -> bool {
        self.rx_buf.is_empty() && self.h2_inflight_tx_bytes == 0
    }

    #[inline]
    pub fn wants_upstream_write(&self) -> bool {
        if self.upstream_connecting {
            return true;
        }
        if self.handshake_tx_off < self.handshake_tx.len() {
            return true;
        }
        self.upstream_state == UpstreamState::Open && !self.rx_buf.is_empty()
    }

    #[inline]
    pub fn wants_upstream_read(&self) -> bool {
        if self.upstream_connecting || self.host_eof || self.upstream_state == UpstreamState::Closed
        {
            return false;
        }
        if self.upstream_state == UpstreamState::Connecting {
            return true;
        }
        !self.upstream_read_paused && self.overflow_tx.is_empty()
    }

    #[inline]
    pub fn has_pending_handshake_write(&self) -> bool {
        self.handshake_tx_off < self.handshake_tx.len()
    }

    #[inline]
    fn compute_receive_window(&self, budget_avail: usize, max_cap: usize) -> u16 {
        let allowed_cap = max_cap.min(self.rx_buf.capacity().saturating_add(budget_avail));
        let used = self.rx_buf.len().saturating_add(self.h2_inflight_tx_bytes);
        let mut raw_avail = allowed_cap.saturating_sub(used);
        if self.local_wscale == 0 {
            raw_avail = raw_avail.min(65535);
        }
        let desired_edge = self.rcv_nxt.wrapping_add(raw_avail as u32);
        let right_edge = if seq_gt(desired_edge, self.rcv_adv_edge) {
            desired_edge
        } else {
            self.rcv_adv_edge
        };
        let eff_wnd = right_edge.wrapping_sub(self.rcv_nxt).min(max_cap as u32);
        let scaled = if self.local_wscale == 0 {
            eff_wnd.min(65535)
        } else {
            (eff_wnd >> self.local_wscale).min(65535)
        };
        scaled as u16
    }

    #[inline]
    fn record_advertised_window(&mut self, win_field: u16) {
        self.last_advertised_win = win_field;
        let bytes = (win_field as u32) << self.local_wscale;
        let edge = self.rcv_nxt.wrapping_add(bytes);
        if seq_gt(edge, self.rcv_adv_edge) {
            self.rcv_adv_edge = edge;
        }
    }

    fn build_sack_blocks(&self) -> ([(u32, u32); 3], usize) {
        let mut out = [(0u32, 0u32); 3];
        if !self.peer_sack_perm || self.ooo.is_empty() {
            return (out, 0);
        }
        // Merge contiguous/overlapping OOO intervals in sequence-number order relative to rcv_nxt.
        let base = self.rcv_nxt;
        let mut intervals: Vec<(u32, u32)> = Vec::with_capacity(self.ooo.len().min(32));
        for (&seq, seg) in &self.ooo {
            if seg.data.is_empty() {
                continue;
            }
            let start = seq.wrapping_sub(base);
            let end = start.wrapping_add(seg.data.len() as u32);
            intervals.push((start, end));
        }
        if intervals.is_empty() {
            return (out, 0);
        }
        intervals.sort_unstable_by_key(|&(s, _)| s);
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
        for (s, e) in intervals {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    if e > last.1 {
                        last.1 = e;
                    }
                    continue;
                }
            }
            merged.push((s, e));
        }

        let mut count = 0usize;
        // RFC 2018: place the block containing the most recently received OOO segment first.
        if let Some((recent_l, _)) = self.last_ooo_block {
            let rel = recent_l.wrapping_sub(base);
            if let Some(pos) = merged.iter().position(|&(s, e)| rel >= s && rel < e) {
                let (s, e) = merged.remove(pos);
                out[count] = (base.wrapping_add(s), base.wrapping_add(e));
                count += 1;
            }
        }
        for (s, e) in merged {
            if count >= 3 {
                break;
            }
            out[count] = (base.wrapping_add(s), base.wrapping_add(e));
            count += 1;
        }
        (out, count)
    }
}

struct SlabSlot {
    gen: u32,
    conn: Option<TcpConn>,
}

struct ConnSlab {
    slots: Vec<SlabSlot>,
    free: Vec<usize>,
    len: usize,
    next_gen: u32,
}

impl ConnSlab {
    fn with_capacity(cap: usize) -> Self {
        Self {
            slots: Vec::with_capacity(cap),
            free: Vec::with_capacity(cap),
            len: 0,
            next_gen: 1,
        }
    }

    #[inline]
    fn encode_id(idx: usize, gen: u32) -> u64 {
        ((gen as u64) << 16) | (idx as u64)
    }

    #[inline]
    fn decode_id(id: u64) -> (usize, u32) {
        ((id & 0xFFFF) as usize, (id >> 16) as u32)
    }

    fn insert(&mut self, conn: TcpConn) -> u64 {
        let gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.len += 1;
        if let Some(idx) = self.free.pop() {
            let slot = &mut self.slots[idx];
            slot.gen = gen;
            slot.conn = Some(conn);
            Self::encode_id(idx, gen)
        } else {
            let idx = self.slots.len();
            self.slots.push(SlabSlot {
                gen,
                conn: Some(conn),
            });
            Self::encode_id(idx, gen)
        }
    }

    #[inline]
    fn get(&self, id: u64) -> Option<&TcpConn> {
        let (idx, gen) = Self::decode_id(id);
        let slot = self.slots.get(idx)?;
        if slot.gen == gen {
            slot.conn.as_ref()
        } else {
            None
        }
    }

    #[inline]
    fn get_mut(&mut self, id: u64) -> Option<&mut TcpConn> {
        let (idx, gen) = Self::decode_id(id);
        let slot = self.slots.get_mut(idx)?;
        if slot.gen == gen {
            slot.conn.as_mut()
        } else {
            None
        }
    }

    fn remove(&mut self, id: u64) -> Option<TcpConn> {
        let (idx, gen) = Self::decode_id(id);
        let slot = self.slots.get_mut(idx)?;
        if slot.gen == gen {
            if let Some(conn) = slot.conn.take() {
                slot.gen = 0;
                self.free.push(idx);
                self.len -= 1;
                return Some(conn);
            }
        }
        None
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    fn values(&self) -> impl Iterator<Item = &TcpConn> {
        self.slots.iter().filter_map(|s| s.conn.as_ref())
    }

    fn values_mut(&mut self) -> impl Iterator<Item = &mut TcpConn> {
        self.slots.iter_mut().filter_map(|s| s.conn.as_mut())
    }

    fn iter_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(idx, s)| s.conn.as_ref().map(|_| Self::encode_id(idx, s.gen)))
    }
}

pub struct TcpEngine {
    mtu: u16,
    mode: UpstreamMode,
    vnet_hdr: bool,
    track_h2_inflight_tx: bool,
    conns: ConnSlab,
    flow_to_id: HashMap<FlowKey, u64, FastBuildHasher>,
    last_flow: Option<(FlowKey, u64)>,
    pub budget: BufferBudget,
    ack_pending_ids: Vec<u64>,
    timer_ids: Vec<u64>,
    pub next_tick_at: Instant,
    last_periodic_reclaim: Instant,
}

impl TcpEngine {
    #[allow(dead_code)]
    pub fn new(mtu: u16, mode: UpstreamMode, now: Instant) -> Self {
        Self::new_with_vnet(mtu, mode, false, now)
    }

    pub fn new_with_vnet(mtu: u16, mode: UpstreamMode, vnet_hdr: bool, now: Instant) -> Self {
        Self {
            mtu,
            mode,
            vnet_hdr,
            track_h2_inflight_tx: false,
            conns: ConnSlab::with_capacity(0),
            flow_to_id: HashMap::with_hasher(FastBuildHasher::new()),
            last_flow: None,
            budget: BufferBudget::new(MAX_TOTAL_BUFFER_BYTES),
            ack_pending_ids: Vec::new(),
            timer_ids: Vec::new(),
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

    #[inline]
    pub fn get(&self, id: u64) -> Option<&TcpConn> {
        self.conns.get(id)
    }

    #[inline]
    pub fn get_mut(&mut self, id: u64) -> Option<&mut TcpConn> {
        self.conns.get_mut(id)
    }

    pub fn set_upstream_fd(&mut self, conn_id: u64, fd: RawFd, connected: bool) -> bool {
        if let Some(c) = self.conns.get_mut(conn_id) {
            c.upstream_fd = Some(fd);
            c.upstream_connecting = !connected;
            true
        } else {
            false
        }
    }

    pub fn set_h2_stream(&mut self, conn_id: u64, stream_id: u32) -> bool {
        if let Some(c) = self.conns.get_mut(conn_id) {
            c.h2_stream_id = Some(stream_id);
            c.upstream_connecting = false;
            true
        } else {
            false
        }
    }

    pub fn mark_upstream_open<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        let mut send_synack = None;
        let (has_rx, guest_fin) = match self.conns.get_mut(conn_id) {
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
                    send_synack = Some((
                        c.key,
                        c.iss,
                        c.rcv_nxt,
                        c.local_mss,
                        syn_wscale,
                        c.peer_sack_perm,
                        rto_dl,
                    ));
                }
                (!c.rx_buf.is_empty(), c.guest_fin_received)
            }
            None => return,
        };
        if let Some((key, iss, rcv_nxt, local_mss, syn_wscale, sack_perm, rto_dl)) = send_synack {
            self.note_deadline(rto_dl);
            let mut hdr = [0u8; MAX_TCP_HDR_BUF];
            let n = build_tcp_header(
                &mut hdr,
                self.vnet_hdr,
                0,
                key.remote_ip,
                key.guest_ip,
                key.remote_port,
                key.guest_port,
                iss,
                rcv_nxt,
                TCP_SYN | TCP_ACK,
                65535,
                Some((local_mss, syn_wscale, sack_perm)),
                &[],
                &[],
                &[],
            );
            if n > 0 {
                emit(&hdr[..n], &[], &[]);
            }
        }
        if has_rx {
            actions.push(EngineAction::FlushUpstream { conn_id });
        } else if guest_fin {
            let mut close_now = false;
            if let Some(c) = self.conns.get_mut(conn_id) {
                c.upstream_state = UpstreamState::ShutWr;
                close_now = c.host_eof && c.all_upload_sent();
            }
            actions.push(EngineAction::ShutdownUpstreamWrite { conn_id });
            if close_now {
                self.close_upstream_now(conn_id, actions);
            }
        }
    }

    fn close_upstream_now(&mut self, conn_id: u64, actions: &mut Vec<EngineAction>) {
        if let Some(c) = self.conns.get_mut(conn_id) {
            let had_h2 =
                self.mode == UpstreamMode::Http2 && c.upstream_state != UpstreamState::Closed;
            c.upstream_state = UpstreamState::Closed;
            c.upstream_connecting = false;
            c.upstream_read_paused = false;
            c.registered_events = 0;
            c.handshake_tx = Vec::new();
            c.handshake_tx_off = 0;
            c.handshake_rx = Vec::new();
            let fd = c.upstream_fd.take();
            let h2_stream_id = c.h2_stream_id.take();
            if fd.is_some() || h2_stream_id.is_some() || had_h2 {
                actions.push(EngineAction::CloseUpstream {
                    conn_id,
                    fd,
                    h2_stream_id,
                    graceful: true,
                });
            }
        }
    }

    pub fn on_upstream_hup(&mut self, conn_id: u64, actions: &mut Vec<EngineAction>) {
        let should_close = self
            .conns
            .get(conn_id)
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
            .get_mut(conn_id)
            .is_some_and(|c| c.rx_buf.push(bytes, &mut self.budget));
        if ok {
            return true;
        }
        self.reclaim_idle_buffers(now, true);
        self.conns
            .get_mut(conn_id)
            .is_some_and(|c| c.rx_buf.push(bytes, &mut self.budget))
    }

    fn push_tx_with_reclaim(&mut self, conn_id: u64, bytes: &[u8], now: Instant) -> bool {
        if bytes.is_empty() {
            return true;
        }
        let ok = self
            .conns
            .get_mut(conn_id)
            .is_some_and(|c| c.tx_buf.push(bytes, &mut self.budget));
        if ok {
            return true;
        }
        self.reclaim_idle_buffers(now, true);
        self.conns
            .get_mut(conn_id)
            .is_some_and(|c| c.tx_buf.push(bytes, &mut self.budget))
    }

    /// Zero-copy `readv` from an HTTP/1.1 upstream socket directly into `c.tx_buf`.
    /// Returns `Ok(Some(n))` on read (`0` = EOF), `Ok(None)` if `tx_buf` is full/paused.
    pub fn read_upstream_direct_into_tx(
        &mut self,
        conn_id: u64,
        fd: RawFd,
        max_cap: usize,
        now: Instant,
    ) -> io::Result<Option<usize>> {
        let Some(c) = self.conns.get_mut(conn_id) else {
            return Ok(None);
        };
        if !c.overflow_tx.is_empty() {
            c.upstream_read_paused = true;
            return Ok(None);
        }
        let desired_min = if c.tx_buf.capacity() == 0 {
            BUF_TIERS[0]
        } else {
            (c.tx_buf.capacity() / 2).clamp(16 * 1024, 256 * 1024)
        };
        let mut free = c.tx_buf.ensure_read_space(desired_min, &mut self.budget);
        if free == 0 {
            let cap = c.tx_buf.capacity();
            let len = c.tx_buf.len();
            if cap < MAX_CONN_BUF_BYTES && len < MAX_CONN_BUF_BYTES {
                self.reclaim_idle_buffers(now, true);
                if let Some(c2) = self.conns.get_mut(conn_id) {
                    free = c2.tx_buf.ensure_read_space(desired_min, &mut self.budget);
                }
            }
        }
        let Some(c) = self.conns.get_mut(conn_id) else {
            return Ok(None);
        };
        if free == 0 {
            c.upstream_read_paused = true;
            self.note_deadline(now + Duration::from_millis(20));
            return Ok(None);
        }

        let to_read = free.min(max_cap).min(MAX_DIRECT_READ_BYTES);
        let (w1, w2) = c.tx_buf.writable_slices(to_read);
        let n = readv_two_uninit(fd, w1, w2)?;
        if n > 0 {
            // SAFETY: `readv_two_uninit` initialized the first `n` bytes of `(w1, w2)`.
            unsafe {
                c.tx_buf.advance_write(n);
            }
            c.last_active = now;
            if c.tx_buf.len() >= MAX_CONN_BUF_BYTES {
                c.upstream_read_paused = true;
                self.note_deadline(now + Duration::from_millis(20));
            }
        }
        Ok(Some(n))
    }

    pub fn upstream_read_allowance(&mut self, conn_id: u64, now: Instant) -> usize {
        let (tx_len, tx_cap, has_overflow) = match self.conns.get(conn_id) {
            Some(c) => (
                c.tx_buf.len(),
                c.tx_buf.capacity(),
                !c.overflow_tx.is_empty(),
            ),
            None => return 0,
        };
        if has_overflow {
            return 0;
        }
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

    /// Drains as much of `overflow_tx` as fits into `tx_buf` in strict FIFO order.
    /// Returns true when `overflow_tx` is now completely empty.
    fn drain_overflow_into_tx(&mut self, conn_id: u64, now: Instant) -> bool {
        let has_overflow = self
            .conns
            .get(conn_id)
            .is_some_and(|c| !c.overflow_tx.is_empty());
        if !has_overflow {
            return true;
        }
        let mut reclaimed = false;
        loop {
            let Some(c) = self.conns.get_mut(conn_id) else {
                return true;
            };
            if c.overflow_tx.is_empty() {
                if c.tx_buf.len() < MAX_CONN_BUF_BYTES {
                    c.upstream_read_paused = false;
                }
                return true;
            }
            let pushed = {
                let (a, _b) = c.overflow_tx.as_slices();
                c.tx_buf.push_partial(a, &mut self.budget)
            };
            if pushed > 0 {
                c.overflow_tx.drain(..pushed);
                c.last_active = now;
                continue;
            }
            if !reclaimed {
                reclaimed = true;
                self.reclaim_idle_buffers(now, true);
                continue;
            }
            if let Some(c) = self.conns.get_mut(conn_id) {
                c.upstream_read_paused = true;
            }
            self.note_deadline(now + Duration::from_millis(20));
            return false;
        }
    }

    /// Queues upstream bytes strictly in FIFO order; returns false without reordering if `overflow_tx` is non-empty or `tx_buf` is full.
    #[allow(dead_code)]
    pub fn queue_upstream_data(&mut self, conn_id: u64, bytes: &[u8], now: Instant) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if !self.drain_overflow_into_tx(conn_id, now) {
            return false;
        }
        if !self.push_tx_with_reclaim(conn_id, bytes, now) {
            if let Some(c) = self.conns.get_mut(conn_id) {
                c.upstream_read_paused = true;
            }
            self.note_deadline(now + Duration::from_millis(20));
            return false;
        }
        if let Some(c) = self.conns.get_mut(conn_id) {
            c.last_active = now;
            if c.tx_buf.len() >= MAX_CONN_BUF_BYTES {
                c.upstream_read_paused = true;
                self.note_deadline(now + Duration::from_millis(20));
            }
        }
        true
    }

    /// Strict-FIFO queue for multiplexed protocols (HTTP/2) where bytes already read cannot be unread.
    /// Any bytes that do not fit in `tx_buf` are appended behind existing `overflow_tx` bytes.
    pub fn queue_upstream_data_or_overflow(&mut self, conn_id: u64, bytes: &[u8], now: Instant) {
        if bytes.is_empty() {
            return;
        }
        if self.drain_overflow_into_tx(conn_id, now) {
            if self.push_tx_with_reclaim(conn_id, bytes, now) {
                if let Some(c) = self.conns.get_mut(conn_id) {
                    c.last_active = now;
                    if c.tx_buf.len() >= MAX_CONN_BUF_BYTES {
                        c.upstream_read_paused = true;
                        self.note_deadline(now + Duration::from_millis(20));
                    }
                }
                return;
            }
            // Push whatever prefix fits into `tx_buf`, spill only the remaining suffix into `overflow_tx`.
            if let Some(c) = self.conns.get_mut(conn_id) {
                let accepted = c.tx_buf.push_partial(bytes, &mut self.budget);
                c.last_active = now;
                if accepted < bytes.len() {
                    c.overflow_tx.extend(&bytes[accepted..]);
                    c.upstream_read_paused = true;
                    self.note_deadline(now + Duration::from_millis(20));
                }
            }
            return;
        }
        // `overflow_tx` is still non-empty; append strictly to its tail so ordering is preserved.
        if let Some(c) = self.conns.get_mut(conn_id) {
            c.overflow_tx.extend(bytes);
            c.upstream_read_paused = true;
            c.last_active = now;
        }
        self.note_deadline(now + Duration::from_millis(20));
    }

    pub fn enable_h2_inflight_tracking(&mut self) {
        self.track_h2_inflight_tx = true;
    }

    pub fn has_conn_on_queue(&self, queue_idx: usize) -> bool {
        self.conns.values().any(|c| c.queue_idx == queue_idx)
    }

    #[inline]
    fn rx_window_cap(&self) -> usize {
        if self.track_h2_inflight_tx {
            MAX_H2_INFLIGHT_TX_BYTES
        } else {
            MAX_CONN_BUF_BYTES
        }
    }

    pub fn has_live_conn(&self) -> bool {
        self.conns.values().any(|c| {
            matches!(
                c.state,
                TcpState::SynPending | TcpState::SynReceived | TcpState::Established
            ) && !c.guest_fin_received
                && !c.host_eof
                && c.upstream_state != UpstreamState::Closed
        })
    }

    pub fn active_queue_indices(&self) -> Vec<usize> {
        let mut qs = Vec::new();
        for c in self.conns.values() {
            if !qs.contains(&c.queue_idx) {
                qs.push(c.queue_idx);
            }
        }
        qs
    }

    pub fn conns_with_pending_rx(&self) -> Vec<u64> {
        self.conns
            .iter_ids()
            .filter(|&id| {
                self.conns.get(id).is_some_and(|c| {
                    c.upstream_state == UpstreamState::Open && !c.rx_buf.is_empty()
                })
            })
            .collect()
    }

    pub fn set_conn_queue(&mut self, conn_id: u64, queue_idx: usize, tun_fd: RawFd) {
        if let Some(c) = self.conns.get_mut(conn_id) {
            c.queue_idx = queue_idx;
            c.tun_fd = tun_fd;
        }
    }

    pub fn on_h2_tx_acked<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        bytes: usize,
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        let mut emit_win_update = false;
        let mut close_upstream = false;
        let max_cap = self.rx_window_cap();
        if let Some(c) = self.conns.get_mut(conn_id) {
            c.h2_inflight_tx_bytes = c.h2_inflight_tx_bytes.saturating_sub(bytes);
            c.last_active = now;
            if c.all_upload_sent()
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
            let allowed_cap = max_cap.min(c.rx_buf.capacity().saturating_add(budget_avail));
            let new_win = c.compute_receive_window(budget_avail, max_cap);
            let old_bytes = (c.last_advertised_win as usize) << c.local_wscale;
            let new_bytes = (new_win as usize) << c.local_wscale;
            let mss = c.peer_mss as usize;
            if (c.last_advertised_win == 0
                && new_win > 0
                && (new_bytes >= mss || c.rx_buf.is_empty() || new_bytes >= allowed_cap / 2))
                || (old_bytes < 2 * mss && new_bytes >= old_bytes + 2 * mss)
                || new_bytes >= old_bytes + (max_cap / 4)
            {
                emit_win_update = true;
            }
        }
        if close_upstream {
            self.close_upstream_now(conn_id, actions);
        }
        if emit_win_update {
            self.emit_ack(conn_id, false, &mut emit);
        }
    }

    pub fn flush_send_window<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        now: Instant,
        mut emit: F,
    ) {
        self.emit_send_window(conn_id, now, true, &mut emit);
    }

    /// Emits only full maximum-size (GSO/MSS) segments, leaving any short tail in `tx_buf`
    /// so back-to-back socket reads coalesce instead of sending runt packets.
    pub fn flush_send_window_full_only<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        now: Instant,
        mut emit: F,
    ) {
        self.emit_send_window(conn_id, now, false, &mut emit);
    }

    pub fn send_stateless_rst<F: FnMut(&[u8], &[u8], &[u8])>(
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
        let mut hdr = [0u8; MAX_TCP_HDR_BUF];
        let n = build_tcp_header(
            &mut hdr,
            self.vnet_hdr,
            0,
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
            &[],
            &[],
        );
        if n > 0 {
            emit(&hdr[..n], &[], &[]);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_guest_segment<F, R, D>(
        &mut self,
        guest_ip: IpAddr,
        remote_ip: IpAddr,
        seg: &ParsedTcp<'_>,
        now: Instant,
        resolve_target: R,
        direct_write: D,
        actions: &mut Vec<EngineAction>,
        emit: F,
    ) where
        F: FnMut(&[u8], &[u8], &[u8]),
        R: FnOnce(IpAddr, u16) -> Option<String>,
        D: FnMut(u64, Option<RawFd>, Option<u32>, &[u8]) -> DirectWriteResult,
    {
        let key = FlowKey {
            guest_ip,
            guest_port: seg.src_port,
            remote_ip,
            remote_port: seg.dst_port,
        };

        let is_syn_only = (seg.flags & TCP_SYN) != 0 && (seg.flags & TCP_ACK) == 0;
        let existing_id = if let Some((last_key, last_id)) = self.last_flow {
            if last_key == key {
                Some(last_id)
            } else {
                let found = self.flow_to_id.get(&key).copied();
                if let Some(id) = found {
                    self.last_flow = Some((key, id));
                }
                found
            }
        } else {
            let found = self.flow_to_id.get(&key).copied();
            if let Some(id) = found {
                self.last_flow = Some((key, id));
            }
            found
        };

        if let Some(conn_id) = existing_id {
            let (state, rcv_nxt, old_snd_nxt) = match self.conns.get(conn_id) {
                Some(c) => (c.state, c.rcv_nxt, c.snd_nxt),
                None => {
                    self.last_flow = None;
                    self.flow_to_id.remove(&key);
                    return;
                }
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

            self.handle_existing_segment(conn_id, seg, now, direct_write, actions, emit);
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
    fn accept_syn<F: FnMut(&[u8], &[u8], &[u8])>(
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
            queue_idx: 0,
            tun_fd: -1,
            state: TcpState::SynPending,
            upstream_state: UpstreamState::Connecting,
            upstream_fd: None,
            registered_events: 0,
            h2_stream_id: None,
            in_h2_tx_queue: false,
            h2_inflight_tx_bytes: 0,
            upstream_connecting: true,
            upstream_read_paused: false,
            handshake_tx,
            handshake_tx_off: 0,
            handshake_rx: Vec::new(),
            interim_count: 0,
            overflow_tx: VecDeque::new(),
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
            peer_sack_perm: seg.sack_perm,
            rx_buf: RingBuf::default(),
            tx_buf: RingBuf::default(),
            ooo: BTreeMap::new(),
            ooo_bytes: 0,
            last_ooo_block: None,
            guest_fin_received: false,
            host_eof: false,
            fin_sent: false,
            fin_seq: 0,
            ack_pending: false,
            unacked_bytes: 0,
            h2_tx_acked_since_credit: 0,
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

        let conn_id = self.conns.insert(conn);
        self.flow_to_id.insert(key, conn_id);
        self.last_flow = Some((key, conn_id));
        self.note_deadline(dial_dl);
        let _ = &mut emit;

        actions.push(EngineAction::OpenUpstream {
            conn_id,
            host: target_host,
            port: key.remote_port,
        });
    }

    fn handle_existing_segment<F, D>(
        &mut self,
        conn_id: u64,
        seg: &ParsedTcp<'_>,
        now: Instant,
        mut direct_write: D,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) where
        F: FnMut(&[u8], &[u8], &[u8]),
        D: FnMut(u64, Option<RawFd>, Option<u32>, &[u8]) -> DirectWriteResult,
    {
        let Some(conn) = self.conns.get_mut(conn_id) else {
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
                let mut hdr = [0u8; MAX_TCP_HDR_BUF];
                let n = build_tcp_header(
                    &mut hdr,
                    self.vnet_hdr,
                    0,
                    conn.key.remote_ip,
                    conn.key.guest_ip,
                    conn.key.remote_port,
                    conn.key.guest_port,
                    conn.iss,
                    conn.rcv_nxt,
                    TCP_SYN | TCP_ACK,
                    65535,
                    Some((conn.local_mss, syn_wscale, conn.peer_sack_perm)),
                    &[],
                    &[],
                    &[],
                );
                if n > 0 {
                    emit(&hdr[..n], &[], &[]);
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
                self.emit_ack(conn_id, false, &mut emit);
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
                    let mut hdr = [0u8; MAX_TCP_HDR_BUF];
                    let n = build_tcp_header(
                        &mut hdr,
                        self.vnet_hdr,
                        0,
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
                        &[],
                        &[],
                    );
                    if n > 0 {
                        emit(&hdr[..n], &[], &[]);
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
                    conn.h2_tx_acked_since_credit = conn
                        .h2_tx_acked_since_credit
                        .saturating_add(data_acked as u32);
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
                        && conn.overflow_tx.is_empty()
                        && conn.tx_buf.len() <= MAX_CONN_BUF_BYTES / 2
                    {
                        conn.upstream_read_paused = false;
                        need_resume_read = true;
                    } else if conn.h2_stream_id.is_some()
                        && conn.h2_tx_acked_since_credit >= 512 * 1024
                    {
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
                                if conn.all_upload_sent() {
                                    close_upstream = true;
                                }
                            }
                            TcpState::LastAck => {
                                if conn.rx_buf.is_empty() {
                                    close_now = true;
                                } else {
                                    // Keep draining buffered guest upload bytes before dropping upstream.
                                    conn.state = TcpState::TimeWait;
                                    let dl = now + TIME_WAIT_TIMEOUT;
                                    conn.state_deadline = Some(dl);
                                    new_deadline = Some(new_deadline.map_or(dl, |d| d.min(dl)));
                                }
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
            self.emit_ack(conn_id, false, &mut emit);
            return;
        }
        if close_now {
            let graceful = self.conns.get(conn_id).is_some_and(|c| {
                c.rx_buf.is_empty()
                    && c.host_eof
                    && matches!(
                        c.upstream_state,
                        UpstreamState::ShutWr | UpstreamState::Closed
                    )
            });
            self.remove_conn_inner(conn_id, graceful, actions);
            return;
        }
        if close_upstream {
            self.close_upstream_now(conn_id, actions);
        }
        if self
            .conns
            .get(conn_id)
            .is_some_and(|c| !c.overflow_tx.is_empty())
            && self.drain_overflow_into_tx(conn_id, now)
        {
            need_resume_read = true;
        }
        if need_resume_read {
            actions.push(EngineAction::ResumeUpstreamRead { conn_id });
        }
        if trigger_fast_retransmit {
            self.retransmit_first_segment(conn_id, now, &mut emit);
        }

        let mut received_new_buffered_data = false;
        let mut arm_upstream_write_only = false;
        let mut immediate_dup_ack = false;
        let mut immediate_fin_ack = false;
        let seg_fin = (seg.flags & TCP_FIN) != 0;

        if !seg.payload.is_empty() || seg_fin {
            let (rcv_nxt, state, guest_fin, can_direct, up_fd, h2_sid) = {
                let c = self.conns.get(conn_id).unwrap();
                let direct_ok = c.rx_buf.is_empty()
                    && c.ooo.is_empty()
                    && c.upstream_state == UpstreamState::Open
                    && !c.upstream_connecting
                    && !c.has_pending_handshake_write()
                    && (!self.track_h2_inflight_tx
                        || c.h2_inflight_tx_bytes < MAX_H2_INFLIGHT_TX_BYTES + 256 * 1024);
                (
                    c.rcv_nxt,
                    c.state,
                    c.guest_fin_received,
                    direct_ok,
                    c.upstream_fd,
                    c.h2_stream_id,
                )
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
                    let mut new_bytes = &seg.payload[trim..];

                    if !new_bytes.is_empty() && can_direct {
                        match direct_write(conn_id, up_fd, h2_sid, new_bytes) {
                            DirectWriteResult::Written(k) if k > 0 => {
                                let track_inflight = self.track_h2_inflight_tx;
                                let c = self.conns.get_mut(conn_id).unwrap();
                                c.rcv_nxt = c.rcv_nxt.wrapping_add(k as u32);
                                c.unacked_bytes = c.unacked_bytes.saturating_add(k);
                                if track_inflight {
                                    c.h2_inflight_tx_bytes =
                                        c.h2_inflight_tx_bytes.saturating_add(k);
                                }
                                if !c.ack_pending {
                                    c.ack_pending = true;
                                    self.ack_pending_ids.push(conn_id);
                                }
                                if k < new_bytes.len() {
                                    // Partial write indicates socket send buffer is full; arm EPOLLOUT without retrying immediately.
                                    arm_upstream_write_only = true;
                                }
                                new_bytes = &new_bytes[k..];
                            }
                            DirectWriteResult::WouldBlock => {
                                arm_upstream_write_only = true;
                            }
                            DirectWriteResult::Error => {
                                self.abort_with_rst(conn_id, actions, emit);
                                return;
                            }
                            _ => {}
                        }
                    }

                    if !new_bytes.is_empty() {
                        if self.push_rx_with_reclaim(conn_id, new_bytes, now) {
                            let c = self.conns.get_mut(conn_id).unwrap();
                            c.rcv_nxt = c.rcv_nxt.wrapping_add(new_bytes.len() as u32);
                            c.unacked_bytes = c.unacked_bytes.saturating_add(new_bytes.len());
                            if !c.ack_pending {
                                c.ack_pending = true;
                                self.ack_pending_ids.push(conn_id);
                            }
                            received_new_buffered_data = true;
                        } else {
                            immediate_dup_ack = true;
                        }
                    }

                    let mut fin_now =
                        seg_fin && seq_le(seg_end, self.conns.get(conn_id).unwrap().rcv_nxt);

                    if !self.conns.get(conn_id).unwrap().ooo.is_empty() {
                        loop {
                            let next_seq = self.conns.get(conn_id).unwrap().rcv_nxt;
                            let candidate = self.conns.get(conn_id).and_then(|c| {
                                c.ooo
                                    .keys()
                                    .copied()
                                    .filter(|&k| seq_le(k, next_seq))
                                    .min_by(|a, b| (a.wrapping_sub(*b) as i32).cmp(&0))
                            });
                            let Some(k) = candidate else { break };
                            let entry =
                                self.conns.get_mut(conn_id).unwrap().ooo.remove(&k).unwrap();
                            {
                                let c = self.conns.get_mut(conn_id).unwrap();
                                c.ooo_bytes = c.ooo_bytes.saturating_sub(entry.data.len());
                            }
                            let entry_end = k.wrapping_add(entry.data.len() as u32);
                            if seq_gt(entry_end, next_seq) {
                                let trim_ooo = next_seq.wrapping_sub(k) as usize;
                                let slice = &entry.data[trim_ooo..];
                                if self.push_rx_with_reclaim(conn_id, slice, now) {
                                    let c = self.conns.get_mut(conn_id).unwrap();
                                    c.rcv_nxt = c.rcv_nxt.wrapping_add(slice.len() as u32);
                                    c.unacked_bytes = c.unacked_bytes.saturating_add(slice.len());
                                    if !c.ack_pending {
                                        c.ack_pending = true;
                                        self.ack_pending_ids.push(conn_id);
                                    }
                                    received_new_buffered_data = true;
                                } else {
                                    let rem = slice.to_vec();
                                    let rem_len = rem.len();
                                    let c = self.conns.get_mut(conn_id).unwrap();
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
                                let c = self.conns.get_mut(conn_id).unwrap();
                                c.ooo.clear();
                                c.ooo_bytes = 0;
                                c.last_ooo_block = None;
                                break;
                            }
                        }
                    }

                    if fin_now {
                        self.accept_guest_fin(conn_id, now, actions);
                        immediate_fin_ack = true;
                    }
                } else if seq_gt(seg.seq, rcv_nxt) {
                    let c = self.conns.get_mut(conn_id).unwrap();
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
                            if !seg.payload.is_empty() {
                                c.last_ooo_block = Some((seg.seq, seg_end));
                            }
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

        if received_new_buffered_data {
            let can_flush = self.conns.get(conn_id).is_some_and(|c| {
                c.upstream_state == UpstreamState::Open
                    && !c.upstream_connecting
                    && !c.has_pending_handshake_write()
            });
            if can_flush {
                if arm_upstream_write_only {
                    actions.push(EngineAction::ArmUpstreamWrite { conn_id });
                } else {
                    actions.push(EngineAction::FlushUpstream { conn_id });
                }
            }
        }

        self.emit_send_window(conn_id, now, true, &mut emit);

        if immediate_fin_ack || immediate_dup_ack {
            self.emit_ack(conn_id, immediate_dup_ack, &mut emit);
        } else if let Some(c) = self.conns.get(conn_id) {
            // Byte-based ACK pacing: 512 KiB mid-batch for GSO/jumbo (4 MiB window), 32 KiB for plain 1500B.
            // End-of-batch flush_pending_acks still immediately ACKs small bursts and slow start.
            let ack_thresh = if self.vnet_hdr || c.peer_mss >= 8192 {
                512 * 1024
            } else {
                (c.peer_mss as usize).saturating_mul(16).max(32 * 1024)
            };
            if c.unacked_bytes >= ack_thresh {
                self.emit_ack(conn_id, false, &mut emit);
            }
        }
    }

    fn accept_guest_fin(&mut self, conn_id: u64, now: Instant, actions: &mut Vec<EngineAction>) {
        let mut tw_deadline = None;
        let mut close_upstream = false;
        let mut do_shut_wr = false;

        if let Some(c) = self.conns.get_mut(conn_id) {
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
            if c.all_upload_sent()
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

    pub fn flush_pending_acks<F: FnMut(RawFd, &[u8], &[u8], &[u8])>(&mut self, mut emit: F) {
        let mut i = 0;
        while i < self.ack_pending_ids.len() {
            let id = self.ack_pending_ids[i];
            i += 1;
            if let Some(conn_tun_fd) = self
                .conns
                .get(id)
                .and_then(|c| c.ack_pending.then_some(c.tun_fd))
            {
                self.emit_ack(id, false, &mut |h, a, b| emit(conn_tun_fd, h, a, b));
            }
        }
        self.ack_pending_ids.clear();
    }

    pub fn on_rx_drained<F: FnMut(&[u8], &[u8], &[u8])>(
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

        if let Some(c) = self.conns.get_mut(conn_id) {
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

            if c.all_upload_sent()
                && (c.state == TcpState::TimeWait
                    || (c.host_eof
                        && matches!(
                            c.upstream_state,
                            UpstreamState::ShutWr | UpstreamState::Closed
                        )))
            {
                close_upstream = true;
            }

            let max_cap = if self.track_h2_inflight_tx {
                MAX_H2_INFLIGHT_TX_BYTES
            } else {
                MAX_CONN_BUF_BYTES
            };
            let budget_avail = self.budget.available();
            let allowed_cap = max_cap.min(c.rx_buf.capacity().saturating_add(budget_avail));
            let new_win = c.compute_receive_window(budget_avail, max_cap);
            let old_bytes = (c.last_advertised_win as usize) << c.local_wscale;
            let new_bytes = (new_win as usize) << c.local_wscale;
            let mss = c.peer_mss as usize;
            if (c.last_advertised_win == 0
                && new_win > 0
                && (new_bytes >= mss || c.rx_buf.is_empty() || new_bytes >= allowed_cap / 2))
                || (old_bytes < 2 * mss && new_bytes >= old_bytes + 2 * mss)
                || new_bytes >= old_bytes + (max_cap / 2)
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
            self.emit_ack(conn_id, false, &mut emit);
        }
    }

    pub fn on_upstream_handshake_bytes<F: FnMut(&[u8], &[u8], &[u8])>(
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

        if let Some(c) = self.conns.get_mut(conn_id) {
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
                self.queue_upstream_data_or_overflow(conn_id, &extra, now);
            }
            self.mark_upstream_open(conn_id, now, actions, &mut emit);
            self.emit_send_window(conn_id, now, true, &mut emit);
        }
    }

    pub fn on_upstream_eof<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        now: Instant,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        let is_connecting = self
            .conns
            .get(conn_id)
            .is_some_and(|c| c.upstream_state == UpstreamState::Connecting);
        if is_connecting {
            self.abort_with_rst(conn_id, actions, emit);
            return;
        }

        let mut close_upstream = false;
        if let Some(c) = self.conns.get_mut(conn_id) {
            c.host_eof = true;
            c.last_active = now;
            if c.all_upload_sent()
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
        self.emit_send_window(conn_id, now, true, &mut emit);
    }

    pub fn abort_with_rst<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        actions: &mut Vec<EngineAction>,
        mut emit: F,
    ) {
        if let Some(c) = self.conns.get(conn_id) {
            let seq = if c.state == TcpState::SynPending {
                0
            } else {
                c.snd_nxt
            };
            let mut hdr = [0u8; MAX_TCP_HDR_BUF];
            let n = build_tcp_header(
                &mut hdr,
                self.vnet_hdr,
                0,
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
                &[],
                &[],
            );
            if n > 0 {
                emit(&hdr[..n], &[], &[]);
            }
        }
        self.remove_conn(conn_id, actions);
    }

    pub fn tick<F: FnMut(RawFd, &[u8], &[u8], &[u8])>(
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
        self.timer_ids.extend(self.conns.iter_ids());
        let mut idx = 0;
        while idx < self.timer_ids.len() {
            let conn_id = self.timer_ids[idx];
            idx += 1;

            let Some(conn_tun_fd) = self.conns.get(conn_id).map(|c| c.tun_fd) else {
                continue;
            };
            // Always emit on each connection's own TUN queue so Linux tun_flow_update
            // does not steer the flow onto another worker's queue.
            let mut emit_conn = |h: &[u8], a: &[u8], b: &[u8]| emit(conn_tun_fd, h, a, b);

            let has_overflow = self
                .conns
                .get(conn_id)
                .is_some_and(|c| !c.overflow_tx.is_empty());
            if has_overflow {
                if self.drain_overflow_into_tx(conn_id, now) {
                    self.emit_send_window(conn_id, now, true, &mut emit_conn);
                    actions.push(EngineAction::ResumeUpstreamRead { conn_id });
                } else {
                    self.emit_send_window(conn_id, now, true, &mut emit_conn);
                }
            } else {
                let was_paused = self
                    .conns
                    .get(conn_id)
                    .is_some_and(|c| c.upstream_read_paused && !c.host_eof);
                if was_paused && self.upstream_read_allowance(conn_id, now) >= 16 * 1024 {
                    if let Some(c) = self.conns.get_mut(conn_id) {
                        c.upstream_read_paused = false;
                    }
                    actions.push(EngineAction::ResumeUpstreamRead { conn_id });
                }
            }

            let (expired_state, rto_due, persist_due) = match self.conns.get(conn_id) {
                Some(c) => (
                    c.state_deadline.is_some_and(|d| now >= d),
                    c.rto_deadline.is_some_and(|d| now >= d),
                    c.persist_deadline.is_some_and(|d| now >= d),
                ),
                None => continue,
            };

            if expired_state {
                let state = self.conns.get(conn_id).unwrap().state;
                if matches!(state, TcpState::FinWait2 | TcpState::SynPending) {
                    self.abort_with_rst(conn_id, actions, &mut emit_conn);
                } else {
                    self.remove_conn(conn_id, actions);
                }
                continue;
            }

            if rto_due {
                let exhausted = {
                    let c = self.conns.get_mut(conn_id).unwrap();
                    c.retries = c.retries.saturating_add(1);
                    c.retries > MAX_RETRIES
                };
                if exhausted {
                    self.abort_with_rst(conn_id, actions, &mut emit_conn);
                    continue;
                }
                let state = self.conns.get(conn_id).unwrap().state;
                if state == TcpState::SynReceived {
                    let c = self.conns.get_mut(conn_id).unwrap();
                    c.rto = (c.rto * 2).min(MAX_RTO);
                    c.rto_deadline = Some(now + c.rto);
                    let syn_wscale = if c.peer_sent_wscale {
                        Some(c.local_wscale)
                    } else {
                        None
                    };
                    let mut hdr = [0u8; MAX_TCP_HDR_BUF];
                    let n = build_tcp_header(
                        &mut hdr,
                        self.vnet_hdr,
                        0,
                        c.key.remote_ip,
                        c.key.guest_ip,
                        c.key.remote_port,
                        c.key.guest_port,
                        c.iss,
                        c.rcv_nxt,
                        TCP_SYN | TCP_ACK,
                        65535,
                        Some((c.local_mss, syn_wscale, c.peer_sack_perm)),
                        &[],
                        &[],
                        &[],
                    );
                    if n > 0 {
                        emit_conn(&hdr[..n], &[], &[]);
                    }
                } else {
                    {
                        let c = self.conns.get_mut(conn_id).unwrap();
                        c.rto = (c.rto * 2).min(MAX_RTO);
                        c.rto_deadline = Some(now + c.rto);
                    }
                    self.retransmit_first_segment(conn_id, now, &mut emit_conn);
                }
                continue;
            }

            if persist_due {
                self.send_persist_probe(conn_id, now, &mut emit_conn);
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
            if (c.upstream_read_paused && !c.host_eof) || !c.overflow_tx.is_empty() {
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

    fn emit_send_window<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        now: Instant,
        flush_tail: bool,
        emit: &mut F,
    ) {
        let budget_avail = self.budget.available();
        let max_cap = self.rx_window_cap();
        let vnet_hdr = self.vnet_hdr;
        let mut hdr = [0u8; MAX_TCP_HDR_BUF];

        loop {
            let Some(c) = self.conns.get_mut(conn_id) else {
                return;
            };
            if !matches!(c.state, TcpState::Established | TcpState::CloseWait) {
                return;
            }
            let in_flight = c.in_flight_data();
            let unsent = c.tx_buf.len().saturating_sub(in_flight);
            let wnd_rem = (c.snd_wnd as usize).saturating_sub(in_flight);

            if unsent > 0 && wnd_rem > 0 {
                let peer_mss = c.peer_mss as usize;
                let max_payload = if vnet_hdr {
                    let ip_tcp_hdr = match c.key.remote_ip {
                        IpAddr::V4(_) => 40usize,
                        IpAddr::V6(_) => 60usize,
                    };
                    let max_ip_payload = 65535 - ip_tcp_hdr;
                    if peer_mss >= max_ip_payload {
                        peer_mss
                    } else {
                        (max_ip_payload / peer_mss) * peer_mss
                    }
                } else {
                    peer_mss
                };

                let seg_len = unsent.min(wnd_rem).min(max_payload);
                if !flush_tail && seg_len < max_payload {
                    return;
                }
                let is_last_unsent = seg_len == unsent;
                let is_gso_burst = vnet_hdr && seg_len > peer_mss;
                // Emit FIN on its own packet after any multi-MSS GSO super-packet.
                let send_fin_now = is_last_unsent
                    && !is_gso_burst
                    && c.host_eof
                    && c.overflow_tx.is_empty()
                    && !c.fin_sent;

                let mut flags = TCP_ACK;
                if is_last_unsent {
                    flags |= TCP_PSH;
                }
                if send_fin_now {
                    flags |= TCP_FIN;
                }

                let win = c.compute_receive_window(budget_avail, max_cap);
                c.record_advertised_window(win);
                let seq = c.snd_nxt;
                let ack = c.rcv_nxt;
                let key = c.key;
                let gso_size = if is_gso_burst { c.peer_mss } else { 0 };

                c.snd_nxt = c.snd_nxt.wrapping_add(seg_len as u32);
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
                c.unacked_bytes = 0;
                let mut armed_rto = None;
                if c.rto_deadline.is_none() {
                    let dl = now + c.rto;
                    c.rto_deadline = Some(dl);
                    armed_rto = Some(dl);
                }
                c.persist_deadline = None;
                c.persist_probe_sent = false;

                let (part_a, part_b) = c.tx_buf.readable_slices_from(in_flight, seg_len);
                let hdr_len = build_tcp_header(
                    &mut hdr,
                    vnet_hdr,
                    gso_size,
                    key.remote_ip,
                    key.guest_ip,
                    key.remote_port,
                    key.guest_port,
                    seq,
                    ack,
                    flags,
                    win,
                    None,
                    &[],
                    part_a,
                    part_b,
                );
                if hdr_len > 0 {
                    emit(&hdr[..hdr_len], part_a, part_b);
                }
                if let Some(dl) = armed_rto {
                    self.note_deadline(dl);
                }
                continue;
            }

            if flush_tail && unsent == 0 && c.host_eof && c.overflow_tx.is_empty() && !c.fin_sent {
                let win = c.compute_receive_window(budget_avail, max_cap);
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
                c.unacked_bytes = 0;
                let mut armed_rto = None;
                if c.rto_deadline.is_none() {
                    let dl = now + c.rto;
                    c.rto_deadline = Some(dl);
                    armed_rto = Some(dl);
                }
                if let Some(dl) = armed_rto {
                    self.note_deadline(dl);
                }

                let hdr_len = build_tcp_header(
                    &mut hdr,
                    vnet_hdr,
                    0,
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
                    &[],
                    &[],
                );
                if hdr_len > 0 {
                    emit(&hdr[..hdr_len], &[], &[]);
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

    fn retransmit_first_segment<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        _now: Instant,
        emit: &mut F,
    ) {
        let budget_avail = self.budget.available();
        let max_cap = self.rx_window_cap();
        let vnet_hdr = self.vnet_hdr;
        let Some(c) = self.conns.get_mut(conn_id) else {
            return;
        };
        let in_flight = c.in_flight_data();
        let win = c.compute_receive_window(budget_avail, max_cap);
        c.record_advertised_window(win);
        let key = c.key;
        let seq = c.snd_una;
        let ack = c.rcv_nxt;
        let mut hdr = [0u8; MAX_TCP_HDR_BUF];

        if in_flight > 0 {
            let seg_len = in_flight.min(c.peer_mss as usize);
            let (part_a, part_b) = c.tx_buf.readable_slices_from(0, seg_len);
            let mut flags = TCP_ACK;
            if c.fin_sent && seg_len == in_flight {
                flags |= TCP_FIN;
            }
            let hdr_len = build_tcp_header(
                &mut hdr,
                vnet_hdr,
                0,
                key.remote_ip,
                key.guest_ip,
                key.remote_port,
                key.guest_port,
                seq,
                ack,
                flags,
                win,
                None,
                &[],
                part_a,
                part_b,
            );
            if hdr_len > 0 {
                emit(&hdr[..hdr_len], part_a, part_b);
            }
        } else if c.fin_sent {
            let hdr_len = build_tcp_header(
                &mut hdr,
                vnet_hdr,
                0,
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
                &[],
                &[],
            );
            if hdr_len > 0 {
                emit(&hdr[..hdr_len], &[], &[]);
            }
        }
    }

    fn send_persist_probe<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        now: Instant,
        emit: &mut F,
    ) {
        let budget_avail = self.budget.available();
        let max_cap = self.rx_window_cap();
        let vnet_hdr = self.vnet_hdr;
        let Some(c) = self.conns.get_mut(conn_id) else {
            return;
        };
        if c.snd_wnd > 0 || c.unsent_data() == 0 {
            c.persist_deadline = None;
            return;
        }
        let in_flight = c.in_flight_data();
        if c.tx_buf.len() <= in_flight {
            c.persist_deadline = None;
            return;
        }
        let win = c.compute_receive_window(budget_avail, max_cap);
        c.record_advertised_window(win);
        c.persist_probe_sent = true;
        c.persist_rto = (c.persist_rto * 2).min(MAX_PERSIST_RTO);
        c.persist_deadline = Some(now + c.persist_rto);
        let (part_a, part_b) = c.tx_buf.readable_slices_from(in_flight, 1);

        let mut hdr = [0u8; MAX_TCP_HDR_BUF];
        let hdr_len = build_tcp_header(
            &mut hdr,
            vnet_hdr,
            0,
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
            part_a,
            part_b,
        );
        if hdr_len > 0 {
            emit(&hdr[..hdr_len], part_a, part_b);
        }
    }

    fn emit_ack<F: FnMut(&[u8], &[u8], &[u8])>(
        &mut self,
        conn_id: u64,
        include_sack: bool,
        emit: &mut F,
    ) {
        let budget_avail = self.budget.available();
        let max_cap = self.rx_window_cap();
        let vnet_hdr = self.vnet_hdr;
        let Some(c) = self.conns.get_mut(conn_id) else {
            return;
        };
        let win = c.compute_receive_window(budget_avail, max_cap);
        c.record_advertised_window(win);
        c.ack_pending = false;
        c.unacked_bytes = 0;

        let (sack_arr, sack_cnt) = if include_sack {
            c.build_sack_blocks()
        } else {
            ([(0, 0); 3], 0)
        };

        let mut hdr = [0u8; MAX_TCP_HDR_BUF];
        let hdr_len = build_tcp_header(
            &mut hdr,
            vnet_hdr,
            0,
            c.key.remote_ip,
            c.key.guest_ip,
            c.key.remote_port,
            c.key.guest_port,
            c.snd_nxt,
            c.rcv_nxt,
            TCP_ACK,
            win,
            None,
            &sack_arr[..sack_cnt],
            &[],
            &[],
        );
        if hdr_len > 0 {
            emit(&hdr[..hdr_len], &[], &[]);
        }
    }

    fn evict_oldest_time_wait(&mut self, actions: &mut Vec<EngineAction>) -> bool {
        let mut oldest: Option<(u64, Instant)> = None;
        for id in self.conns.iter_ids() {
            if let Some(c) = self.conns.get(id) {
                if c.state == TcpState::TimeWait && oldest.map_or(true, |(_, t)| c.last_active < t)
                {
                    oldest = Some((id, c.last_active));
                }
            }
        }
        if let Some((id, _)) = oldest {
            self.remove_conn(id, actions);
            true
        } else {
            false
        }
    }

    pub fn remove_conn(&mut self, conn_id: u64, actions: &mut Vec<EngineAction>) {
        self.remove_conn_inner(conn_id, false, actions);
    }

    fn remove_conn_inner(&mut self, conn_id: u64, graceful: bool, actions: &mut Vec<EngineAction>) {
        if let Some(mut c) = self.conns.remove(conn_id) {
            self.flow_to_id.remove(&c.key);
            if self.last_flow.is_some_and(|(_, id)| id == conn_id) {
                self.last_flow = None;
            }
            c.rx_buf.release_all(&mut self.budget);
            c.tx_buf.release_all(&mut self.budget);
            let had_h2 =
                self.mode == UpstreamMode::Http2 && c.upstream_state != UpstreamState::Closed;
            let fd = c.upstream_fd.take();
            let h2_stream_id = c.h2_stream_id.take();
            if fd.is_some() || h2_stream_id.is_some() || had_h2 {
                actions.push(EngineAction::CloseUpstream {
                    conn_id,
                    fd,
                    h2_stream_id,
                    graceful,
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

    fn collect_pkt(out: &mut Vec<Vec<u8>>, hdr: &[u8], a: &[u8], b: &[u8]) {
        let mut p = Vec::with_capacity(hdr.len() + a.len() + b.len());
        p.extend_from_slice(hdr);
        p.extend_from_slice(a);
        p.extend_from_slice(b);
        out.push(p);
    }

    fn no_direct(_: u64, _: Option<RawFd>, _: Option<u32>, _: &[u8]) -> DirectWriteResult {
        DirectWriteResult::Fallback
    }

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
            sack_perm: true,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| Some("api.example.com".to_string()),
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        // SYN+ACK is deferred until the boundary accepts CONNECT.
        assert!(out.is_empty());
        assert_eq!(actions.len(), 1);
        let conn_id = match &actions[0] {
            EngineAction::OpenUpstream {
                conn_id,
                host,
                port,
            } => {
                assert_eq!(host, "api.example.com");
                assert_eq!(*port, 443);
                *conn_id
            }
            other => panic!("unexpected action: {other:?}"),
        };
        let req = std::str::from_utf8(&engine.get(conn_id).unwrap().handshake_tx).unwrap();
        assert_eq!(
            req,
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n"
        );

        // 102 Processing followed by 200 OK + trailing banner bytes emits SYN+ACK first.
        actions.clear();
        engine.on_upstream_handshake_bytes(
            conn_id,
            b"HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 200 Connection Established\r\n\r\nbanner",
            now,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        assert_eq!(
            engine.get(conn_id).unwrap().upstream_state,
            UpstreamState::Open
        );
        assert_eq!(out.len(), 1);

        let ip = parse_ip(&out[0]).unwrap();
        let synack = parse_tcp(ip.payload).unwrap();
        assert_eq!(synack.flags, TCP_SYN | TCP_ACK);
        assert!(synack.sack_perm);
        let ack = ParsedTcp {
            src_port: 40000,
            dst_port: 443,
            seq: 1001,
            ack: synack.seq.wrapping_add(1),
            flags: TCP_ACK,
            window: 512,
            mss: None,
            wscale: None,
            sack_perm: false,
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
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut emitted, h, a, b),
        );
        assert!(actions.contains(&EngineAction::FlushUpstream { conn_id }));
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
            sack_perm: false,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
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
            sack_perm: false,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| Some("echo.microvm.local".to_string()),
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        assert!(out.is_empty());
        let conn_id = match actions[0] {
            EngineAction::OpenUpstream { conn_id, .. } => conn_id,
            _ => panic!("expected OpenUpstream"),
        };

        actions.clear();
        engine.on_upstream_handshake_bytes(
            conn_id,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            now,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        assert!(engine.get(conn_id).is_none());
        assert_eq!(out.len(), 1);
        let ip = parse_ip(&out[0]).unwrap();
        let tcp = parse_tcp(ip.payload).unwrap();
        assert_eq!(tcp.flags, TCP_RST | TCP_ACK);
        assert_eq!(tcp.seq, 0);
        assert_eq!(tcp.ack, 2001);
    }

    #[test]
    fn overflow_tx_preserves_strict_fifo_ordering() {
        // Regression test for the H2 download reordering bug where overflowing data
        // into a side buffer allowed newer frames to jump ahead once tx_buf partially drained.
        let now = Instant::now();
        let mut engine = TcpEngine::new(1500, UpstreamMode::Http2, now);
        let mut actions = Vec::new();
        let mut out = Vec::new();

        let syn = ParsedTcp {
            src_port: 41000,
            dst_port: 8080,
            seq: 100,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| Some("bench.interop.local".to_string()),
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        let conn_id = match actions[0] {
            EngineAction::OpenUpstream { conn_id, .. } => conn_id,
            _ => panic!("expected OpenUpstream"),
        };
        actions.clear();
        engine.mark_upstream_open(conn_id, now, &mut actions, |h, a, b| {
            collect_pkt(&mut out, h, a, b)
        });
        let synack = parse_tcp(parse_ip(&out[0]).unwrap().payload).unwrap();
        let base_seq = synack.seq.wrapping_add(1);

        // Complete handshake with a tiny peer window so tx_buf fills up and spills into overflow_tx.
        let ack = ParsedTcp {
            src_port: 41000,
            dst_port: 8080,
            seq: 101,
            ack: base_seq,
            flags: TCP_ACK,
            window: 1, // 1 << 7 = 128 bytes
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: &[],
        };
        out.clear();
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &ack,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );

        // Push > MAX_CONN_BUF_BYTES (4 MiB) in numbered 64 KiB chunks so chunks spill into overflow_tx.
        let total_chunks = (MAX_CONN_BUF_BYTES / 65536) + 6;
        let mut expected = Vec::with_capacity(total_chunks * 65536);
        for chunk_idx in 0..total_chunks {
            let mut chunk = vec![0u8; 65536];
            for (i, b) in chunk.iter_mut().enumerate() {
                *b = ((chunk_idx * 131 + i * 17) & 0xFF) as u8;
            }
            expected.extend_from_slice(&chunk);
            engine.queue_upstream_data_or_overflow(conn_id, &chunk, now);
            // Mid-overflow, acknowledge 16 KiB to free room in tx_buf while overflow_tx is still non-empty.
            if chunk_idx == total_chunks - 3 {
                assert!(!engine.get(conn_id).unwrap().overflow_tx.is_empty());
                let cur_una = engine.get(conn_id).unwrap().snd_una;
                let partial_ack = ParsedTcp {
                    src_port: 41000,
                    dst_port: 8080,
                    seq: 101,
                    ack: cur_una.wrapping_add(128),
                    flags: TCP_ACK,
                    window: 128, // 16 KiB
                    mss: None,
                    wscale: None,
                    sack_perm: false,
                    payload: &[],
                };
                engine.handle_guest_segment(
                    GUEST_IP,
                    REMOTE_IP,
                    &partial_ack,
                    now,
                    |_, _| None,
                    no_direct,
                    &mut actions,
                    |h, a, b| collect_pkt(&mut out, h, a, b),
                );
                // Even if queue_upstream_data is called while overflow_tx is non-empty, it must not bypass overflow_tx.
                if !engine.get(conn_id).unwrap().overflow_tx.is_empty() {
                    assert!(!engine.queue_upstream_data(conn_id, b"must-not-jump-ahead", now));
                }
            }
        }

        // Now open the guest window and drain every byte, verifying exact byte-for-byte FIFO order.
        let mut received = vec![0u8; expected.len()];
        let mut received_end = 0usize;
        for pkt in out.drain(..) {
            let tcp = parse_tcp(parse_ip(&pkt).unwrap().payload).unwrap();
            if !tcp.payload.is_empty() {
                let off = tcp.seq.wrapping_sub(base_seq) as usize;
                received[off..off + tcp.payload.len()].copy_from_slice(tcp.payload);
                received_end = received_end.max(off + tcp.payload.len());
            }
        }
        while received_end < expected.len() {
            let ack_pkt = ParsedTcp {
                src_port: 41000,
                dst_port: 8080,
                seq: 101,
                ack: base_seq.wrapping_add(received_end as u32),
                flags: TCP_ACK,
                window: 2048, // 256 KiB
                mss: None,
                wscale: None,
                sack_perm: false,
                payload: &[],
            };
            out.clear();
            engine.handle_guest_segment(
                GUEST_IP,
                REMOTE_IP,
                &ack_pkt,
                now,
                |_, _| None,
                no_direct,
                &mut actions,
                |h, a, b| collect_pkt(&mut out, h, a, b),
            );
            assert!(!out.is_empty(), "stalled at received_end={received_end}");
            for pkt in out.drain(..) {
                let tcp = parse_tcp(parse_ip(&pkt).unwrap().payload).unwrap();
                if !tcp.payload.is_empty() {
                    let off = tcp.seq.wrapping_sub(base_seq) as usize;
                    received[off..off + tcp.payload.len()].copy_from_slice(tcp.payload);
                    received_end = received_end.max(off + tcp.payload.len());
                }
            }
        }
        assert_eq!(received, expected);
    }

    #[test]
    fn large_ooo_window_and_sack_recover_mtu1500_tail_drops() {
        let now = Instant::now();
        let mut engine = TcpEngine::new(1500, UpstreamMode::Http1, now);
        let mut actions = Vec::new();
        let mut out = Vec::new();

        let syn = ParsedTcp {
            src_port: 42000,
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
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| Some("bench.interop.local".to_string()),
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        let conn_id = match actions[0] {
            EngineAction::OpenUpstream { conn_id, .. } => conn_id,
            _ => panic!("expected OpenUpstream"),
        };
        engine.mark_upstream_open(conn_id, now, &mut actions, |h, a, b| {
            collect_pkt(&mut out, h, a, b)
        });
        let synack_seq = parse_tcp(parse_ip(&out[0]).unwrap().payload).unwrap().seq;
        let ack = ParsedTcp {
            src_port: 42000,
            dst_port: 8080,
            seq: 1001,
            ack: synack_seq.wrapping_add(1),
            flags: TCP_ACK,
            window: 65535,
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &ack,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );

        // Simulate segment 0 dropped, followed by 100 out-of-order 1460B segments (> old 32-seg limit).
        let payload = vec![0xABu8; 1460];
        let mut saw_sack_option = false;
        for i in 1..=100u32 {
            out.clear();
            let seg = ParsedTcp {
                src_port: 42000,
                dst_port: 8080,
                seq: 1001 + i * 1460,
                ack: synack_seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                mss: None,
                wscale: None,
                sack_perm: false,
                payload: &payload,
            };
            engine.handle_guest_segment(
                GUEST_IP,
                REMOTE_IP,
                &seg,
                now,
                |_, _| None,
                no_direct,
                &mut actions,
                |h, a, b| collect_pkt(&mut out, h, a, b),
            );
            assert_eq!(out.len(), 1);
            let ip_payload = parse_ip(&out[0]).unwrap().payload;
            // SACK option is kind=5 starting at TCP offset 22 (after two NOPs).
            if ip_payload.len() >= 32 && ip_payload[22] == 5 {
                saw_sack_option = true;
            }
        }
        assert!(saw_sack_option, "expected SACK blocks in dup-ACK");
        assert_eq!(engine.get(conn_id).unwrap().ooo.len(), 100);

        // Retransmit missing segment 0 -> all 101 segments should reassemble immediately.
        let seg0 = ParsedTcp {
            src_port: 42000,
            dst_port: 8080,
            seq: 1001,
            ack: synack_seq.wrapping_add(1),
            flags: TCP_ACK,
            window: 65535,
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: &payload,
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &seg0,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        let c = engine.get(conn_id).unwrap();
        assert_eq!(c.ooo.len(), 0);
        assert_eq!(c.rx_buf.len(), 101 * 1460);
        assert_eq!(c.rcv_nxt, 1001 + 101 * 1460);
    }

    #[test]
    fn coalesced_full_gso_emit_avoids_runt_tail_between_reads() {
        let now = Instant::now();
        let mut engine = TcpEngine::new_with_vnet(1500, UpstreamMode::Http1, true, now);
        let mut actions = Vec::new();
        let mut out = Vec::new();

        let syn = ParsedTcp {
            src_port: 43000,
            dst_port: 8080,
            seq: 5000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| Some("example.com".to_string()),
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        let conn_id = match actions.pop() {
            Some(EngineAction::OpenUpstream { conn_id, .. }) => conn_id,
            _ => panic!("expected OpenUpstream"),
        };
        engine.set_upstream_fd(conn_id, 10, true);
        engine.on_upstream_handshake_bytes(
            conn_id,
            b"HTTP/1.1 200 OK\r\n\r\n",
            now,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        let synack_seq = {
            let ip = parse_ip(&out[0][10..]).unwrap();
            parse_tcp(ip.payload).unwrap().seq
        };
        out.clear();

        let ack = ParsedTcp {
            src_port: 43000,
            dst_port: 8080,
            seq: 5001,
            ack: synack_seq.wrapping_add(1),
            flags: TCP_ACK,
            window: 65535,
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &ack,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );

        // Two consecutive 64 KiB reads: max GSO payload is 44 * 1460 = 64240 B.
        // Without full-only coalescing, read #1 would emit a 1296 B runt packet.
        let chunk = vec![0x5Au8; 65536];
        let mut emitted_lens = Vec::new();
        engine.queue_upstream_data_or_overflow(conn_id, &chunk, now);
        engine.flush_send_window_full_only(conn_id, now, |_h, a, b| {
            emitted_lens.push(a.len() + b.len());
        });
        assert_eq!(emitted_lens, vec![64240]);

        engine.queue_upstream_data_or_overflow(conn_id, &chunk, now);
        engine.flush_send_window_full_only(conn_id, now, |_h, a, b| {
            emitted_lens.push(a.len() + b.len());
        });
        assert_eq!(emitted_lens, vec![64240, 64240]);

        // Final flush sends the coalesced 2592 B remainder as a single segment.
        engine.flush_send_window(conn_id, now, |_h, a, b| {
            emitted_lens.push(a.len() + b.len());
        });
        assert_eq!(emitted_lens, vec![64240, 64240, 2 * 65536 - 2 * 64240]);
    }

    #[test]
    fn h2_inflight_tx_backpressure_throttles_and_reopens_window() {
        let now = Instant::now();
        let mut engine = TcpEngine::new_with_vnet(1500, UpstreamMode::Http2, false, now);
        engine.enable_h2_inflight_tracking();
        let mut actions = Vec::new();
        let mut out = Vec::new();

        let syn = ParsedTcp {
            src_port: 44000,
            dst_port: 8080,
            seq: 9000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| Some("example.com".to_string()),
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        let conn_id = match actions.pop() {
            Some(EngineAction::OpenUpstream { conn_id, .. }) => conn_id,
            _ => panic!("expected OpenUpstream"),
        };
        engine.set_h2_stream(conn_id, 1);
        engine.mark_upstream_open(conn_id, now, &mut actions, |h, a, b| {
            collect_pkt(&mut out, h, a, b)
        });
        let synack_seq = parse_tcp(parse_ip(&out[0]).unwrap().payload).unwrap().seq;
        out.clear();

        let ack = ParsedTcp {
            src_port: 44000,
            dst_port: 8080,
            seq: 9001,
            ack: synack_seq.wrapping_add(1),
            flags: TCP_ACK,
            window: 65535,
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &ack,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );

        // Simulate direct writes up to the inflight ceiling + slack; excess spills to rx_buf.
        let mut direct_calls = 0usize;
        let big = vec![0x33u8; 64 * 1024];
        let direct_cap = MAX_H2_INFLIGHT_TX_BYTES + 256 * 1024;
        let total_segs = (direct_cap / (64 * 1024)) + 2;
        for i in 0..total_segs as u32 {
            let seg = ParsedTcp {
                src_port: 44000,
                dst_port: 8080,
                seq: 9001 + i * (64 * 1024),
                ack: synack_seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                mss: None,
                wscale: None,
                sack_perm: false,
                payload: &big,
            };
            engine.handle_guest_segment(
                GUEST_IP,
                REMOTE_IP,
                &seg,
                now,
                |_, _| None,
                |_cid, _fd, _sid, data| {
                    direct_calls += 1;
                    DirectWriteResult::Written(data.len())
                },
                &mut actions,
                |h, a, b| collect_pkt(&mut out, h, a, b),
            );
        }
        let c = engine.get(conn_id).unwrap();
        assert_eq!(direct_calls, direct_cap / (64 * 1024));
        assert_eq!(c.h2_inflight_tx_bytes, direct_cap);
        assert_eq!(c.rx_buf.len(), 2 * 64 * 1024);

        // Acknowledging in-flight bytes decrements accounting cleanly.
        engine.on_h2_tx_acked(conn_id, direct_cap, now, &mut actions, |h, a, b| {
            collect_pkt(&mut out, h, a, b)
        });
        assert_eq!(engine.get(conn_id).unwrap().h2_inflight_tx_bytes, 0);
    }

    #[test]
    fn tick_and_flush_acks_emit_on_conn_tun_fd() {
        let now = Instant::now();
        let mut engine = TcpEngine::new(1500, UpstreamMode::Http1, now);
        let mut actions = Vec::new();
        let mut out = Vec::new();

        let open_conn = |engine: &mut TcpEngine,
                         src_port: u16,
                         tun_fd: RawFd,
                         init_win: u16,
                         actions: &mut Vec<EngineAction>,
                         out: &mut Vec<Vec<u8>>|
         -> (u64, u32) {
            let syn = ParsedTcp {
                src_port,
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
            actions.clear();
            out.clear();
            engine.handle_guest_segment(
                GUEST_IP,
                REMOTE_IP,
                &syn,
                now,
                |_, _| Some("example.com".to_string()),
                no_direct,
                actions,
                |h, a, b| collect_pkt(out, h, a, b),
            );
            let conn_id = match actions.pop() {
                Some(EngineAction::OpenUpstream { conn_id, .. }) => conn_id,
                other => panic!("expected OpenUpstream, got {other:?}"),
            };
            engine.set_conn_queue(conn_id, tun_fd as usize, tun_fd);
            engine.mark_upstream_open(conn_id, now, actions, |h, a, b| collect_pkt(out, h, a, b));
            let synack_seq = parse_tcp(parse_ip(&out[0]).unwrap().payload).unwrap().seq;
            let ack = ParsedTcp {
                src_port,
                dst_port: 8080,
                seq: 1001,
                ack: synack_seq.wrapping_add(1),
                flags: TCP_ACK,
                window: init_win,
                mss: None,
                wscale: None,
                sack_perm: false,
                payload: &[],
            };
            out.clear();
            engine.handle_guest_segment(
                GUEST_IP,
                REMOTE_IP,
                &ack,
                now,
                |_, _| None,
                no_direct,
                actions,
                |h, a, b| collect_pkt(out, h, a, b),
            );
            (conn_id, synack_seq.wrapping_add(1))
        };

        // Conn 1 on queue fd 101 has a zero peer window -> persist probe on tick().
        let (c1, _seq1) = open_conn(&mut engine, 45001, 101, 0, &mut actions, &mut out);
        engine.queue_upstream_data_or_overflow(c1, b"persist-me", now);
        engine.flush_send_window(c1, now, |h, a, b| collect_pkt(&mut out, h, a, b));
        assert!(engine.get(c1).unwrap().persist_deadline.is_some());

        // Conn 2 on queue fd 202 has in-flight data -> RTO retransmit on tick().
        let (c2, seq2) = open_conn(&mut engine, 45002, 202, 512, &mut actions, &mut out);
        engine.queue_upstream_data_or_overflow(c2, b"retransmit-me", now);
        engine.flush_send_window(c2, now, |h, a, b| collect_pkt(&mut out, h, a, b));
        assert!(engine.get(c2).unwrap().rto_deadline.is_some());

        // Queue small uploads on both to arm ack_pending and verify flush_pending_acks routing.
        let seg1 = ParsedTcp {
            src_port: 45001,
            dst_port: 8080,
            seq: 1001,
            ack: engine.get(c1).unwrap().snd_una,
            flags: TCP_ACK,
            window: 0,
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: b"a",
        };
        let seg2 = ParsedTcp {
            src_port: 45002,
            dst_port: 8080,
            seq: 1001,
            ack: seq2,
            flags: TCP_ACK,
            window: 512,
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: b"b",
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &seg1,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &seg2,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );

        let mut ack_fds = Vec::new();
        engine.flush_pending_acks(|fd, h, a, b| {
            let mut pkt = Vec::with_capacity(h.len() + a.len() + b.len());
            pkt.extend_from_slice(h);
            pkt.extend_from_slice(a);
            pkt.extend_from_slice(b);
            let dst_port = parse_tcp(parse_ip(&pkt).unwrap().payload).unwrap().dst_port;
            ack_fds.push((dst_port, fd));
        });
        assert!(ack_fds.contains(&(45001, 101)));
        assert!(ack_fds.contains(&(45002, 202)));

        // Advance time past both INITIAL_RTO (100ms) and INITIAL_PERSIST_RTO (250ms).
        let later = now + Duration::from_millis(300);
        let mut tick_pkts = Vec::new();
        engine.tick(later, &mut actions, |fd, h, a, b| {
            let mut pkt = Vec::with_capacity(h.len() + a.len() + b.len());
            pkt.extend_from_slice(h);
            pkt.extend_from_slice(a);
            pkt.extend_from_slice(b);
            let dst_port = parse_tcp(parse_ip(&pkt).unwrap().payload).unwrap().dst_port;
            tick_pkts.push((dst_port, fd));
        });
        assert!(
            tick_pkts.contains(&(45001, 101)),
            "expected persist probe on fd 101, got {tick_pkts:?}"
        );
        assert!(
            tick_pkts.contains(&(45002, 202)),
            "expected RTO retransmit on fd 202, got {tick_pkts:?}"
        );
        assert!(
            tick_pkts
                .iter()
                .all(|&(port, fd)| (port == 45001 && fd == 101) || (port == 45002 && fd == 202)),
            "packet leaked to wrong tun_fd: {tick_pkts:?}"
        );
    }

    #[test]
    fn graceful_half_close_waits_for_h2_inflight_tx_drain() {
        let now = Instant::now();
        let mut engine = TcpEngine::new(1500, UpstreamMode::Http2, now);
        engine.enable_h2_inflight_tracking();
        let mut actions = Vec::new();
        let mut out = Vec::new();

        // 1. Cancelling a SynPending H2 conn before stream_id assignment still emits CloseUpstream.
        let syn_cancel = ParsedTcp {
            src_port: 46000,
            dst_port: 8080,
            seq: 100,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn_cancel,
            now,
            |_, _| Some("example.com".to_string()),
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        let cancel_id = match actions.pop() {
            Some(EngineAction::OpenUpstream { conn_id, .. }) => conn_id,
            other => panic!("expected OpenUpstream, got {other:?}"),
        };
        actions.clear();
        engine.remove_conn(cancel_id, &mut actions);
        assert!(matches!(
            actions.as_slice(),
            [EngineAction::CloseUpstream {
                conn_id,
                fd: None,
                h2_stream_id: None,
                graceful: false,
            }] if *conn_id == cancel_id
        ));

        // 2. Server-first half-close (FinWait2) + guest upload with FIN must wait for on_h2_tx_acked.
        actions.clear();
        out.clear();
        let syn = ParsedTcp {
            src_port: 46001,
            dst_port: 8080,
            seq: 5000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            payload: &[],
        };
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &syn,
            now,
            |_, _| Some("example.com".to_string()),
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        let conn_id = match actions.pop() {
            Some(EngineAction::OpenUpstream { conn_id, .. }) => conn_id,
            other => panic!("expected OpenUpstream, got {other:?}"),
        };
        engine.set_h2_stream(conn_id, 3);
        engine.mark_upstream_open(conn_id, now, &mut actions, |h, a, b| {
            collect_pkt(&mut out, h, a, b)
        });
        let synack_seq = parse_tcp(parse_ip(&out[0]).unwrap().payload).unwrap().seq;
        let ack = ParsedTcp {
            src_port: 46001,
            dst_port: 8080,
            seq: 5001,
            ack: synack_seq.wrapping_add(1),
            flags: TCP_ACK,
            window: 512,
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: &[],
        };
        out.clear();
        actions.clear();
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &ack,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );

        // Server closes first -> FIN sent -> guest ACKs FIN -> FinWait2.
        engine.on_upstream_eof(conn_id, now, &mut actions, |h, a, b| {
            collect_pkt(&mut out, h, a, b)
        });
        let fin_ack = ParsedTcp {
            src_port: 46001,
            dst_port: 8080,
            seq: 5001,
            ack: synack_seq.wrapping_add(2),
            flags: TCP_ACK,
            window: 512,
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: &[],
        };
        actions.clear();
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &fin_ack,
            now,
            |_, _| None,
            no_direct,
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        assert_eq!(engine.get(conn_id).unwrap().state, TcpState::FinWait2);

        // Guest uploads 4096 bytes + FIN directly into pipelined H2 queue.
        let payload = vec![0x42u8; 4096];
        let guest_upload_fin = ParsedTcp {
            src_port: 46001,
            dst_port: 8080,
            seq: 5001,
            ack: synack_seq.wrapping_add(2),
            flags: TCP_ACK | TCP_FIN,
            window: 512,
            mss: None,
            wscale: None,
            sack_perm: false,
            payload: &payload,
        };
        actions.clear();
        engine.handle_guest_segment(
            GUEST_IP,
            REMOTE_IP,
            &guest_upload_fin,
            now,
            |_, _| None,
            |_cid, _fd, _sid, data| DirectWriteResult::Written(data.len()),
            &mut actions,
            |h, a, b| collect_pkt(&mut out, h, a, b),
        );
        assert_eq!(engine.get(conn_id).unwrap().state, TcpState::TimeWait);
        assert_eq!(engine.get(conn_id).unwrap().h2_inflight_tx_bytes, 4096);
        assert!(actions.contains(&EngineAction::ShutdownUpstreamWrite { conn_id }));
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, EngineAction::CloseUpstream { .. })),
            "CloseUpstream must wait until h2_inflight_tx_bytes drains to 0: {actions:?}"
        );

        // Once H2 thread acks the 4096 uploaded bytes, CloseUpstream { graceful: true } fires.
        actions.clear();
        engine.on_h2_tx_acked(conn_id, 4096, now, &mut actions, |h, a, b| {
            collect_pkt(&mut out, h, a, b)
        });
        assert!(matches!(
            actions.as_slice(),
            [EngineAction::CloseUpstream {
                conn_id: cid,
                fd: None,
                h2_stream_id: Some(3),
                graceful: true,
            }] if *cid == conn_id
        ));
    }
}
