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

// Zero-dependency streaming RFC 9113 HTTP/2 prior-knowledge client with RFC 7541 HPACK
// decoding (static table, dynamic table, and Appendix B Huffman coding).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::RawFd;

use crate::capsule::udp_proxy_path;
use crate::sys::{format_host_port_str, is_would_block, read_fd, write_fd, writev_three};
use crate::tcp::FastBuildHasher;

const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_ACK: u8 = 0x1;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x1;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;

pub const LOCAL_MAX_FRAME_SIZE: u32 = 1024 * 1024;
pub const LOCAL_INITIAL_WINDOW: u32 = 4 * 1024 * 1024;
pub const LOCAL_CONN_WINDOW: u32 = 64 * 1024 * 1024;
pub const STREAM_CREDIT_THRESH: u32 = 1024 * 1024;
const CONN_CREDIT_THRESH: u32 = 4 * 1024 * 1024;
const DEFAULT_INITIAL_WINDOW: i64 = 65535;
const DEFAULT_MAX_FRAME_SIZE: usize = 16384;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const RX_BUF_CAP: usize = 64 * 1024;

#[derive(Debug)]
pub enum H2RxStep<'a> {
    Headers {
        stream_id: u32,
        status: u16,
        end_stream: bool,
    },
    DataChunk {
        stream_id: u32,
        data: &'a [u8],
        end_stream: bool,
    },
    Reset {
        stream_id: u32,
        #[allow(dead_code)]
        error_code: u32,
    },
    GoAway {
        #[allow(dead_code)]
        last_stream_id: u32,
    },
    NeedMore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectH2Write {
    Full,
    PartialQueued,
    WouldBlock,
}

#[derive(Clone, Copy)]
enum RxState {
    Header,
    DataBody {
        sid: u32,
        flags: u8,
        data_remaining: usize,
        pad_remaining: usize,
        need_pad_len: bool,
    },
    OtherBody {
        ftype: u8,
        flags: u8,
        sid: u32,
        len: usize,
    },
}

struct H2Stream {
    send_window: i64,
    recv_consumed: u32,
    small_tx: VecDeque<u8>,
    end_stream_queued: bool,
    local_end_stream: bool,
    remote_end_stream: bool,
}

pub struct H2Client {
    next_stream_id: u32,
    peer_initial_window: i64,
    peer_max_frame_size: usize,
    conn_send_window: i64,
    conn_recv_consumed: u32,
    goaway_received: bool,
    pub send_window_increased: bool,

    streams: HashMap<u32, H2Stream, FastBuildHasher>,
    small_write_order: VecDeque<u32>,

    rx_buf: Vec<u8>,
    rx_head: usize,
    rx_tail: usize,
    rx_state: RxState,

    ctrl_tx: Vec<u8>,
    ctrl_tx_off: usize,

    // Reassembly buffer for HEADERS + CONTINUATION blocks.
    pending_hdr_stream: Option<u32>,
    pending_hdr_end_stream: bool,
    pending_hdr_block: Vec<u8>,

    hpack: HpackDecoder,
}

#[inline]
fn encode_frame_header(ftype: u8, flags: u8, sid: u32, len: usize) -> [u8; 9] {
    [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ]
}

impl H2Client {
    /// Zero-allocation placeholder for non-H2 workers before an H2 session is ever opened.
    pub fn empty() -> Self {
        Self {
            next_stream_id: 1,
            peer_initial_window: DEFAULT_INITIAL_WINDOW,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            conn_send_window: DEFAULT_INITIAL_WINDOW,
            conn_recv_consumed: 0,
            goaway_received: false,
            send_window_increased: false,
            streams: HashMap::with_hasher(FastBuildHasher::new()),
            small_write_order: VecDeque::new(),
            rx_buf: Vec::new(),
            rx_head: 0,
            rx_tail: 0,
            rx_state: RxState::Header,
            ctrl_tx: Vec::new(),
            ctrl_tx_off: 0,
            pending_hdr_stream: None,
            pending_hdr_end_stream: false,
            pending_hdr_block: Vec::new(),
            hpack: HpackDecoder {
                dynamic: VecDeque::new(),
                dynamic_size: 0,
                max_dynamic_size: 4096,
                huff_nodes: Vec::new(),
            },
        }
    }

    pub fn new() -> Self {
        let mut client = Self {
            next_stream_id: 1,
            peer_initial_window: DEFAULT_INITIAL_WINDOW,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            conn_send_window: DEFAULT_INITIAL_WINDOW,
            conn_recv_consumed: 0,
            goaway_received: false,
            send_window_increased: false,
            streams: HashMap::with_capacity_and_hasher(32, FastBuildHasher::new()),
            small_write_order: VecDeque::new(),
            rx_buf: vec![0u8; RX_BUF_CAP],
            rx_head: 0,
            rx_tail: 0,
            rx_state: RxState::Header,
            ctrl_tx: Vec::with_capacity(64 * 1024),
            ctrl_tx_off: 0,
            pending_hdr_stream: None,
            pending_hdr_end_stream: false,
            pending_hdr_block: Vec::new(),
            hpack: HpackDecoder::new(),
        };

        client.ctrl_tx.extend_from_slice(CLIENT_PREFACE);
        let mut settings = [0u8; 18];
        settings[0..2].copy_from_slice(&SETTINGS_HEADER_TABLE_SIZE.to_be_bytes());
        settings[2..6].copy_from_slice(&4096u32.to_be_bytes());
        settings[6..8].copy_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
        settings[8..12].copy_from_slice(&LOCAL_INITIAL_WINDOW.to_be_bytes());
        settings[12..14].copy_from_slice(&SETTINGS_MAX_FRAME_SIZE.to_be_bytes());
        settings[14..18].copy_from_slice(&LOCAL_MAX_FRAME_SIZE.to_be_bytes());
        client.queue_frame(FRAME_SETTINGS, 0, 0, &settings);

        let conn_inc = LOCAL_CONN_WINDOW - 65535;
        client.queue_frame(FRAME_WINDOW_UPDATE, 0, 0, &conn_inc.to_be_bytes());
        client
    }

    #[inline]
    pub fn can_open_stream(&self) -> bool {
        !self.goaway_received && self.next_stream_id < (1 << 30)
    }

    #[inline]
    pub fn has_pending_ctrl_tx(&self) -> bool {
        self.ctrl_tx_off < self.ctrl_tx.len()
    }

    #[inline]
    pub fn has_rx_buffered(&self) -> bool {
        self.rx_head < self.rx_tail
    }

    #[inline]
    pub fn conn_send_window(&self) -> i64 {
        self.conn_send_window
    }

    #[inline]
    pub fn stream_send_window(&self, sid: u32) -> i64 {
        match self.streams.get(&sid) {
            Some(s) if !s.local_end_stream => s.send_window,
            _ => 0,
        }
    }

    #[inline]
    pub fn peer_max_frame_size(&self) -> usize {
        self.peer_max_frame_size
    }

    #[inline]
    pub fn stream_send_allowance(&self, sid: u32) -> usize {
        if self.conn_send_window <= 0 {
            return 0;
        }
        let Some(s) = self.streams.get(&sid) else {
            return 0;
        };
        if s.local_end_stream || s.send_window <= 0 {
            return 0;
        }
        (self.conn_send_window.min(s.send_window) as usize).min(self.peer_max_frame_size)
    }

    #[inline]
    pub fn encode_data_frame_header(sid: u32, payload_len: usize, end_stream: bool) -> [u8; 9] {
        let flags = if end_stream { FLAG_END_STREAM } else { 0 };
        encode_frame_header(FRAME_DATA, flags, sid, payload_len)
    }

    pub fn commit_external_data_sent(&mut self, sid: u32, payload_len: usize, end_stream: bool) {
        self.commit_tcp_data_sent(sid, payload_len, end_stream);
    }

    pub fn queue_partial_external_frame(&mut self, hdr: &[u8; 9], payload: &[u8], skip: usize) {
        self.queue_partial_frame_tail(hdr, payload, &[], skip);
    }

    /// Adds consumed bytes to stream `stream_id` and emits WINDOW_UPDATE once threshold is reached.
    pub fn add_stream_recv_credit(&mut self, stream_id: u32, bytes: u32) {
        if bytes == 0 {
            return;
        }
        let inc = match self.streams.get_mut(&stream_id) {
            Some(s) if !s.remote_end_stream => {
                s.recv_consumed = s.recv_consumed.saturating_add(bytes);
                if s.recv_consumed >= STREAM_CREDIT_THRESH {
                    let n = s.recv_consumed;
                    s.recv_consumed = 0;
                    Some(n)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(inc) = inc {
            self.queue_frame(FRAME_WINDOW_UPDATE, 0, stream_id, &inc.to_be_bytes());
        }
    }

    /// Flushes queued control frames / small TX bytes to `fd`.
    /// Returns `Ok(true)` if completely drained, `Ok(false)` on `WouldBlock`, `Err` on disconnect/EOF.
    pub fn flush_ctrl_tx(&mut self, fd: RawFd) -> io::Result<bool> {
        self.flush_small_stream_data();
        while self.ctrl_tx_off < self.ctrl_tx.len() {
            match write_fd(fd, &self.ctrl_tx[self.ctrl_tx_off..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "h2 socket closed on write",
                    ));
                }
                Ok(n) => {
                    self.ctrl_tx_off += n;
                    if self.ctrl_tx_off == self.ctrl_tx.len() {
                        self.ctrl_tx.clear();
                        self.ctrl_tx_off = 0;
                        self.flush_small_stream_data();
                    }
                }
                Err(e) if is_would_block(&e) => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    /// Streams one HTTP/2 DATA frame directly from caller slices via `writev_three` with zero intermediate copy.
    /// Caller must ensure `!self.has_pending_ctrl_tx()`.
    pub fn write_tcp_data_frame_direct(
        &mut self,
        fd: RawFd,
        sid: u32,
        part_a: &[u8],
        part_b: &[u8],
        end_stream: bool,
    ) -> io::Result<DirectH2Write> {
        debug_assert!(!self.has_pending_ctrl_tx());
        let payload_len = part_a.len() + part_b.len();
        let flags = if end_stream { FLAG_END_STREAM } else { 0 };
        let hdr = encode_frame_header(FRAME_DATA, flags, sid, payload_len);
        let total = 9 + payload_len;

        match writev_three(fd, &hdr, part_a, part_b) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "h2 socket closed on writev",
            )),
            Ok(written) => {
                self.commit_tcp_data_sent(sid, payload_len, end_stream);
                if written == total {
                    Ok(DirectH2Write::Full)
                } else {
                    self.queue_partial_frame_tail(&hdr, part_a, part_b, written);
                    Ok(DirectH2Write::PartialQueued)
                }
            }
            Err(e) if is_would_block(&e) => Ok(DirectH2Write::WouldBlock),
            Err(e) => Err(e),
        }
    }

    fn commit_tcp_data_sent(&mut self, sid: u32, payload_len: usize, end_stream: bool) {
        self.conn_send_window -= payload_len as i64;
        let mut remove = false;
        if let Some(s) = self.streams.get_mut(&sid) {
            s.send_window -= payload_len as i64;
            if end_stream {
                s.local_end_stream = true;
                s.end_stream_queued = true;
                if s.remote_end_stream {
                    remove = true;
                }
            }
        }
        if remove {
            self.streams.remove(&sid);
        }
    }

    fn queue_partial_frame_tail(&mut self, hdr: &[u8; 9], a: &[u8], b: &[u8], mut skip: usize) {
        for slice in [&hdr[..], a, b] {
            if skip >= slice.len() {
                skip -= slice.len();
            } else {
                self.ctrl_tx.extend_from_slice(&slice[skip..]);
                skip = 0;
            }
        }
    }

    pub fn open_connect_tcp(&mut self, host: &str, port: u16) -> u32 {
        let authority = format_host_port_str(host, port);
        let mut hdrs = Vec::with_capacity(64);
        encode_literal_header(&mut hdrs, ":method", "CONNECT");
        encode_literal_header(&mut hdrs, ":authority", &authority);
        self.open_stream_with_headers(&hdrs, false)
    }

    pub fn open_connect_udp(&mut self, authority: &str, host: &str, port: u16) -> u32 {
        let path = udp_proxy_path(host, port);
        let mut hdrs = Vec::with_capacity(128);
        encode_literal_header(&mut hdrs, ":method", "CONNECT");
        encode_literal_header(&mut hdrs, ":protocol", "connect-udp");
        encode_indexed_header(&mut hdrs, 6); // :scheme: http
        encode_literal_header(&mut hdrs, ":authority", authority);
        encode_literal_header(&mut hdrs, ":path", &path);
        encode_literal_header(&mut hdrs, "capsule-protocol", "?1");
        self.open_stream_with_headers(&hdrs, false)
    }

    pub fn open_doh_post(&mut self, authority: &str, query: &[u8]) -> u32 {
        let mut hdrs = Vec::with_capacity(128);
        encode_indexed_header(&mut hdrs, 3); // :method: POST
        encode_indexed_header(&mut hdrs, 6); // :scheme: http
        encode_literal_header(&mut hdrs, ":authority", authority);
        encode_literal_header(&mut hdrs, ":path", "/dns-query");
        encode_literal_header(&mut hdrs, "content-type", "application/dns-message");
        encode_literal_header(&mut hdrs, "accept", "application/dns-message");
        let len_s = query.len().to_string();
        encode_literal_header(&mut hdrs, "content-length", &len_s);
        let sid = self.open_stream_with_headers(&hdrs, false);
        self.send_small_data_parts(sid, query, &[], true);
        sid
    }

    fn open_stream_with_headers(&mut self, hpack_block: &[u8], end_stream: bool) -> u32 {
        let sid = self.next_stream_id;
        self.next_stream_id += 2;
        self.streams.insert(
            sid,
            H2Stream {
                send_window: self.peer_initial_window,
                recv_consumed: 0,
                small_tx: VecDeque::new(),
                end_stream_queued: end_stream,
                local_end_stream: end_stream,
                remote_end_stream: false,
            },
        );
        let mut flags = FLAG_END_HEADERS;
        if end_stream {
            flags |= FLAG_END_STREAM;
        }
        self.queue_frame(FRAME_HEADERS, flags, sid, hpack_block);
        sid
    }

    /// Queues small non-TCP DATA payloads (UDP capsules, DoH queries) directly into `ctrl_tx` when window permits.
    pub fn send_small_data_parts(
        &mut self,
        stream_id: u32,
        first: &[u8],
        second: &[u8],
        end_stream: bool,
    ) {
        let total = first.len() + second.len();
        let fast_ok = match self.streams.get(&stream_id) {
            Some(s) if !s.end_stream_queued && s.small_tx.is_empty() => {
                total == 0
                    || (total <= self.peer_max_frame_size
                        && (total as i64) <= self.conn_send_window.min(s.send_window))
            }
            _ => false,
        };
        if fast_ok {
            let flags = if end_stream { FLAG_END_STREAM } else { 0 };
            let hdr = encode_frame_header(FRAME_DATA, flags, stream_id, total);
            self.ctrl_tx.extend_from_slice(&hdr);
            self.ctrl_tx.extend_from_slice(first);
            self.ctrl_tx.extend_from_slice(second);
            self.commit_tcp_data_sent(stream_id, total, end_stream);
            return;
        }

        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        if stream.end_stream_queued {
            return;
        }
        let was_empty = stream.small_tx.is_empty() && !stream.end_stream_queued;
        stream.small_tx.extend(first);
        stream.small_tx.extend(second);
        if end_stream {
            stream.end_stream_queued = true;
        }
        if was_empty && (!stream.small_tx.is_empty() || stream.end_stream_queued) {
            self.small_write_order.push_back(stream_id);
        }
        self.flush_small_stream_data();
    }

    pub fn send_end_stream(&mut self, stream_id: u32) {
        self.send_small_data_parts(stream_id, &[], &[], true);
    }

    pub fn reset_stream(&mut self, stream_id: u32, error_code: u32) {
        if self.streams.remove(&stream_id).is_some() {
            self.queue_frame(FRAME_RST_STREAM, 0, stream_id, &error_code.to_be_bytes());
        }
    }

    pub fn send_ping(&mut self, opaque: [u8; 8]) {
        self.queue_frame(FRAME_PING, 0, 0, &opaque);
    }

    /// Returns `Some((stream_id, data_remaining))` when an unpadded DATA body can be `readv`'d
    /// directly from the H2 socket into a TCP connection's `tx_buf` with zero copies.
    #[inline]
    pub fn active_direct_data_stream(&self) -> Option<(u32, usize)> {
        if self.rx_head < self.rx_tail {
            return None;
        }
        match self.rx_state {
            RxState::DataBody {
                sid,
                data_remaining,
                need_pad_len: false,
                ..
            } if data_remaining >= 4096 => Some((sid, data_remaining)),
            _ => None,
        }
    }

    /// Advances the active direct DATA frame after `n` bytes were read straight into the owner's buffer.
    /// Returns `Some((stream_id, end_stream))` if the DATA frame reached EOF of payload (with zero padding).
    pub fn consume_direct_data_bytes(&mut self, n: usize) -> Option<(u32, bool)> {
        if let RxState::DataBody {
            sid,
            flags,
            ref mut data_remaining,
            pad_remaining,
            need_pad_len: false,
        } = self.rx_state
        {
            debug_assert!(n <= *data_remaining);
            *data_remaining -= n;
            if *data_remaining == 0 && pad_remaining == 0 {
                let end_stream = (flags & FLAG_END_STREAM) != 0;
                self.rx_state = RxState::Header;
                if end_stream {
                    self.mark_remote_end_stream(sid);
                }
                return Some((sid, end_stream));
            }
        }
        None
    }

    /// Reads bytes from `fd` into the internal cursor-based `rx_buf`.
    pub fn read_socket_into_rx(&mut self, fd: RawFd) -> io::Result<usize> {
        if self.rx_head == self.rx_tail {
            self.rx_head = 0;
            self.rx_tail = 0;
        } else if self.rx_tail == self.rx_buf.len() {
            if self.rx_head > 0 {
                self.rx_buf.copy_within(self.rx_head..self.rx_tail, 0);
                self.rx_tail -= self.rx_head;
                self.rx_head = 0;
            } else {
                let new_cap = (self.rx_buf.len() * 2).min(LOCAL_MAX_FRAME_SIZE as usize + 64);
                if new_cap <= self.rx_buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "h2 control frame exceeds buffer limit",
                    ));
                }
                self.rx_buf.resize(new_cap, 0);
            }
        }
        let n = read_fd(fd, &mut self.rx_buf[self.rx_tail..])?;
        self.rx_tail += n;
        Ok(n)
    }

    /// Appends raw bytes directly into `rx_buf` (used by unit tests).
    #[cfg(test)]
    pub fn push_rx_bytes(&mut self, data: &[u8]) {
        if self.rx_head == self.rx_tail {
            self.rx_head = 0;
            self.rx_tail = 0;
        }
        if self.rx_tail + data.len() > self.rx_buf.len() {
            if self.rx_head > 0 {
                self.rx_buf.copy_within(self.rx_head..self.rx_tail, 0);
                self.rx_tail -= self.rx_head;
                self.rx_head = 0;
            }
            if self.rx_tail + data.len() > self.rx_buf.len() {
                self.rx_buf.resize(self.rx_tail + data.len(), 0);
            }
        }
        self.rx_buf[self.rx_tail..self.rx_tail + data.len()].copy_from_slice(data);
        self.rx_tail += data.len();
    }

    /// Zero-copy streaming frame parser: yields borrowed `DataChunk(&[u8])` slices directly from `rx_buf`.
    pub fn next_event(&mut self) -> Result<H2RxStep<'_>, &'static str> {
        loop {
            match self.rx_state {
                RxState::Header => {
                    if self.rx_tail - self.rx_head < 9 {
                        return Ok(H2RxStep::NeedMore);
                    }
                    let h = self.rx_head;
                    let len = ((self.rx_buf[h] as usize) << 16)
                        | ((self.rx_buf[h + 1] as usize) << 8)
                        | (self.rx_buf[h + 2] as usize);
                    let ftype = self.rx_buf[h + 3];
                    let flags = self.rx_buf[h + 4];
                    let sid = u32::from_be_bytes([
                        self.rx_buf[h + 5] & 0x7f,
                        self.rx_buf[h + 6],
                        self.rx_buf[h + 7],
                        self.rx_buf[h + 8],
                    ]);
                    self.rx_head += 9;

                    if let Some(expected_sid) = self.pending_hdr_stream {
                        if ftype != FRAME_CONTINUATION || sid != expected_sid {
                            return Err("expected CONTINUATION frame");
                        }
                    }

                    if ftype == FRAME_DATA {
                        if sid == 0 {
                            return Err("DATA on stream 0");
                        }
                        if len > LOCAL_MAX_FRAME_SIZE as usize {
                            return Err("DATA frame exceeds max frame size");
                        }
                        let raw_len = len as u32;
                        let end_stream = (flags & FLAG_END_STREAM) != 0;
                        if raw_len > 0 {
                            self.conn_recv_consumed =
                                self.conn_recv_consumed.saturating_add(raw_len);
                            if self.conn_recv_consumed >= CONN_CREDIT_THRESH {
                                let inc = self.conn_recv_consumed;
                                self.conn_recv_consumed = 0;
                                self.queue_frame(FRAME_WINDOW_UPDATE, 0, 0, &inc.to_be_bytes());
                            }
                        }
                        if (flags & FLAG_PADDED) != 0 {
                            if len == 0 {
                                return Err("padded frame missing pad length");
                            }
                            self.rx_state = RxState::DataBody {
                                sid,
                                flags,
                                data_remaining: len - 1,
                                pad_remaining: 0,
                                need_pad_len: true,
                            };
                        } else if len == 0 {
                            if end_stream {
                                self.mark_remote_end_stream(sid);
                                return Ok(H2RxStep::DataChunk {
                                    stream_id: sid,
                                    data: &[],
                                    end_stream: true,
                                });
                            }
                        } else {
                            self.rx_state = RxState::DataBody {
                                sid,
                                flags,
                                data_remaining: len,
                                pad_remaining: 0,
                                need_pad_len: false,
                            };
                        }
                    } else {
                        if len > LOCAL_MAX_FRAME_SIZE as usize {
                            return Err("control frame exceeds max frame size");
                        }
                        self.rx_state = RxState::OtherBody {
                            ftype,
                            flags,
                            sid,
                            len,
                        };
                    }
                }
                RxState::DataBody {
                    sid,
                    flags,
                    mut data_remaining,
                    mut pad_remaining,
                    mut need_pad_len,
                } => {
                    if need_pad_len {
                        if self.rx_head >= self.rx_tail {
                            return Ok(H2RxStep::NeedMore);
                        }
                        let pad = self.rx_buf[self.rx_head] as usize;
                        self.rx_head += 1;
                        if pad > data_remaining {
                            return Err("pad length exceeds frame payload");
                        }
                        data_remaining -= pad;
                        pad_remaining = pad;
                        need_pad_len = false;
                        // Credit padding overhead (pad_len byte + pad bytes) immediately since
                        // only unpadded payload bytes are tracked by the consumer.
                        if (flags & FLAG_END_STREAM) == 0 {
                            self.add_stream_recv_credit(sid, (1 + pad) as u32);
                        }
                        self.rx_state = RxState::DataBody {
                            sid,
                            flags,
                            data_remaining,
                            pad_remaining,
                            need_pad_len,
                        };
                    }

                    if data_remaining > 0 {
                        let avail = self.rx_tail - self.rx_head;
                        if avail == 0 {
                            return Ok(H2RxStep::NeedMore);
                        }
                        let take = avail.min(data_remaining);
                        let start = self.rx_head;
                        self.rx_head += take;
                        data_remaining -= take;

                        // If trailing padding is already in rx_buf, consume it now so end_stream fires immediately.
                        if data_remaining == 0 && pad_remaining > 0 {
                            let pad_avail = self.rx_tail - self.rx_head;
                            if pad_avail >= pad_remaining {
                                self.rx_head += pad_remaining;
                                pad_remaining = 0;
                            }
                        }

                        let done = data_remaining == 0 && pad_remaining == 0;
                        let end_stream = done && (flags & FLAG_END_STREAM) != 0;
                        if done {
                            self.rx_state = RxState::Header;
                            if end_stream {
                                self.mark_remote_end_stream(sid);
                            }
                        } else {
                            self.rx_state = RxState::DataBody {
                                sid,
                                flags,
                                data_remaining,
                                pad_remaining,
                                need_pad_len: false,
                            };
                        }
                        return Ok(H2RxStep::DataChunk {
                            stream_id: sid,
                            data: &self.rx_buf[start..start + take],
                            end_stream,
                        });
                    }

                    if pad_remaining > 0 {
                        let avail = self.rx_tail - self.rx_head;
                        if avail == 0 {
                            return Ok(H2RxStep::NeedMore);
                        }
                        let skip = avail.min(pad_remaining);
                        self.rx_head += skip;
                        pad_remaining -= skip;
                        if pad_remaining > 0 {
                            self.rx_state = RxState::DataBody {
                                sid,
                                flags,
                                data_remaining: 0,
                                pad_remaining,
                                need_pad_len: false,
                            };
                            return Ok(H2RxStep::NeedMore);
                        }
                    }

                    let end_stream = (flags & FLAG_END_STREAM) != 0;
                    self.rx_state = RxState::Header;
                    if end_stream {
                        self.mark_remote_end_stream(sid);
                        return Ok(H2RxStep::DataChunk {
                            stream_id: sid,
                            data: &[],
                            end_stream: true,
                        });
                    }
                }
                RxState::OtherBody {
                    ftype,
                    flags,
                    sid,
                    len,
                } => {
                    if self.rx_tail - self.rx_head < len {
                        return Ok(H2RxStep::NeedMore);
                    }
                    let start = self.rx_head;
                    let end = start + len;
                    self.rx_head = end;
                    self.rx_state = RxState::Header;

                    match ftype {
                        FRAME_HEADERS => {
                            if let Some(ev) = self.handle_headers_range(sid, flags, start, end)? {
                                return Ok(ev);
                            }
                        }
                        FRAME_CONTINUATION => {
                            if let Some(ev) =
                                self.handle_continuation_range(sid, flags, start, end)?
                            {
                                return Ok(ev);
                            }
                        }
                        FRAME_RST_STREAM => {
                            if len != 4 {
                                return Err("invalid RST_STREAM length");
                            }
                            let code =
                                u32::from_be_bytes(self.rx_buf[start..end].try_into().unwrap());
                            self.streams.remove(&sid);
                            return Ok(H2RxStep::Reset {
                                stream_id: sid,
                                error_code: code,
                            });
                        }
                        FRAME_SETTINGS => {
                            self.handle_settings_range(flags, start, end)?;
                        }
                        FRAME_PING => {
                            if len != 8 {
                                return Err("invalid PING length");
                            }
                            if (flags & FLAG_ACK) == 0 {
                                let opaque: [u8; 8] = self.rx_buf[start..end].try_into().unwrap();
                                self.queue_frame(FRAME_PING, FLAG_ACK, 0, &opaque);
                            }
                        }
                        FRAME_GOAWAY => {
                            if len < 8 {
                                return Err("invalid GOAWAY length");
                            }
                            let last = u32::from_be_bytes([
                                self.rx_buf[start] & 0x7f,
                                self.rx_buf[start + 1],
                                self.rx_buf[start + 2],
                                self.rx_buf[start + 3],
                            ]);
                            self.goaway_received = true;
                            return Ok(H2RxStep::GoAway {
                                last_stream_id: last,
                            });
                        }
                        FRAME_WINDOW_UPDATE => {
                            if len != 4 {
                                return Err("invalid WINDOW_UPDATE length");
                            }
                            let inc = u32::from_be_bytes([
                                self.rx_buf[start] & 0x7f,
                                self.rx_buf[start + 1],
                                self.rx_buf[start + 2],
                                self.rx_buf[start + 3],
                            ]) as i64;
                            if inc == 0 {
                                return Err("zero WINDOW_UPDATE increment");
                            }
                            if sid == 0 {
                                self.conn_send_window += inc;
                            } else if let Some(s) = self.streams.get_mut(&sid) {
                                s.send_window += inc;
                            }
                            self.send_window_increased = true;
                            self.flush_small_stream_data();
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn mark_remote_end_stream(&mut self, sid: u32) {
        let mut remove = false;
        if let Some(s) = self.streams.get_mut(&sid) {
            s.remote_end_stream = true;
            if s.local_end_stream {
                remove = true;
            }
        }
        if remove {
            self.streams.remove(&sid);
        }
    }

    fn handle_headers_range(
        &mut self,
        sid: u32,
        flags: u8,
        start: usize,
        end: usize,
    ) -> Result<Option<H2RxStep<'static>>, &'static str> {
        if sid == 0 {
            return Err("HEADERS on stream 0");
        }
        let (mut s, e) = strip_padding_bounds(flags, &self.rx_buf[start..end])?;
        s += start;
        let e = start + e;
        if (flags & FLAG_PRIORITY) != 0 {
            if e - s < 5 {
                return Err("truncated HEADERS priority");
            }
            s += 5;
        }
        let end_stream = (flags & FLAG_END_STREAM) != 0;
        if (flags & FLAG_END_HEADERS) != 0 {
            let status = self.hpack.decode_status(&self.rx_buf[s..e])?;
            if end_stream {
                self.mark_remote_end_stream(sid);
            }
            Ok(Some(H2RxStep::Headers {
                stream_id: sid,
                status,
                end_stream,
            }))
        } else {
            if e - s > MAX_HEADER_BLOCK_BYTES {
                return Err("header block exceeds limit");
            }
            self.pending_hdr_stream = Some(sid);
            self.pending_hdr_end_stream = end_stream;
            self.pending_hdr_block.clear();
            self.pending_hdr_block.extend_from_slice(&self.rx_buf[s..e]);
            Ok(None)
        }
    }

    fn handle_continuation_range(
        &mut self,
        sid: u32,
        flags: u8,
        start: usize,
        end: usize,
    ) -> Result<Option<H2RxStep<'static>>, &'static str> {
        if self.pending_hdr_stream != Some(sid) {
            return Err("unexpected CONTINUATION");
        }
        if self.pending_hdr_block.len() + (end - start) > MAX_HEADER_BLOCK_BYTES {
            return Err("header block exceeds limit");
        }
        self.pending_hdr_block
            .extend_from_slice(&self.rx_buf[start..end]);
        if (flags & FLAG_END_HEADERS) != 0 {
            self.pending_hdr_stream = None;
            let end_stream = self.pending_hdr_end_stream;
            let block = std::mem::take(&mut self.pending_hdr_block);
            let status = self.hpack.decode_status(&block)?;
            if end_stream {
                self.mark_remote_end_stream(sid);
            }
            return Ok(Some(H2RxStep::Headers {
                stream_id: sid,
                status,
                end_stream,
            }));
        }
        Ok(None)
    }

    fn handle_settings_range(
        &mut self,
        flags: u8,
        start: usize,
        end: usize,
    ) -> Result<(), &'static str> {
        if (flags & FLAG_ACK) != 0 {
            return Ok(());
        }
        let len = end - start;
        if len % 6 != 0 {
            return Err("invalid SETTINGS length");
        }
        let mut i = start;
        while i + 6 <= end {
            let id = u16::from_be_bytes([self.rx_buf[i], self.rx_buf[i + 1]]);
            let val = u32::from_be_bytes([
                self.rx_buf[i + 2],
                self.rx_buf[i + 3],
                self.rx_buf[i + 4],
                self.rx_buf[i + 5],
            ]);
            match id {
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    let delta = (val as i64) - self.peer_initial_window;
                    self.peer_initial_window = val as i64;
                    for s in self.streams.values_mut() {
                        s.send_window += delta;
                    }
                    if delta > 0 {
                        self.send_window_increased = true;
                    }
                }
                SETTINGS_MAX_FRAME_SIZE => {
                    if (16384..=16_777_215).contains(&val) {
                        self.peer_max_frame_size = val as usize;
                    }
                }
                _ => {}
            }
            i += 6;
        }
        self.queue_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]);
        self.flush_small_stream_data();
        Ok(())
    }

    fn flush_small_stream_data(&mut self) {
        if self.small_write_order.is_empty() {
            return;
        }
        const MAX_CTRL_TX_BYTES: usize = 512 * 1024;
        loop {
            if self.ctrl_tx.len() - self.ctrl_tx_off >= MAX_CTRL_TX_BYTES {
                break;
            }
            let mut rounds = self.small_write_order.len();
            let mut made_progress = false;
            while rounds > 0 {
                rounds -= 1;
                let Some(sid) = self.small_write_order.pop_front() else {
                    break;
                };
                let (avail_n, send_fin, still_pending) = match self.streams.get(&sid) {
                    Some(s) => {
                        if !s.small_tx.is_empty() {
                            let avail = self.conn_send_window.min(s.send_window).max(0) as usize;
                            let n = s.small_tx.len().min(avail).min(self.peer_max_frame_size);
                            if n == 0 {
                                (0, false, true)
                            } else {
                                let rem = s.small_tx.len() - n;
                                let fin = rem == 0 && s.end_stream_queued && !s.local_end_stream;
                                let more =
                                    rem > 0 || (s.end_stream_queued && !fin && !s.local_end_stream);
                                (n, fin, more)
                            }
                        } else if s.end_stream_queued && !s.local_end_stream {
                            (0, true, false)
                        } else {
                            (0, false, false)
                        }
                    }
                    None => continue,
                };

                if avail_n > 0 || send_fin {
                    made_progress = true;
                    let flags = if send_fin { FLAG_END_STREAM } else { 0 };
                    let hdr = encode_frame_header(FRAME_DATA, flags, sid, avail_n);
                    self.ctrl_tx.extend_from_slice(&hdr);
                    if avail_n > 0 {
                        if let Some(s) = self.streams.get_mut(&sid) {
                            let (a, b) = s.small_tx.as_slices();
                            let take_a = avail_n.min(a.len());
                            self.ctrl_tx.extend_from_slice(&a[..take_a]);
                            let take_b = avail_n - take_a;
                            if take_b > 0 {
                                self.ctrl_tx.extend_from_slice(&b[..take_b]);
                            }
                            s.small_tx.drain(..avail_n);
                        }
                    }
                    self.commit_tcp_data_sent(sid, avail_n, send_fin);
                }
                if still_pending {
                    self.small_write_order.push_back(sid);
                }
                if self.ctrl_tx.len() - self.ctrl_tx_off >= MAX_CTRL_TX_BYTES {
                    break;
                }
            }
            if !made_progress {
                break;
            }
        }
    }

    #[inline]
    fn queue_frame(&mut self, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
        let hdr = encode_frame_header(ftype, flags, sid, payload.len());
        self.ctrl_tx.extend_from_slice(&hdr);
        self.ctrl_tx.extend_from_slice(payload);
    }
}

fn strip_padding_bounds(flags: u8, payload: &[u8]) -> Result<(usize, usize), &'static str> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok((0, payload.len()));
    }
    let Some(&pad_len) = payload.first() else {
        return Err("padded frame missing pad length");
    };
    let pad = pad_len as usize;
    if 1 + pad > payload.len() {
        return Err("pad length exceeds frame payload");
    }
    Ok((1, payload.len() - pad))
}

// --- RFC 7541 HPACK encoder (literal without indexing + static index) ---

fn encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut value: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn encode_indexed_header(out: &mut Vec<u8>, index: usize) {
    encode_int(out, 7, 0x80, index);
}

fn encode_literal_header(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00); // Literal Header Field without Indexing - New Name
    encode_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    encode_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

// --- RFC 7541 HPACK decoder (static + dynamic + Huffman) ---

struct HpackDecoder {
    dynamic: VecDeque<(String, String)>,
    dynamic_size: usize,
    max_dynamic_size: usize,
    huff_nodes: Vec<HuffNode>,
}

#[derive(Clone, Copy)]
struct HuffNode {
    left: u16,
    right: u16,
    sym: i16, // -1 if internal node, 0..=255 if leaf
}

impl HpackDecoder {
    fn new() -> Self {
        Self {
            dynamic: VecDeque::new(),
            dynamic_size: 0,
            max_dynamic_size: 4096,
            huff_nodes: build_huffman_tree(),
        }
    }

    fn lookup_ref(&self, index: usize) -> Result<(&str, &str), &'static str> {
        if index == 0 {
            return Err("HPACK index 0");
        }
        if index <= HPACK_STATIC.len() {
            return Ok(HPACK_STATIC[index - 1]);
        }
        let dyn_idx = index - HPACK_STATIC.len() - 1;
        self.dynamic
            .get(dyn_idx)
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .ok_or("HPACK dynamic index out of bounds")
    }

    fn insert_dynamic(&mut self, name: String, value: String) {
        let entry_size = name.len() + value.len() + 32;
        while self.dynamic_size + entry_size > self.max_dynamic_size {
            let Some((ok, ov)) = self.dynamic.pop_back() else {
                break;
            };
            self.dynamic_size = self.dynamic_size.saturating_sub(ok.len() + ov.len() + 32);
        }
        if entry_size <= self.max_dynamic_size {
            self.dynamic.push_front((name, value));
            self.dynamic_size += entry_size;
        }
    }

    fn set_max_size(&mut self, new_max: usize) {
        self.max_dynamic_size = new_max.min(65536);
        while self.dynamic_size > self.max_dynamic_size {
            let Some((ok, ov)) = self.dynamic.pop_back() else {
                break;
            };
            self.dynamic_size = self.dynamic_size.saturating_sub(ok.len() + ov.len() + 32);
        }
    }

    /// Decodes a header block (maintaining dynamic table state) and returns `:status` without allocating a header Vec.
    fn decode_status(&mut self, buf: &[u8]) -> Result<u16, &'static str> {
        let mut status = 0u16;
        let mut off = 0usize;
        while off < buf.len() {
            let b = buf[off];
            if (b & 0x80) != 0 {
                let (idx, n) = decode_int(&buf[off..], 7)?;
                off += n;
                let (k, v) = self.lookup_ref(idx)?;
                if status == 0 && k == ":status" {
                    status = v.parse::<u16>().unwrap_or(0);
                }
            } else if (b & 0xc0) == 0x40 {
                let (idx, n) = decode_int(&buf[off..], 6)?;
                off += n;
                let name = if idx == 0 {
                    let (s, consumed) = self.decode_string(&buf[off..])?;
                    off += consumed;
                    s
                } else {
                    self.lookup_ref(idx)?.0.to_string()
                };
                let (val, consumed) = self.decode_string(&buf[off..])?;
                off += consumed;
                if status == 0 && name == ":status" {
                    status = val.parse::<u16>().unwrap_or(0);
                }
                self.insert_dynamic(name, val);
            } else if (b & 0xe0) == 0x20 {
                let (new_size, n) = decode_int(&buf[off..], 5)?;
                off += n;
                self.set_max_size(new_size);
            } else {
                let (idx, n) = decode_int(&buf[off..], 4)?;
                off += n;
                let is_status = if idx == 0 {
                    let (s, consumed) = self.decode_string(&buf[off..])?;
                    off += consumed;
                    s == ":status"
                } else {
                    self.lookup_ref(idx)?.0 == ":status"
                };
                let (val, consumed) = self.decode_string(&buf[off..])?;
                off += consumed;
                if status == 0 && is_status {
                    status = val.parse::<u16>().unwrap_or(0);
                }
            }
        }
        Ok(status)
    }

    #[cfg(test)]
    fn decode(&mut self, buf: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < buf.len() {
            let b = buf[off];
            if (b & 0x80) != 0 {
                let (idx, n) = decode_int(&buf[off..], 7)?;
                off += n;
                let (k, v) = self.lookup_ref(idx)?;
                out.push((k.to_string(), v.to_string()));
            } else if (b & 0xc0) == 0x40 {
                let (idx, n) = decode_int(&buf[off..], 6)?;
                off += n;
                let name = if idx == 0 {
                    let (s, consumed) = self.decode_string(&buf[off..])?;
                    off += consumed;
                    s
                } else {
                    self.lookup_ref(idx)?.0.to_string()
                };
                let (val, consumed) = self.decode_string(&buf[off..])?;
                off += consumed;
                self.insert_dynamic(name.clone(), val.clone());
                out.push((name, val));
            } else if (b & 0xe0) == 0x20 {
                let (new_size, n) = decode_int(&buf[off..], 5)?;
                off += n;
                self.set_max_size(new_size);
            } else {
                let (idx, n) = decode_int(&buf[off..], 4)?;
                off += n;
                let name = if idx == 0 {
                    let (s, consumed) = self.decode_string(&buf[off..])?;
                    off += consumed;
                    s
                } else {
                    self.lookup_ref(idx)?.0.to_string()
                };
                let (val, consumed) = self.decode_string(&buf[off..])?;
                off += consumed;
                out.push((name, val));
            }
        }
        Ok(out)
    }

    fn decode_string(&self, buf: &[u8]) -> Result<(String, usize), &'static str> {
        if buf.is_empty() {
            return Err("truncated HPACK string");
        }
        let huffman = (buf[0] & 0x80) != 0;
        let (len, n) = decode_int(buf, 7)?;
        if n + len > buf.len() {
            return Err("truncated HPACK string body");
        }
        let raw = &buf[n..n + len];
        let decoded = if huffman {
            decode_huffman(&self.huff_nodes, raw)?
        } else {
            raw.to_vec()
        };
        Ok((String::from_utf8_lossy(&decoded).into_owned(), n + len))
    }
}

fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), &'static str> {
    if buf.is_empty() {
        return Err("truncated HPACK integer");
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (buf[0] & mask) as usize;
    if val < mask as usize {
        return Ok((val, 1));
    }
    let mut m = 0u32;
    let mut off = 1usize;
    loop {
        if off >= buf.len() || m > 28 {
            return Err("invalid HPACK integer");
        }
        let b = buf[off];
        off += 1;
        val = val
            .checked_add(((b & 0x7f) as usize) << m)
            .ok_or("HPACK integer overflow")?;
        if (b & 0x80) == 0 {
            return Ok((val, off));
        }
        m += 7;
    }
}

fn build_huffman_tree() -> Vec<HuffNode> {
    let mut nodes = vec![HuffNode {
        left: 0,
        right: 0,
        sym: -1,
    }];
    for (sym, &(code, bits)) in HUFFMAN_TABLE.iter().enumerate() {
        let mut cur = 0usize;
        for shift in (0..bits).rev() {
            let bit = ((code >> shift) & 1) != 0;
            let next = if bit {
                nodes[cur].right
            } else {
                nodes[cur].left
            };
            if next == 0 {
                let idx = nodes.len() as u16;
                nodes.push(HuffNode {
                    left: 0,
                    right: 0,
                    sym: -1,
                });
                if bit {
                    nodes[cur].right = idx;
                } else {
                    nodes[cur].left = idx;
                }
                cur = idx as usize;
            } else {
                cur = next as usize;
            }
        }
        nodes[cur].sym = sym as i16;
    }
    nodes
}

fn decode_huffman(nodes: &[HuffNode], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut cur = 0usize;
    let mut depth = 0u8;
    let mut all_ones = true;

    for &byte in input {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) != 0;
            if !bit {
                all_ones = false;
            }
            let next = if bit {
                nodes[cur].right
            } else {
                nodes[cur].left
            };
            if next == 0 {
                return Err("invalid HPACK Huffman code");
            }
            cur = next as usize;
            depth += 1;
            if nodes[cur].sym >= 0 {
                out.push(nodes[cur].sym as u8);
                cur = 0;
                depth = 0;
                all_ones = true;
            }
        }
    }
    if cur != 0 && (depth > 7 || !all_ones) {
        return Err("invalid HPACK Huffman padding");
    }
    Ok(out)
}

const HPACK_STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpack_decodes_rfc7541_huffman_and_dynamic_entries() {
        let mut dec = HpackDecoder::new();
        // RFC 7541 C.4.1: "www.example.com" Huffman-encoded = f1e3 c2e5 f23a 6ba0 ab90 f4ff.
        let huff = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        let mut block = vec![0x88]; // :status: 200
        block.push(0x41); // literal w/ indexing, name index 1 (:authority)
        block.push(0x80 | (huff.len() as u8));
        block.extend_from_slice(&huff);
        let hdrs = dec.decode(&block).unwrap();
        assert_eq!(hdrs[0], (":status".to_string(), "200".to_string()));
        assert_eq!(
            hdrs[1],
            (":authority".to_string(), "www.example.com".to_string())
        );
        // Dynamic entry 62 should now resolve to (:authority, www.example.com).
        let hdrs2 = dec.decode(&[0x80 | 62]).unwrap();
        assert_eq!(
            hdrs2[0],
            (":authority".to_string(), "www.example.com".to_string())
        );
    }

    #[test]
    fn h2_client_frames_connect_and_streams_data_and_padding() {
        let mut c = H2Client::new();
        // Verify initial SETTINGS advertises 1 MiB max frame size.
        let preface_and_settings = &c.ctrl_tx;
        assert!(preface_and_settings.starts_with(CLIENT_PREFACE));
        let settings_payload =
            &preface_and_settings[CLIENT_PREFACE.len() + 9..CLIENT_PREFACE.len() + 27];
        assert_eq!(
            u16::from_be_bytes([settings_payload[12], settings_payload[13]]),
            SETTINGS_MAX_FRAME_SIZE
        );
        assert_eq!(
            u32::from_be_bytes([
                settings_payload[14],
                settings_payload[15],
                settings_payload[16],
                settings_payload[17]
            ]),
            LOCAL_MAX_FRAME_SIZE
        );

        let sid = c.open_connect_tcp("echo.microvm.local", 8080);
        assert_eq!(sid, 1);
        c.send_small_data_parts(sid, b"ping", &[], false);
        assert!(c.has_pending_ctrl_tx());

        // Feed server SETTINGS + 200 HEADERS + padded DATA("pong", pad=3, END_STREAM) in tiny chunks.
        let mut server = Vec::new();
        server.extend_from_slice(&[0, 0, 0, FRAME_SETTINGS, 0, 0, 0, 0, 0]);
        server.extend_from_slice(&[0, 0, 1, FRAME_HEADERS, FLAG_END_HEADERS, 0, 0, 0, 1, 0x88]);
        // Padded DATA frame: pad_len=3, data="pong", pad=[0,0,0] -> total len=8
        server.extend_from_slice(&[
            0,
            0,
            8,
            FRAME_DATA,
            FLAG_END_STREAM | FLAG_PADDED,
            0,
            0,
            0,
            1,
            3,
            b'p',
            b'o',
            b'n',
            b'g',
            0,
            0,
            0,
        ]);

        let mut got_status = 0u16;
        let mut got_data = Vec::new();
        let mut got_eof = false;
        for chunk in server.chunks(3) {
            c.push_rx_bytes(chunk);
            loop {
                match c.next_event().unwrap() {
                    H2RxStep::NeedMore => break,
                    H2RxStep::Headers {
                        stream_id: 1,
                        status,
                        end_stream: false,
                    } => got_status = status,
                    H2RxStep::DataChunk {
                        stream_id: 1,
                        data,
                        end_stream,
                    } => {
                        got_data.extend_from_slice(data);
                        if end_stream {
                            got_eof = true;
                        }
                    }
                    other => panic!("unexpected event: {other:?}"),
                }
            }
        }
        assert_eq!(got_status, 200);
        assert_eq!(got_data, b"pong");
        assert!(got_eof);
    }
}
