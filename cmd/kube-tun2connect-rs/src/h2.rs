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

// Zero-dependency RFC 9113 HTTP/2 prior-knowledge client with RFC 7541 HPACK
// decoding (static table, dynamic table, and Appendix B Huffman coding).

use std::collections::{HashMap, VecDeque};

use crate::capsule::udp_proxy_path;
use crate::sys::format_host_port_str;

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

const LOCAL_INITIAL_WINDOW: u32 = 1024 * 1024;
const LOCAL_CONN_WINDOW: u32 = 4 * 1024 * 1024;
const DEFAULT_INITIAL_WINDOW: i64 = 65535;
const DEFAULT_MAX_FRAME_SIZE: usize = 16384;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub enum H2Event {
    Headers {
        stream_id: u32,
        status: u16,
        end_stream: bool,
    },
    Data {
        stream_id: u32,
        data: Vec<u8>,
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
}

struct H2Stream {
    send_window: i64,
    recv_consumed: u32,
    pending_tx: VecDeque<u8>,
    end_stream_queued: bool,
    end_stream_sent: bool,
}

pub struct H2Client {
    next_stream_id: u32,
    peer_initial_window: i64,
    peer_max_frame_size: usize,
    conn_send_window: i64,
    conn_recv_consumed: u32,
    goaway_received: bool,

    streams: HashMap<u32, H2Stream>,
    stream_write_order: VecDeque<u32>,
    rx_buf: Vec<u8>,
    tx_buf: VecDeque<u8>,

    // Reassembly buffer for HEADERS + CONTINUATION blocks.
    pending_hdr_stream: Option<u32>,
    pending_hdr_end_stream: bool,
    pending_hdr_block: Vec<u8>,

    hpack: HpackDecoder,
}

impl H2Client {
    pub fn new() -> Self {
        let mut client = Self {
            next_stream_id: 1,
            peer_initial_window: DEFAULT_INITIAL_WINDOW,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            conn_send_window: DEFAULT_INITIAL_WINDOW,
            conn_recv_consumed: 0,
            goaway_received: false,
            streams: HashMap::new(),
            stream_write_order: VecDeque::new(),
            rx_buf: Vec::with_capacity(65536),
            tx_buf: VecDeque::with_capacity(65536),
            pending_hdr_stream: None,
            pending_hdr_end_stream: false,
            pending_hdr_block: Vec::new(),
            hpack: HpackDecoder::new(),
        };

        client.tx_buf.extend(CLIENT_PREFACE);
        // Advertise a 2 MiB per-stream receive window and 4096-byte HPACK table.
        let mut settings = Vec::with_capacity(12);
        settings.extend_from_slice(&SETTINGS_HEADER_TABLE_SIZE.to_be_bytes());
        settings.extend_from_slice(&4096u32.to_be_bytes());
        settings.extend_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
        settings.extend_from_slice(&LOCAL_INITIAL_WINDOW.to_be_bytes());
        client.queue_frame(FRAME_SETTINGS, 0, 0, &settings);

        let conn_inc = LOCAL_CONN_WINDOW - 65535;
        client.queue_frame(FRAME_WINDOW_UPDATE, 0, 0, &conn_inc.to_be_bytes());
        client
    }

    pub fn can_open_stream(&self) -> bool {
        !self.goaway_received && self.next_stream_id < (1 << 30)
    }

    pub fn stream_pending_tx(&self, stream_id: u32) -> usize {
        self.streams
            .get(&stream_id)
            .map_or(0, |s| s.pending_tx.len())
    }

    pub fn credit_stream_window(&mut self, stream_id: u32) {
        let inc = match self.streams.get_mut(&stream_id) {
            Some(s) if s.recv_consumed >= LOCAL_INITIAL_WINDOW / 2 => {
                let n = s.recv_consumed;
                s.recv_consumed = 0;
                Some(n)
            }
            _ => None,
        };
        if let Some(inc) = inc {
            self.queue_frame(FRAME_WINDOW_UPDATE, 0, stream_id, &inc.to_be_bytes());
        }
    }

    pub fn has_pending_tx(&self) -> bool {
        !self.tx_buf.is_empty()
    }

    pub fn tx_slices(&self) -> (&[u8], &[u8]) {
        self.tx_buf.as_slices()
    }

    pub fn consume_tx(&mut self, n: usize) {
        let drop_n = n.min(self.tx_buf.len());
        self.tx_buf.drain(..drop_n);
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
        self.send_data(sid, query, true);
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
                pending_tx: VecDeque::new(),
                end_stream_queued: end_stream,
                end_stream_sent: end_stream,
            },
        );
        let mut flags = FLAG_END_HEADERS;
        if end_stream {
            flags |= FLAG_END_STREAM;
        }
        self.queue_frame(FRAME_HEADERS, flags, sid, hpack_block);
        sid
    }

    pub fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        if stream.end_stream_queued {
            return;
        }
        let was_empty = stream.pending_tx.is_empty() && !stream.end_stream_queued;
        stream.pending_tx.extend(data);
        if end_stream {
            stream.end_stream_queued = true;
        }
        if was_empty && (!stream.pending_tx.is_empty() || stream.end_stream_queued) {
            self.stream_write_order.push_back(stream_id);
        }
        self.flush_stream_data();
    }

    pub fn send_end_stream(&mut self, stream_id: u32) {
        self.send_data(stream_id, &[], true);
    }

    pub fn reset_stream(&mut self, stream_id: u32, error_code: u32) {
        if self.streams.remove(&stream_id).is_some() {
            self.queue_frame(FRAME_RST_STREAM, 0, stream_id, &error_code.to_be_bytes());
        }
    }

    pub fn send_ping(&mut self, opaque: [u8; 8]) {
        self.queue_frame(FRAME_PING, 0, 0, &opaque);
    }

    pub fn feed_bytes(
        &mut self,
        data: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), &'static str> {
        self.rx_buf.extend_from_slice(data);
        let mut off = 0usize;
        while off + 9 <= self.rx_buf.len() {
            let len = ((self.rx_buf[off] as usize) << 16)
                | ((self.rx_buf[off + 1] as usize) << 8)
                | (self.rx_buf[off + 2] as usize);
            let ftype = self.rx_buf[off + 3];
            let flags = self.rx_buf[off + 4];
            let sid = u32::from_be_bytes([
                self.rx_buf[off + 5] & 0x7f,
                self.rx_buf[off + 6],
                self.rx_buf[off + 7],
                self.rx_buf[off + 8],
            ]);
            if off + 9 + len > self.rx_buf.len() {
                break;
            }
            let payload = self.rx_buf[off + 9..off + 9 + len].to_vec();
            off += 9 + len;

            if let Some(expected_sid) = self.pending_hdr_stream {
                if ftype != FRAME_CONTINUATION || sid != expected_sid {
                    return Err("expected CONTINUATION frame");
                }
            }

            match ftype {
                FRAME_DATA => self.handle_data(sid, flags, &payload, events)?,
                FRAME_HEADERS => self.handle_headers(sid, flags, &payload, events)?,
                FRAME_CONTINUATION => self.handle_continuation(sid, flags, &payload, events)?,
                FRAME_RST_STREAM => {
                    if payload.len() != 4 {
                        return Err("invalid RST_STREAM length");
                    }
                    let code = u32::from_be_bytes(payload[..4].try_into().unwrap());
                    self.streams.remove(&sid);
                    events.push(H2Event::Reset {
                        stream_id: sid,
                        error_code: code,
                    });
                }
                FRAME_SETTINGS => self.handle_settings(flags, &payload)?,
                FRAME_PING => {
                    if payload.len() != 8 {
                        return Err("invalid PING length");
                    }
                    if (flags & FLAG_ACK) == 0 {
                        self.queue_frame(FRAME_PING, FLAG_ACK, 0, &payload);
                    }
                }
                FRAME_GOAWAY => {
                    if payload.len() < 8 {
                        return Err("invalid GOAWAY length");
                    }
                    let last =
                        u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                    self.goaway_received = true;
                    events.push(H2Event::GoAway {
                        last_stream_id: last,
                    });
                }
                FRAME_WINDOW_UPDATE => {
                    if payload.len() != 4 {
                        return Err("invalid WINDOW_UPDATE length");
                    }
                    let inc =
                        u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]])
                            as i64;
                    if inc == 0 {
                        return Err("zero WINDOW_UPDATE increment");
                    }
                    if sid == 0 {
                        self.conn_send_window += inc;
                    } else if let Some(s) = self.streams.get_mut(&sid) {
                        s.send_window += inc;
                    }
                    self.flush_stream_data();
                }
                _ => {} // Ignore PRIORITY and unknown extension frames per RFC 9113.
            }
        }
        if off > 0 {
            self.rx_buf.drain(..off);
        }
        Ok(())
    }

    fn handle_data(
        &mut self,
        sid: u32,
        flags: u8,
        payload: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), &'static str> {
        if sid == 0 {
            return Err("DATA on stream 0");
        }
        let body = strip_padding(flags, payload)?;
        let raw_len = payload.len() as u32;
        if raw_len > 0 {
            self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(raw_len);
            if self.conn_recv_consumed >= LOCAL_CONN_WINDOW / 2 {
                let inc = self.conn_recv_consumed;
                self.conn_recv_consumed = 0;
                self.queue_frame(FRAME_WINDOW_UPDATE, 0, 0, &inc.to_be_bytes());
            }
        }

        let end_stream = (flags & FLAG_END_STREAM) != 0;
        if let Some(s) = self.streams.get_mut(&sid) {
            if !end_stream && raw_len > 0 {
                s.recv_consumed = s.recv_consumed.saturating_add(raw_len);
            }
        }
        if end_stream && self.streams.get(&sid).is_some_and(|s| s.end_stream_sent) {
            self.streams.remove(&sid);
        }

        events.push(H2Event::Data {
            stream_id: sid,
            data: body.to_vec(),
            end_stream,
        });
        Ok(())
    }

    fn handle_headers(
        &mut self,
        sid: u32,
        flags: u8,
        payload: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), &'static str> {
        if sid == 0 {
            return Err("HEADERS on stream 0");
        }
        let mut slice = strip_padding(flags, payload)?;
        if (flags & FLAG_PRIORITY) != 0 {
            if slice.len() < 5 {
                return Err("truncated HEADERS priority");
            }
            slice = &slice[5..];
        }
        let end_stream = (flags & FLAG_END_STREAM) != 0;
        if (flags & FLAG_END_HEADERS) != 0 {
            self.finish_header_block(sid, end_stream, slice, events)
        } else {
            if slice.len() > MAX_HEADER_BLOCK_BYTES {
                return Err("header block exceeds limit");
            }
            self.pending_hdr_stream = Some(sid);
            self.pending_hdr_end_stream = end_stream;
            self.pending_hdr_block.clear();
            self.pending_hdr_block.extend_from_slice(slice);
            Ok(())
        }
    }

    fn handle_continuation(
        &mut self,
        sid: u32,
        flags: u8,
        payload: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), &'static str> {
        if self.pending_hdr_stream != Some(sid) {
            return Err("unexpected CONTINUATION");
        }
        if self.pending_hdr_block.len() + payload.len() > MAX_HEADER_BLOCK_BYTES {
            return Err("header block exceeds limit");
        }
        self.pending_hdr_block.extend_from_slice(payload);
        if (flags & FLAG_END_HEADERS) != 0 {
            self.pending_hdr_stream = None;
            let end_stream = self.pending_hdr_end_stream;
            let block = std::mem::take(&mut self.pending_hdr_block);
            self.finish_header_block(sid, end_stream, &block, events)?;
        }
        Ok(())
    }

    fn finish_header_block(
        &mut self,
        sid: u32,
        end_stream: bool,
        block: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), &'static str> {
        let headers = self.hpack.decode(block)?;
        let status = headers
            .iter()
            .find(|(k, _)| k == ":status")
            .and_then(|(_, v)| v.parse::<u16>().ok())
            .unwrap_or(0);
        if end_stream && self.streams.get(&sid).is_some_and(|s| s.end_stream_sent) {
            self.streams.remove(&sid);
        }
        events.push(H2Event::Headers {
            stream_id: sid,
            status,
            end_stream,
        });
        Ok(())
    }

    fn handle_settings(&mut self, flags: u8, payload: &[u8]) -> Result<(), &'static str> {
        if (flags & FLAG_ACK) != 0 {
            return Ok(());
        }
        if payload.len() % 6 != 0 {
            return Err("invalid SETTINGS length");
        }
        let mut i = 0;
        while i + 6 <= payload.len() {
            let id = u16::from_be_bytes([payload[i], payload[i + 1]]);
            let val = u32::from_be_bytes([
                payload[i + 2],
                payload[i + 3],
                payload[i + 4],
                payload[i + 5],
            ]);
            match id {
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    let delta = (val as i64) - self.peer_initial_window;
                    self.peer_initial_window = val as i64;
                    for s in self.streams.values_mut() {
                        s.send_window += delta;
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
        self.flush_stream_data();
        Ok(())
    }

    pub fn flush_stream_data(&mut self) {
        const MAX_QUEUED_TX_BYTES: usize = 4 * 1024 * 1024;
        loop {
            if self.tx_buf.len() >= MAX_QUEUED_TX_BYTES {
                break;
            }
            let mut rounds = self.stream_write_order.len();
            let mut made_progress = false;
            while rounds > 0 {
                rounds -= 1;
                let Some(sid) = self.stream_write_order.pop_front() else {
                    break;
                };
                let (chunk, send_fin, still_pending) = match self.streams.get_mut(&sid) {
                    Some(s) => {
                        if !s.pending_tx.is_empty() {
                            let avail = self.conn_send_window.min(s.send_window).max(0) as usize;
                            let n = s.pending_tx.len().min(avail).min(self.peer_max_frame_size);
                            if n == 0 {
                                (Vec::new(), false, true)
                            } else {
                                let data: Vec<u8> = s.pending_tx.drain(..n).collect();
                                s.send_window -= n as i64;
                                self.conn_send_window -= n as i64;
                                let fin = s.pending_tx.is_empty()
                                    && s.end_stream_queued
                                    && !s.end_stream_sent;
                                if fin {
                                    s.end_stream_sent = true;
                                }
                                let more = !s.pending_tx.is_empty()
                                    || (s.end_stream_queued && !s.end_stream_sent);
                                (data, fin, more)
                            }
                        } else if s.end_stream_queued && !s.end_stream_sent {
                            s.end_stream_sent = true;
                            (Vec::new(), true, false)
                        } else {
                            (Vec::new(), false, false)
                        }
                    }
                    None => continue,
                };

                if !chunk.is_empty() || send_fin {
                    made_progress = true;
                    let flags = if send_fin { FLAG_END_STREAM } else { 0 };
                    self.queue_frame(FRAME_DATA, flags, sid, &chunk);
                }
                if still_pending {
                    self.stream_write_order.push_back(sid);
                }
                if self.tx_buf.len() >= MAX_QUEUED_TX_BYTES {
                    break;
                }
            }
            if !made_progress {
                break;
            }
        }
    }

    fn queue_frame(&mut self, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
        let len = payload.len();
        let hdr = [
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            ftype,
            flags,
            ((sid >> 24) & 0x7f) as u8,
            ((sid >> 16) & 0xff) as u8,
            ((sid >> 8) & 0xff) as u8,
            (sid & 0xff) as u8,
        ];
        self.tx_buf.extend(hdr);
        self.tx_buf.extend(payload);
    }
}

fn strip_padding(flags: u8, payload: &[u8]) -> Result<&[u8], &'static str> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    let Some(&pad_len) = payload.first() else {
        return Err("padded frame missing pad length");
    };
    let pad = pad_len as usize;
    if 1 + pad > payload.len() {
        return Err("pad length exceeds frame payload");
    }
    Ok(&payload[1..payload.len() - pad])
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

    fn lookup(&self, index: usize) -> Result<(String, String), &'static str> {
        if index == 0 {
            return Err("HPACK index 0");
        }
        if index <= HPACK_STATIC.len() {
            let (k, v) = HPACK_STATIC[index - 1];
            return Ok((k.to_string(), v.to_string()));
        }
        let dyn_idx = index - HPACK_STATIC.len() - 1;
        self.dynamic
            .get(dyn_idx)
            .cloned()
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

    fn decode(&mut self, buf: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < buf.len() {
            let b = buf[off];
            if (b & 0x80) != 0 {
                // Indexed Header Field
                let (idx, n) = decode_int(&buf[off..], 7)?;
                off += n;
                out.push(self.lookup(idx)?);
            } else if (b & 0xc0) == 0x40 {
                // Literal Header Field with Incremental Indexing
                let (idx, n) = decode_int(&buf[off..], 6)?;
                off += n;
                let name = if idx == 0 {
                    let (s, consumed) = self.decode_string(&buf[off..])?;
                    off += consumed;
                    s
                } else {
                    self.lookup(idx)?.0
                };
                let (val, consumed) = self.decode_string(&buf[off..])?;
                off += consumed;
                self.insert_dynamic(name.clone(), val.clone());
                out.push((name, val));
            } else if (b & 0xe0) == 0x20 {
                // Dynamic Table Size Update
                let (new_size, n) = decode_int(&buf[off..], 5)?;
                off += n;
                self.set_max_size(new_size);
            } else {
                // Literal Header Field without Indexing (0x00) or Never Indexed (0x10)
                let (idx, n) = decode_int(&buf[off..], 4)?;
                off += n;
                let name = if idx == 0 {
                    let (s, consumed) = self.decode_string(&buf[off..])?;
                    off += consumed;
                    s
                } else {
                    self.lookup(idx)?.0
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
    fn h2_client_frames_connect_and_parses_response() {
        let mut c = H2Client::new();
        let sid = c.open_connect_tcp("echo.microvm.local", 8080);
        assert_eq!(sid, 1);
        c.send_data(sid, b"ping", false);
        assert!(c.has_pending_tx());

        // Feed server SETTINGS + 200 HEADERS + DATA(END_STREAM).
        let mut server = Vec::new();
        // Empty SETTINGS
        server.extend_from_slice(&[0, 0, 0, FRAME_SETTINGS, 0, 0, 0, 0, 0]);
        // HEADERS :status 200 (0x88) on stream 1
        server.extend_from_slice(&[0, 0, 1, FRAME_HEADERS, FLAG_END_HEADERS, 0, 0, 0, 1, 0x88]);
        // DATA "pong" with END_STREAM
        server.extend_from_slice(&[
            0,
            0,
            4,
            FRAME_DATA,
            FLAG_END_STREAM,
            0,
            0,
            0,
            1,
            b'p',
            b'o',
            b'n',
            b'g',
        ]);

        let mut evs = Vec::new();
        c.feed_bytes(&server, &mut evs).unwrap();
        assert_eq!(evs.len(), 2);
        match &evs[0] {
            H2Event::Headers {
                stream_id: 1,
                status: 200,
                end_stream: false,
            } => {}
            other => panic!("unexpected event 0: {other:?}"),
        }
        match &evs[1] {
            H2Event::Data {
                stream_id: 1,
                data,
                end_stream: true,
            } => assert_eq!(data, b"pong"),
            other => panic!("unexpected event 1: {other:?}"),
        }
    }
}
