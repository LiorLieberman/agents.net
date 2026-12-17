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

// RFC 9297 HTTP Capsule and RFC 9298 connect-udp DATAGRAM framing.

const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
const MAX_CAPSULE_PAYLOAD: usize = 1 << 16;
const MAX_SKIPPED_CAPSULES: usize = 1024;

#[inline]
fn write_varint(out: &mut [u8], v: u64) -> usize {
    if v < (1 << 6) {
        out[0] = v as u8;
        1
    } else if v < (1 << 14) {
        let b = ((v as u16) | 0x4000).to_be_bytes();
        out[..2].copy_from_slice(&b);
        2
    } else if v < (1 << 30) {
        let b = ((v as u32) | 0x8000_0000).to_be_bytes();
        out[..4].copy_from_slice(&b);
        4
    } else {
        let b = (v | 0xc000_0000_0000_0000).to_be_bytes();
        out[..8].copy_from_slice(&b);
        8
    }
}

#[cfg(test)]
pub fn append_varint(out: &mut Vec<u8>, v: u64) {
    let mut tmp = [0u8; 8];
    let n = write_varint(&mut tmp, v);
    out.extend_from_slice(&tmp[..n]);
}

#[inline]
fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let b0 = *buf.first()?;
    let width = 1usize << (b0 >> 6);
    if buf.len() < width {
        return None;
    }
    let mut v = (b0 & 0x3f) as u64;
    for &b in &buf[1..width] {
        v = (v << 8) | (b as u64);
    }
    Some((v, width))
}

/// Encodes the DATAGRAM capsule prefix (type=0, length=payload_len+1, context_id=0) into a stack buffer.
#[inline]
pub fn encode_datagram_capsule_header(
    payload_len: usize,
    out: &mut [u8; 16],
) -> Result<usize, &'static str> {
    if payload_len + 1 > MAX_CAPSULE_PAYLOAD {
        return Err("datagram exceeds maximum capsule payload");
    }
    let mut off = 0;
    off += write_varint(&mut out[off..], CAPSULE_TYPE_DATAGRAM);
    off += write_varint(&mut out[off..], (payload_len + 1) as u64);
    off += write_varint(&mut out[off..], 0);
    Ok(off)
}

pub fn encode_datagram_capsule(payload: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
    let mut hdr = [0u8; 16];
    let n = encode_datagram_capsule_header(payload.len(), &mut hdr)?;
    out.extend_from_slice(&hdr[..n]);
    out.extend_from_slice(payload);
    Ok(())
}

#[derive(Default)]
pub struct CapsuleDecoder {
    buf: Vec<u8>,
    head: usize,
    skipped: usize,
}

impl CapsuleDecoder {
    pub fn push(&mut self, bytes: &[u8]) {
        if self.head == self.buf.len() {
            self.buf.clear();
            self.head = 0;
        } else if self.head >= 4096 && self.head * 2 >= self.buf.len() {
            let rem = self.buf.len() - self.head;
            self.buf.copy_within(self.head.., 0);
            self.buf.truncate(rem);
            self.head = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// Returns the next context-0 DATAGRAM payload slice without heap allocation.
    pub fn next_datagram_slice(&mut self) -> Result<Option<&[u8]>, &'static str> {
        loop {
            let slice = &self.buf[self.head..];
            let Some((ctype, n1)) = decode_varint(slice) else {
                return Ok(None);
            };
            let Some((clen_u64, n2)) = decode_varint(&slice[n1..]) else {
                return Ok(None);
            };
            if clen_u64 > MAX_CAPSULE_PAYLOAD as u64 {
                return Err("capsule exceeds maximum payload size");
            }
            let clen = clen_u64 as usize;
            let hdr_len = n1 + n2;
            if slice.len() < hdr_len + clen {
                return Ok(None);
            }

            let body_start = self.head + hdr_len;
            let frame_end = body_start + clen;

            if ctype != CAPSULE_TYPE_DATAGRAM {
                self.skipped += 1;
                if self.skipped > MAX_SKIPPED_CAPSULES {
                    return Err("exceeded maximum consecutive skipped capsules");
                }
                self.head = frame_end;
                continue;
            }

            if clen == 0 {
                return Err("empty DATAGRAM capsule");
            }
            let body = &self.buf[body_start..frame_end];
            let Some((ctx_id, n3)) = decode_varint(body) else {
                return Err("malformed DATAGRAM capsule context ID");
            };
            if n3 > clen {
                return Err("malformed DATAGRAM capsule context ID");
            }
            if ctx_id != 0 {
                self.skipped += 1;
                if self.skipped > MAX_SKIPPED_CAPSULES {
                    return Err("exceeded maximum consecutive skipped capsules");
                }
                self.head = frame_end;
                continue;
            }
            self.head = frame_end;
            self.skipped = 0;
            return Ok(Some(&self.buf[body_start + n3..frame_end]));
        }
    }
}

/// Builds the RFC 9298 connect-udp path (`/.well-known/masque/udp/<host>/<port>/`).
/// Encodes IPv6 colons as `%3A` to match `pkg/tun2connect/connect.go`.
pub fn udp_proxy_path(host: &str, port: u16) -> String {
    let mut encoded = String::with_capacity(host.len());
    for b in host.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(b as char);
            }
            _ => {
                encoded.push('%');
                encoded.push(hex_upper(b >> 4));
                encoded.push(hex_upper(b & 0x0f));
            }
        }
    }
    format!("/.well-known/masque/udp/{encoded}/{port}/")
}

fn hex_upper(v: u8) -> char {
    match v {
        0..=9 => (b'0' + v) as char,
        10..=15 => (b'A' + (v - 10)) as char,
        _ => '0',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_capsule_roundtrip_and_skip_unknown() {
        let mut wire = Vec::new();
        // Unknown capsule type 0x42 of length 3.
        append_varint(&mut wire, 0x42);
        append_varint(&mut wire, 3);
        wire.extend_from_slice(&[1, 2, 3]);
        // DATAGRAM capsule with non-zero context ID 5 (must be skipped).
        append_varint(&mut wire, CAPSULE_TYPE_DATAGRAM);
        append_varint(&mut wire, 4);
        append_varint(&mut wire, 5);
        wire.extend_from_slice(b"abc");
        // Real DATAGRAM capsule with context ID 0.
        encode_datagram_capsule(b"hello-udp", &mut wire).unwrap();

        let mut dec = CapsuleDecoder::default();
        for chunk in wire.chunks(2) {
            dec.push(chunk);
        }
        assert_eq!(
            dec.next_datagram_slice().unwrap(),
            Some(b"hello-udp".as_slice())
        );
        assert_eq!(dec.next_datagram_slice().unwrap(), None);
    }

    #[test]
    fn udp_proxy_path_encodes_ipv6_colons() {
        assert_eq!(
            udp_proxy_path("echo.microvm.local", 9000),
            "/.well-known/masque/udp/echo.microvm.local/9000/"
        );
        assert_eq!(
            udp_proxy_path("2001:db8::1", 443),
            "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/"
        );
    }
}
