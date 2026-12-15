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

pub fn append_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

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

pub fn encode_datagram_capsule(payload: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
    if payload.len() + 1 > MAX_CAPSULE_PAYLOAD {
        return Err("datagram exceeds maximum capsule payload");
    }
    append_varint(out, CAPSULE_TYPE_DATAGRAM);
    append_varint(out, (payload.len() + 1) as u64); // +1 for context ID 0
    append_varint(out, 0);
    out.extend_from_slice(payload);
    Ok(())
}

#[derive(Default)]
pub struct CapsuleDecoder {
    buf: Vec<u8>,
    skipped: usize,
}

impl CapsuleDecoder {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn next_datagram(&mut self) -> Result<Option<Vec<u8>>, &'static str> {
        loop {
            let Some((ctype, n1)) = decode_varint(&self.buf) else {
                return Ok(None);
            };
            let Some((clen_u64, n2)) = decode_varint(&self.buf[n1..]) else {
                return Ok(None);
            };
            if clen_u64 > MAX_CAPSULE_PAYLOAD as u64 {
                return Err("capsule exceeds maximum payload size");
            }
            let clen = clen_u64 as usize;
            let hdr_len = n1 + n2;
            if self.buf.len() < hdr_len + clen {
                return Ok(None);
            }

            if ctype != CAPSULE_TYPE_DATAGRAM {
                self.skipped += 1;
                if self.skipped > MAX_SKIPPED_CAPSULES {
                    return Err("exceeded maximum consecutive skipped capsules");
                }
                self.buf.drain(..hdr_len + clen);
                continue;
            }

            if clen == 0 {
                return Err("empty DATAGRAM capsule");
            }
            let body = &self.buf[hdr_len..hdr_len + clen];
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
                self.buf.drain(..hdr_len + clen);
                continue;
            }
            let payload = body[n3..].to_vec();
            self.buf.drain(..hdr_len + clen);
            self.skipped = 0;
            return Ok(Some(payload));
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
            dec.next_datagram().unwrap().as_deref(),
            Some(b"hello-udp".as_slice())
        );
        assert_eq!(dec.next_datagram().unwrap(), None);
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
