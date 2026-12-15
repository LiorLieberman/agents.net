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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DEFAULT_GUEST_ADDR4: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 254);
pub const DEFAULT_POOL4_PREFIX_LEN: u8 = 15;
pub const DEFAULT_RESOLVER_ADDR: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 253);
pub const DEFAULT_GUEST_ADDR6: Ipv6Addr = Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0xffff, 0xfffe);
pub const DEFAULT_POOL6_PREFIX_LEN: u8 = 64;

pub const DEFAULT_DNS_TTL_SECS: u32 = 30;
const MAX_SYNTHETIC_NAMES: usize = 4096;

// Pool bounds match pkg/tun2connect/dns.go:
// IPv4: 198.18.0.0/15, reserving top /24 (198.19.255.0/24).
const V4_POOL_START: u32 = 0xc612_0001; // 198.18.0.1
const V4_POOL_MAX: u32 = 0xc613_feff; // 198.19.254.255
const V4_NET: u32 = 0xc612_0000;
const V4_MASK: u32 = 0xfffe_0000;

// IPv6: 100::/64, reserving top /120 (100::ffff:ffff:ffff:ff00/120).
const V6_POOL_PREFIX: u64 = 0x0100_0000_0000_0000;
const V6_POOL_MAX_LOW: u64 = 0xffff_ffff_ffff_feff;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_REFUSED: u8 = 5;

#[derive(Clone, Debug)]
pub struct ParsedDnsQuestion {
    pub tx_id: u16,
    pub flags: u16,
    pub qname_raw: Vec<u8>,
    pub canonical_name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug)]
pub enum DnsPreparation {
    ImmediateResponse(Vec<u8>),
    ForwardDoH {
        question: ParsedDnsQuestion,
        clean_wire_query: Vec<u8>,
    },
}

struct FamilyPool<A: Copy + Eq + std::hash::Hash> {
    names: HashMap<String, (A, u64)>,
    order: VecDeque<(String, u64)>,
    seq: u64,
}

impl<A: Copy + Eq + std::hash::Hash> FamilyPool<A> {
    fn new() -> Self {
        Self {
            names: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
        }
    }

    fn touch_or_insert<F>(
        &mut self,
        name: &str,
        alloc: F,
        reverse: &mut HashMap<IpAddr, String>,
        to_ip: impl Fn(A) -> IpAddr,
    ) -> Option<A>
    where
        F: FnOnce() -> Option<A>,
    {
        self.seq = self.seq.wrapping_add(1);
        let gen = self.seq;
        if let Some((addr, stored_gen)) = self.names.get_mut(name) {
            *stored_gen = gen;
            self.order.push_back((name.to_string(), gen));
            return Some(*addr);
        }

        // Evict least-recently-used entry when at capacity; never reuse its IP.
        if self.names.len() >= MAX_SYNTHETIC_NAMES {
            while let Some((old_name, old_gen)) = self.order.pop_front() {
                if let Some(&(old_addr, cur_gen)) = self.names.get(&old_name) {
                    if cur_gen == old_gen {
                        self.names.remove(&old_name);
                        reverse.remove(&to_ip(old_addr));
                        break;
                    }
                }
            }
        }

        let addr = alloc()?;
        self.names.insert(name.to_string(), (addr, gen));
        self.order.push_back((name.to_string(), gen));
        reverse.insert(to_ip(addr), name.to_string());
        Some(addr)
    }

    fn touch_existing(&mut self, name: &str) {
        if let Some((_, stored_gen)) = self.names.get_mut(name) {
            self.seq = self.seq.wrapping_add(1);
            *stored_gen = self.seq;
            self.order.push_back((name.to_string(), self.seq));
        }
    }
}

pub struct VirtualDns {
    pub ttl_secs: u32,
    next_v4: u32,
    next_v6_low: u64,
    v4: FamilyPool<Ipv4Addr>,
    v6: FamilyPool<Ipv6Addr>,
    reverse: HashMap<IpAddr, String>,
}

impl VirtualDns {
    pub fn new(ttl_secs: u32) -> Self {
        Self {
            ttl_secs,
            next_v4: V4_POOL_START,
            next_v6_low: 1,
            v4: FamilyPool::new(),
            v6: FamilyPool::new(),
            reverse: HashMap::new(),
        }
    }

    pub fn in_synthetic_pool(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => (u32::from(v4) & V4_MASK) == V4_NET,
            IpAddr::V6(v6) => (u128::from(v6) >> 64) as u64 == V6_POOL_PREFIX,
        }
    }

    pub fn resolve4(&mut self, raw_name: &str) -> Option<Ipv4Addr> {
        let key = canonical_name(raw_name);
        let next = &mut self.next_v4;
        self.v4.touch_or_insert(
            &key,
            || {
                if *next > V4_POOL_MAX {
                    return None;
                }
                let addr = Ipv4Addr::from(*next);
                *next += 1;
                Some(addr)
            },
            &mut self.reverse,
            IpAddr::V4,
        )
    }

    pub fn resolve6(&mut self, raw_name: &str) -> Option<Ipv6Addr> {
        let key = canonical_name(raw_name);
        let next = &mut self.next_v6_low;
        self.v6.touch_or_insert(
            &key,
            || {
                if *next > V6_POOL_MAX_LOW {
                    return None;
                }
                let val = ((V6_POOL_PREFIX as u128) << 64) | (*next as u128);
                *next += 1;
                Some(Ipv6Addr::from(val))
            },
            &mut self.reverse,
            IpAddr::V6,
        )
    }

    pub fn reverse_lookup(&mut self, ip: IpAddr) -> Option<String> {
        let name = self.reverse.get(&ip)?.clone();
        match ip {
            IpAddr::V4(_) => self.v4.touch_existing(&name),
            IpAddr::V6(_) => self.v6.touch_existing(&name),
        }
        Some(name)
    }

    pub fn resolve_target(
        &mut self,
        ip: IpAddr,
        port: u16,
        allow_literal_ips: bool,
    ) -> Option<String> {
        if port == 0 || port == 53 || port == 853 {
            return None;
        }
        if let Some(name) = self.reverse_lookup(ip) {
            return Some(name);
        }
        if Self::in_synthetic_pool(ip) {
            return None;
        }
        if !allow_literal_ips {
            return None;
        }
        Some(ip.to_string())
    }

    /// Handles a raw RFC 1035 DNS query either locally or by preparing a clean DoH query.
    pub fn prepare_query(&mut self, query: &[u8], use_doh: bool) -> Option<DnsPreparation> {
        let parsed = match parse_dns_question(query) {
            Ok(q) => q,
            Err(Some((tx_id, flags, rcode))) => {
                return Some(DnsPreparation::ImmediateResponse(build_error_header_only(
                    tx_id, flags, rcode,
                )));
            }
            Err(None) => return None,
        };

        if parsed.qclass != CLASS_IN || (parsed.qtype != TYPE_A && parsed.qtype != TYPE_AAAA) {
            return Some(DnsPreparation::ImmediateResponse(build_dns_response(
                &parsed,
                RCODE_REFUSED,
                None,
                self.ttl_secs,
            )));
        }

        if !valid_hostname(&parsed.canonical_name) {
            return Some(DnsPreparation::ImmediateResponse(build_dns_response(
                &parsed,
                RCODE_FORMERR,
                None,
                self.ttl_secs,
            )));
        }

        if use_doh {
            let clean = build_clean_query(&parsed);
            return Some(DnsPreparation::ForwardDoH {
                question: parsed,
                clean_wire_query: clean,
            });
        }

        let addr = match parsed.qtype {
            TYPE_A => self.resolve4(&parsed.canonical_name).map(IpAddr::V4),
            TYPE_AAAA => self.resolve6(&parsed.canonical_name).map(IpAddr::V6),
            _ => None,
        };
        match addr {
            Some(ip) => Some(DnsPreparation::ImmediateResponse(build_dns_response(
                &parsed,
                RCODE_NOERROR,
                Some(ip),
                self.ttl_secs,
            ))),
            None => Some(DnsPreparation::ImmediateResponse(build_dns_response(
                &parsed,
                RCODE_SERVFAIL,
                None,
                self.ttl_secs,
            ))),
        }
    }

    /// Processes an upstream RFC 8484 DoH response and rewrites positive A/AAAA
    /// answers into synthetic addresses while preserving NXDOMAIN/REFUSED verbatim.
    pub fn finish_doh_response(
        &mut self,
        question: &ParsedDnsQuestion,
        raw_reply: Option<&[u8]>,
    ) -> Vec<u8> {
        let Some(reply) = raw_reply else {
            return build_dns_response(question, RCODE_SERVFAIL, None, self.ttl_secs);
        };
        let Some((rcode, has_match)) = inspect_doh_answer(reply, question.qtype) else {
            return build_dns_response(question, RCODE_SERVFAIL, None, self.ttl_secs);
        };
        if rcode != RCODE_NOERROR {
            return build_dns_response(question, rcode, None, self.ttl_secs);
        }
        if !has_match {
            return build_dns_response(question, RCODE_NOERROR, None, self.ttl_secs);
        }
        let addr = match question.qtype {
            TYPE_A => self.resolve4(&question.canonical_name).map(IpAddr::V4),
            TYPE_AAAA => self.resolve6(&question.canonical_name).map(IpAddr::V6),
            _ => None,
        };
        match addr {
            Some(ip) => build_dns_response(question, RCODE_NOERROR, Some(ip), self.ttl_secs),
            None => build_dns_response(question, RCODE_SERVFAIL, None, self.ttl_secs),
        }
    }
}

fn canonical_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

pub fn valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    if name.parse::<IpAddr>().is_ok() {
        return false;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

fn parse_dns_question(buf: &[u8]) -> Result<ParsedDnsQuestion, Option<(u16, u16, u8)>> {
    if buf.len() < 12 {
        return Err(None);
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let qr = (flags & 0x8000) != 0;
    let opcode = (flags >> 11) & 0x0f;
    if qr || opcode != 0 || qdcount != 1 {
        return Err(Some((tx_id, flags, RCODE_FORMERR)));
    }
    let (name_str, raw_name, next_off) = decode_dns_name(buf, 12).ok_or(None)?;
    if next_off + 4 > buf.len() {
        return Err(None);
    }
    let qtype = u16::from_be_bytes([buf[next_off], buf[next_off + 1]]);
    let qclass = u16::from_be_bytes([buf[next_off + 2], buf[next_off + 3]]);
    Ok(ParsedDnsQuestion {
        tx_id,
        flags,
        qname_raw: raw_name,
        canonical_name: canonical_name(&name_str),
        qtype,
        qclass,
    })
}

fn decode_dns_name(buf: &[u8], start: usize) -> Option<(String, Vec<u8>, usize)> {
    let mut off = start;
    let mut labels = Vec::new();
    let mut raw = Vec::new();
    let mut jumped = false;
    let mut return_off = 0usize;
    let mut steps = 0usize;

    loop {
        if off >= buf.len() || steps > 128 {
            return None;
        }
        steps += 1;
        let len = buf[off];
        if len == 0 {
            raw.push(0);
            if !jumped {
                return_off = off + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if off + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (buf[off + 1] as usize);
            if ptr >= buf.len() {
                return None;
            }
            if !jumped {
                return_off = off + 2;
                jumped = true;
            }
            off = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let l = len as usize;
        if off + 1 + l > buf.len() {
            return None;
        }
        let slice = &buf[off + 1..off + 1 + l];
        raw.push(len);
        raw.extend_from_slice(slice);
        labels.push(String::from_utf8_lossy(slice).into_owned());
        off += 1 + l;
    }

    Some((labels.join("."), raw, return_off))
}

fn skip_dns_name(buf: &[u8], mut off: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if off >= buf.len() || steps > 128 {
            return None;
        }
        steps += 1;
        let len = buf[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if off + 1 >= buf.len() {
                return None;
            }
            return Some(off + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let next = off + 1 + (len as usize);
        if next > buf.len() {
            return None;
        }
        off = next;
    }
}

fn build_clean_query(q: &ParsedDnsQuestion) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + q.qname_raw.len() + 4);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&q.qname_raw);
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());
    out
}

fn inspect_doh_answer(reply: &[u8], want_type: u16) -> Option<(u8, bool)> {
    if reply.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([reply[2], reply[3]]);
    if (flags & 0x8000) == 0 {
        return None;
    }
    let rcode = (flags & 0x000f) as u8;
    if rcode != RCODE_NOERROR {
        return Some((rcode, false));
    }
    let qdcount = u16::from_be_bytes([reply[4], reply[5]]) as usize;
    let ancount = u16::from_be_bytes([reply[6], reply[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(reply, off)?;
        if off + 4 > reply.len() {
            return None;
        }
        off += 4;
    }
    let mut has_match = false;
    for _ in 0..ancount {
        off = skip_dns_name(reply, off)?;
        if off + 10 > reply.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([reply[off], reply[off + 1]]);
        let rdlen = u16::from_be_bytes([reply[off + 8], reply[off + 9]]) as usize;
        off += 10;
        if off + rdlen > reply.len() {
            return None;
        }
        if rtype == want_type && (want_type == TYPE_A || want_type == TYPE_AAAA) {
            has_match = true;
        }
        off += rdlen;
    }
    Some((RCODE_NOERROR, has_match))
}

fn build_error_header_only(tx_id: u16, req_flags: u16, rcode: u8) -> Vec<u8> {
    let opcode = req_flags & 0x7800;
    let rd = req_flags & 0x0100;
    let resp_flags = 0x8480 | opcode | rd | (rcode as u16 & 0x0f);
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out
}

fn build_dns_response(
    q: &ParsedDnsQuestion,
    rcode: u8,
    answer_ip: Option<IpAddr>,
    ttl_secs: u32,
) -> Vec<u8> {
    let opcode = q.flags & 0x7800;
    let rd = q.flags & 0x0100;
    // QR=1, AA=1, RA=1
    let resp_flags = 0x8480 | opcode | rd | (rcode as u16 & 0x0f);
    let ancount: u16 = if answer_ip.is_some() { 1 } else { 0 };

    let mut out = Vec::with_capacity(64 + q.qname_raw.len());
    out.extend_from_slice(&q.tx_id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    out.extend_from_slice(&q.qname_raw);
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());

    if let Some(ip) = answer_ip {
        // Pointer to question name at offset 12 (0xC00C).
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl_secs.to_be_bytes());
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_query(id: u16, host: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![
            (id >> 8) as u8,
            id as u8,
            0x01,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        for label in host.trim_end_matches('.').split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn synthetic_dns_allocates_within_pools_and_reverse_maps() {
        let mut dns = VirtualDns::new(30);
        let q4 = make_query(0x1234, "Echo.MicroVM.Local.", TYPE_A);
        let DnsPreparation::ImmediateResponse(resp4) = dns.prepare_query(&q4, false).unwrap()
        else {
            panic!("expected immediate response");
        };
        assert_eq!(resp4[3] & 0x0f, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([resp4[6], resp4[7]]), 1);
        let ip4 = Ipv4Addr::new(
            resp4[resp4.len() - 4],
            resp4[resp4.len() - 3],
            resp4[resp4.len() - 2],
            resp4[resp4.len() - 1],
        );
        assert!(VirtualDns::in_synthetic_pool(IpAddr::V4(ip4)));
        assert_eq!(
            dns.reverse_lookup(IpAddr::V4(ip4)).as_deref(),
            Some("echo.microvm.local")
        );

        // Unmapped synthetic IP and literal IP (when disabled) fail closed.
        assert_eq!(
            dns.resolve_target(IpAddr::V4(Ipv4Addr::new(198, 18, 9, 9)), 80, true),
            None
        );
        assert_eq!(
            dns.resolve_target(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443, false),
            None
        );
        assert_eq!(
            dns.resolve_target(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443, true)
                .as_deref(),
            Some("1.1.1.1")
        );
        // Port 53 and 853 are always blocked from direct tunneling.
        assert_eq!(dns.resolve_target(IpAddr::V4(ip4), 53, true), None);
        assert_eq!(dns.resolve_target(IpAddr::V4(ip4), 853, true), None);
    }

    #[test]
    fn doh_rewrites_positive_a_and_preserves_nxdomain() {
        let mut dns = VirtualDns::new(30);
        let q = make_query(0xabcd, "echo.microvm.local", TYPE_A);
        let DnsPreparation::ForwardDoH { question, .. } = dns.prepare_query(&q, true).unwrap()
        else {
            panic!("expected DoH forward");
        };

        // Simulate upstream NXDOMAIN (rcode=3).
        let mut nx = make_query(0, "echo.microvm.local", TYPE_A);
        nx[2] = 0x81;
        nx[3] = 0x83;
        let out_nx = dns.finish_doh_response(&question, Some(&nx));
        assert_eq!(out_nx[3] & 0x0f, 3);
        assert_eq!(u16::from_be_bytes([out_nx[6], out_nx[7]]), 0);

        // Simulate upstream NOERROR with real A record 93.184.216.34 -> must rewrite into 198.18.0.0/15.
        let mut ok = make_query(0, "echo.microvm.local", TYPE_A);
        ok[2] = 0x81;
        ok[3] = 0x80;
        ok[7] = 1; // ANCOUNT=1
        ok.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34,
        ]);
        let out_ok = dns.finish_doh_response(&question, Some(&ok));
        assert_eq!(out_ok[3] & 0x0f, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([out_ok[6], out_ok[7]]), 1);
        let synth = Ipv4Addr::new(
            out_ok[out_ok.len() - 4],
            out_ok[out_ok.len() - 3],
            out_ok[out_ok.len() - 2],
            out_ok[out_ok.len() - 1],
        );
        assert!(VirtualDns::in_synthetic_pool(IpAddr::V4(synth)));
        assert_ne!(synth, Ipv4Addr::new(93, 184, 216, 34));
    }
}
