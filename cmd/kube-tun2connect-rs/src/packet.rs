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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU16, Ordering};

use crate::checksum::{
    icmpv4_checksum, icmpv6_checksum, ipv4_header_checksum, transport_checksum_v4,
    transport_checksum_v6, udp_checksum_v4, udp_checksum_v6,
};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

pub const ICMPV4_ECHO_REPLY: u8 = 0;
pub const ICMPV4_ECHO_REQUEST: u8 = 8;

pub const ICMPV6_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_ECHO_REPLY: u8 = 129;

static IPV4_ID_COUNTER: AtomicU16 = AtomicU16::new(1);

#[derive(Debug)]
pub struct ParsedIp<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub payload: &'a [u8],
}

#[derive(Debug)]
pub struct ParsedTcp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub payload: &'a [u8],
}

#[derive(Debug)]
pub struct ParsedUdp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

pub fn parse_ip(buf: &[u8]) -> Option<ParsedIp<'_>> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] >> 4 {
        4 => parse_ipv4(buf),
        6 => parse_ipv6(buf),
        _ => None,
    }
}

fn parse_ipv4(buf: &[u8]) -> Option<ParsedIp<'_>> {
    if buf.len() < 20 {
        return None;
    }
    let ihl = ((buf[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ihl > buf.len() {
        return None;
    }
    let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if total_len < ihl || total_len > buf.len() {
        return None;
    }
    // Drop IPv4 fragments.
    let flags_frag = u16::from_be_bytes([buf[6], buf[7]]);
    if (flags_frag & 0x3FFF) != 0 {
        return None;
    }
    let proto = buf[9];
    let src = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
    Some(ParsedIp {
        src,
        dst,
        proto,
        payload: &buf[ihl..total_len],
    })
}

fn parse_ipv6(buf: &[u8]) -> Option<ParsedIp<'_>> {
    if buf.len() < 40 {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let total_len = 40 + payload_len;
    if total_len > buf.len() {
        return None;
    }
    let src_octets: [u8; 16] = buf[8..24].try_into().ok()?;
    let dst_octets: [u8; 16] = buf[24..40].try_into().ok()?;

    let mut next_hdr = buf[6];
    let mut off = 40usize;
    for _ in 0..8 {
        match next_hdr {
            0 | 43 | 60 => {
                if off + 2 > total_len {
                    return None;
                }
                let ext_next = buf[off];
                let ext_len = ((buf[off + 1] as usize) + 1) * 8;
                if off + ext_len > total_len {
                    return None;
                }
                next_hdr = ext_next;
                off += ext_len;
            }
            44 => return None,
            _ => break,
        }
    }

    Some(ParsedIp {
        src: IpAddr::V6(Ipv6Addr::from(src_octets)),
        dst: IpAddr::V6(Ipv6Addr::from(dst_octets)),
        proto: next_hdr,
        payload: &buf[off..total_len],
    })
}

pub fn parse_tcp(buf: &[u8]) -> Option<ParsedTcp<'_>> {
    if buf.len() < 20 {
        return None;
    }
    let data_offset = ((buf[12] >> 4) as usize) * 4;
    if data_offset < 20 || data_offset > buf.len() {
        return None;
    }
    let src_port = u16::from_be_bytes([buf[0], buf[1]]);
    let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
    let seq = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ack = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let flags = buf[13];
    let window = u16::from_be_bytes([buf[14], buf[15]]);

    let mut mss = None;
    let mut wscale = None;
    let opts = &buf[20..data_offset];
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = opts[i + 1] as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                if kind == 2 && len == 4 {
                    mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
                } else if kind == 3 && len == 3 {
                    wscale = Some(opts[i + 2].min(14));
                }
                i += len;
            }
        }
    }

    Some(ParsedTcp {
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        mss,
        wscale,
        payload: &buf[data_offset..],
    })
}

pub fn parse_udp(buf: &[u8]) -> Option<ParsedUdp<'_>> {
    if buf.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([buf[0], buf[1]]);
    let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
    let udp_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    if udp_len < 8 || udp_len > buf.len() {
        return None;
    }
    Some(ParsedUdp {
        src_port,
        dst_port,
        payload: &buf[8..udp_len],
    })
}

fn write_ipv4_header(buf: &mut [u8], src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload_len: usize) {
    let total_len = (20 + payload_len) as u16;
    let id = IPV4_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    buf[0] = 0x45;
    buf[1] = 0;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[4..6].copy_from_slice(&id.to_be_bytes());
    buf[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    buf[8] = 64;
    buf[9] = proto;
    buf[10] = 0;
    buf[11] = 0;
    buf[12..16].copy_from_slice(&src.octets());
    buf[16..20].copy_from_slice(&dst.octets());
    let cksum = ipv4_header_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&cksum.to_be_bytes());
}

fn write_ipv6_header(
    buf: &mut [u8],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_hdr: u8,
    payload_len: usize,
) {
    buf[0] = 0x60;
    buf[1] = 0;
    buf[2] = 0;
    buf[3] = 0;
    buf[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    buf[6] = next_hdr;
    buf[7] = 64;
    buf[8..24].copy_from_slice(&src.octets());
    buf[24..40].copy_from_slice(&dst.octets());
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_packet(
    buf: &mut [u8],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    syn_opts: Option<(u16, Option<u8>)>,
    payload: &[u8],
) -> usize {
    let ip_hdr_len = match (src_ip, dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 20,
        (IpAddr::V6(_), IpAddr::V6(_)) => 40,
        _ => return 0,
    };
    let tcp_hdr_len = match syn_opts {
        Some((_, Some(_))) => 28,
        Some((_, None)) => 24,
        None => 20,
    };
    let total_len = ip_hdr_len + tcp_hdr_len + payload.len();
    if total_len > buf.len()
        || (ip_hdr_len == 20 && total_len > u16::MAX as usize)
        || (tcp_hdr_len + payload.len()) > u16::MAX as usize
    {
        return 0;
    }

    let tcp = &mut buf[ip_hdr_len..ip_hdr_len + tcp_hdr_len];
    tcp.fill(0);
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());

    if let Some((mss, wscale)) = syn_opts {
        tcp[20] = 2;
        tcp[21] = 4;
        tcp[22..24].copy_from_slice(&mss.to_be_bytes());
        if let Some(ws) = wscale {
            tcp[24] = 1;
            tcp[25] = 3;
            tcp[26] = 3;
            tcp[27] = ws.min(14);
        }
    }

    if !payload.is_empty() {
        buf[ip_hdr_len + tcp_hdr_len..total_len].copy_from_slice(payload);
    }

    let cksum = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            write_ipv4_header(&mut buf[..20], s, d, PROTO_TCP, tcp_hdr_len + payload.len());
            transport_checksum_v4(
                s.octets(),
                d.octets(),
                PROTO_TCP,
                &buf[20..20 + tcp_hdr_len],
                &buf[20 + tcp_hdr_len..total_len],
            )
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            write_ipv6_header(&mut buf[..40], s, d, PROTO_TCP, tcp_hdr_len + payload.len());
            transport_checksum_v6(
                s.octets(),
                d.octets(),
                PROTO_TCP,
                &buf[40..40 + tcp_hdr_len],
                &buf[40 + tcp_hdr_len..total_len],
            )
        }
        _ => return 0,
    };
    buf[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&cksum.to_be_bytes());
    total_len
}

pub fn build_udp_packet(
    buf: &mut [u8],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> usize {
    let ip_hdr_len = match (src_ip, dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 20,
        (IpAddr::V6(_), IpAddr::V6(_)) => 40,
        _ => return 0,
    };
    let udp_len = 8 + payload.len();
    let total_len = ip_hdr_len + udp_len;
    if total_len > buf.len()
        || (ip_hdr_len == 20 && total_len > u16::MAX as usize)
        || udp_len > u16::MAX as usize
    {
        return 0;
    }

    let udp = &mut buf[ip_hdr_len..ip_hdr_len + 8];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[6..8].copy_from_slice(&[0, 0]);
    buf[ip_hdr_len + 8..total_len].copy_from_slice(payload);

    let cksum = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            write_ipv4_header(&mut buf[..20], s, d, PROTO_UDP, udp_len);
            udp_checksum_v4(s.octets(), d.octets(), &buf[20..28], &buf[28..total_len])
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            write_ipv6_header(&mut buf[..40], s, d, PROTO_UDP, udp_len);
            udp_checksum_v6(s.octets(), d.octets(), &buf[40..48], &buf[48..total_len])
        }
        _ => return 0,
    };
    buf[ip_hdr_len + 6..ip_hdr_len + 8].copy_from_slice(&cksum.to_be_bytes());
    total_len
}

pub fn build_icmpv4_echo_reply(
    buf: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    req_icmp: &[u8],
) -> usize {
    let total_len = 20 + req_icmp.len();
    if req_icmp.len() < 8 || total_len > buf.len() || total_len > u16::MAX as usize {
        return 0;
    }
    write_ipv4_header(&mut buf[..20], src, dst, PROTO_ICMP, req_icmp.len());
    buf[20..total_len].copy_from_slice(req_icmp);
    buf[20] = ICMPV4_ECHO_REPLY;
    buf[21] = 0;
    buf[22] = 0;
    buf[23] = 0;
    let cksum = icmpv4_checksum(&buf[20..total_len]);
    buf[22..24].copy_from_slice(&cksum.to_be_bytes());
    total_len
}

pub fn build_icmpv6_echo_reply(
    buf: &mut [u8],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    req_icmp: &[u8],
) -> usize {
    let total_len = 40 + req_icmp.len();
    if req_icmp.len() < 8 || total_len > buf.len() || req_icmp.len() > u16::MAX as usize {
        return 0;
    }
    write_ipv6_header(&mut buf[..40], src, dst, PROTO_ICMPV6, req_icmp.len());
    buf[40..total_len].copy_from_slice(req_icmp);
    buf[40] = ICMPV6_ECHO_REPLY;
    buf[41] = 0;
    buf[42] = 0;
    buf[43] = 0;
    let cksum = icmpv6_checksum(src.octets(), dst.octets(), &buf[40..total_len]);
    buf[42..44].copy_from_slice(&cksum.to_be_bytes());
    total_len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_v4_and_v6_roundtrip() {
        let mut buf = vec![0u8; 65536];
        let src = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254));
        let n = build_tcp_packet(
            &mut buf,
            src,
            dst,
            443,
            50000,
            1000,
            2000,
            TCP_SYN | TCP_ACK,
            65535,
            Some((1460, Some(7))),
            &[],
        );
        assert_eq!(n, 48);
        let ip = parse_ip(&buf[..n]).unwrap();
        assert_eq!(ip.src, src);
        assert_eq!(ip.dst, dst);
        let tcp = parse_tcp(ip.payload).unwrap();
        assert_eq!(tcp.mss, Some(1460));
        assert_eq!(tcp.wscale, Some(7));
    }

    #[test]
    fn udp_and_icmp_roundtrip() {
        let mut buf = [0u8; 2048];
        let src = IpAddr::V4(Ipv4Addr::new(198, 19, 255, 253));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254));
        let n = build_udp_packet(&mut buf, src, dst, 53, 41234, b"dns-answer");
        let ip = parse_ip(&buf[..n]).unwrap();
        let udp = parse_udp(ip.payload).unwrap();
        assert_eq!(udp.src_port, 53);
        assert_eq!(udp.dst_port, 41234);
        assert_eq!(udp.payload, b"dns-answer");
    }
}
