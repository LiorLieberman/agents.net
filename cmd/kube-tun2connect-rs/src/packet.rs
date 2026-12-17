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

use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::checksum::{
    icmpv4_checksum, icmpv6_checksum, ipv4_header_checksum, pseudo_header_checksum_v4,
    pseudo_header_checksum_v6, transport_checksum_v4_two, transport_checksum_v6_two,
    udp_checksum_v4, udp_checksum_v6,
};
use crate::tun::{
    VirtioNetHdr, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VNET_HDR_LEN,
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

pub const MAX_TCP_HDR_BUF: usize = 112;
pub const MAX_UDP_HDR_BUF: usize = 64;

// Per-thread IPv4 ID counter avoids cross-core cache-line contention under multi-queue TUN.
thread_local! {
    static IPV4_ID_COUNTER: Cell<u16> = const { Cell::new(1) };
}

#[inline]
fn next_ipv4_id() -> u16 {
    IPV4_ID_COUNTER.with(|c| {
        let id = c.get();
        c.set(id.wrapping_add(1));
        id
    })
}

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
    pub sack_perm: bool,
    pub payload: &'a [u8],
}

#[derive(Debug)]
pub struct ParsedUdp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

#[cfg(test)]
#[inline]
pub fn parse_ip(buf: &[u8]) -> Option<ParsedIp<'_>> {
    parse_ip_maybe_gso(buf, false)
}

#[inline]
pub fn parse_ip_maybe_gso(buf: &[u8], is_gso: bool) -> Option<ParsedIp<'_>> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] >> 4 {
        4 => parse_ipv4(buf, is_gso),
        6 => parse_ipv6(buf, is_gso),
        _ => None,
    }
}

#[inline]
fn parse_ipv4(buf: &[u8], is_gso: bool) -> Option<ParsedIp<'_>> {
    if buf.len() < 20 {
        return None;
    }
    let ihl = ((buf[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ihl > buf.len() {
        return None;
    }
    let raw_total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let total_len = if raw_total == 0 && is_gso {
        buf.len()
    } else {
        raw_total
    };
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

#[inline]
fn parse_ipv6(buf: &[u8], is_gso: bool) -> Option<ParsedIp<'_>> {
    if buf.len() < 40 {
        return None;
    }
    let raw_payload = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let total_len = if raw_payload == 0 && is_gso {
        buf.len()
    } else {
        40 + raw_payload
    };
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

#[inline]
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
    let mut sack_perm = false;
    // Only inspect TCP options on SYN packets; skip per-packet timestamp options on data segments.
    if (flags & TCP_SYN) != 0 && data_offset > 20 {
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
                    } else if kind == 4 && len == 2 {
                        sack_perm = true;
                    }
                    i += len;
                }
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
        sack_perm,
        payload: &buf[data_offset..],
    })
}

#[inline]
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

#[inline]
fn write_ipv4_header(buf: &mut [u8], src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload_len: usize) {
    let total_len = (20 + payload_len) as u16;
    let id = next_ipv4_id();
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

#[inline]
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

/// Writes `[optional 10B VirtioNetHdr + IP + TCP header]` into `hdr_buf` for scatter-gather `writev`.
/// When `vnet_hdr` is enabled, sets checksum/TSO offload metadata and skips payload checksumming.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn build_tcp_header(
    hdr_buf: &mut [u8; MAX_TCP_HDR_BUF],
    vnet_hdr: bool,
    gso_size: u16,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    syn_opts: Option<(u16, Option<u8>, bool)>,
    sack_blocks: &[(u32, u32)],
    part_a: &[u8],
    part_b: &[u8],
) -> usize {
    let vnet_off = if vnet_hdr { VNET_HDR_LEN } else { 0 };
    let ip_hdr_len = match (src_ip, dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 20usize,
        (IpAddr::V6(_), IpAddr::V6(_)) => 40usize,
        _ => return 0,
    };

    let sack_count = if syn_opts.is_none() {
        sack_blocks.len().min(3)
    } else {
        0
    };
    let tcp_hdr_len = match syn_opts {
        Some((_, Some(_), true)) => 32usize,
        Some((_, Some(_), false)) => 28usize,
        Some((_, None, true)) => 28usize,
        Some((_, None, false)) => 24usize,
        None if sack_count > 0 => 20 + 4 + sack_count * 8,
        None => 20usize,
    };

    let payload_len = part_a.len() + part_b.len();
    let ip_payload_len = tcp_hdr_len + payload_len;
    let ip_total_len = ip_hdr_len + ip_payload_len;
    if (ip_hdr_len == 20 && ip_total_len > u16::MAX as usize) || ip_payload_len > u16::MAX as usize
    {
        return 0;
    }

    let tcp_start = vnet_off + ip_hdr_len;
    let hdr_total = tcp_start + tcp_hdr_len;
    let tcp = &mut hdr_buf[tcp_start..hdr_total];
    tcp[..20].fill(0);
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());

    if let Some((mss, wscale, sack_perm)) = syn_opts {
        tcp[20] = 2;
        tcp[21] = 4;
        tcp[22..24].copy_from_slice(&mss.to_be_bytes());
        let mut opt_off = 24;
        if sack_perm {
            tcp[opt_off] = 1;
            tcp[opt_off + 1] = 1;
            tcp[opt_off + 2] = 4;
            tcp[opt_off + 3] = 2;
            opt_off += 4;
        }
        if let Some(ws) = wscale {
            tcp[opt_off] = 1;
            tcp[opt_off + 1] = 3;
            tcp[opt_off + 2] = 3;
            tcp[opt_off + 3] = ws.min(14);
        }
    } else if sack_count > 0 {
        tcp[20] = 1;
        tcp[21] = 1;
        tcp[22] = 5;
        tcp[23] = (2 + sack_count * 8) as u8;
        for (idx, &(left, right)) in sack_blocks[..sack_count].iter().enumerate() {
            let off = 24 + idx * 8;
            tcp[off..off + 4].copy_from_slice(&left.to_be_bytes());
            tcp[off + 4..off + 8].copy_from_slice(&right.to_be_bytes());
        }
    }

    let use_gso = vnet_hdr && gso_size > 0 && payload_len > gso_size as usize;
    if vnet_hdr {
        let gso_type = if use_gso {
            if ip_hdr_len == 20 {
                VIRTIO_NET_HDR_GSO_TCPV4
            } else {
                VIRTIO_NET_HDR_GSO_TCPV6
            }
        } else {
            VIRTIO_NET_HDR_GSO_NONE
        };
        let vh = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type,
            hdr_len: (ip_hdr_len + tcp_hdr_len) as u16,
            gso_size: if use_gso { gso_size } else { 0 },
            csum_start: ip_hdr_len as u16,
            csum_offset: 16,
        };
        vh.write_to(&mut hdr_buf[..VNET_HDR_LEN]);
    }

    let cksum = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            write_ipv4_header(
                &mut hdr_buf[vnet_off..vnet_off + 20],
                s,
                d,
                PROTO_TCP,
                ip_payload_len,
            );
            if vnet_hdr {
                let pseudo_len = if use_gso { 0 } else { ip_payload_len as u16 };
                pseudo_header_checksum_v4(s.octets(), d.octets(), PROTO_TCP, pseudo_len)
            } else {
                transport_checksum_v4_two(
                    s.octets(),
                    d.octets(),
                    PROTO_TCP,
                    &hdr_buf[tcp_start..hdr_total],
                    part_a,
                    part_b,
                )
            }
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            write_ipv6_header(
                &mut hdr_buf[vnet_off..vnet_off + 40],
                s,
                d,
                PROTO_TCP,
                ip_payload_len,
            );
            if vnet_hdr {
                let pseudo_len = if use_gso { 0 } else { ip_payload_len as u32 };
                pseudo_header_checksum_v6(s.octets(), d.octets(), PROTO_TCP, pseudo_len)
            } else {
                transport_checksum_v6_two(
                    s.octets(),
                    d.octets(),
                    PROTO_TCP,
                    &hdr_buf[tcp_start..hdr_total],
                    part_a,
                    part_b,
                )
            }
        }
        _ => return 0,
    };
    hdr_buf[tcp_start + 16..tcp_start + 18].copy_from_slice(&cksum.to_be_bytes());
    hdr_total
}

#[allow(clippy::too_many_arguments)]
pub fn build_udp_header(
    hdr_buf: &mut [u8; MAX_UDP_HDR_BUF],
    vnet_hdr: bool,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> usize {
    let vnet_off = if vnet_hdr { VNET_HDR_LEN } else { 0 };
    let ip_hdr_len = match (src_ip, dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 20usize,
        (IpAddr::V6(_), IpAddr::V6(_)) => 40usize,
        _ => return 0,
    };
    let udp_len = 8 + payload.len();
    let ip_total_len = ip_hdr_len + udp_len;
    if (ip_hdr_len == 20 && ip_total_len > u16::MAX as usize) || udp_len > u16::MAX as usize {
        return 0;
    }

    let udp_start = vnet_off + ip_hdr_len;
    let hdr_total = udp_start + 8;
    let udp = &mut hdr_buf[udp_start..hdr_total];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[6..8].copy_from_slice(&[0, 0]);

    if vnet_hdr {
        let vh = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: (ip_hdr_len + 8) as u16,
            gso_size: 0,
            csum_start: ip_hdr_len as u16,
            csum_offset: 6,
        };
        vh.write_to(&mut hdr_buf[..VNET_HDR_LEN]);
    }

    let cksum = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            write_ipv4_header(
                &mut hdr_buf[vnet_off..vnet_off + 20],
                s,
                d,
                PROTO_UDP,
                udp_len,
            );
            if vnet_hdr {
                pseudo_header_checksum_v4(s.octets(), d.octets(), PROTO_UDP, udp_len as u16)
            } else {
                udp_checksum_v4(
                    s.octets(),
                    d.octets(),
                    &hdr_buf[udp_start..hdr_total],
                    payload,
                )
            }
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            write_ipv6_header(
                &mut hdr_buf[vnet_off..vnet_off + 40],
                s,
                d,
                PROTO_UDP,
                udp_len,
            );
            if vnet_hdr {
                pseudo_header_checksum_v6(s.octets(), d.octets(), PROTO_UDP, udp_len as u32)
            } else {
                udp_checksum_v6(
                    s.octets(),
                    d.octets(),
                    &hdr_buf[udp_start..hdr_total],
                    payload,
                )
            }
        }
        _ => return 0,
    };
    hdr_buf[udp_start + 6..udp_start + 8].copy_from_slice(&cksum.to_be_bytes());
    hdr_total
}

pub fn build_icmpv4_echo_reply(
    buf: &mut [u8],
    vnet_hdr: bool,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    req_icmp: &[u8],
) -> usize {
    let vnet_off = if vnet_hdr { VNET_HDR_LEN } else { 0 };
    let ip_total = 20 + req_icmp.len();
    let total_len = vnet_off + ip_total;
    if req_icmp.len() < 8 || total_len > buf.len() || ip_total > u16::MAX as usize {
        return 0;
    }
    if vnet_hdr {
        buf[..VNET_HDR_LEN].fill(0);
    }
    write_ipv4_header(
        &mut buf[vnet_off..vnet_off + 20],
        src,
        dst,
        PROTO_ICMP,
        req_icmp.len(),
    );
    buf[vnet_off + 20..total_len].copy_from_slice(req_icmp);
    buf[vnet_off + 20] = ICMPV4_ECHO_REPLY;
    buf[vnet_off + 21] = 0;
    buf[vnet_off + 22] = 0;
    buf[vnet_off + 23] = 0;
    let cksum = icmpv4_checksum(&buf[vnet_off + 20..total_len]);
    buf[vnet_off + 22..vnet_off + 24].copy_from_slice(&cksum.to_be_bytes());
    total_len
}

pub fn build_icmpv6_echo_reply(
    buf: &mut [u8],
    vnet_hdr: bool,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    req_icmp: &[u8],
) -> usize {
    let vnet_off = if vnet_hdr { VNET_HDR_LEN } else { 0 };
    let ip_total = 40 + req_icmp.len();
    let total_len = vnet_off + ip_total;
    if req_icmp.len() < 8 || total_len > buf.len() || req_icmp.len() > u16::MAX as usize {
        return 0;
    }
    if vnet_hdr {
        buf[..VNET_HDR_LEN].fill(0);
    }
    write_ipv6_header(
        &mut buf[vnet_off..vnet_off + 40],
        src,
        dst,
        PROTO_ICMPV6,
        req_icmp.len(),
    );
    buf[vnet_off + 40..total_len].copy_from_slice(req_icmp);
    buf[vnet_off + 40] = ICMPV6_ECHO_REPLY;
    buf[vnet_off + 41] = 0;
    buf[vnet_off + 42] = 0;
    buf[vnet_off + 43] = 0;
    let cksum = icmpv6_checksum(src.octets(), dst.octets(), &buf[vnet_off + 40..total_len]);
    buf[vnet_off + 42..vnet_off + 44].copy_from_slice(&cksum.to_be_bytes());
    total_len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_v4_and_v6_roundtrip() {
        let mut hdr = [0u8; MAX_TCP_HDR_BUF];
        let src = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254));
        let n = build_tcp_header(
            &mut hdr,
            false,
            0,
            src,
            dst,
            443,
            50000,
            1000,
            2000,
            TCP_SYN | TCP_ACK,
            65535,
            Some((1460, Some(7), true)),
            &[],
            &[],
            &[],
        );
        assert_eq!(n, 52);
        let ip = parse_ip(&hdr[..n]).unwrap();
        assert_eq!(ip.src, src);
        assert_eq!(ip.dst, dst);
        let tcp = parse_tcp(ip.payload).unwrap();
        assert_eq!(tcp.mss, Some(1460));
        assert_eq!(tcp.wscale, Some(7));
        assert!(tcp.sack_perm);
    }

    #[test]
    fn udp_and_icmp_roundtrip() {
        let mut hdr = [0u8; MAX_UDP_HDR_BUF];
        let src = IpAddr::V4(Ipv4Addr::new(198, 19, 255, 253));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254));
        let payload = b"dns-answer";
        let n = build_udp_header(&mut hdr, false, src, dst, 53, 41234, payload);
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&hdr[..n]);
        pkt.extend_from_slice(payload);
        let ip = parse_ip(&pkt).unwrap();
        let udp = parse_udp(ip.payload).unwrap();
        assert_eq!(udp.src_port, 53);
        assert_eq!(udp.dst_port, 41234);
        assert_eq!(udp.payload, payload);
    }
}
