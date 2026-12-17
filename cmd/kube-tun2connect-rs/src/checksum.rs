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

// Unrolled 64-bit partial RFC 1071 one's-complement sum.
// Chained slices before the last must have even length.
#[inline]
pub fn partial_sum(data: &[u8]) -> u64 {
    let mut sum: u64 = 0;
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let word = u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        sum += (word >> 32) + (word & 0xFFFF_FFFF);
    }
    let rem = chunks.remainder();
    let mut i = 0;
    while i + 1 < rem.len() {
        sum += u16::from_be_bytes([rem[i], rem[i + 1]]) as u64;
        i += 2;
    }
    if i < rem.len() {
        sum += (rem[i] as u64) << 8;
    }
    sum
}

#[inline]
pub fn fold_u16(mut sum: u64) -> u16 {
    sum = (sum >> 32) + (sum & 0xFFFF_FFFF);
    sum = (sum >> 32) + (sum & 0xFFFF_FFFF);
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum as u16
}

#[inline]
pub fn finalize(sum: u64) -> u16 {
    !fold_u16(sum)
}

#[inline]
pub fn partial_sum_two(first: &[u8], second: &[u8]) -> u64 {
    if second.is_empty() {
        return partial_sum(first);
    }
    if first.len() & 1 == 0 {
        return partial_sum(first) + partial_sum(second);
    }
    // Bridge the odd trailing byte of `first` with the leading byte of `second`.
    let last = first.len() - 1;
    let bridge = u16::from_be_bytes([first[last], second[0]]) as u64;
    partial_sum(&first[..last]) + bridge + partial_sum(&second[1..])
}

// Uncomplemented pseudo-header checksum required by VIRTIO_NET_HDR_F_NEEDS_CSUM.
#[inline]
pub fn pseudo_header_checksum_v4(src: [u8; 4], dst: [u8; 4], proto: u8, len: u16) -> u16 {
    fold_u16(ipv4_pseudo_sum(src, dst, proto, len))
}

#[inline]
pub fn pseudo_header_checksum_v6(src: [u8; 16], dst: [u8; 16], next_header: u8, len: u32) -> u16 {
    fold_u16(ipv6_pseudo_sum(src, dst, next_header, len))
}

#[inline]
pub fn transport_checksum_v4_two(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    header: &[u8],
    part_a: &[u8],
    part_b: &[u8],
) -> u16 {
    let total_len = (header.len() + part_a.len() + part_b.len()) as u16;
    let sum = ipv4_pseudo_sum(src, dst, proto, total_len)
        + partial_sum(header)
        + partial_sum_two(part_a, part_b);
    finalize(sum)
}

#[inline]
pub fn transport_checksum_v6_two(
    src: [u8; 16],
    dst: [u8; 16],
    next_header: u8,
    header: &[u8],
    part_a: &[u8],
    part_b: &[u8],
) -> u16 {
    let total_len = (header.len() + part_a.len() + part_b.len()) as u32;
    let sum = ipv6_pseudo_sum(src, dst, next_header, total_len)
        + partial_sum(header)
        + partial_sum_two(part_a, part_b);
    finalize(sum)
}

#[inline]
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    finalize(partial_sum(header))
}

#[inline]
pub fn ipv4_pseudo_sum(src: [u8; 4], dst: [u8; 4], proto: u8, payload_len: u16) -> u64 {
    let mut sum = u32::from_be_bytes(src) as u64 + u32::from_be_bytes(dst) as u64;
    sum += proto as u64;
    sum += payload_len as u64;
    sum
}

#[inline]
pub fn ipv6_pseudo_sum(src: [u8; 16], dst: [u8; 16], next_header: u8, payload_len: u32) -> u64 {
    let mut sum = partial_sum(&src) + partial_sum(&dst);
    sum += (payload_len >> 16) as u64 + (payload_len & 0xFFFF) as u64;
    sum += next_header as u64;
    sum
}

#[inline]
pub fn transport_checksum_v4(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    header: &[u8],
    payload: &[u8],
) -> u16 {
    let total_len = (header.len() + payload.len()) as u16;
    let sum =
        ipv4_pseudo_sum(src, dst, proto, total_len) + partial_sum(header) + partial_sum(payload);
    finalize(sum)
}

#[inline]
pub fn transport_checksum_v6(
    src: [u8; 16],
    dst: [u8; 16],
    next_header: u8,
    header: &[u8],
    payload: &[u8],
) -> u16 {
    let total_len = (header.len() + payload.len()) as u32;
    let sum = ipv6_pseudo_sum(src, dst, next_header, total_len)
        + partial_sum(header)
        + partial_sum(payload);
    finalize(sum)
}

#[inline]
pub fn udp_checksum_v4(src: [u8; 4], dst: [u8; 4], udp_header: &[u8], payload: &[u8]) -> u16 {
    let c = transport_checksum_v4(src, dst, 17, udp_header, payload);
    // RFC 768 transmits 0xFFFF when the computed UDP checksum is zero.
    if c == 0 {
        0xFFFF
    } else {
        c
    }
}

#[inline]
pub fn udp_checksum_v6(src: [u8; 16], dst: [u8; 16], udp_header: &[u8], payload: &[u8]) -> u16 {
    let c = transport_checksum_v6(src, dst, 17, udp_header, payload);
    if c == 0 {
        0xFFFF
    } else {
        c
    }
}

#[inline]
pub fn icmpv4_checksum(icmp_packet: &[u8]) -> u16 {
    finalize(partial_sum(icmp_packet))
}

#[inline]
pub fn icmpv6_checksum(src: [u8; 16], dst: [u8; 16], icmp_packet: &[u8]) -> u16 {
    let sum = ipv6_pseudo_sum(src, dst, 58, icmp_packet.len() as u32) + partial_sum(icmp_packet);
    finalize(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn rfc1071_and_ipv4_header_vectors() {
        let rfc_vec = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(finalize(partial_sum(&rfc_vec)), !0xddf2u16);

        let mut hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let cksum = ipv4_header_checksum(&hdr);
        assert_eq!(cksum, 0xb861);
        hdr[10..12].copy_from_slice(&cksum.to_be_bytes());
        assert_eq!(ipv4_header_checksum(&hdr), 0);
    }

    #[test]
    fn matches_reference_for_odd_and_large_frames() {
        for &len in &[0usize, 1, 2, 7, 8, 9, 15, 16, 17, 513, 1460, 64960, 64961] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
            assert_eq!(
                finalize(partial_sum(&data)),
                reference_checksum(&data),
                "mismatch at len={len}"
            );
        }
    }

    #[test]
    fn partial_sum_two_matches_contiguous_for_odd_splits() {
        let data: Vec<u8> = (0..1537).map(|i| ((i * 53 + 11) & 0xFF) as u8).collect();
        let expected = finalize(partial_sum(&data));
        for split in [0, 1, 2, 3, 7, 8, 9, 1459, 1460, 1536, 1537] {
            let got = finalize(partial_sum_two(&data[..split], &data[split..]));
            assert_eq!(got, expected, "split={split}");
        }
    }

    #[test]
    fn udp_zero_checksum_maps_to_ffff() {
        let src = [0, 0, 0, 0];
        let dst = [0, 0, 0, 0];
        let mut hdr = [0u8; 8];
        let comp = !(25u16 + 8u16);
        hdr[0..2].copy_from_slice(&comp.to_be_bytes());
        hdr[4..6].copy_from_slice(&8u16.to_be_bytes());
        assert_eq!(transport_checksum_v4(src, dst, 17, &hdr, &[]), 0);
        assert_eq!(udp_checksum_v4(src, dst, &hdr, &[]), 0xFFFF);
    }
}
