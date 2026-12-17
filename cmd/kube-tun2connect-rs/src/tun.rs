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

use std::io;
use std::os::fd::RawFd;

use crate::sys::{
    ioctl_get_uint, ioctl_ifreq, ioctl_int, ioctl_ulong_val, open_file, zeroed_ifreq, OwnedFd,
    IFF_MULTI_QUEUE, IFF_NO_PI, IFF_TUN, IFF_VNET_HDR, O_CLOEXEC, O_NONBLOCK, O_RDWR,
    TUNGETFEATURES, TUNSETIFF, TUNSETOFFLOAD, TUNSETVNETHDRSZ, TUN_F_CSUM, TUN_F_TSO4, TUN_F_TSO6,
};

pub const VNET_HDR_LEN: usize = 10;

pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    #[inline]
    pub fn write_to(&self, dst: &mut [u8]) {
        dst[0] = self.flags;
        dst[1] = self.gso_type;
        dst[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        dst[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        dst[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        dst[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
    }

    #[inline]
    pub fn read_from(src: &[u8]) -> Self {
        Self {
            flags: src[0],
            gso_type: src[1],
            hdr_len: u16::from_ne_bytes([src[2], src[3]]),
            gso_size: u16::from_ne_bytes([src[4], src[5]]),
            csum_start: u16::from_ne_bytes([src[6], src[7]]),
            csum_offset: u16::from_ne_bytes([src[8], src[9]]),
        }
    }
}

pub struct TunDevice {
    fd: OwnedFd,
    name: String,
    vnet_hdr: bool,
}

impl TunDevice {
    pub fn open_queues(
        requested_name: &str,
        want_queues: usize,
        try_vnet_hdr: bool,
    ) -> io::Result<Vec<Self>> {
        let name_bytes = requested_name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() >= 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TUN interface name must be 1..15 bytes: {requested_name:?}"),
            ));
        }

        let want_queues = want_queues.max(1);
        let fd0 = open_file("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC)?;
        let features = ioctl_get_uint(fd0.raw(), TUNGETFEATURES).unwrap_or(0);
        let can_vnet = try_vnet_hdr && ((features & (IFF_VNET_HDR as u32)) != 0 || features == 0);
        let can_mq = want_queues > 1 && (features & (IFF_MULTI_QUEUE as u32)) != 0;

        let base_flags = IFF_TUN | IFF_NO_PI;
        let candidates: &[(bool, bool)] = match (can_vnet, can_mq) {
            (true, true) => &[(true, true), (true, false), (false, true), (false, false)],
            (true, false) => &[(true, false), (false, false)],
            (false, true) => &[(false, true), (false, false)],
            (false, false) => &[(false, false)],
        };

        let mut opened_first: Option<(OwnedFd, String, bool, bool)> = None;
        let mut last_err = None;
        let mut first_fd = Some(fd0);

        for &(use_vnet, use_mq) in candidates {
            let fd = match first_fd.take() {
                Some(f) => f,
                None => open_file("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC)?,
            };
            let mut flags = base_flags;
            if use_vnet {
                flags |= IFF_VNET_HDR;
            }
            if use_mq {
                flags |= IFF_MULTI_QUEUE;
            }
            let mut ifr = zeroed_ifreq();
            ifr.ifr_name[..name_bytes.len()].copy_from_slice(name_bytes);
            ifr.ifr_flags = flags;
            match ioctl_ifreq(fd.raw(), TUNSETIFF, &mut ifr) {
                Ok(()) => {
                    if use_vnet && configure_vnet_offload(fd.raw()).is_err() {
                        continue;
                    }
                    let end = ifr
                        .ifr_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(ifr.ifr_name.len());
                    let actual_name = String::from_utf8_lossy(&ifr.ifr_name[..end]).into_owned();
                    opened_first = Some((fd, actual_name, use_vnet, use_mq));
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        let (fd0, actual_name, vnet_hdr, multi_queue) = match opened_first {
            Some(v) => v,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::Other, "failed to configure TUN device")
                }));
            }
        };

        let mut queues = Vec::with_capacity(if multi_queue { want_queues } else { 1 });
        queues.push(Self {
            fd: fd0,
            name: actual_name.clone(),
            vnet_hdr,
        });

        if multi_queue && want_queues > 1 {
            let mut flags = base_flags | IFF_MULTI_QUEUE;
            if vnet_hdr {
                flags |= IFF_VNET_HDR;
            }
            let actual_bytes = actual_name.as_bytes();
            for _ in 1..want_queues {
                let Ok(fd) = open_file("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC) else {
                    break;
                };
                let mut ifr = zeroed_ifreq();
                ifr.ifr_name[..actual_bytes.len()].copy_from_slice(actual_bytes);
                ifr.ifr_flags = flags;
                if ioctl_ifreq(fd.raw(), TUNSETIFF, &mut ifr).is_err() {
                    break;
                }
                if vnet_hdr && configure_vnet_offload(fd.raw()).is_err() {
                    break;
                }
                queues.push(Self {
                    fd,
                    name: actual_name.clone(),
                    vnet_hdr,
                });
            }
        }

        Ok(queues)
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.raw()
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn vnet_hdr(&self) -> bool {
        self.vnet_hdr
    }
}

fn configure_vnet_offload(fd: RawFd) -> io::Result<()> {
    ioctl_int(fd, TUNSETVNETHDRSZ, VNET_HDR_LEN as i32)?;
    // Enable CSUM + TSO4 + TSO6 so the guest kernel coalesces 64 KiB super-packets.
    let _ = ioctl_ulong_val(fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn virtio_net_hdr_abi_layout() {
        assert_eq!(size_of::<VirtioNetHdr>(), VNET_HDR_LEN);
        assert_eq!(offset_of!(VirtioNetHdr, flags), 0);
        assert_eq!(offset_of!(VirtioNetHdr, gso_type), 1);
        assert_eq!(offset_of!(VirtioNetHdr, hdr_len), 2);
        assert_eq!(offset_of!(VirtioNetHdr, gso_size), 4);
        assert_eq!(offset_of!(VirtioNetHdr, csum_start), 6);
        assert_eq!(offset_of!(VirtioNetHdr, csum_offset), 8);
    }
}
