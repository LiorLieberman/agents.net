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
    ioctl_ifreq, open_file, zeroed_ifreq, OwnedFd, IFF_NO_PI, IFF_TUN, O_CLOEXEC, O_NONBLOCK,
    O_RDWR, TUNSETIFF,
};

pub struct TunDevice {
    fd: OwnedFd,
    name: String,
}

impl TunDevice {
    pub fn open(requested_name: &str) -> io::Result<Self> {
        let name_bytes = requested_name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() >= 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TUN interface name must be 1..15 bytes: {requested_name:?}"),
            ));
        }

        let fd = open_file("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC)?;
        let mut ifr = zeroed_ifreq();
        ifr.ifr_name[..name_bytes.len()].copy_from_slice(name_bytes);
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
        ioctl_ifreq(fd.raw(), TUNSETIFF, &mut ifr)?;

        let end = ifr
            .ifr_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(ifr.ifr_name.len());
        let actual_name = String::from_utf8_lossy(&ifr.ifr_name[..end]).into_owned();
        Ok(Self {
            fd,
            name: actual_name,
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.raw()
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}
