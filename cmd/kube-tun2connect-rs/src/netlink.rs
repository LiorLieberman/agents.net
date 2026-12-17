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
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::sys::{
    bind_netlink, create_socket, recv_fd, send_fd, OwnedFd, AF_INET, AF_INET6, AF_NETLINK, EEXIST,
    NETLINK_ROUTE, SOCK_CLOEXEC, SOCK_RAW,
};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_DUMP: u16 = 0x0300;
const NLM_F_CREATE: u16 = 0x0400;

pub const IFF_UP: u32 = 0x1;
pub const IFF_LOOPBACK: u32 = 0x8;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_TXQLEN: u16 = 13;
const DEFAULT_TUN_TXQLEN: u32 = 4096;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const IFA_F_NODAD: u8 = 0x02;
const IFA_F_PERMANENT: u8 = 0x80;

const RTA_OIF: u16 = 4;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;

const NLMSG_HDR_LEN: usize = 16;
const IFINFO_MSG_LEN: usize = 16;
const IFADDR_MSG_LEN: usize = 8;
const RT_MSG_LEN: usize = 12;

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

struct NlMsgBuilder {
    buf: Vec<u8>,
}

impl NlMsgBuilder {
    fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        Self { buf }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn push_attr(&mut self, attr_type: u16, payload: &[u8]) {
        let rta_len = (4 + payload.len()) as u16;
        self.buf.extend_from_slice(&rta_len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        let pad = align4(self.buf.len()) - self.buf.len();
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn push_u32_attr(&mut self, attr_type: u16, value: u32) {
        self.push_attr(attr_type, &value.to_ne_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    pub index: i32,
    pub flags: u32,
    pub name: String,
}

pub struct NetlinkClient {
    fd: OwnedFd,
    seq: u32,
}

impl NetlinkClient {
    pub fn open() -> io::Result<Self> {
        let fd = create_socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)?;
        bind_netlink(fd.raw())?;
        Ok(Self { fd, seq: 1 })
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn send_and_ack(
        &mut self,
        msg: &[u8],
        expected_seq: u32,
        ignore_exist: bool,
    ) -> io::Result<()> {
        send_fd(self.fd.raw(), msg)?;
        let mut resp = [0u8; 4096];
        loop {
            let n = recv_fd(self.fd.raw(), &mut resp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "netlink socket closed awaiting ACK",
                ));
            }
            let mut off = 0;
            while off + NLMSG_HDR_LEN <= n {
                let nl_len = u32::from_ne_bytes(resp[off..off + 4].try_into().unwrap()) as usize;
                let nl_type = u16::from_ne_bytes(resp[off + 4..off + 6].try_into().unwrap());
                let nl_seq = u32::from_ne_bytes(resp[off + 8..off + 12].try_into().unwrap());
                if nl_len < NLMSG_HDR_LEN || off + nl_len > n {
                    break;
                }
                if nl_type == NLMSG_ERROR && nl_seq == expected_seq && nl_len >= NLMSG_HDR_LEN + 4 {
                    let err_code = i32::from_ne_bytes(
                        resp[off + NLMSG_HDR_LEN..off + NLMSG_HDR_LEN + 4]
                            .try_into()
                            .unwrap(),
                    );
                    if err_code == 0 {
                        return Ok(());
                    }
                    let errno = -err_code;
                    if ignore_exist && errno == EEXIST {
                        return Ok(());
                    }
                    return Err(io::Error::from_raw_os_error(errno));
                }
                off += align4(nl_len);
            }
        }
    }

    pub fn list_links(&mut self) -> io::Result<Vec<LinkInfo>> {
        let seq = self.next_seq();
        let msg = build_getlink_dump(seq);
        send_fd(self.fd.raw(), &msg)?;

        let mut buf = [0u8; 16384];
        let mut links = Vec::new();
        loop {
            let n = recv_fd(self.fd.raw(), &mut buf)?;
            if n == 0 {
                break;
            }
            let (done, err_code) = parse_link_dump_chunk(&buf[..n], &mut links);
            if let Some(code) = err_code {
                return Err(io::Error::from_raw_os_error(code));
            }
            if done {
                break;
            }
        }
        Ok(links)
    }

    pub fn find_link_index(&mut self, target_name: &str) -> io::Result<i32> {
        let links = self.list_links()?;
        links
            .into_iter()
            .find(|l| l.name == target_name)
            .map(|l| l.index)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("network interface {target_name:?} not found"),
                )
            })
    }

    pub fn set_link_mtu(&mut self, ifindex: i32, mtu: u32) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_newlink(seq, ifindex, false, Some(mtu), None);
        self.send_and_ack(&msg, seq, false)
    }

    pub fn bring_link_up(&mut self, ifindex: i32, mtu: Option<u32>) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_newlink(seq, ifindex, true, mtu, None);
        self.send_and_ack(&msg, seq, false)
    }

    pub fn bring_link_up_with_txqlen(
        &mut self,
        ifindex: i32,
        mtu: Option<u32>,
        txqlen: u32,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_newlink(seq, ifindex, true, mtu, Some(txqlen));
        if self.send_and_ack(&msg, seq, false).is_ok() {
            return Ok(());
        }
        // Fallback when running under a netstack (e.g. gVisor) that rejects IFLA_TXQLEN.
        self.bring_link_up(ifindex, mtu)
    }

    pub fn add_ipv4_addr(&mut self, ifindex: i32, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_newaddr_v4(seq, ifindex, ip, prefix);
        self.send_and_ack(&msg, seq, true)
    }

    pub fn add_ipv6_addr(&mut self, ifindex: i32, ip: Ipv6Addr, prefix: u8) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_newaddr_v6(seq, ifindex, ip, prefix);
        self.send_and_ack(&msg, seq, true)
    }

    pub fn add_default_route_v4(&mut self, ifindex: i32) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_default_route(seq, AF_INET as u8, RT_SCOPE_LINK, ifindex);
        self.send_and_ack(&msg, seq, true)
    }

    pub fn add_default_route_v6(&mut self, ifindex: i32) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_default_route(seq, AF_INET6 as u8, RT_SCOPE_UNIVERSE, ifindex);
        self.send_and_ack(&msg, seq, true)
    }

    pub fn bring_loopback_up(&mut self) -> io::Result<()> {
        if let Ok(lo_idx) = self.find_link_index("lo") {
            self.bring_link_up(lo_idx, None)?;
        }
        Ok(())
    }

    pub fn configure_tun(
        &mut self,
        tun_name: &str,
        mtu: u32,
        ipv4: Ipv4Addr,
        prefix4: u8,
        ipv6: Option<(Ipv6Addr, u8)>,
    ) -> io::Result<()> {
        self.bring_loopback_up()?;
        let idx = self.find_link_index(tun_name)?;
        self.bring_link_up_with_txqlen(idx, Some(mtu), DEFAULT_TUN_TXQLEN)?;
        self.add_ipv4_addr(idx, ipv4, prefix4)?;
        self.add_default_route_v4(idx)?;
        if let Some((v6, prefix6)) = ipv6 {
            // Skip IPv6 gracefully on kernels built or booted without IPv6.
            if self.add_ipv6_addr(idx, v6, prefix6).is_ok() {
                let _ = self.add_default_route_v6(idx);
            }
        }
        Ok(())
    }
}

fn build_getlink_dump(seq: u32) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_bytes(&[0u8; IFINFO_MSG_LEN]);
    b.finish()
}

// gVisor Sentry rejects RTM_NEWLINK on an existing tun0 if NLM_F_EXCL or NLM_F_REPLACE is set.
fn build_newlink(
    seq: u32,
    ifindex: i32,
    bring_up: bool,
    mtu: Option<u32>,
    txqlen: Option<u32>,
) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    let mut info = [0u8; IFINFO_MSG_LEN];
    info[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    if bring_up {
        info[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
        info[12..16].copy_from_slice(&IFF_UP.to_ne_bytes());
    }
    b.push_bytes(&info);
    if let Some(m) = mtu {
        b.push_u32_attr(IFLA_MTU, m);
    }
    if let Some(q) = txqlen {
        b.push_u32_attr(IFLA_TXQLEN, q);
    }
    b.finish()
}

// gVisor Sentry rejects IFA_FLAGS (attr 8) with EOPNOTSUPP; ifaddrmsg.ifa_flags
// carries IFA_F_PERMANENT / IFA_F_NODAD on both Linux and gVisor.
fn build_newaddr_v4(seq: u32, ifindex: i32, ip: Ipv4Addr, prefix: u8) -> Vec<u8> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    let mut b = NlMsgBuilder::new(RTM_NEWADDR, flags, seq);
    let mut ifa = [0u8; IFADDR_MSG_LEN];
    ifa[0] = AF_INET as u8;
    ifa[1] = prefix;
    ifa[2] = IFA_F_PERMANENT;
    ifa[3] = RT_SCOPE_UNIVERSE;
    ifa[4..8].copy_from_slice(&(ifindex as u32).to_ne_bytes());
    b.push_bytes(&ifa);
    let octets = ip.octets();
    b.push_attr(IFA_LOCAL, &octets);
    b.push_attr(IFA_ADDRESS, &octets);
    b.finish()
}

fn build_newaddr_v6(seq: u32, ifindex: i32, ip: Ipv6Addr, prefix: u8) -> Vec<u8> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    let mut b = NlMsgBuilder::new(RTM_NEWADDR, flags, seq);
    let mut ifa = [0u8; IFADDR_MSG_LEN];
    ifa[0] = AF_INET6 as u8;
    ifa[1] = prefix;
    ifa[2] = IFA_F_NODAD | IFA_F_PERMANENT;
    ifa[3] = RT_SCOPE_UNIVERSE;
    ifa[4..8].copy_from_slice(&(ifindex as u32).to_ne_bytes());
    b.push_bytes(&ifa);
    let octets = ip.octets();
    b.push_attr(IFA_LOCAL, &octets);
    b.push_attr(IFA_ADDRESS, &octets);
    b.finish()
}

fn build_default_route(seq: u32, family: u8, scope: u8, ifindex: i32) -> Vec<u8> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    let mut b = NlMsgBuilder::new(RTM_NEWROUTE, flags, seq);
    let mut rtm = [0u8; RT_MSG_LEN];
    rtm[0] = family;
    rtm[4] = RT_TABLE_MAIN;
    rtm[5] = RTPROT_BOOT;
    rtm[6] = scope;
    rtm[7] = RTN_UNICAST;
    b.push_bytes(&rtm);
    b.push_u32_attr(RTA_OIF, ifindex as u32);
    b.finish()
}

fn parse_link_dump_chunk(data: &[u8], out: &mut Vec<LinkInfo>) -> (bool, Option<i32>) {
    let mut off = 0;
    let mut done = false;

    while off + NLMSG_HDR_LEN <= data.len() {
        let nl_len = u32::from_ne_bytes(data[off..off + 4].try_into().unwrap()) as usize;
        let nl_type = u16::from_ne_bytes(data[off + 4..off + 6].try_into().unwrap());
        if nl_len < NLMSG_HDR_LEN || off + nl_len > data.len() {
            break;
        }
        if nl_type == NLMSG_DONE {
            done = true;
            break;
        }
        if nl_type == NLMSG_ERROR && nl_len >= NLMSG_HDR_LEN + 4 {
            let code = i32::from_ne_bytes(
                data[off + NLMSG_HDR_LEN..off + NLMSG_HDR_LEN + 4]
                    .try_into()
                    .unwrap(),
            );
            if code != 0 {
                return (true, Some(-code));
            }
        }
        if nl_type == RTM_NEWLINK && nl_len >= NLMSG_HDR_LEN + IFINFO_MSG_LEN {
            let info_off = off + NLMSG_HDR_LEN;
            let ifindex = i32::from_ne_bytes(data[info_off + 4..info_off + 8].try_into().unwrap());
            let flags = u32::from_ne_bytes(data[info_off + 8..info_off + 12].try_into().unwrap());
            let mut attr_off = info_off + IFINFO_MSG_LEN;
            let msg_end = off + nl_len;
            let mut name = None;
            while attr_off + 4 <= msg_end {
                let rta_len =
                    u16::from_ne_bytes(data[attr_off..attr_off + 2].try_into().unwrap()) as usize;
                let rta_type =
                    u16::from_ne_bytes(data[attr_off + 2..attr_off + 4].try_into().unwrap());
                if rta_len < 4 || attr_off + rta_len > msg_end {
                    break;
                }
                if rta_type == IFLA_IFNAME {
                    let raw = &data[attr_off + 4..attr_off + rta_len];
                    let trimmed = raw
                        .iter()
                        .position(|&b| b == 0)
                        .map_or(raw, |pos| &raw[..pos]);
                    name = Some(String::from_utf8_lossy(trimmed).into_owned());
                }
                attr_off += align4(rta_len);
            }
            if let Some(name) = name {
                out.push(LinkInfo {
                    index: ifindex,
                    flags,
                    name,
                });
            }
        }
        off += align4(nl_len);
    }

    (done, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netlink_lists_loopback() {
        if let Ok(mut client) = NetlinkClient::open() {
            let links = client.list_links().unwrap();
            assert!(links
                .iter()
                .any(|l| l.name == "lo" && (l.flags & IFF_LOOPBACK) != 0));
        }
    }
}
