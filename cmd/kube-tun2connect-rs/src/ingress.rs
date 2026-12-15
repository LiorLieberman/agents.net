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

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::dns::{DEFAULT_GUEST_ADDR4, DEFAULT_GUEST_ADDR6};
use crate::sys::{
    accept_nonblocking, connect_tcp_nonblocking, create_epoll, epoll_add, epoll_del, epoll_mod,
    epoll_wait, get_so_error, is_would_block, listen_unix, listen_vsock, read_fd, shutdown_write,
    tune_stream_buffers, write_fd, EpollEvent, IngressListenEndpoint, OwnedFd,
    DEFAULT_STREAM_BUF_BYTES, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP,
};
use crate::tcp::find_header_end;

const MAX_INGRESS_HEAD: usize = 8 * 1024;
const MAX_INGRESS_CONNS: usize = 1024;
const RELAY_BUF_SIZE: usize = 64 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

const TOKEN_LISTENER: u64 = 1;
const TOKEN_BASE: u64 = 16;

#[derive(Clone)]
pub struct PortSet {
    bits: [u64; 1024],
}

impl Default for PortSet {
    fn default() -> Self {
        Self { bits: [0u64; 1024] }
    }
}

impl PortSet {
    pub fn add(&mut self, port: u16) {
        self.bits[(port / 64) as usize] |= 1u64 << (port % 64);
    }

    pub fn has(&self, port: u16) -> bool {
        (self.bits[(port / 64) as usize] & (1u64 << (port % 64))) != 0
    }

    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|&w| w == 0)
    }

    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut set = Self::default();
        if spec.is_empty() {
            return Ok(set);
        }
        for raw in spec.split(',') {
            let field = raw.trim();
            if let Some((lo_s, hi_s)) = field.split_once('-') {
                let lo = parse_port(lo_s)?;
                let hi = parse_port(hi_s)?;
                if hi < lo {
                    return Err(format!("invalid ingress port range {field:?}"));
                }
                for p in lo..=hi {
                    set.add(p);
                }
            } else {
                set.add(parse_port(field)?);
            }
        }
        Ok(set)
    }
}

fn parse_port(s: &str) -> Result<u16, String> {
    let p = s
        .parse::<u16>()
        .map_err(|_| format!("invalid ingress port {s:?}"))?;
    if p == 0 {
        return Err(format!("invalid ingress port {s:?}"));
    }
    Ok(p)
}

#[derive(Clone)]
pub struct IngressConfig {
    pub endpoint: IngressListenEndpoint,
    pub pinned: PortSet,
    pub via_tun: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayState {
    ReadingHead,
    DialingTarget,
    Relaying,
    WritingError,
}

struct IngressConn {
    id: u64,
    client_fd: OwnedFd,
    target_fd: Option<OwnedFd>,
    state: RelayState,
    deadline: Instant,

    head_rx: Vec<u8>,
    c2t_buf: Vec<u8>,
    c2t_off: usize,
    t2c_buf: Vec<u8>,
    t2c_off: usize,

    client_eof: bool,
    target_eof: bool,
    client_shut_wr: bool,
    target_shut_wr: bool,
}

impl IngressConn {
    fn client_token(&self) -> u64 {
        TOKEN_BASE + self.id * 2
    }

    fn target_token(&self) -> u64 {
        TOKEN_BASE + self.id * 2 + 1
    }

    fn c2t_pending(&self) -> usize {
        self.c2t_buf.len() - self.c2t_off
    }

    fn t2c_pending(&self) -> usize {
        self.t2c_buf.len() - self.t2c_off
    }

    fn client_events(&self) -> u32 {
        match self.state {
            RelayState::ReadingHead => EPOLLIN | EPOLLRDHUP,
            RelayState::DialingTarget => EPOLLRDHUP,
            RelayState::WritingError => EPOLLOUT | EPOLLRDHUP,
            RelayState::Relaying => {
                let mut ev = EPOLLRDHUP;
                if !self.client_eof && self.c2t_pending() < RELAY_BUF_SIZE {
                    ev |= EPOLLIN;
                }
                if self.t2c_pending() > 0 {
                    ev |= EPOLLOUT;
                }
                ev
            }
        }
    }

    fn target_events(&self) -> u32 {
        match self.state {
            RelayState::DialingTarget => EPOLLOUT | EPOLLERR | EPOLLHUP,
            RelayState::Relaying => {
                let mut ev = EPOLLRDHUP;
                if !self.target_eof && self.t2c_pending() < RELAY_BUF_SIZE {
                    ev |= EPOLLIN;
                }
                if self.c2t_pending() > 0 {
                    ev |= EPOLLOUT;
                }
                ev
            }
            _ => 0,
        }
    }
}

pub fn bind_ingress_listener(endpoint: &IngressListenEndpoint) -> io::Result<OwnedFd> {
    match endpoint {
        IngressListenEndpoint::Vsock { port } => listen_vsock(*port, 256),
        IngressListenEndpoint::Unix(path) => listen_unix(path, 256),
    }
}

pub fn run_ingress_loop(
    listener: OwnedFd,
    cfg: IngressConfig,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let epoll = create_epoll()?;
    epoll_add(epoll.raw(), listener.raw(), EPOLLIN, TOKEN_LISTENER)?;

    let mut conns: HashMap<u64, IngressConn> = HashMap::new();
    let mut next_id = 1u64;
    let mut events = [EpollEvent::default(); 64];
    let mut scratch = vec![0u8; RELAY_BUF_SIZE];

    while !stop.load(Ordering::Relaxed) {
        let n = epoll_wait(epoll.raw(), &mut events, 250)?;
        let now = Instant::now();

        for ev in &events[..n] {
            let token = ev.data();
            let flags = ev.events();
            if token == TOKEN_LISTENER {
                while let Some(client_fd) = accept_nonblocking(listener.raw())? {
                    if conns.len() >= MAX_INGRESS_CONNS {
                        let _ = write_fd(
                            client_fd.raw(),
                            b"HTTP/1.1 503 Service Unavailable\r\nProxy-Status: ingress; error=connection_limit_reached; reason=busy\r\nContent-Length: 0\r\n\r\n",
                        );
                        continue;
                    }
                    if matches!(cfg.endpoint, IngressListenEndpoint::Unix(_)) {
                        tune_stream_buffers(client_fd.raw(), DEFAULT_STREAM_BUF_BYTES);
                    }
                    let id = next_id;
                    next_id += 1;
                    let c = IngressConn {
                        id,
                        client_fd,
                        target_fd: None,
                        state: RelayState::ReadingHead,
                        deadline: now + HANDSHAKE_TIMEOUT,
                        head_rx: Vec::with_capacity(256),
                        c2t_buf: Vec::new(),
                        c2t_off: 0,
                        t2c_buf: Vec::new(),
                        t2c_off: 0,
                        client_eof: false,
                        target_eof: false,
                        client_shut_wr: false,
                        target_shut_wr: false,
                    };
                    if epoll_add(
                        epoll.raw(),
                        c.client_fd.raw(),
                        c.client_events(),
                        c.client_token(),
                    )
                    .is_ok()
                    {
                        conns.insert(id, c);
                    }
                }
                continue;
            }

            let rel = token.saturating_sub(TOKEN_BASE);
            let id = rel / 2;
            let is_target = (rel % 2) == 1;
            let mut remove = false;

            if let Some(c) = conns.get_mut(&id) {
                if !is_target {
                    remove = handle_client_event(epoll.raw(), c, flags, &cfg, &mut scratch);
                } else {
                    remove = handle_target_event(epoll.raw(), c, flags, &mut scratch);
                }
                if !remove {
                    let _ = epoll_mod(
                        epoll.raw(),
                        c.client_fd.raw(),
                        c.client_events(),
                        c.client_token(),
                    );
                    if let Some(tfd) = &c.target_fd {
                        let _ =
                            epoll_mod(epoll.raw(), tfd.raw(), c.target_events(), c.target_token());
                    }
                }
            }

            if remove {
                if let Some(c) = conns.remove(&id) {
                    epoll_del(epoll.raw(), c.client_fd.raw());
                    if let Some(tfd) = &c.target_fd {
                        epoll_del(epoll.raw(), tfd.raw());
                    }
                }
            }
        }

        // Sweep handshake timeouts.
        let expired: Vec<u64> = conns
            .iter()
            .filter(|(_, c)| {
                matches!(
                    c.state,
                    RelayState::ReadingHead | RelayState::DialingTarget | RelayState::WritingError
                ) && now >= c.deadline
            })
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            if let Some(c) = conns.remove(&id) {
                epoll_del(epoll.raw(), c.client_fd.raw());
                if let Some(tfd) = &c.target_fd {
                    epoll_del(epoll.raw(), tfd.raw());
                }
            }
        }
    }

    Ok(())
}

fn send_error_and_transition(c: &mut IngressConn, status: u16, reason: &str) -> bool {
    let resp = format_refusal(status, reason);
    match write_fd(c.client_fd.raw(), resp.as_bytes()) {
        Ok(n) if n == resp.len() => true,
        Ok(n) => {
            c.t2c_buf = resp.into_bytes();
            c.t2c_off = n;
            c.state = RelayState::WritingError;
            false
        }
        Err(e) if is_would_block(&e) => {
            c.t2c_buf = resp.into_bytes();
            c.t2c_off = 0;
            c.state = RelayState::WritingError;
            false
        }
        Err(_) => true,
    }
}

fn handle_client_event(
    epfd: RawFd,
    c: &mut IngressConn,
    flags: u32,
    cfg: &IngressConfig,
    scratch: &mut [u8],
) -> bool {
    if (flags & EPOLLERR) != 0 {
        return true;
    }

    match c.state {
        RelayState::WritingError => {
            if (flags & EPOLLOUT) != 0 {
                return drain_buf_to_fd(c.client_fd.raw(), &mut c.t2c_buf, &mut c.t2c_off)
                    || c.t2c_pending() == 0;
            }
            (flags & EPOLLHUP) != 0
        }
        RelayState::ReadingHead => {
            if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) == 0 {
                return false;
            }
            let mut tmp = [0u8; 4096];
            loop {
                match read_fd(c.client_fd.raw(), &mut tmp) {
                    Ok(0) => {
                        if c.head_rx.is_empty() {
                            return true;
                        }
                        return send_error_and_transition(c, 400, "malformed-request-line");
                    }
                    Ok(n) => {
                        let remaining = MAX_INGRESS_HEAD.saturating_sub(c.head_rx.len());
                        let take = n.min(remaining);
                        c.head_rx.extend_from_slice(&tmp[..take]);
                        if let Some(hdr_end) = find_header_end(&c.head_rx) {
                            let head_bytes = c.head_rx[..hdr_end].to_vec();
                            let trailing = c.head_rx[hdr_end + 4..].to_vec();
                            c.head_rx.clear();
                            match parse_ingress_head(&head_bytes, &cfg.pinned) {
                                Ok(parsed_target) => {
                                    let dial_addr = resolve_join_addr(parsed_target, cfg.via_tun);
                                    c.c2t_buf = trailing;
                                    c.c2t_off = 0;
                                    match connect_tcp_nonblocking(
                                        dial_addr,
                                        DEFAULT_STREAM_BUF_BYTES,
                                    ) {
                                        Ok((tfd, true)) => {
                                            if epoll_add(
                                                epfd,
                                                tfd.raw(),
                                                EPOLLIN | EPOLLRDHUP,
                                                c.target_token(),
                                            )
                                            .is_err()
                                            {
                                                return true;
                                            }
                                            c.target_fd = Some(tfd);
                                            return enter_relaying(c);
                                        }
                                        Ok((tfd, false)) => {
                                            if epoll_add(
                                                epfd,
                                                tfd.raw(),
                                                EPOLLOUT | EPOLLERR | EPOLLHUP,
                                                c.target_token(),
                                            )
                                            .is_err()
                                            {
                                                return true;
                                            }
                                            c.target_fd = Some(tfd);
                                            c.state = RelayState::DialingTarget;
                                            return false;
                                        }
                                        Err(_) => {
                                            return send_error_and_transition(
                                                c,
                                                502,
                                                "dial-failed",
                                            );
                                        }
                                    }
                                }
                                Err((status, reason)) => {
                                    return send_error_and_transition(c, status, reason);
                                }
                            }
                        }
                        if c.head_rx.len() >= MAX_INGRESS_HEAD {
                            return send_error_and_transition(c, 400, "malformed-header");
                        }
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => return true,
                }
            }
            false
        }
        RelayState::DialingTarget => (flags & (EPOLLHUP | EPOLLERR)) != 0,
        RelayState::Relaying => {
            if (flags & EPOLLOUT) != 0 && c.t2c_pending() > 0 {
                if drain_buf_to_fd(c.client_fd.raw(), &mut c.t2c_buf, &mut c.t2c_off) {
                    return true;
                }
                if c.t2c_pending() == 0 && c.target_eof && !c.client_shut_wr {
                    let _ = shutdown_write(c.client_fd.raw());
                    c.client_shut_wr = true;
                }
            }
            if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 && !c.client_eof {
                pump_read_to_buf(
                    c.client_fd.raw(),
                    &mut c.c2t_buf,
                    &mut c.c2t_off,
                    &mut c.client_eof,
                    scratch,
                );
                if let Some(tfd) = &c.target_fd {
                    if c.c2t_pending() > 0
                        && drain_buf_to_fd(tfd.raw(), &mut c.c2t_buf, &mut c.c2t_off)
                    {
                        return true;
                    }
                    if c.client_eof && c.c2t_pending() == 0 && !c.target_shut_wr {
                        let _ = shutdown_write(tfd.raw());
                        c.target_shut_wr = true;
                    }
                }
            }
            (c.client_eof && c.target_eof && c.c2t_pending() == 0 && c.t2c_pending() == 0)
                || ((flags & EPOLLHUP) != 0 && c.t2c_pending() == 0 && c.client_eof)
        }
    }
}

fn handle_target_event(epfd: RawFd, c: &mut IngressConn, flags: u32, scratch: &mut [u8]) -> bool {
    let tfd_raw = match &c.target_fd {
        Some(t) => t.raw(),
        None => return true,
    };

    if c.state == RelayState::DialingTarget {
        let err_code = get_so_error(tfd_raw).unwrap_or(-1);
        if err_code != 0 || (flags & EPOLLERR) != 0 {
            epoll_del(epfd, tfd_raw);
            c.target_fd = None;
            return send_error_and_transition(c, 502, "dial-failed");
        }
        return enter_relaying(c);
    }

    if (flags & EPOLLERR) != 0 {
        return true;
    }

    if (flags & EPOLLOUT) != 0 && c.c2t_pending() > 0 {
        if drain_buf_to_fd(tfd_raw, &mut c.c2t_buf, &mut c.c2t_off) {
            return true;
        }
        if c.c2t_pending() == 0 && c.client_eof && !c.target_shut_wr {
            let _ = shutdown_write(tfd_raw);
            c.target_shut_wr = true;
        }
    }

    if (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 && !c.target_eof {
        pump_read_to_buf(
            tfd_raw,
            &mut c.t2c_buf,
            &mut c.t2c_off,
            &mut c.target_eof,
            scratch,
        );
        if c.t2c_pending() > 0 && drain_buf_to_fd(c.client_fd.raw(), &mut c.t2c_buf, &mut c.t2c_off)
        {
            return true;
        }
        if c.target_eof && c.t2c_pending() == 0 && !c.client_shut_wr {
            let _ = shutdown_write(c.client_fd.raw());
            c.client_shut_wr = true;
        }
    }

    (c.client_eof && c.target_eof && c.c2t_pending() == 0 && c.t2c_pending() == 0)
        || ((flags & EPOLLHUP) != 0 && c.c2t_pending() == 0 && c.target_eof)
}

fn enter_relaying(c: &mut IngressConn) -> bool {
    c.state = RelayState::Relaying;
    c.t2c_buf = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    c.t2c_off = 0;
    if drain_buf_to_fd(c.client_fd.raw(), &mut c.t2c_buf, &mut c.t2c_off) {
        return true;
    }
    if let Some(tfd) = &c.target_fd {
        if c.c2t_pending() > 0 && drain_buf_to_fd(tfd.raw(), &mut c.c2t_buf, &mut c.c2t_off) {
            return true;
        }
    }
    false
}

fn pump_read_to_buf(
    fd: RawFd,
    buf: &mut Vec<u8>,
    off: &mut usize,
    eof: &mut bool,
    scratch: &mut [u8],
) {
    for _ in 0..8 {
        let pending = buf.len() - *off;
        if pending >= RELAY_BUF_SIZE {
            break;
        }
        let max_read = (RELAY_BUF_SIZE - pending).min(scratch.len());
        match read_fd(fd, &mut scratch[..max_read]) {
            Ok(0) => {
                *eof = true;
                break;
            }
            Ok(n) => {
                if *off == buf.len() {
                    buf.clear();
                    *off = 0;
                }
                buf.extend_from_slice(&scratch[..n]);
            }
            Err(e) if is_would_block(&e) => break,
            Err(_) => {
                *eof = true;
                break;
            }
        }
    }
}

fn drain_buf_to_fd(fd: RawFd, buf: &mut Vec<u8>, off: &mut usize) -> bool {
    while *off < buf.len() {
        match write_fd(fd, &buf[*off..]) {
            Ok(0) => return true,
            Ok(n) => *off += n,
            Err(e) if is_would_block(&e) => break,
            Err(_) => return true,
        }
    }
    if *off == buf.len() {
        buf.clear();
        *off = 0;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressTarget {
    V4Loopback(u16),
    V6Loopback(u16),
}

fn resolve_join_addr(target: IngressTarget, via_tun: bool) -> SocketAddr {
    match (target, via_tun) {
        (IngressTarget::V4Loopback(p), false) => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)
        }
        (IngressTarget::V6Loopback(p), false) => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), p)
        }
        (IngressTarget::V4Loopback(p), true) => SocketAddr::new(IpAddr::V4(DEFAULT_GUEST_ADDR4), p),
        (IngressTarget::V6Loopback(p), true) => SocketAddr::new(IpAddr::V6(DEFAULT_GUEST_ADDR6), p),
    }
}

/// Validates one HTTP/1.1 CONNECT head matching `cmd/kube-tun2connect/run.go`.
pub fn parse_ingress_head(
    head: &[u8],
    pinned: &PortSet,
) -> Result<IngressTarget, (u16, &'static str)> {
    let text = std::str::from_utf8(head).map_err(|_| (400, "malformed-request-line"))?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next().ok_or((400, "malformed-request-line"))?;
    let fields: Vec<&str> = req_line.split(' ').collect();
    if fields.len() != 3 || fields[0].is_empty() || fields[1].is_empty() {
        return Err((400, "malformed-request-line"));
    }
    let (method, target, version) = (fields[0], fields[1], fields[2]);
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        if version.starts_with("HTTP/") {
            return Err((505, "unsupported-version"));
        }
        return Err((400, "malformed-request-line"));
    }

    let mut host: Option<&str> = None;
    let mut host_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err((400, "malformed-header"));
        };
        if name.is_empty() || name.contains(' ') || name.contains('\t') {
            return Err((400, "malformed-header"));
        }
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            host = Some(value.trim());
        }
    }

    if host_count > 1 {
        return Err((400, "duplicate-host"));
    }
    if method != "CONNECT" {
        return Err((405, "connect-only"));
    }
    if version == "HTTP/1.1" && host_count == 0 {
        return Err((400, "missing-host"));
    }

    let (is_v6, port_str) = if let Some(p) = target.strip_prefix("127.0.0.1:") {
        (false, p)
    } else if let Some(p) = target.strip_prefix("[::1]:") {
        (true, p)
    } else {
        return Err((400, "malformed-target"));
    };

    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or((400, "malformed-port"))?;

    if let Some(h) = host {
        if h != target {
            return Err((400, "authority-mismatch"));
        }
    }
    if !pinned.has(port) {
        return Err((403, "port-not-permitted"));
    }
    if is_v6 {
        Ok(IngressTarget::V6Loopback(port))
    } else {
        Ok(IngressTarget::V4Loopback(port))
    }
}

fn proxy_error_type(reason: &str) -> &'static str {
    match reason {
        "port-not-permitted" => "http_request_denied",
        "dial-failed" => "destination_unavailable",
        "busy" => "connection_limit_reached",
        "unsupported-version" => "http_protocol_error",
        _ => "http_request_error",
    }
}

fn status_text(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

fn format_refusal(status: u16, reason: &str) -> String {
    format!(
        "HTTP/1.1 {status} {}\r\nProxy-Status: ingress; error={}; reason={reason}\r\nContent-Length: 0\r\n\r\n",
        status_text(status),
        proxy_error_type(reason),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_set_parses_ports_and_ranges() {
        let p = PortSet::parse("80,443,8000-8002").unwrap();
        assert!(p.has(80));
        assert!(p.has(443));
        assert!(p.has(8000));
        assert!(p.has(8001));
        assert!(p.has(8002));
        assert!(!p.has(8003));
        assert!(PortSet::parse("0").is_err());
        assert!(PortSet::parse("9000-8000").is_err());
    }

    #[test]
    fn ingress_head_matches_go_refusal_table() {
        let pinned = PortSet::parse("8080").unwrap();
        assert_eq!(
            parse_ingress_head(
                b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080",
                &pinned
            ),
            Ok(IngressTarget::V4Loopback(8080))
        );
        assert_eq!(
            parse_ingress_head(b"CONNECT [::1]:8080 HTTP/1.1\r\nHost: [::1]:8080", &pinned),
            Ok(IngressTarget::V6Loopback(8080))
        );
        assert_eq!(
            parse_ingress_head(
                b"CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22",
                &pinned
            ),
            Err((403, "port-not-permitted"))
        );
        assert_eq!(
            parse_ingress_head(
                b"CONNECT 10.0.0.1:8080 HTTP/1.1\r\nHost: 10.0.0.1:8080",
                &pinned
            ),
            Err((400, "malformed-target"))
        );
        assert_eq!(
            parse_ingress_head(
                b"CONNECT 127.0.0.2:8080 HTTP/1.1\r\nHost: 127.0.0.2:8080",
                &pinned
            ),
            Err((400, "malformed-target"))
        );
        assert_eq!(
            parse_ingress_head(
                b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:9999",
                &pinned
            ),
            Err((400, "authority-mismatch"))
        );
        assert_eq!(
            parse_ingress_head(b"CONNECT 127.0.0.1:8080 HTTP/1.1", &pinned),
            Err((400, "missing-host"))
        );
        assert_eq!(
            parse_ingress_head(b"GET / HTTP/1.1\r\nHost: x", &pinned),
            Err((405, "connect-only"))
        );
        assert_eq!(
            parse_ingress_head(
                b"CONNECT 127.0.0.1:8080 HTTP/2.0\r\nHost: 127.0.0.1:8080",
                &pinned
            ),
            Err((505, "unsupported-version"))
        );
        assert_eq!(
            parse_ingress_head(
                b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n continued",
                &pinned
            ),
            Err((400, "malformed-header"))
        );
    }
}
