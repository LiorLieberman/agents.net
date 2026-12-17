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

use std::ffi::{c_char, c_int, c_long, c_short, c_uint, c_ulong, c_void, CString};
use std::io;
use std::mem::{size_of, zeroed, MaybeUninit};
use std::net::{SocketAddr, ToSocketAddrs};
use std::os::fd::RawFd;
use std::ptr;

#[cfg(target_env = "musl")]
pub type IoctlReq = c_int;
#[cfg(not(target_env = "musl"))]
pub type IoctlReq = c_ulong;

pub const AT_FDCWD: c_int = -100;
pub const O_RDWR: c_int = 2;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2000000;

pub const AF_UNIX: c_int = 1;
pub const AF_INET: c_int = 2;
pub const AF_INET6: c_int = 10;
pub const AF_NETLINK: c_int = 16;
pub const AF_VSOCK: c_int = 40;

pub const SOCK_STREAM: c_int = 1;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_NONBLOCK: c_int = 0o4000;
pub const SOCK_CLOEXEC: c_int = 0o2000000;

pub const NETLINK_ROUTE: c_int = 0;

pub const SOL_SOCKET: c_int = 1;
pub const SO_ERROR: c_int = 4;
pub const SO_SNDBUF: c_int = 7;
pub const SO_RCVBUF: c_int = 8;

pub const IPPROTO_TCP: c_int = 6;
pub const TCP_NODELAY: c_int = 1;
pub const TCP_QUICKACK: c_int = 12;

// Linux <linux/vm_sockets.h> AF_VSOCK socket options (level = AF_VSOCK, value = u64).
pub const SO_VM_SOCKETS_BUFFER_SIZE: c_int = 0;
pub const SO_VM_SOCKETS_BUFFER_MAX_SIZE: c_int = 2;

pub const SHUT_WR: c_int = 1;

pub const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;

pub const EPOLL_CLOEXEC: c_int = 0o2000000;
pub const EPOLL_CTL_ADD: c_int = 1;
pub const EPOLL_CTL_DEL: c_int = 2;
pub const EPOLL_CTL_MOD: c_int = 3;

pub const EFD_NONBLOCK: c_int = 0o4000;
pub const EFD_CLOEXEC: c_int = 0o2000000;
pub const RLIMIT_NOFILE: c_int = 7;

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;

pub const TUNSETIFF: u32 = 0x4004_54ca;
pub const TUNGETFEATURES: u32 = 0x8004_54cf;
pub const TUNSETOFFLOAD: u32 = 0x4004_54d0;
pub const TUNSETVNETHDRSZ: u32 = 0x4004_54d8;
pub const IFF_TUN: c_short = 0x0001;
pub const IFF_MULTI_QUEUE: c_short = 0x0100;
pub const IFF_NO_PI: c_short = 0x1000;
pub const IFF_VNET_HDR: c_short = 0x4000;

pub const TUN_F_CSUM: c_ulong = 0x01;
pub const TUN_F_TSO4: c_ulong = 0x02;
pub const TUN_F_TSO6: c_ulong = 0x04;

pub const PR_CAPBSET_READ: c_int = 23;
pub const PR_CAPBSET_DROP: c_int = 24;
pub const CAP_NET_ADMIN: c_ulong = 12;
pub const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[cfg(target_arch = "x86_64")]
const SYS_CAPGET: c_long = 125;
#[cfg(target_arch = "x86_64")]
const SYS_CAPSET: c_long = 126;

#[cfg(target_arch = "aarch64")]
const SYS_CAPGET: c_long = 90;
#[cfg(target_arch = "aarch64")]
const SYS_CAPSET: c_long = 91;

pub const SIGINT: c_int = 2;
pub const SIGQUIT: c_int = 3;
pub const SIGPIPE: c_int = 13;
pub const SIGTERM: c_int = 15;
pub const SIGCHLD: c_int = 17;
const SIG_IGN: usize = 1;

pub const WNOHANG: c_int = 1;

pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EEXIST: i32 = 17;
pub const EPIPE: i32 = 32;
pub const ENETUNREACH: i32 = 101;
pub const ECONNRESET: i32 = 104;
pub const EHOSTUNREACH: i32 = 113;
pub const EINPROGRESS: i32 = 115;

// Linux packs epoll_event only on x86_64; packing on aarch64 shifts the data field.
#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[cfg(not(target_arch = "x86_64"))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

impl EpollEvent {
    pub const fn new(events: u32, data: u64) -> Self {
        Self { events, data }
    }

    pub const fn events(&self) -> u32 {
        self.events
    }

    pub const fn data(&self) -> u64 {
        self.data
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrVm {
    pub svm_family: u16,
    pub svm_reserved1: u16,
    pub svm_port: u32,
    pub svm_cid: u32,
    pub svm_flags: u8,
    pub svm_zero: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrUn {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IfReq {
    pub ifr_name: [u8; 16],
    pub ifr_flags: c_short,
    pub pad: [u8; 22],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoVec {
    pub iov_base: *const c_void,
    pub iov_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoVecMut {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserHeader {
    version: u32,
    pid: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

extern "C" {
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, mode: c_uint) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn readv(fd: c_int, iov: *const IoVecMut, iovcnt: c_int) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn writev(fd: c_int, iov: *const IoVec, iovcnt: c_int) -> isize;
    fn ioctl(fd: c_int, request: IoctlReq, ...) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn listen(fd: c_int, backlog: c_int) -> c_int;
    fn accept4(fd: c_int, addr: *mut c_void, addrlen: *mut u32, flags: c_int) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn shutdown(fd: c_int, how: c_int) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn epoll_create1(flags: c_int) -> c_int;
    fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
    fn epoll_pwait(
        epfd: c_int,
        events: *mut EpollEvent,
        maxevents: c_int,
        timeout: c_int,
        sigmask: *const c_void,
    ) -> c_int;
    fn prctl(option: c_int, ...) -> c_int;
    fn syscall(num: c_long, ...) -> c_long;
    fn getrandom(buf: *mut c_void, buflen: usize, flags: c_uint) -> isize;
    fn signal(signum: c_int, handler: usize) -> usize;
    fn chmod(pathname: *const c_char, mode: u32) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn setpgid(pid: c_int, pgid: c_int) -> c_int;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn eventfd(initval: c_uint, flags: c_int) -> c_int;
    fn getrlimit(resource: c_int, rlim: *mut Rlimit) -> c_int;
}

#[repr(C)]
struct Rlimit {
    rlim_cur: u64,
    rlim_max: u64,
}

pub struct OwnedFd {
    fd: RawFd,
}

impl OwnedFd {
    pub fn from_raw(fd: RawFd) -> Self {
        Self { fd }
    }

    pub fn raw(&self) -> RawFd {
        self.fd
    }

    pub fn into_raw(self) -> RawFd {
        let fd = self.fd;
        std::mem::forget(self);
        fd
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            close_fd(self.fd);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundaryEndpoint {
    Unix(String),
    Tcp(String),
    Vsock { cid: u32, port: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngressListenEndpoint {
    Unix(String),
    Vsock { port: u32 },
}

pub fn ignore_sigpipe() {
    unsafe {
        signal(SIGPIPE, SIG_IGN);
    }
}

pub fn install_signal_handler(sig: c_int, handler: extern "C" fn(c_int)) {
    unsafe {
        signal(sig, handler as usize);
    }
}

pub fn write_signal_byte(fd: RawFd, byte: u8) {
    unsafe {
        let _ = write(fd, (&byte as *const u8).cast(), 1);
    }
}

pub fn set_child_pgid() -> io::Result<()> {
    let rc = unsafe { setpgid(0, 0) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn kill_process_group(pgid: i32, sig: c_int) {
    unsafe {
        kill(-pgid, sig);
    }
}

pub fn waitpid_nohang() -> Option<(i32, c_int)> {
    let mut status: c_int = 0;
    let pid = unsafe { waitpid(-1, &mut status, WNOHANG) };
    if pid > 0 {
        Some((pid, status))
    } else {
        None
    }
}

pub fn wait_status_exit_code(status: c_int) -> i32 {
    let sig = status & 0x7f;
    if sig != 0 {
        128 + sig
    } else {
        (status >> 8) & 0xff
    }
}

pub fn create_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as c_int; 2];
    let rc = unsafe { pipe2(fds.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((OwnedFd::from_raw(fds[0]), OwnedFd::from_raw(fds[1])))
}

pub fn create_eventfd() -> io::Result<OwnedFd> {
    let fd = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd::from_raw(fd))
}

#[inline]
pub fn signal_eventfd(fd: RawFd) {
    let val: u64 = 1;
    let _ = unsafe { write(fd, (&val as *const u64).cast(), size_of::<u64>()) };
}

#[inline]
pub fn drain_eventfd(fd: RawFd) {
    let mut val: u64 = 0;
    let _ = unsafe { read(fd, (&mut val as *mut u64).cast(), size_of::<u64>()) };
}

pub fn soft_nofile_limit() -> usize {
    let mut rl = Rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { getrlimit(RLIMIT_NOFILE, &mut rl) };
    if rc == 0 && rl.rlim_cur > 0 {
        rl.rlim_cur.min(usize::MAX as u64) as usize
    } else {
        1024
    }
}

pub fn open_file(path: &str, flags: c_int) -> io::Result<OwnedFd> {
    let cpath = CString::new(path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let fd = unsafe { openat(AT_FDCWD, cpath.as_ptr(), flags, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd::from_raw(fd))
}

pub fn close_fd(fd: RawFd) {
    unsafe {
        close(fd);
    }
}

pub fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { write(fd, buf.as_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn writev_two(fd: RawFd, first: &[u8], second: &[u8]) -> io::Result<usize> {
    if second.is_empty() {
        return write_fd(fd, first);
    }
    if first.is_empty() {
        return write_fd(fd, second);
    }
    let iov = [
        IoVec {
            iov_base: first.as_ptr().cast(),
            iov_len: first.len(),
        },
        IoVec {
            iov_base: second.as_ptr().cast(),
            iov_len: second.len(),
        },
    ];
    loop {
        let n = unsafe { writev(fd, iov.as_ptr(), 2) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn writev_three(fd: RawFd, first: &[u8], second: &[u8], third: &[u8]) -> io::Result<usize> {
    let mut iov = [IoVec {
        iov_base: ptr::null(),
        iov_len: 0,
    }; 3];
    let mut cnt = 0usize;
    for s in [first, second, third] {
        if !s.is_empty() {
            iov[cnt] = IoVec {
                iov_base: s.as_ptr().cast(),
                iov_len: s.len(),
            };
            cnt += 1;
        }
    }
    if cnt == 0 {
        return Ok(0);
    }
    if cnt == 1 {
        let slice =
            unsafe { std::slice::from_raw_parts(iov[0].iov_base.cast::<u8>(), iov[0].iov_len) };
        return write_fd(fd, slice);
    }
    loop {
        let n = unsafe { writev(fd, iov.as_ptr(), cnt as c_int) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub const MAX_WRITEV_IOVS: usize = 64;

pub fn writev_slices(fd: RawFd, slices: &[&[u8]]) -> io::Result<usize> {
    let mut iov = [IoVec {
        iov_base: ptr::null(),
        iov_len: 0,
    }; MAX_WRITEV_IOVS];
    let mut cnt = 0usize;
    for s in slices {
        if !s.is_empty() {
            if cnt >= MAX_WRITEV_IOVS {
                break;
            }
            iov[cnt] = IoVec {
                iov_base: s.as_ptr().cast(),
                iov_len: s.len(),
            };
            cnt += 1;
        }
    }
    if cnt == 0 {
        return Ok(0);
    }
    if cnt == 1 {
        let slice =
            unsafe { std::slice::from_raw_parts(iov[0].iov_base.cast::<u8>(), iov[0].iov_len) };
        return write_fd(fd, slice);
    }
    loop {
        let n = unsafe { writev(fd, iov.as_ptr(), cnt as c_int) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn readv_two_uninit(
    fd: RawFd,
    first: &mut [MaybeUninit<u8>],
    second: &mut [MaybeUninit<u8>],
) -> io::Result<usize> {
    if first.is_empty() && second.is_empty() {
        return Ok(0);
    }
    if second.is_empty() {
        loop {
            let n = unsafe { read(fd, first.as_mut_ptr().cast(), first.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(err);
        }
    }
    let iov = [
        IoVecMut {
            iov_base: first.as_mut_ptr().cast(),
            iov_len: first.len(),
        },
        IoVecMut {
            iov_base: second.as_mut_ptr().cast(),
            iov_len: second.len(),
        },
    ];
    loop {
        let n = unsafe { readv(fd, iov.as_ptr(), 2) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn ioctl_ifreq(fd: RawFd, req: u32, ifreq: &mut IfReq) -> io::Result<()> {
    let rc = unsafe { ioctl(fd, req as IoctlReq, (ifreq as *mut IfReq).cast::<c_void>()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn ioctl_int(fd: RawFd, req: u32, val: c_int) -> io::Result<()> {
    let rc = unsafe { ioctl(fd, req as IoctlReq, (&val as *const c_int).cast::<c_void>()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn ioctl_get_uint(fd: RawFd, req: u32) -> io::Result<c_uint> {
    let mut val: c_uint = 0;
    let rc = unsafe {
        ioctl(
            fd,
            req as IoctlReq,
            (&mut val as *mut c_uint).cast::<c_void>(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(val)
}

pub fn ioctl_ulong_val(fd: RawFd, req: u32, val: c_ulong) -> io::Result<()> {
    let rc = unsafe { ioctl(fd, req as IoctlReq, val) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn create_socket(domain: c_int, ty: c_int, protocol: c_int) -> io::Result<OwnedFd> {
    let fd = unsafe { socket(domain, ty, protocol) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd::from_raw(fd))
}

pub fn bind_netlink(fd: RawFd) -> io::Result<()> {
    let addr = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let rc = unsafe {
        bind(
            fd,
            (&addr as *const SockAddrNl).cast(),
            size_of::<SockAddrNl>() as u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn send_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { send(fd, buf.as_ptr().cast(), buf.len(), 0) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn recv_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn set_sockopt_int(fd: RawFd, level: c_int, optname: c_int, value: c_int) -> io::Result<()> {
    let rc = unsafe {
        setsockopt(
            fd,
            level,
            optname,
            (&value as *const c_int).cast(),
            size_of::<c_int>() as u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn set_sockopt_u64(fd: RawFd, level: c_int, optname: c_int, value: u64) -> io::Result<()> {
    let rc = unsafe {
        setsockopt(
            fd,
            level,
            optname,
            (&value as *const u64).cast(),
            size_of::<u64>() as u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn get_so_error(fd: RawFd) -> io::Result<i32> {
    let mut err_val: c_int = 0;
    let mut len = size_of::<c_int>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_ERROR,
            (&mut err_val as *mut c_int).cast(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(err_val)
}

pub fn shutdown_write(fd: RawFd) -> io::Result<()> {
    let rc = unsafe { shutdown(fd, SHUT_WR) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unix_sockaddr(path: &str) -> io::Result<(SockAddrUn, u32)> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() >= 108 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid unix socket path length: {}", bytes.len()),
        ));
    }
    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    addr.sun_path[..bytes.len()].copy_from_slice(bytes);
    let len = (2 + bytes.len() + 1) as u32;
    Ok((addr, len))
}

pub const DEFAULT_STREAM_BUF_BYTES: c_int = 4 * 1024 * 1024;
const STREAM_BUF_FALLBACKS: [c_int; 2] = [2 * 1024 * 1024, 1024 * 1024];
const VSOCK_BUF_TIERS: [u64; 3] = [2 * 1024 * 1024, 1024 * 1024, 512 * 1024];

pub fn tune_stream_buffers(fd: RawFd, bytes: c_int) {
    if set_sockopt_int(fd, SOL_SOCKET, SO_RCVBUF, bytes).is_err() {
        for &fb in &STREAM_BUF_FALLBACKS {
            if fb < bytes && set_sockopt_int(fd, SOL_SOCKET, SO_RCVBUF, fb).is_ok() {
                break;
            }
        }
    }
    if set_sockopt_int(fd, SOL_SOCKET, SO_SNDBUF, bytes).is_err() {
        for &fb in &STREAM_BUF_FALLBACKS {
            if fb < bytes && set_sockopt_int(fd, SOL_SOCKET, SO_SNDBUF, fb).is_ok() {
                break;
            }
        }
    }
}

// Raises the virtio_vsock credit window above its 256 KiB default before bind/connect.
pub fn tune_vsock_buffers(fd: RawFd) {
    for &bytes in &VSOCK_BUF_TIERS {
        let max_ok = set_sockopt_u64(fd, AF_VSOCK, SO_VM_SOCKETS_BUFFER_MAX_SIZE, bytes).is_ok();
        let cur_ok = set_sockopt_u64(fd, AF_VSOCK, SO_VM_SOCKETS_BUFFER_SIZE, bytes).is_ok();
        if max_ok && cur_ok {
            return;
        }
    }
}

pub fn connect_boundary_nonblocking(endpoint: &BoundaryEndpoint) -> io::Result<(OwnedFd, bool)> {
    match endpoint {
        BoundaryEndpoint::Vsock { cid, port } => {
            let fd = create_socket(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)?;
            tune_vsock_buffers(fd.raw());
            let addr = SockAddrVm {
                svm_family: AF_VSOCK as u16,
                svm_reserved1: 0,
                svm_port: *port,
                svm_cid: *cid,
                svm_flags: 0,
                svm_zero: [0; 3],
            };
            let rc = unsafe {
                connect(
                    fd.raw(),
                    (&addr as *const SockAddrVm).cast(),
                    size_of::<SockAddrVm>() as u32,
                )
            };
            finish_connect(fd, rc)
        }
        BoundaryEndpoint::Unix(path) => {
            let fd = create_socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)?;
            tune_stream_buffers(fd.raw(), DEFAULT_STREAM_BUF_BYTES);
            let (addr, len) = unix_sockaddr(path)?;
            let rc = unsafe { connect(fd.raw(), (&addr as *const SockAddrUn).cast(), len) };
            finish_connect(fd, rc)
        }
        BoundaryEndpoint::Tcp(host_port) => {
            let addr = host_port
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address"))?;
            connect_tcp_nonblocking(addr, DEFAULT_STREAM_BUF_BYTES)
        }
    }
}

fn finish_connect(fd: OwnedFd, rc: c_int) -> io::Result<(OwnedFd, bool)> {
    if rc == 0 {
        Ok((fd, true))
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINPROGRESS) {
            Ok((fd, false))
        } else {
            Err(err)
        }
    }
}

pub fn connect_tcp_nonblocking(
    addr: SocketAddr,
    sock_buf_bytes: c_int,
) -> io::Result<(OwnedFd, bool)> {
    let domain = match addr {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    let fd = create_socket(domain, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)?;
    let _ = set_sockopt_int(fd.raw(), IPPROTO_TCP, TCP_NODELAY, 1);
    let _ = set_sockopt_int(fd.raw(), IPPROTO_TCP, TCP_QUICKACK, 1);
    tune_stream_buffers(fd.raw(), sock_buf_bytes);

    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sa = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: v4.ip().octets(),
                sin_zero: [0; 8],
            };
            unsafe {
                connect(
                    fd.raw(),
                    (&sa as *const SockAddrIn).cast(),
                    size_of::<SockAddrIn>() as u32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = SockAddrIn6 {
                sin6_family: AF_INET6 as u16,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: 0,
            };
            unsafe {
                connect(
                    fd.raw(),
                    (&sa as *const SockAddrIn6).cast(),
                    size_of::<SockAddrIn6>() as u32,
                )
            }
        }
    };
    finish_connect(fd, rc)
}

pub fn listen_vsock(port: u32, backlog: c_int) -> io::Result<OwnedFd> {
    let fd = create_socket(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)?;
    tune_vsock_buffers(fd.raw());
    let addr = SockAddrVm {
        svm_family: AF_VSOCK as u16,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: VMADDR_CID_ANY,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    let rc = unsafe {
        bind(
            fd.raw(),
            (&addr as *const SockAddrVm).cast(),
            size_of::<SockAddrVm>() as u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { listen(fd.raw(), backlog) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

pub fn listen_unix(path: &str, backlog: c_int) -> io::Result<OwnedFd> {
    let _ = std::fs::remove_file(path);
    let fd = create_socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)?;
    let (addr, len) = unix_sockaddr(path)?;
    let rc = unsafe { bind(fd.raw(), (&addr as *const SockAddrUn).cast(), len) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if let Ok(cpath) = CString::new(path) {
        // Host-side gateway may run unprivileged while the socket is created by container root.
        unsafe {
            chmod(cpath.as_ptr(), 0o666);
        }
    }
    let rc = unsafe { listen(fd.raw(), backlog) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

pub fn accept_nonblocking(listen_fd: RawFd) -> io::Result<Option<OwnedFd>> {
    loop {
        let fd = unsafe {
            accept4(
                listen_fd,
                ptr::null_mut(),
                ptr::null_mut(),
                SOCK_NONBLOCK | SOCK_CLOEXEC,
            )
        };
        if fd >= 0 {
            return Ok(Some(OwnedFd::from_raw(fd)));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(EINTR) => continue,
            Some(EAGAIN) => return Ok(None),
            _ => return Err(err),
        }
    }
}

pub fn create_epoll() -> io::Result<OwnedFd> {
    let fd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd::from_raw(fd))
}

pub fn epoll_add(epfd: RawFd, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
    let mut ev = EpollEvent::new(events, token);
    let rc = unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn epoll_mod(epfd: RawFd, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
    let mut ev = EpollEvent::new(events, token);
    let rc = unsafe { epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &mut ev) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn epoll_del(epfd: RawFd, fd: RawFd) {
    unsafe {
        epoll_ctl(epfd, EPOLL_CTL_DEL, fd, ptr::null_mut());
    }
}

pub fn epoll_wait(epfd: RawFd, events: &mut [EpollEvent], timeout_ms: c_int) -> io::Result<usize> {
    loop {
        let n = unsafe {
            epoll_pwait(
                epfd,
                events.as_mut_ptr(),
                events.len() as c_int,
                timeout_ms,
                ptr::null(),
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = unsafe { getrandom(buf[filled..].as_mut_ptr().cast(), buf.len() - filled, 0) };
        if n > 0 {
            filled += n as usize;
            continue;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(err);
    }
    Ok(())
}

pub fn random_u32() -> u32 {
    let mut bytes = [0u8; 4];
    if fill_random(&mut bytes).is_ok() {
        u32::from_ne_bytes(bytes)
    } else {
        0x9e37_79b9
    }
}

pub fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    if fill_random(&mut bytes).is_ok() {
        u64::from_ne_bytes(bytes)
    } else {
        0x9e37_79b9_7f4a_7c15
    }
}

// Removes CAP_NET_ADMIN from the bounding, effective, permitted, and inheritable sets
// before worker threads or the child workload are spawned.
pub fn drop_net_admin(drop_all: bool) -> io::Result<()> {
    let rc = unsafe {
        prctl(
            PR_CAPBSET_DROP,
            CAP_NET_ADMIN,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if rc < 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "prctl(PR_CAPBSET_DROP, CAP_NET_ADMIN) failed: {}",
                io::Error::last_os_error()
            ),
        ));
    }

    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if !drop_all {
        let rc = unsafe {
            syscall(
                SYS_CAPGET,
                (&mut hdr as *mut CapUserHeader).cast::<c_void>(),
                data.as_mut_ptr().cast::<c_void>(),
            )
        };
        if rc < 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("capget failed: {}", io::Error::last_os_error()),
            ));
        }
        let mask = !(1u32 << CAP_NET_ADMIN);
        data[0].effective &= mask;
        data[0].permitted &= mask;
        data[0].inheritable &= mask;
    }

    let rc = unsafe {
        syscall(
            SYS_CAPSET,
            (&mut hdr as *mut CapUserHeader).cast::<c_void>(),
            data.as_ptr().cast::<c_void>(),
        )
    };
    if rc < 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("capset failed: {}", io::Error::last_os_error()),
        ));
    }

    let kept = unsafe {
        prctl(
            PR_CAPBSET_READ,
            CAP_NET_ADMIN,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if kept != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("CAP_NET_ADMIN still in bounding set (rc={kept})"),
        ));
    }
    Ok(())
}

pub fn is_would_block(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(EAGAIN)
}

pub fn is_disconnect_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(EPIPE) | Some(ECONNRESET) | Some(ENETUNREACH) | Some(EHOSTUNREACH)
    ) || matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

pub fn parse_boundary_endpoint(s: &str) -> Result<BoundaryEndpoint, String> {
    if let Some(rest) = s.strip_prefix("vsock://") {
        let (cid_str, port_str) = rest
            .split_once(':')
            .ok_or_else(|| format!("invalid vsock address {s:?} (want cid:port)"))?;
        let cid = cid_str
            .parse::<u32>()
            .map_err(|_| format!("invalid vsock cid {cid_str:?}"))?;
        let port = port_str
            .parse::<u32>()
            .map_err(|_| format!("invalid vsock port {port_str:?}"))?;
        return Ok(BoundaryEndpoint::Vsock { cid, port });
    }
    if let Some(path) = s.strip_prefix("unix://") {
        if path.is_empty() {
            return Err(format!("empty unix socket path in {s:?}"));
        }
        return Ok(BoundaryEndpoint::Unix(path.to_string()));
    }
    if let Some(host_port) = s.strip_prefix("tcp://") {
        if host_port.is_empty() || !host_port.contains(':') {
            return Err(format!("invalid tcp address {s:?}"));
        }
        return Ok(BoundaryEndpoint::Tcp(host_port.to_string()));
    }
    if !s.contains("://") && !s.is_empty() {
        return Ok(BoundaryEndpoint::Unix(s.to_string()));
    }
    Err(format!(
        "unsupported proxy scheme in {s:?} (want unix://, tcp://, or vsock://)"
    ))
}

pub fn parse_ingress_listen(s: &str) -> Result<IngressListenEndpoint, String> {
    if let Some(raw_port) = s.strip_prefix("vsock://") {
        let trimmed = raw_port.strip_prefix(':').unwrap_or(raw_port);
        let port = trimmed
            .parse::<u32>()
            .map_err(|_| format!("invalid vsock port {raw_port:?}"))?;
        return Ok(IngressListenEndpoint::Vsock { port });
    }
    let path = s.strip_prefix("unix://").unwrap_or(s);
    if path.is_empty() {
        return Err("empty ingress socket path".to_string());
    }
    Ok(IngressListenEndpoint::Unix(path.to_string()))
}

pub fn format_host_port_str(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn zeroed_ifreq() -> IfReq {
    unsafe { zeroed() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn epoll_event_abi_layout() {
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(size_of::<EpollEvent>(), 12);
            assert_eq!(offset_of!(EpollEvent, events), 0);
            assert_eq!(offset_of!(EpollEvent, data), 4);
        }
        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(size_of::<EpollEvent>(), 16);
            assert_eq!(offset_of!(EpollEvent, events), 0);
            assert_eq!(offset_of!(EpollEvent, data), 8);
        }
        assert_eq!(size_of::<SockAddrVm>(), 16);
        assert_eq!(size_of::<IfReq>(), 40);
    }

    #[test]
    fn parses_boundary_and_ingress_endpoints() {
        assert_eq!(
            parse_boundary_endpoint("vsock://2:1024").unwrap(),
            BoundaryEndpoint::Vsock { cid: 2, port: 1024 }
        );
        assert_eq!(
            parse_boundary_endpoint("unix:///tmp/boundary.sock").unwrap(),
            BoundaryEndpoint::Unix("/tmp/boundary.sock".to_string())
        );
        assert_eq!(
            parse_boundary_endpoint("/tmp/boundary.sock").unwrap(),
            BoundaryEndpoint::Unix("/tmp/boundary.sock".to_string())
        );
        assert_eq!(
            parse_boundary_endpoint("tcp://127.0.0.1:8080").unwrap(),
            BoundaryEndpoint::Tcp("127.0.0.1:8080".to_string())
        );
        assert!(parse_boundary_endpoint("http://example.com").is_err());

        assert_eq!(
            parse_ingress_listen("vsock://5000").unwrap(),
            IngressListenEndpoint::Vsock { port: 5000 }
        );
        assert_eq!(
            parse_ingress_listen("vsock://:5000").unwrap(),
            IngressListenEndpoint::Vsock { port: 5000 }
        );
        assert_eq!(
            parse_ingress_listen("/tmp/in.sock").unwrap(),
            IngressListenEndpoint::Unix("/tmp/in.sock".to_string())
        );
    }
}
