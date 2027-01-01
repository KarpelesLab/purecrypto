//! IP ECN plumbing for the QUIC CLI sockets (Linux only).
//!
//! `std::net::UdpSocket` exposes neither the per-datagram IP ECN codepoint on
//! receive nor a way to mark it on send, so the sans-I/O engine's ECN support
//! (RFC 9000 §13.4) can't fire over a real socket without dropping to
//! `recvmsg`/`setsockopt`. To stay consistent with the rest of the crate
//! (which avoids `libc`, issuing `getrandom` via a raw syscall — see
//! `src/rng/linux_getrandom.rs`), this does the same: raw `recvmsg(2)` and
//! `setsockopt(2)` syscalls via inline asm on x86_64 / aarch64.
//!
//! On any other target — including the 32-bit-pointer ABIs of those two
//! architectures (x32, aarch64 ILP32), whose `msghdr` is laid out differently —
//! the helpers are no-ops / plain `recv_from`, so the CLI still works (just
//! without ECN) everywhere else.

#![allow(dead_code)]
// Raw `recvmsg` / `setsockopt` syscalls — the same unsafe carve-out the
// library's `getrandom` path uses, to avoid a `libc` dependency.
#![allow(unsafe_code)]

use purecrypto::quic::EcnCodepoint;
use std::io;
use std::net::SocketAddr;

// ---- Linux x86_64 / aarch64 implementation ---------------------------------

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod imp {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};
    use std::os::fd::{AsRawFd, RawFd};

    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_TOS: i32 = 1;
    const IP_RECVTOS: i32 = 13;
    const IPV6_TCLASS: i32 = 67;
    const IPV6_RECVTCLASS: i32 = 66;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 10;
    /// `msg_flags` bit: the datagram was longer than the buffer.
    const MSG_TRUNC: i32 = 0x20;

    // Linux LP64 layouts (identical on x86_64 and aarch64).
    #[repr(C)]
    struct IoVec {
        base: *mut u8,
        len: usize,
    }
    #[repr(C)]
    struct MsgHdr {
        name: *mut u8,
        namelen: u32,
        // repr(C) inserts 4 bytes of padding here to 8-align the next field.
        iov: *mut IoVec,
        iovlen: usize,
        control: *mut u8,
        controllen: usize,
        flags: i32,
    }
    // What `recvmsg` reads and writes: the kernel's 64-bit `user_msghdr`.
    const _: () = assert!(size_of::<MsgHdr>() == 56);

    #[cfg(target_arch = "x86_64")]
    const SYS_RECVMSG: isize = 47;
    #[cfg(target_arch = "x86_64")]
    const SYS_SETSOCKOPT: isize = 54;
    #[cfg(target_arch = "aarch64")]
    const SYS_RECVMSG: isize = 212;
    #[cfg(target_arch = "aarch64")]
    const SYS_SETSOCKOPT: isize = 208;

    #[cfg(target_arch = "x86_64")]
    unsafe fn syscall3(n: isize, a: isize, b: isize, c: isize) -> isize {
        let ret;
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") n => ret,
                in("rdi") a, in("rsi") b, in("rdx") c,
                lateout("rcx") _, lateout("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret
    }
    #[cfg(target_arch = "x86_64")]
    unsafe fn syscall5(n: isize, a: isize, b: isize, c: isize, d: isize, e: isize) -> isize {
        let ret;
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") n => ret,
                in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e,
                lateout("rcx") _, lateout("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret
    }
    #[cfg(target_arch = "aarch64")]
    unsafe fn syscall3(n: isize, a: isize, b: isize, c: isize) -> isize {
        let ret;
        unsafe {
            core::arch::asm!(
                "svc #0",
                in("x8") n,
                inlateout("x0") a => ret,
                in("x1") b, in("x2") c,
                options(nostack, preserves_flags),
            );
        }
        ret
    }
    #[cfg(target_arch = "aarch64")]
    unsafe fn syscall5(n: isize, a: isize, b: isize, c: isize, d: isize, e: isize) -> isize {
        let ret;
        unsafe {
            core::arch::asm!(
                "svc #0",
                in("x8") n,
                inlateout("x0") a => ret,
                in("x1") b, in("x2") c, in("x3") d, in("x4") e,
                options(nostack, preserves_flags),
            );
        }
        ret
    }

    unsafe fn setsockopt(fd: RawFd, level: i32, optname: i32, val: i32) {
        let v = val;
        let _ = unsafe {
            syscall5(
                SYS_SETSOCKOPT,
                fd as isize,
                level as isize,
                optname as isize,
                (&v as *const i32) as isize,
                4,
            )
        };
    }

    /// Marks egress datagrams ECT(0) and asks the kernel to deliver the IP ECN
    /// codepoint of received datagrams (best-effort; failures are ignored, e.g.
    /// `IP_TOS` on an IPv6 socket).
    pub(crate) fn configure(sock: &impl AsRawFd) {
        let fd = sock.as_raw_fd();
        unsafe {
            setsockopt(fd, IPPROTO_IP, IP_TOS, EcnCodepoint::Ect0.to_bits() as i32);
            setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_TCLASS,
                EcnCodepoint::Ect0.to_bits() as i32,
            );
            setsockopt(fd, IPPROTO_IP, IP_RECVTOS, 1);
            setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, 1);
        }
    }

    /// Decodes the `sockaddr_in` / `sockaddr_in6` the kernel stored. As in
    /// std, the IPv6 flow information and scope id are kept as stored: a reply
    /// to a link-local peer cannot be routed without its scope.
    pub(super) fn parse_addr(stor: &[u8; 128]) -> Option<SocketAddr> {
        let family = u16::from_ne_bytes([stor[0], stor[1]]);
        match family {
            AF_INET => {
                let port = u16::from_be_bytes([stor[2], stor[3]]);
                let ip = Ipv4Addr::new(stor[4], stor[5], stor[6], stor[7]);
                Some(SocketAddr::new(IpAddr::V4(ip), port))
            }
            AF_INET6 => {
                let port = u16::from_be_bytes([stor[2], stor[3]]);
                let flowinfo = u32::from_ne_bytes([stor[4], stor[5], stor[6], stor[7]]);
                let mut o = [0u8; 16];
                o.copy_from_slice(&stor[8..24]);
                let scope_id = u32::from_ne_bytes([stor[24], stor[25], stor[26], stor[27]]);
                let ip = Ipv6Addr::from(o);
                Some(SocketAddrV6::new(ip, port, flowinfo, scope_id).into())
            }
            _ => None,
        }
    }

    pub(super) fn parse_ecn(ctrl: &[u8]) -> EcnCodepoint {
        let mut off = 0;
        // Each cmsg: { usize len; i32 level; i32 type; data... } 16-byte aligned.
        while off + 16 <= ctrl.len() {
            let len = usize::from_ne_bytes(ctrl[off..off + 8].try_into().unwrap());
            let level = i32::from_ne_bytes(ctrl[off + 8..off + 12].try_into().unwrap());
            let ctype = i32::from_ne_bytes(ctrl[off + 12..off + 16].try_into().unwrap());
            // `len` is whatever the control buffer says: bound it with
            // checked arithmetic rather than trusting `off + len` not to wrap.
            let in_bounds = off.checked_add(len).is_some_and(|end| end <= ctrl.len());
            if len < 16 || !in_bounds {
                break;
            }
            // ECN is the low two bits of the TOS / Traffic-Class octet: a
            // single byte of data for IPv4, the low byte of an `int` (in the
            // machine's byte order) for IPv6.
            let data = &ctrl[off + 16..off + len];
            let octet = match (level, ctype) {
                (IPPROTO_IP, IP_TOS) => data.first().copied(),
                (IPPROTO_IPV6, IPV6_TCLASS) => data
                    .first_chunk::<4>()
                    .map(|class| i32::from_ne_bytes(*class) as u8),
                _ => None,
            };
            if let Some(octet) = octet {
                return EcnCodepoint::from_bits(octet);
            }
            off += (len + 7) & !7; // CMSG_ALIGN
        }
        EcnCodepoint::NotEct
    }

    /// `recvmsg(2)` returning the bytes received, the source address, and the
    /// datagram's IP ECN codepoint.
    ///
    /// A datagram longer than `buf` comes back truncated (`MSG_TRUNC`); it is
    /// dropped — reported as 0 bytes, which every caller ignores — rather
    /// than handed on as if the prefix were the whole datagram.
    pub(crate) fn recv_ecn(
        sock: &impl AsRawFd,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, EcnCodepoint)> {
        let mut name = [0u8; 128];
        let mut control = [0u8; 64];
        let mut iov = IoVec {
            base: buf.as_mut_ptr(),
            len: buf.len(),
        };
        let mut msg = MsgHdr {
            name: name.as_mut_ptr(),
            namelen: name.len() as u32,
            iov: &mut iov,
            iovlen: 1,
            control: control.as_mut_ptr(),
            controllen: control.len(),
            flags: 0,
        };
        let n = unsafe {
            syscall3(
                SYS_RECVMSG,
                sock.as_raw_fd() as isize,
                (&mut msg as *mut MsgHdr) as isize,
                0,
            )
        };
        if n < 0 {
            return Err(io::Error::from_raw_os_error((-n) as i32));
        }
        let addr = parse_addr(&name).ok_or_else(|| io::Error::other("unknown address family"))?;
        let ctrl_len = msg.controllen.min(control.len());
        let ecn = parse_ecn(&control[..ctrl_len]);
        if msg.flags & MSG_TRUNC != 0 {
            return Ok((0, addr, ecn));
        }
        Ok((n as usize, addr, ecn))
    }
}

// ---- Portable fallback (non-Linux, other arches) ---------------------------

#[cfg(not(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod imp {
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};

    /// No-op: ECN marking is unavailable without the Linux syscall path.
    pub(crate) fn configure(_sock: &UdpSocket) {}

    /// Plain `recv_from`, reporting `NotEct` (no ECN information available).
    ///
    /// A datagram longer than `buf` is dropped — reported as 0 bytes — where
    /// the system says so (Windows); the others hand over its prefix, which
    /// fails authentication like any damaged packet.
    pub(crate) fn recv_ecn(
        sock: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, EcnCodepoint)> {
        match sock.recv_from(buf) {
            Ok((n, addr)) => Ok((n, addr, EcnCodepoint::NotEct)),
            // (The failed call does not report the sender.)
            Err(e) if crate::net::datagram_too_long(&e) => {
                let unknown = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
                Ok((0, unknown, EcnCodepoint::NotEct))
            }
            Err(e) => Err(e),
        }
    }
}

pub(crate) use imp::{configure, recv_ecn};

#[cfg(test)]
mod tests {
    /// Round-trips an ECT(0)-marked datagram over loopback: `configure` sets
    /// the egress codepoint and enables IP_RECVTOS, and `recv_ecn` reads it
    /// back out of the control message — validating the raw setsockopt/recvmsg
    /// syscalls and cmsg parsing.
    #[cfg(all(
        target_os = "linux",
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn reads_ect0_codepoint_over_loopback() {
        use super::{EcnCodepoint, configure, recv_ecn};
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        configure(&rx);
        configure(&tx);
        tx.send_to(b"ecn-ping", rx.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 64];
        let (n, _from, ecn) = recv_ecn(&rx, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"ecn-ping");
        assert_eq!(ecn, EcnCodepoint::Ect0, "received codepoint is ECT(0)");
    }

    /// A link-local peer's `sockaddr_in6` keeps its scope id (the reply
    /// cannot be routed without it), and the traffic class is read as the
    /// `int` it is, whatever the byte order.
    #[cfg(all(
        target_os = "linux",
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn ipv6_scope_and_traffic_class_are_decoded() {
        use super::EcnCodepoint;
        use super::imp::{parse_addr, parse_ecn};
        let mut stor = [0u8; 128];
        stor[..2].copy_from_slice(&10u16.to_ne_bytes()); // AF_INET6
        stor[2..4].copy_from_slice(&4433u16.to_be_bytes());
        stor[8..10].copy_from_slice(&[0xfe, 0x80]);
        stor[23] = 1;
        stor[24..28].copy_from_slice(&3u32.to_ne_bytes());
        let Some(std::net::SocketAddr::V6(addr)) = parse_addr(&stor) else {
            panic!("not an IPv6 address");
        };
        assert_eq!(addr.ip().to_string(), "fe80::1");
        assert_eq!((addr.port(), addr.scope_id()), (4433, 3));

        // struct cmsghdr { len, level, type } and the padded `int`.
        let mut ctrl = [0u8; 24];
        ctrl[..8].copy_from_slice(&20usize.to_ne_bytes());
        ctrl[8..12].copy_from_slice(&41i32.to_ne_bytes()); // IPPROTO_IPV6
        ctrl[12..16].copy_from_slice(&67i32.to_ne_bytes()); // IPV6_TCLASS
        ctrl[16..20].copy_from_slice(&0xb9i32.to_ne_bytes()); // EF, ECT(1)
        assert_eq!(parse_ecn(&ctrl), EcnCodepoint::Ect1);
        // A traffic class cut short is not read past its end.
        ctrl[..8].copy_from_slice(&18usize.to_ne_bytes());
        assert_eq!(parse_ecn(&ctrl), EcnCodepoint::NotEct);
    }

    /// A datagram larger than the receive buffer is dropped (0 bytes), not
    /// delivered as a truncated prefix — and not reported as a socket error
    /// either, which is how Windows puts it (WSAEMSGSIZE) and which used to
    /// end the receive loops.
    #[cfg(any(
        windows,
        all(
            target_os = "linux",
            target_pointer_width = "64",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    #[test]
    fn truncated_datagram_is_dropped() {
        use super::recv_ecn;
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(&[0x5a; 200], rx.local_addr().unwrap()).unwrap();
        tx.send_to(b"fits", rx.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 64];
        let (n, _from, _ecn) = recv_ecn(&rx, &mut buf).unwrap();
        assert_eq!(n, 0, "truncated datagram was delivered");
        let (n, _from, _ecn) = recv_ecn(&rx, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"fits");
    }
}
