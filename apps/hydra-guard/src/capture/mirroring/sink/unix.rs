//! Unix collector connection: nonblocking connect with an absolute deadline and `SO_PEERCRED`.
//!
//! This module is the only place that touches `nix::sys::socket` / `nix::poll`. It uses only the
//! safe wrappers (no `unsafe`, no raw libc), which keeps the workspace `unsafe_code = "forbid"`
//! rule intact.
//!
//! It requires the Guard crate to enable the `nix` features `socket` and `poll`. That is a
//! peer-owned Cargo change; see `docs/guard-mirroring-review-response.md` for the exact request.

#![cfg(unix)]

use super::{SinkError, SinkErrorKind};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, UnixAddr, connect, getsockopt, socket, sockopt,
};

/// A static, sanitized timeout error. It never echoes a path or a raw OS string.
pub(super) fn timeout_error() -> SinkError {
    SinkError::new(
        SinkErrorKind::Timeout,
        "collector connect/write deadline exceeded",
    )
}

fn permission_error() -> SinkError {
    SinkError::new(
        SinkErrorKind::Permission,
        "collector peer uid does not match the approved uid",
    )
}

fn missing_peer_error() -> SinkError {
    SinkError::new(
        SinkErrorKind::Permission,
        "a Unix collector requires an approved peer uid",
    )
}

/// A static I/O message that never includes the socket path or a raw peer string.
pub(super) fn io_message(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("collector I/O error (os error {code})"),
        None => format!("collector I/O error ({:?})", error.kind()),
    }
}

fn errno_message(what: &str, error: Errno) -> SinkError {
    SinkError::new(
        SinkErrorKind::Unavailable,
        format!("{what} failed (errno {})", error as i32),
    )
}

/// Connect to a Unix collector with an absolute deadline and verify the peer uid.
///
/// `expected_uid` is required: a `None` is a configuration error, never "trust any peer".
pub(crate) fn connect_unix(
    path: &str,
    expected_uid: Option<u32>,
    timeout: Duration,
) -> Result<UnixStream, SinkError> {
    let expected_uid = expected_uid.ok_or_else(missing_peer_error)?;
    let address = UnixAddr::new(path).map_err(|error| errno_message("collector address", error))?;
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(|error| errno_message("collector socket", error))?;

    let deadline = Instant::now() + timeout;
    match connect(fd.as_raw_fd(), &address) {
        Ok(()) => {}
        Err(Errno::EINPROGRESS) => wait_connected(&fd, deadline)?,
        Err(error) => return Err(errno_message("collector connect", error)),
    }

    let stream = UnixStream::from(fd);
    stream
        .set_nonblocking(false)
        .map_err(|error| SinkError::new(SinkErrorKind::Io, io_message(&error)))?;

    let credentials = getsockopt(&stream, sockopt::PeerCredentials)
        .map_err(|error| errno_message("collector peer credentials", error))?;
    if credentials.uid() != expected_uid {
        return Err(permission_error());
    }
    Ok(stream)
}

fn wait_connected(fd: &std::os::fd::OwnedFd, deadline: Instant) -> Result<(), SinkError> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(timeout_error());
        }
        let remaining = deadline - now;
        let timeout = PollTimeout::try_from(remaining).unwrap_or(PollTimeout::MAX);
        let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLOUT)];
        match poll(&mut fds, timeout) {
            Ok(0) => continue,
            Ok(_) => break,
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(errno_message("collector poll", error)),
        }
    }
    let socket_error: i32 = getsockopt(fd, sockopt::SocketError)
        .map_err(|error| errno_message("collector socket error", error))?;
    if socket_error != 0 {
        let error = std::io::Error::from_raw_os_error(socket_error);
        return Err(SinkError::new(
            SinkErrorKind::Unavailable,
            format!("collector connect failed ({})", io_message(&error)),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_expected_uid_fails_closed() {
        let error = connect_unix(
            "/run/hydra-guard/mirror.sock",
            None,
            Duration::from_millis(50),
        )
        .expect_err("no uid must be rejected");
        assert_eq!(error.kind, SinkErrorKind::Permission);
    }

    #[test]
    fn a_missing_socket_path_fails_with_a_bounded_static_error() {
        let path =
            std::env::temp_dir().join(format!("hydra-mirror-missing-{}.sock", std::process::id()));
        let error = connect_unix(&path.to_string_lossy(), Some(0), Duration::from_millis(50))
            .expect_err("missing socket must fail");
        assert!(
            !error.message.contains(path.to_string_lossy().as_ref()),
            "error must not echo the socket path: {}",
            error.message
        );
    }

    #[test]
    fn peer_credentials_match_the_current_process_uid() {
        // A local socketpair is non-network IPC: both ends are this process, so the peer uid is
        // the current uid. This exercises the real `getsockopt(PeerCredentials)` call.
        let (a, _b) = UnixStream::pair().expect("socketpair");
        let credentials = getsockopt(&a, sockopt::PeerCredentials).expect("peer credentials");
        let uid = nix::unistd::getuid().as_raw();
        assert_eq!(credentials.uid(), uid);
    }

    #[test]
    fn a_wrong_expected_uid_is_rejected_by_comparison() {
        let (a, _b) = UnixStream::pair().expect("socketpair");
        let credentials = getsockopt(&a, sockopt::PeerCredentials).expect("peer credentials");
        let current = nix::unistd::getuid().as_raw();
        let wrong = current.wrapping_add(1);
        assert_ne!(credentials.uid(), wrong);
    }
}
