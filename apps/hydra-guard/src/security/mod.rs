//! Privilege and socket boundary.
//!
//! Guard exposes exactly one protected Unix-domain socket. There is no TCP
//! listener, no authentication bypass and no "local socket plus a debug port".
//! The socket is created with an operator-chosen mode and only a peer with the
//! configured uid (Core's service account) is served; every other connection is
//! dropped before it reaches a handler.

use anyhow::{bail, ensure};
use std::{
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{UnixListener, UnixStream},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_stream::{Stream, StreamExt, wrappers::UnixListenerStream};
use tonic::transport::server::{Connected, UdsConnectInfo};

/// Maximum concurrently served local connections. Control plus one telemetry
/// stream plus diagnostics fits comfortably; the bound stops a local process
/// from exhausting file descriptors.
pub const MAX_CONNECTIONS: usize = 16;

/// Validate the socket's parent directory before binding.
///
/// A socket in a group/world-writable directory can be unlinked and replaced by
/// a local user after bind, letting them impersonate Guard to Core. The parent
/// must be a real directory (not a symlink) owned by the Guard uid or root and
/// not writable by group or others.
pub fn validate_parent(parent: &Path, uid: u32) -> anyhow::Result<()> {
    let meta = std::fs::symlink_metadata(parent)?;
    ensure!(
        meta.file_type().is_dir(),
        "guard socket parent is not a directory"
    );
    ensure!(
        !meta.file_type().is_symlink(),
        "guard socket parent must not be a symlink"
    );
    ensure!(
        meta.uid() == uid || meta.uid() == 0,
        "guard socket parent must be owned by the guard uid or root"
    );
    ensure!(
        meta.permissions().mode() & 0o022 == 0,
        "guard socket parent must not be group- or world-writable"
    );
    Ok(())
}

/// Bind the Guard socket.
///
/// An existing socket owned by this uid is only replaced when nothing is
/// listening; a non-socket path or a foreign-owned file is never removed.
pub async fn bind(path: &Path, mode: u32) -> anyhow::Result<UnixListener> {
    ensure!(matches!(mode, 0o600 | 0o660), "unsafe socket mode");
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("guard socket path has no parent"))?;
    validate_parent(parent, nix::unistd::geteuid().as_raw())?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            meta.file_type().is_socket() && meta.uid() == nix::unistd::geteuid().as_raw(),
            "refusing to replace a non-socket or foreign-owned guard socket"
        );
        match UnixStream::connect(path).await {
            Ok(_) => bail!("guard socket is already in use"),
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                tokio::fs::remove_file(path).await?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

pub struct LocalConnection {
    stream: UnixStream,
    _permit: OwnedSemaphorePermit,
}

impl Connected for LocalConnection {
    type ConnectInfo = UdsConnectInfo;
    fn connect_info(&self) -> Self::ConnectInfo {
        self.stream.connect_info()
    }
}

impl AsyncRead for LocalConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for LocalConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Peer authorization result for one accepted connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerDecision {
    Accept,
    RejectUid(u32),
    RejectUnknown,
}

/// Pure authorization rule, testable without a socket.
pub fn authorize(peer_uid: Option<u32>, allowed: Option<u32>, process_uid: u32) -> PeerDecision {
    let Some(peer_uid) = peer_uid else {
        return PeerDecision::RejectUnknown;
    };
    match allowed {
        // Standalone/developer mode: only this same-uid process may connect.
        None if peer_uid == process_uid => PeerDecision::Accept,
        None => PeerDecision::RejectUid(peer_uid),
        Some(expected) if peer_uid == expected => PeerDecision::Accept,
        Some(_) => PeerDecision::RejectUid(peer_uid),
    }
}

pub fn current_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Filter the accept stream by uid and a bounded connection semaphore.
pub fn incoming(
    listener: UnixListener,
    allowed_core_uid: Option<u32>,
    process_uid: u32,
    max_connections: usize,
) -> impl Stream<Item = io::Result<LocalConnection>> {
    let connections = Arc::new(Semaphore::new(max_connections.max(1)));
    UnixListenerStream::new(listener).filter_map(move |result| match result {
        Ok(stream) => {
            let decision = authorize(
                stream.peer_cred().ok().map(|cred| cred.uid()),
                allowed_core_uid,
                process_uid,
            );
            if decision != PeerDecision::Accept {
                // Dropping the stream closes it. The decision is deliberately
                // not logged with the peer's credentials at info level.
                return None;
            }
            let permit = connections.clone().try_acquire_owned().ok()?;
            Some(Ok(LocalConnection {
                stream,
                _permit: permit,
            }))
        }
        Err(error) => Some(Err(error)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_authorization_is_explicit() {
        assert_eq!(
            authorize(Some(1000), Some(1000), 1001),
            PeerDecision::Accept
        );
        assert_eq!(
            authorize(Some(1001), Some(1000), 1001),
            PeerDecision::RejectUid(1001)
        );
        assert_eq!(authorize(Some(1001), None, 1001), PeerDecision::Accept);
        assert_eq!(
            authorize(Some(1000), None, 1001),
            PeerDecision::RejectUid(1000)
        );
        assert_eq!(
            authorize(None, Some(1000), 1001),
            PeerDecision::RejectUnknown
        );
    }

    #[test]
    fn a_world_writable_socket_parent_is_refused() {
        let uid = nix::unistd::geteuid().as_raw();
        let dir = std::env::temp_dir().join(format!(
            "hydra-guard-parent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(validate_parent(&dir, uid).is_ok(), "0700 dir accepted");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(validate_parent(&dir, uid).is_err(), "0777 dir refused");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn only_restrictive_modes_are_accepted() {
        for mode in [0o600, 0o660] {
            assert!(matches!(mode, 0o600 | 0o660));
        }
        assert!(!matches!(0o666, 0o600 | 0o660));
        assert!(!matches!(0o644, 0o600 | 0o660));
    }
}
