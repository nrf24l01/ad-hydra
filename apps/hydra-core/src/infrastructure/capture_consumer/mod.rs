//! Backend-neutral capture-consumer machinery: replay, continuous tail, definitive gaps, ACK.
//!
//! The durable-capture consumer ([`capture::CaptureConsumer`]) is data-plane agnostic: it is
//! driven by an injected transport ([`crate::infrastructure::capture_session::CaptureSession`])
//! and never names a generated gRPC client, so the same consumer serves the Guard pair. The
//! per-epoch ACK contract and the bounded reorder window live in [`capture`].

pub mod body;
pub mod capture;

pub use capture::{AckFuture, CaptureAck, CaptureConsumer, ConsumerConfig, ConsumerCounters};

use anyhow::Context;
use hydra_wire::v1;
use hyper_util::rt::TokioIo;
use std::{path::Path, time::Duration};
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

/// Dial a data-plane UDS channel. Plane-neutral: the same dialer serves any data plane socket.
pub async fn connect(socket: &Path) -> anyhow::Result<Channel> {
    let path = socket.to_path_buf();
    Endpoint::from_static("http://[::]:50051")
        .connect_timeout(Duration::from_secs(2))
        .connect_with_connector(service_fn(move |_| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await
        .context("connect to data-plane UDS")
}

/// The actor Core uses for its own data-plane requests.
pub fn system_actor() -> v1::Actor {
    v1::Actor {
        r#type: 2,
        username: "hydra-core".into(),
        ..Default::default()
    }
}
