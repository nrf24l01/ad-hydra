//! Temporary operator-pipeline probe: call GetStatus with a large decode
//! limit and report the encoded size of each populated field, so an
//! oversized status reply can be attributed to its field. Not shipped.
use hydra_wire::hydra::guard::v1 as guard;
use hyper_util::rt::TokioIo;
use std::time::Duration;
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let socket = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/run/hydra-guard/guard.sock".to_string());
    let path = std::path::PathBuf::from(socket);
    let channel = Endpoint::from_static("http://[::]:50052")
        .connect_timeout(Duration::from_secs(2))
        .connect_with_connector(service_fn(move |_| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await?;
    let status = guard::guard_control_client::GuardControlClient::new(channel)
        .max_decoding_message_size(64 * 1024 * 1024)
        .get_status(guard::GuardStatusRequest {})
        .await?
        .into_inner();

    println!("instance_id len: {}", status.instance_id.len());
    println!("epoch_id len: {}", status.epoch_id.len());
    println!("last_error len: {}", status.last_error.len());
    println!("build_version len: {}", status.build_version.len());
    println!("rule_hits: {}", status.rule_hits.len());
    println!("rule_unknown: {}", status.rule_unknown.len());
    println!("modes: {:?}", status.supported_inspection_modes);
    if let Some(c) = status.capture.as_ref() {
        println!("capture.attachments: {}", c.attachments.len());
        println!("capture.loss: {}", c.loss.len());
        println!("capture.spool_path_hash len: {}", c.spool_path_hash.len());
        println!(
            "capture.kernel_object_sha256 len: {}",
            c.kernel_object_sha256.len()
        );
    }
    if !status.last_error.is_empty() {
        println!("last_error (first 2000 chars):");
        println!(
            "{}",
            &status.last_error.chars().take(2000).collect::<String>()
        );
    }
    Ok(())
}
