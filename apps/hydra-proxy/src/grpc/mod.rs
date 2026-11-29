#[cfg(test)]
mod capture_ack_tests;
mod capture_body;
#[cfg(test)]
mod capture_status_tests;
mod control;
mod diagnostics;
mod telemetry;
#[cfg(test)]
mod telemetry_batching_tests;
use crate::state::State;
use std::sync::Arc;
#[derive(Clone)]
pub struct Rpc {
    pub diagnostics: Arc<tokio::sync::Semaphore>,
    pub protocols: Arc<crate::inspection::protocols::Protocols>,
    pub state: Arc<State>,
    pub shutdown: tokio_util::sync::CancellationToken,
}
