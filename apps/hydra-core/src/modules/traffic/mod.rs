mod capture_body;
pub(crate) mod exploit;
mod http;
pub mod ingest;
pub(crate) mod preview;
mod repository;
mod retention;
mod search;
mod text;
mod visibility;
mod ws;
pub use capture_body::{BodyChunk, BodyError};
pub use http::TrafficApi;
pub use repository::{
    CaptureSource, CaptureSourceKind, DurableBatch, DurableOutcome, IngestResult, LiveCounters,
    LiveSockets, LossRow, Page, Query, Traffic,
};
pub use retention::{set_storage_limit_bytes, storage_limit_bytes};
pub use search::{
    Matcher, SearchCoverage, SearchCursor, SearchKind, SearchMode, SearchPage, SearchQuery,
    SearchScope,
};

/// Traffic routes. The page-scoped WS lives here beside the unchanged SSE route.
pub fn router(t: Traffic) -> axum::Router {
    let socket = axum::Router::new()
        .route(
            "/api/v1/traffic/events/socket",
            axum::routing::get(ws::socket),
        )
        .with_state(t.clone());
    http::router(t).merge(socket)
}
#[cfg(test)]
mod exploit_e2e_tests;
#[cfg(test)]
mod exploit_tests;
#[cfg(test)]
mod live_cache_tests;
#[cfg(test)]
mod tests;

pub use repository::saved_context;
#[cfg(test)]
use repository::saved_fields;

#[cfg(test)]
mod retention_tests;
#[cfg(test)]
mod search_tests;
#[cfg(test)]
mod ws_regression_tests;
#[cfg(test)]
mod ws_tests;
