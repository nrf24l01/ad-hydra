//! Filter HTTP adapters; shared snapshot transactions are owned by the control aggregate.
mod http;
pub(crate) mod program;
mod program_http;
pub use http::{FilterApi, router};
