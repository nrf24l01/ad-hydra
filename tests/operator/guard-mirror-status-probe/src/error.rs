//! Sanitized error categories and the only failure output this tool emits.
//!
//! Every error is a fixed `(category, code)` pair. No dynamic server message,
//! socket byte, peer credential, source path or panic text is ever included, so
//! a hostile or broken Guard cannot inject text into the operator's evidence.
//!
//! The failure object is exactly:
//! `{"success":false,"error":{"category":"...","code":"..."}}`

use serde::Serialize;

/// Stable error categories. The `as_str` values are the JSON vocabulary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Category {
    Usage,
    SocketPath,
    OutputPath,
    SocketFilesystem,
    Connect,
    Rpc,
    Status,
    Expectation,
    Bracket,
    Capture,
    Output,
    Internal,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Usage => "usage",
            Self::SocketPath => "socket_path",
            Self::OutputPath => "output_path",
            Self::SocketFilesystem => "socket_filesystem",
            Self::Connect => "connect",
            Self::Rpc => "rpc",
            Self::Status => "status",
            Self::Expectation => "expectation",
            Self::Bracket => "bracket",
            Self::Capture => "capture",
            Self::Output => "output",
            Self::Internal => "internal",
        }
    }

    /// Process exit code for this category. `2` is a usage or approved-path
    /// refusal (nothing was contacted); `3` is everything else.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Usage | Self::SocketPath | Self::OutputPath => 2,
            _ => 3,
        }
    }
}

/// A sanitized failure: only a category and a static code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeError {
    pub category: Category,
    pub code: &'static str,
}

impl ProbeError {
    pub fn new(category: Category, code: &'static str) -> Self {
        Self { category, code }
    }

    pub fn category(&self) -> &'static str {
        self.category.as_str()
    }

    pub fn code(&self) -> &'static str {
        self.code
    }
}

#[derive(Serialize)]
struct ErrorReport<'a> {
    success: bool,
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    category: &'a str,
    code: &'a str,
}

/// Serialize the one permitted failure object. The fallback is itself static and
/// sanitized, so this function cannot leak an untrusted string.
pub fn error_json(error: &ProbeError) -> String {
    let report = ErrorReport {
        success: false,
        error: ErrorBody {
            category: error.category(),
            code: error.code(),
        },
    };
    serde_json::to_string(&report).unwrap_or_else(|_| {
        r#"{"success":false,"error":{"category":"internal","code":"serialize_failed"}}"#.to_string()
    })
}
