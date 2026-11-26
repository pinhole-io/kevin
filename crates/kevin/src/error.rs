//! Typed SDK errors with stable error codes and retryability metadata.

use std::fmt;

use kevin_proto::IdError;
use thiserror::Error;
use tonic::Code;

/// Result alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Stable machine-readable error code returned by Kevin operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// Caller supplied an invalid argument, identifier, or configuration.
    InvalidArgument,
    /// Requested session, snapshot, profile, or file was not found.
    NotFound,
    /// Resource is already leased or in a conflicting state (for example a profile lease).
    Conflict,
    /// Operation rejected because a human currently holds interactive live-view control.
    HumanInControl,
    /// Host capacity or warm-pool limits prevented session creation.
    ResourceExhausted,
    /// Operation exceeded its deadline.
    Timeout,
    /// Daemon or guest transport is temporarily unreachable.
    Unavailable,
    /// Operation was explicitly cancelled.
    Cancelled,
    /// Caller lacks permission to access the daemon socket or resource.
    PermissionDenied,
    /// Unexpected internal failure inside the daemon or guest agent.
    Internal,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::NotFound => "NOT_FOUND",
            Self::Conflict => "CONFLICT",
            Self::HumanInControl => "HUMAN_IN_CONTROL",
            Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
            Self::Timeout => "TIMEOUT",
            Self::Unavailable => "UNAVAILABLE",
            Self::Cancelled => "CANCELLED",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::Internal => "INTERNAL",
        };
        f.write_str(label)
    }
}

/// Structured error returned by all `kevin` SDK calls.
#[derive(Debug, Error)]
#[error("{code}: {message}")]
pub struct Error {
    code: ErrorCode,
    message: String,
    retryable: bool,
    #[source]
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Error {
    /// Creates a new typed error without an underlying cause.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code,
            message: message.into(),
            retryable,
            source: None,
        }
    }

    /// Creates a new typed error with an underlying source error.
    #[must_use]
    pub fn with_source(
        code: ErrorCode,
        message: impl Into<String>,
        retryable: bool,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            retryable,
            source: Some(Box::new(source)),
        }
    }

    /// Returns the stable machine-readable [`ErrorCode`].
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns `true` if the caller can safely retry the failed call with backoff.
    #[must_use]
    pub fn retryable(&self) -> bool {
        self.retryable
    }

    /// Returns the sanitized error message safe for logs and tickets.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl From<IdError> for Error {
    fn from(value: IdError) -> Self {
        Self::new(ErrorCode::InvalidArgument, value.to_string(), false)
    }
}

impl From<tonic::Status> for Error {
    fn from(status: tonic::Status) -> Self {
        let msg = status.message().to_owned();
        let (code, retryable) = match status.code() {
            Code::InvalidArgument => (ErrorCode::InvalidArgument, false),
            Code::NotFound => (ErrorCode::NotFound, false),
            Code::AlreadyExists => (ErrorCode::Conflict, false),
            Code::FailedPrecondition => {
                if msg.contains("human") || msg.contains("HUMAN_IN_CONTROL") {
                    (ErrorCode::HumanInControl, true)
                } else {
                    (ErrorCode::Conflict, false)
                }
            }
            Code::ResourceExhausted => (ErrorCode::ResourceExhausted, true),
            Code::DeadlineExceeded => (ErrorCode::Timeout, true),
            Code::Unavailable | Code::Aborted => (ErrorCode::Unavailable, true),
            Code::Cancelled => (ErrorCode::Cancelled, false),
            Code::PermissionDenied | Code::Unauthenticated => (ErrorCode::PermissionDenied, false),
            _ => (ErrorCode::Internal, false),
        };
        Self::with_source(code, msg, retryable, status)
    }
}

impl From<tonic::transport::Error> for Error {
    fn from(err: tonic::transport::Error) -> Self {
        Self::with_source(
            ErrorCode::Unavailable,
            format!("failed to connect to kevind: {err}"),
            true,
            err,
        )
    }
}
