//! Hierarchical structured cancellation tree (`root -> service -> connection -> read/write halves`).

use tokio_util::sync::CancellationToken;

use crate::session::SessionId;

/// Root cancellation handle for the entire Zurvan process lifecycle.
#[derive(Debug, Clone)]
pub struct RootCancellation {
    token: CancellationToken,
}

impl Default for RootCancellation {
    fn default() -> Self {
        Self::new()
    }
}

impl RootCancellation {
    /// Creates a new root cancellation tree.
    pub fn new() -> Self {
        Self {
            token: CancellationToken::new(),
        }
    }

    /// Spawns a child cancellation scope for a top-level service (inbound, DNS, API, etc.).
    pub fn child_service(&self, name: impl Into<String>) -> ServiceCancellation {
        ServiceCancellation {
            name: name.into(),
            token: self.token.child_token(),
        }
    }

    /// Cancels the root and every descendant service, connection, and read/write half.
    pub fn cancel(&self) {
        self.token.cancel();
    }

    /// Returns `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Returns the underlying `CancellationToken`.
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

/// Service-level cancellation scope (child of [`RootCancellation`]).
#[derive(Debug, Clone)]
pub struct ServiceCancellation {
    name: String,
    token: CancellationToken,
}

impl ServiceCancellation {
    /// Service name associated with this cancellation scope.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Spawns a child cancellation scope for an individual client connection/session.
    pub fn child_connection(&self, session_id: SessionId) -> ConnectionCancellation {
        ConnectionCancellation {
            session_id,
            token: self.token.child_token(),
        }
    }

    /// Cancels this service and all active connections spawned beneath it.
    pub fn cancel(&self) {
        self.token.cancel();
    }

    /// Returns `true` if this service or its parent root is cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Returns the underlying `CancellationToken`.
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

/// Connection-level cancellation scope (child of [`ServiceCancellation`]).
#[derive(Debug, Clone)]
pub struct ConnectionCancellation {
    session_id: SessionId,
    token: CancellationToken,
}

impl ConnectionCancellation {
    /// Session ID associated with this connection scope.
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Splits into independent child cancellation handles for the read and write relay halves.
    pub fn split_halves(&self) -> (HalfCancellation, HalfCancellation) {
        let read_half = HalfCancellation {
            direction: HalfDirection::Read,
            token: self.token.child_token(),
        };
        let write_half = HalfCancellation {
            direction: HalfDirection::Write,
            token: self.token.child_token(),
        };
        (read_half, write_half)
    }

    /// Cancels this connection and both of its read/write relay halves.
    pub fn cancel(&self) {
        self.token.cancel();
    }

    /// Returns `true` if this connection or any ancestor scope is cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Returns the underlying `CancellationToken`.
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

/// Direction tag for a split stream half.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HalfDirection {
    Read,
    Write,
}

/// Leaf cancellation handle for a single half of a bidirectional relay.
#[derive(Debug, Clone)]
pub struct HalfCancellation {
    direction: HalfDirection,
    token: CancellationToken,
}

impl HalfCancellation {
    /// Direction (`Read` or `Write`) of this half.
    pub const fn direction(&self) -> HalfDirection {
        self.direction
    }

    /// Cancels only this half.
    pub fn cancel(&self) {
        self.token.cancel();
    }

    /// Returns `true` if this half or any ancestor is cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Returns the underlying `CancellationToken`.
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}
