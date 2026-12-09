//! One layer's evidence: the action it asks for and how an enforced block answers.

use hyper::StatusCode;

use super::layer::Layer;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Action {
    #[default]
    Allow,
    Delay,
    Challenge,
    Block,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Delay => "delay",
            Action::Challenge => "challenge",
            Action::Block => "block",
        }
    }
}

/// How an enforced block answers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Respond {
    /// 403 with the block page (HTML or JSON by `Accept`).
    #[default]
    BlockPage,
    /// 429 with `Retry-After`.
    TooManyRequests { retry_after: u64 },
    /// A specific status and a short reason (protocol violations, operation checks).
    Status { status: StatusCode, reason: String },
}

impl Respond {
    pub fn status(&self) -> StatusCode {
        match self {
            Respond::BlockPage => StatusCode::FORBIDDEN,
            Respond::TooManyRequests { .. } => StatusCode::TOO_MANY_REQUESTS,
            Respond::Status { status, .. } => *status,
        }
    }
}

/// One layer's evidence.
#[derive(Debug, Clone)]
pub struct Signal {
    pub action: Action,
    pub layer: Layer,
    pub reason: String,
    pub respond: Respond,
}

impl Signal {
    /// A signal whose enforced block answers with the block page.
    pub fn new(action: Action, layer: Layer, reason: impl Into<String>) -> Self {
        Self {
            action,
            layer,
            reason: reason.into(),
            respond: Respond::BlockPage,
        }
    }

    pub fn respond(mut self, respond: Respond) -> Self {
        self.respond = respond;
        self
    }
}
