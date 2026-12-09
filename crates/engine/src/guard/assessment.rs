//! What a decision says, and why.

use crate::decision::Decision;
use crate::ml::features::Features;

#[cfg(doc)]
use super::Guard;
#[cfg(doc)]
use crate::ml::features::FEATURE_NAMES;

/// Why a request scored the way it did.
#[derive(Debug, Clone, PartialEq)]
pub struct Reason {
    /// Feature name (see [`FEATURE_NAMES`]), `rule:<name>`, `cooldown` or `trusted`.
    pub signal: &'static str,
    /// Contribution in log-odds for model signals; the rule's risk for rules.
    pub weight: f64,
    /// For model signals: whether the feature was unusually high (`true`) or unusually
    /// low (`false`, e.g. low route diversity) to push the risk up.
    pub high: bool,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.high {
            f.write_str(self.signal)
        } else {
            write!(f, "low {}", self.signal)
        }
    }
}

/// Full result of [`Guard::assess`].
#[derive(Debug, Clone)]
pub struct Assessment {
    pub decision: Decision,
    /// Final risk in [0, 1].
    pub risk: f64,
    /// Cloudflare-style bot score: 1 = almost certainly automated/abusive, 99 = almost certainly fine.
    pub bot_score: u8,
    /// Adaptive model's probability of abuse (0 when the model is not running).
    pub model_risk: f64,
    /// Explicit rules' risk (0 when no rules are configured).
    pub rules_risk: f64,
    /// Strongest contributors, most important first.
    pub reasons: Vec<Reason>,
    /// The raw feature vector (in [`FEATURE_NAMES`] order); used for training and debugging.
    pub features: Features,
}
