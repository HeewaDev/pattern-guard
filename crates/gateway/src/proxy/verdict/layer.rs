//! The layers that raise signals (their names are a public contract), and sets of them.

/// The component that raised a signal. [`Layer::as_str`] is logged as
/// `pattern_guard.layer` and used as the `blocked_by` metric label: a public contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    DenyList,
    Protocol,
    Trap,
    Rule,
    Geo,
    RateLimit,
    Operation,
    ChallengeList,
    Reputation,
    Waf,
    Behaviour,
    DataLeak,
    Bola,
    /// `[exploit_detection]`: an answer showed that an exploit worked.
    Exploit,
    /// `[sessions]`: the client's requests went through the stages of an attack.
    Session,
    /// `[verified_bots]`: a crawler's user agent from outside its published ranges.
    Crawler,
    /// `[api] enforce`: a request the OpenAPI spec doesn't allow.
    Api,
}

impl Layer {
    pub const ALL: [Layer; 17] = [
        Layer::DenyList,
        Layer::Protocol,
        Layer::Trap,
        Layer::Rule,
        Layer::Geo,
        Layer::RateLimit,
        Layer::Operation,
        Layer::ChallengeList,
        Layer::Reputation,
        Layer::Waf,
        Layer::Behaviour,
        Layer::DataLeak,
        Layer::Bola,
        Layer::Exploit,
        Layer::Session,
        Layer::Crawler,
        Layer::Api,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Layer::DenyList => "deny_list",
            Layer::Protocol => "protocol",
            Layer::Trap => "trap",
            Layer::Rule => "rule",
            Layer::Geo => "geo",
            Layer::RateLimit => "rate_limit",
            Layer::Operation => "operation",
            Layer::ChallengeList => "challenge_list",
            Layer::Reputation => "reputation",
            Layer::Waf => "waf",
            Layer::Behaviour => "behaviour",
            Layer::DataLeak => "data_leak",
            Layer::Bola => "bola",
            Layer::Exploit => "exploit",
            Layer::Session => "session",
            Layer::Crawler => "crawler",
            Layer::Api => "api",
        }
    }

    /// Whether an enforced block by this layer counts towards an escalating ban.
    /// Reputation blocks and trap hits don't: they already are bans. `[bola]` blocks
    /// don't either: they judge one verified user, who keeps being refused while over a
    /// threshold, and banning the IP would lock out everyone behind it (a NAT, an
    /// office) on a signal that can fire on legitimate use (a cached list after a
    /// restart). `[sessions]` bans when it decides; a blocked account's requests don't
    /// count again.
    pub fn counts_towards_bans(self) -> bool {
        !matches!(
            self,
            Layer::Reputation
                | Layer::Trap
                | Layer::Bola
                | Layer::Session
                | Layer::Crawler
                | Layer::Api
        )
    }

    /// The layer whose [`as_str`](Self::as_str) is `name`.
    pub fn from_name(name: &str) -> Option<Layer> {
        Layer::ALL.into_iter().find(|l| l.as_str() == name)
    }

    /// Why `detect_layers` can't list this layer, when it can't. `trap` and `reputation`
    /// act through bans, which the reputation layer enforces on the requests that follow:
    /// a trap hit bans at once (in detect mode too), and the gateway's own bans are
    /// reputation entries, which `[crowdsec] push` sends to other bouncers. Only watched,
    /// either would still ban, or leave bans that are counted, logged and pushed but not
    /// enforced here. The other four have a log setting of their own.
    pub fn unwatchable(self) -> Option<&'static str> {
        match self {
            Layer::Trap => Some(
                "a trap hit or a decoy touch bans the client at once (in detect mode too), \
                 and the reputation layer enforces that ban on the next request; \
                 use mode = \"detect\" to watch traps",
            ),
            Layer::Reputation => Some(
                "the gateway's own bans are reputation entries: watched, they would be \
                 counted, logged and sent to [crowdsec] push but not enforced here; \
                 use mode = \"detect\" to watch reputation",
            ),
            Layer::Exploit => Some("set [exploit_detection] action = \"log\" to watch it"),
            Layer::Session => Some("set [sessions] action = \"log\" to watch it"),
            Layer::Crawler => Some("set [verified_bots] fake_action = \"log\" to watch it"),
            Layer::Api => Some("set [api] enforce = \"log\" to watch it"),
            _ => None,
        }
    }
}

/// A set of layers: the ones `detect_layers` lists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LayerSet(u32);

impl LayerSet {
    fn bit(l: Layer) -> u32 {
        1 << (l as u32)
    }

    pub fn with(self, l: Layer) -> Self {
        Self(self.0 | Self::bit(l))
    }

    pub fn contains(self, l: Layer) -> bool {
        self.0 & Self::bit(l) != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The layers in the set, in [`Layer::ALL`] order.
    pub fn iter(self) -> impl Iterator<Item = Layer> {
        Layer::ALL.into_iter().filter(move |l| self.contains(*l))
    }
}
