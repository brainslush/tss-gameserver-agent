//! The grouper: gives every entry exactly one group, in the order script error, error check,
//! noise, Drain; caps the number of groups with per-severity overflow groups.

use std::borrow::Cow;
use std::collections::HashMap;
use std::mem::size_of;

use agent_protocol::{GroupId, Severity};

use crate::logs::{Entry, EntryKind, ScriptError};

use super::config::PatternsConfig;
use super::drain::{Cluster, Drain};
use super::index::cut;
use super::mask::{Masked, PLACEHOLDER, Token, mask_into, placeholders, recycle};
use super::noise::{Noise, NoiseKind};
use super::script_error::{self, Key};

/// The token buffer keeps room for this many tokens between lines.
const KEPT_TOKENS: usize = 256;
/// Drain mines only this many leading bytes of a line, cut at a char boundary, and of
/// them only the first [`MINED_TOKENS`] tokens, so a template is at most about 3 KiB (a
/// byte masks to at most `<*>`). Lines that agree on that much share a group; whether a
/// line is an error is still decided on its whole text.
pub(crate) const MINED_BYTES: usize = 1024;
/// See [`MINED_BYTES`].
const MINED_TOKENS: usize = 128;
/// Slots kept free for the three overflow groups.
const OVERFLOW_SLOTS: usize = 3;
const OVERFLOW_TEMPLATES: [&str; OVERFLOW_SLOTS] =
    ["<other errors>", "<other warnings>", "<other>"];

/// An entry looks like an error when its text starts with `Error` or contains `error:`, both
/// case-insensitive. Such an entry is never noise.
#[must_use]
pub fn looks_like_error(text: &str) -> bool {
    let bytes = text.as_bytes();
    starts_with_ignore_case(bytes, b"error")
        || bytes
            .iter()
            .enumerate()
            .any(|(i, &b)| b == b':' && i >= 5 && bytes[i - 5..i].eq_ignore_ascii_case(b"error"))
}

fn starts_with_ignore_case(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// The group of one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classified<'a> {
    pub group: GroupId,
    /// The entry's value for each `<*>` of the group's template, in order; empty for noise
    /// and overflow groups. Borrowed from the entry where it can be.
    pub values: Vec<Cow<'a, str>>,
    /// Positions of the template this entry turned into `<*>`; see [`Widened`].
    pub widened: Vec<Widened>,
}

/// One template position that became `<*>`.
///
/// The consumer replaces the `merged` per-placeholder counters that start at `ordinal` with
/// one new counter, seeded with `old` times the group's count so far. A list is ascending by
/// `ordinal` and is applied in order: each item's `ordinal` assumes the earlier items have
/// already been applied (it counts the placeholders before the position in the new
/// template, which are exactly those before it once the earlier items are applied).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Widened {
    /// The ordinal of the new `<*>` among the placeholders of the new template.
    pub ordinal: usize,
    /// The token the position held before; may itself contain `<*>`s (`Type_<*>`).
    pub old: String,
    /// How many placeholders `old` held: 0 for a constant token.
    pub merged: usize,
}

impl Classified<'_> {
    fn plain(group: GroupId) -> Self {
        Self {
            group,
            values: Vec::new(),
            widened: Vec::new(),
        }
    }
}

enum Template {
    Fixed(Box<str>),
    Drain { error: bool, cluster: Cluster },
}

struct Group {
    template: Template,
    severity: Severity,
}

/// Groups the entries of one file, fed in order.
pub struct Grouper {
    /// Groups other than overflow are created only below this count.
    max_regular: usize,
    groups: Vec<Group>,
    script_errors: HashMap<Key, GroupId>,
    noise: Noise,
    /// Per [`NoiseKind::slot`].
    noise_groups: Vec<Option<GroupId>>,
    error_drain: Drain,
    other_drain: Drain,
    /// Cluster index to group, per tree.
    error_clusters: Vec<GroupId>,
    other_clusters: Vec<GroupId>,
    overflow: [Option<GroupId>; OVERFLOW_SLOTS],
    /// A buffer for the masked tokens of the line being classified, kept between lines.
    tokens: Vec<Masked<'static>>,
}

impl Grouper {
    #[must_use]
    pub fn new(config: &PatternsConfig) -> Self {
        let noise = Noise::new(config);
        Self {
            max_regular: usize::try_from(config.max_groups())
                .unwrap_or(usize::MAX)
                .saturating_sub(OVERFLOW_SLOTS),
            groups: Vec::new(),
            script_errors: HashMap::new(),
            noise_groups: vec![None; noise.kinds()],
            noise,
            error_drain: Drain::new(config.drain()),
            other_drain: Drain::new(config.drain()),
            error_clusters: Vec::new(),
            other_clusters: Vec::new(),
            overflow: [None; OVERFLOW_SLOTS],
            tokens: Vec::new(),
        }
    }

    /// The group of `entry`, the next entry of the file.
    pub fn classify<'a>(&mut self, entry: &'a Entry) -> Classified<'a> {
        if let EntryKind::ScriptError(error) = &entry.kind {
            return self.script_error(error);
        }
        let text = entry.text.as_str();
        let first_line = text.split_once('\n').map_or(text, |(first, _)| first);
        let error = looks_like_error(text);
        if let Some(kind) = self.noise.check(entry, first_line, error) {
            return self.noise_group(kind);
        }
        let severity = if error {
            Severity::Error
        } else if starts_with_ignore_case(text.as_bytes(), b"warning") {
            Severity::Warning
        } else {
            Severity::Info
        };
        self.drain(first_line, error, severity)
    }

    /// The template of `g`.
    ///
    /// # Panics
    /// If `g` is not a group of this grouper.
    #[must_use]
    pub fn template(&self, g: GroupId) -> String {
        match &self.group(g).template {
            Template::Fixed(t) => t.to_string(),
            Template::Drain { error, cluster } => self.tree(*error).template(*cluster),
        }
    }

    /// The severity of `g`.
    ///
    /// # Panics
    /// If `g` is not a group of this grouper.
    #[must_use]
    pub fn severity(&self, g: GroupId) -> Severity {
        self.group(g).severity
    }

    /// The number of groups so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// An estimate of the memory held, for the memory budget.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        let fixed: usize = self
            .groups
            .iter()
            .map(|g| match &g.template {
                Template::Fixed(t) => t.len(),
                Template::Drain { .. } => 0,
            })
            .sum();
        let keys: usize = self
            .script_errors
            .keys()
            .map(|k| k.approx_bytes() + size_of::<GroupId>() + 8)
            .sum();
        size_of::<Self>()
            + self.groups.capacity() * size_of::<Group>()
            + fixed
            + keys
            + self.noise_groups.capacity() * size_of::<Option<GroupId>>()
            + self.error_drain.approx_bytes()
            + self.other_drain.approx_bytes()
            + (self.error_clusters.capacity() + self.other_clusters.capacity())
                * size_of::<GroupId>()
    }

    fn group(&self, g: GroupId) -> &Group {
        &self.groups[usize::try_from(g.get()).unwrap_or(usize::MAX)]
    }

    fn tree(&self, error: bool) -> &Drain {
        if error {
            &self.error_drain
        } else {
            &self.other_drain
        }
    }

    fn can_create(&self) -> bool {
        self.groups.len() < self.max_regular
    }

    fn add(&mut self, template: Template, severity: Severity) -> GroupId {
        let id = GroupId::new(u32::try_from(self.groups.len()).unwrap_or(u32::MAX));
        self.groups.push(Group { template, severity });
        id
    }

    /// The overflow group of `severity`, created on first use.
    fn overflow(&mut self, severity: Severity) -> Classified<'static> {
        let slot = match severity {
            Severity::Error => 0,
            Severity::Warning => 1,
            _ => 2,
        };
        let group = if let Some(g) = self.overflow[slot] {
            g
        } else {
            let severity = [Severity::Error, Severity::Warning, Severity::Info][slot];
            let g = self.add(Template::Fixed(OVERFLOW_TEMPLATES[slot].into()), severity);
            self.overflow[slot] = Some(g);
            g
        };
        Classified::plain(group)
    }

    fn script_error(&mut self, error: &ScriptError) -> Classified<'static> {
        let (key, values) = script_error::key(error);
        let group = if let Some(&g) = self.script_errors.get(&key) {
            g
        } else if self.can_create() {
            let g = self.add(Template::Fixed(key.template().into()), Severity::Error);
            self.script_errors.insert(key, g);
            g
        } else {
            return self.overflow(Severity::Error);
        };
        Classified {
            group,
            values: values.into_iter().map(Cow::Owned).collect(),
            widened: Vec::new(),
        }
    }

    fn noise_group(&mut self, kind: NoiseKind) -> Classified<'static> {
        let slot = kind.slot();
        if let Some(g) = self.noise_groups[slot] {
            return Classified::plain(g);
        }
        if !self.can_create() {
            return self.overflow(Severity::Info);
        }
        let template = self.noise.template(kind).into();
        let g = self.add(Template::Fixed(template), Severity::Noise);
        self.noise_groups[slot] = Some(g);
        Classified::plain(g)
    }

    fn drain<'a>(
        &mut self,
        first_line: &'a str,
        error: bool,
        severity: Severity,
    ) -> Classified<'a> {
        let mut tokens = recycle(std::mem::take(&mut self.tokens));
        mask_into(cut(first_line, MINED_BYTES), &mut tokens);
        tokens.truncate(MINED_TOKENS);
        let classified = self.drain_tokens(&tokens, error, severity);
        self.tokens = recycle(tokens);
        // A line of thousands of tokens must not pin its buffer.
        self.tokens.shrink_to(KEPT_TOKENS);
        classified
    }

    fn drain_tokens<'a>(
        &mut self,
        tokens: &[Masked<'a>],
        error: bool,
        severity: Severity,
    ) -> Classified<'a> {
        let can_create = self.can_create();
        let (drain, clusters) = if error {
            (&mut self.error_drain, &mut self.error_clusters)
        } else {
            (&mut self.other_drain, &mut self.other_clusters)
        };
        if let Some(cluster) = drain.find(tokens) {
            let widened = widen(drain, cluster, tokens);
            return Classified {
                group: clusters[cluster.0],
                values: drain.line_values(cluster, tokens),
                widened,
            };
        }
        if !can_create {
            return self.overflow(severity);
        }
        let cluster = drain.create(tokens);
        let values = drain.line_values(cluster, tokens);
        let group = self.add(Template::Drain { error, cluster }, severity);
        if error {
            self.error_clusters.push(group);
        } else {
            self.other_clusters.push(group);
        }
        Classified {
            group,
            values,
            widened: Vec::new(),
        }
    }
}

/// Widens `cluster` with `tokens`; returns each position that became `<*>`, ascending.
fn widen(drain: &mut Drain, cluster: Cluster, tokens: &[impl Token]) -> Vec<Widened> {
    let before = drain.tokens(cluster);
    if before
        .iter()
        .zip(tokens)
        .all(|(t, e)| t == PLACEHOLDER || t == e.template())
    {
        return Vec::new();
    }
    let before = before.to_vec();
    let positions = drain.widen(cluster, tokens);
    let after = drain.tokens(cluster);
    positions
        .into_iter()
        .map(|p| {
            let ordinal = after[..p].iter().map(|t| placeholders(t)).sum();
            Widened {
                ordinal,
                merged: placeholders(&before[p]),
                old: before[p].clone(),
            }
        })
        .collect()
}
