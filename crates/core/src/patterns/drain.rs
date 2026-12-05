//! Drain: a fixed-depth parse tree that groups masked log lines into templates.
//!
//! Drain only finds, creates and widens clusters; group ids, caps and overflow belong to the
//! caller.

use std::borrow::Cow;
use std::collections::HashMap;
use std::mem::size_of;

use super::config::DrainParams;
use super::mask::{Masked, PLACEHOLDER, Token, original_text, placeholders};

/// A template cluster; the index is the creation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cluster(pub usize);

#[derive(Default)]
struct Node {
    children: HashMap<Box<str>, usize>,
    wildcard: Option<usize>,
    clusters: Vec<usize>,
}

struct Entry {
    tokens: Vec<String>,
}

/// The Drain template miner.
pub struct Drain {
    params: DrainParams,
    /// The tree's entry points: token count to the node of entries with that many tokens.
    by_len: HashMap<usize, usize>,
    nodes: Vec<Node>,
    clusters: Vec<Entry>,
}

fn is_wild_key(template: &str) -> bool {
    template.contains(PLACEHOLDER) || template.bytes().any(|b| b.is_ascii_digit())
}

impl Drain {
    #[must_use]
    pub fn new(params: DrainParams) -> Self {
        Self {
            params,
            by_len: HashMap::new(),
            nodes: Vec::new(),
            clusters: Vec::new(),
        }
    }

    /// Token levels below the length node.
    fn levels(&self, len: usize) -> usize {
        self.params.depth().saturating_sub(2).min(len)
    }

    /// The leaf for `tokens`, without changing the tree.
    fn leaf<T: Token>(&self, tokens: &[T]) -> Option<usize> {
        let mut node = *self.by_len.get(&tokens.len())?;
        for t in &tokens[..self.levels(tokens.len())] {
            let n = &self.nodes[node];
            let next = if is_wild_key(t.template()) {
                n.wildcard
            } else {
                n.children.get(t.template()).copied().or(n.wildcard)
            };
            node = next?;
        }
        Some(node)
    }

    fn new_node(&mut self) -> usize {
        self.nodes.push(Node::default());
        self.nodes.len() - 1
    }

    /// The leaf for `tokens`, creating missing nodes.
    fn leaf_mut<T: Token>(&mut self, tokens: &[T]) -> usize {
        let mut node = if let Some(&n) = self.by_len.get(&tokens.len()) {
            n
        } else {
            let n = self.new_node();
            self.by_len.insert(tokens.len(), n);
            n
        };
        for t in &tokens[..self.levels(tokens.len())] {
            let key = t.template();
            let n = &self.nodes[node];
            let existing = if is_wild_key(key) {
                None
            } else {
                n.children.get(key).copied()
            };
            let next = if let Some(c) = existing {
                c
            } else if is_wild_key(key) || n.children.len() + 1 >= self.params.max_children() {
                if let Some(w) = n.wildcard {
                    w
                } else {
                    let w = self.new_node();
                    self.nodes[node].wildcard = Some(w);
                    w
                }
            } else {
                let c = self.new_node();
                self.nodes[node].children.insert(key.into(), c);
                c
            };
            node = next;
        }
        node
    }

    /// Number of positions where the template token equals the entry token, compared as
    /// masked strings. A `<*>` the template got by widening is not a wildcard, as in Drain3's
    /// tree search: counting it as a match for any token would let a template widen step by
    /// step to all `<*>` and then take every line of its length in its leaf. It still equals
    /// an entry token that masks to exactly `<*>` (a number, hex or quoted string), as does
    /// any masked token its same template token (`Type_<*>)`).
    fn matches<T: Token>(template: &[String], tokens: &[T]) -> usize {
        template
            .iter()
            .zip(tokens)
            .filter(|(a, b)| *a == b.template())
            .count()
    }

    /// The best matching cluster (similarity at least `params.similarity`), if any; does not
    /// change the tree.
    #[must_use]
    pub fn find<T: Token>(&self, tokens: &[T]) -> Option<Cluster> {
        let leaf = self.leaf(tokens)?;
        let mut best: Option<(usize, usize)> = None;
        for &c in &self.nodes[leaf].clusters {
            let m = Self::matches(&self.clusters[c].tokens, tokens);
            if best.is_none_or(|(bm, _)| m > bm) {
                best = Some((m, c));
            }
        }
        let (m, c) = best?;
        let sim = if tokens.is_empty() {
            1.0
        } else {
            f64::from(to_u32(m)) / f64::from(to_u32(tokens.len()))
        };
        (sim >= self.params.similarity()).then_some(Cluster(c))
    }

    /// A new cluster for `tokens`.
    pub fn create<T: Token>(&mut self, tokens: &[T]) -> Cluster {
        let leaf = self.leaf_mut(tokens);
        let id = self.clusters.len();
        self.clusters.push(Entry {
            tokens: tokens.iter().map(|t| t.template().to_owned()).collect(),
        });
        self.nodes[leaf].clusters.push(id);
        Cluster(id)
    }

    /// Widens `c`'s template with `tokens`; returns the token positions that became `<*>` now.
    /// Positions already exactly `<*>` and positions that match are left untouched.
    pub fn widen<T: Token>(&mut self, c: Cluster, tokens: &[T]) -> Vec<usize> {
        let mut widened = Vec::new();
        for (i, (t, e)) in self.clusters[c.0].tokens.iter_mut().zip(tokens).enumerate() {
            if t != PLACEHOLDER && t != e.template() {
                PLACEHOLDER.clone_into(t);
                widened.push(i);
            }
        }
        widened
    }

    /// The template's tokens.
    #[must_use]
    pub fn tokens(&self, c: Cluster) -> &[String] {
        &self.clusters[c.0].tokens
    }

    /// The template: tokens joined with a space.
    #[must_use]
    pub fn template(&self, c: Cluster) -> String {
        self.clusters[c.0].tokens.join(" ")
    }

    /// This entry's value for each placeholder of `c`'s current template, in order.
    ///
    /// The result always has one value per `<*>` of the template: if the entry does not fit
    /// the template (it should, for a matched entry) the missing values are empty strings,
    /// so callers can rely on the count instead of panicking.
    #[must_use]
    pub fn values<T: Token>(&self, c: Cluster, tokens: &[T]) -> Vec<String> {
        let mut out = Vec::new();
        for (i, t) in self.clusters[c.0].tokens.iter().enumerate() {
            let want = placeholders(t);
            if want == 0 {
                continue;
            }
            let start = out.len();
            match tokens.get(i) {
                Some(e) if t == PLACEHOLDER => out.push(original_text(e)),
                Some(e) if e.template() == t => {
                    out.extend(e.values().take(want).map(str::to_owned));
                }
                _ => {}
            }
            out.resize(start + want, String::new());
        }
        out
    }

    /// [`values`](Self::values) for the grouper's tokens, borrowing from their line.
    pub(crate) fn line_values<'a>(&self, c: Cluster, tokens: &[Masked<'a>]) -> Vec<Cow<'a, str>> {
        let mut out = Vec::new();
        for (i, t) in self.clusters[c.0].tokens.iter().enumerate() {
            let want = placeholders(t);
            if want == 0 {
                continue;
            }
            let start = out.len();
            match tokens.get(i) {
                Some(e) if t == PLACEHOLDER => out.push(e.original()),
                Some(e) if e.template == *t => {
                    out.extend(e.values.iter().take(want).map(Cow::Borrowed));
                }
                _ => {}
            }
            out.resize(start + want, Cow::Borrowed(""));
        }
        out
    }

    /// An estimate of the memory held, for the memory budget.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        let mut total = size_of::<Self>();
        total += self.by_len.capacity() * (2 * size_of::<usize>() + 8);
        total += self.nodes.capacity() * size_of::<Node>();
        for n in &self.nodes {
            total += n.children.capacity() * (size_of::<Box<str>>() + size_of::<usize>() + 8);
            total += n.children.keys().map(|k| k.len()).sum::<usize>();
            total += n.clusters.capacity() * size_of::<usize>();
        }
        total += self.clusters.capacity() * size_of::<Entry>();
        for e in &self.clusters {
            total += e.tokens.capacity() * size_of::<String>();
            total += e.tokens.iter().map(String::capacity).sum::<usize>();
        }
        total
    }
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patterns::mask::mask;

    fn params(similarity: f64, depth: usize) -> DrainParams {
        DrainParams::new(similarity, depth, 100).unwrap()
    }

    /// find, then create or widen, like the grouper does.
    fn add(d: &mut Drain, line: &str) -> (Cluster, Vec<usize>) {
        let t = mask(line);
        match d.find(&t) {
            Some(c) => {
                let w = d.widen(c, &t);
                (c, w)
            }
            None => (d.create(&t), Vec::new()),
        }
    }

    #[test]
    fn same_shape_joins() {
        let mut d = Drain::new(params(0.5, 4));
        let (a, _) = add(&mut d, "Player Player1 connected");
        let (b, w) = add(&mut d, "Player Player2 connected");
        assert_eq!(a, b);
        assert_eq!(w, vec![1]);
        assert_eq!(d.template(a), "Player <*> connected");
    }

    #[test]
    fn threshold_separates() {
        let mut strict = Drain::new(params(0.9, 3));
        let (a, _) = add(&mut strict, "a b c d");
        let (b, _) = add(&mut strict, "a x y d");
        assert_ne!(a, b);
        let mut loose = Drain::new(params(0.4, 3));
        let (a, _) = add(&mut loose, "a b c d");
        let (b, _) = add(&mut loose, "a x y d");
        assert_eq!(a, b);
    }

    #[test]
    fn token_count_separates() {
        let mut d = Drain::new(params(0.1, 4));
        let (a, _) = add(&mut d, "a b");
        let (b, _) = add(&mut d, "a b c");
        assert_ne!(a, b);
    }

    #[test]
    fn depth_limits_prefix() {
        let mut shallow = Drain::new(params(0.4, 3));
        shallow.create(&mask("Load ax"));
        assert!(shallow.find(&mask("Load by")).is_some());
        let mut deep = Drain::new(params(0.4, 4));
        deep.create(&mask("Load ax"));
        assert!(deep.find(&mask("Load by")).is_none());
    }

    #[test]
    fn values_follow_placeholders() {
        let mut d = Drain::new(params(0.5, 4));
        let c = d.create(&mask("Object 1:1 not found (message Type_1)"));
        let t = mask("Object 2:5 not found (message Type_136)");
        d.widen(c, &t);
        assert_eq!(d.template(c), "Object <*> not found (message Type_<*>)");
        assert_eq!(d.values(c, &t), vec!["2:5", "136"]);
    }

    #[test]
    fn widen_keeps_existing_placeholders_and_pads_values() {
        let mut d = Drain::new(params(0.1, 4));
        let c = d.create(&mask("a 1 b"));
        assert_eq!(d.widen(c, &mask("x 2 c")), vec![0, 2]);
        assert_eq!(d.widen(c, &mask("y 3 d")), Vec::<usize>::new());
        assert_eq!(d.template(c), "<*> <*> <*>");
        // a short entry still yields one value per placeholder
        assert_eq!(d.values(c, &mask("q")), vec!["q", "", ""]);
    }

    #[test]
    fn max_children_sends_new_keys_to_wildcard() {
        let mut d = Drain::new(DrainParams::new(0.5, 3, 2).unwrap());
        for w in ["a", "b", "c", "d"] {
            d.create(&mask(&format!("{w} x")));
        }
        assert_eq!(
            d.nodes
                .iter()
                .map(|n| n.children.len() + usize::from(n.wildcard.is_some()))
                .max(),
            Some(2)
        );
        assert!(d.find(&mask("d x")).is_some());
    }

    #[test]
    fn ties_go_to_the_lowest_cluster_index() {
        let mut d = Drain::new(params(0.3, 3));
        let first = d.create(&mask("k x y z"));
        let second = d.create(&mask("k p q r"));
        assert_ne!(first, second);
        // both match two of four tokens
        assert_eq!(d.find(&mask("k x q w")), Some(first));
    }

    #[test]
    fn only_masked_placeholders_count_as_equal() {
        let mut d = Drain::new(params(0.3, 3));
        let plain = d.create(&mask("k x n z"));
        let wide = d.create(&mask("k a b c"));
        d.widen(wide, &mask("k d e c"));
        assert_eq!(d.template(wide), "k <*> <*> c");
        // plain matches 3 tokens; wide matches 2, its widened placeholders count for nothing
        assert_eq!(d.find(&mask("k x n c")), Some(plain));
        // a masked number equals the template's masked number
        let object = d.create(&mask("Object 1:1 not found"));
        assert_eq!(d.find(&mask("Object 2:5 not found")), Some(object));
    }

    #[test]
    fn widening_cannot_run_away() {
        let mut d = Drain::new(params(0.4, 3));
        let (c, _) = add(&mut d, "k a b c d");
        assert_eq!(add(&mut d, "k a b x y").0, c);
        assert_eq!(add(&mut d, "k a z q r").0, c);
        assert_eq!(d.template(c), "k a <*> <*> <*>");
        // only `k` is equal: 1 of 5, below 0.4, however many placeholders the template has
        let (other, _) = add(&mut d, "k w v q r");
        assert_ne!(other, c);
        assert_eq!(d.template(c), "k a <*> <*> <*>");
        assert_eq!(d.find(&mask("k totally different words here")), None);
    }

    #[test]
    fn similarity_boundary_is_inclusive() {
        let mut d = Drain::new(params(0.5, 3));
        let a = d.create(&mask("a b"));
        assert_eq!(d.find(&mask("a c")), Some(a));
    }

    #[test]
    fn approx_bytes_grows() {
        let mut d = Drain::new(params(0.5, 4));
        let before = d.approx_bytes();
        d.create(&mask("some longer template here"));
        assert!(d.approx_bytes() > before);
    }

    #[test]
    fn deterministic() {
        let lines: Vec<String> = (0..200)
            .map(|i| {
                format!(
                    "Event{} player {} did thing{} at {}",
                    i % 7,
                    i,
                    i % 3,
                    i * 5
                )
            })
            .collect();
        let run = || {
            let mut d = Drain::new(params(0.5, 4));
            for l in &lines {
                add(&mut d, l);
            }
            (0..d.clusters.len())
                .map(|i| d.template(Cluster(i)))
                .collect::<Vec<_>>()
        };
        assert_eq!(run(), run());
    }

    proptest::proptest! {
        /// The grouper's borrowed values are the public ones, line for line.
        #[test]
        fn line_values_agree(lines in proptest::collection::vec("([a-c0-9\"'/<>*.:-]{1,6} ){1,5}", 1..12)) {
            let mut d = Drain::new(params(0.4, 4));
            for line in &lines {
                let (c, _) = add(&mut d, line);
                let mut borrowed = Vec::new();
                crate::patterns::mask::mask_into(line, &mut borrowed);
                proptest::prop_assert_eq!(d.line_values(c, &borrowed), d.values(c, &mask(line)));
            }
        }
    }
}
