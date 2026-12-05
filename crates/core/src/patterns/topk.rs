//! Space-Saving top-k counters for placeholder values.

use std::mem::size_of;

use agent_protocol::ValueCount;

/// Longest stored value, in bytes.
const MAX_VALUE_BYTES: usize = 128;

struct Counter {
    value: String,
    count: u64,
    exact: bool,
    /// Insertion order, for deterministic tie-breaks.
    seq: u64,
}

/// The most common values, kept in `k` counters (Space-Saving). While fewer than `k`
/// distinct values were seen the counts are exact; after that a new value takes over the
/// smallest counter and its count is an upper bound.
pub struct TopK {
    k: usize,
    next_seq: u64,
    counters: Vec<Counter>,
}

impl TopK {
    #[must_use]
    pub fn new(k: usize) -> Self {
        Self {
            k,
            next_seq: 0,
            counters: Vec::with_capacity(k),
        }
    }

    /// Counts `value` `n` times. A value longer than 128 bytes is cut at a char boundary.
    pub fn add(&mut self, value: &str, n: u64) {
        let value = cut(value);
        if let Some(counter) = self.counters.iter_mut().find(|c| c.value == value) {
            counter.count = counter.count.saturating_add(n);
            return;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.counters.len() < self.k {
            self.counters.push(Counter {
                value: value.to_owned(),
                count: n,
                exact: true,
                seq,
            });
        } else if let Some(min) = self.counters.iter_mut().min_by_key(|c| (c.count, c.seq)) {
            min.count = min.count.saturating_add(n);
            value.clone_into(&mut min.value);
            min.exact = false;
            min.seq = seq;
        }
    }

    /// Counts `value` `n` times like [`add`](Self::add), and marks its count not exact: for
    /// a value that stands for others, such as a template fragment (`Type_<*>`) seeded when
    /// a template widens.
    pub fn add_inexact(&mut self, value: &str, n: u64) {
        self.add(value, n);
        let value = cut(value);
        if let Some(counter) = self.counters.iter_mut().find(|c| c.value == value) {
            counter.exact = false;
        }
    }

    /// An estimate of the memory held, for the memory budget.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        size_of::<Self>()
            + self.counters.capacity() * size_of::<Counter>()
            + self
                .counters
                .iter()
                .map(|c| c.value.capacity())
                .sum::<usize>()
    }

    /// Up to `n` values by count descending, then value ascending.
    #[must_use]
    pub fn top(&self, n: usize) -> Vec<ValueCount> {
        let mut all: Vec<&Counter> = self.counters.iter().collect();
        all.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
        all.into_iter()
            .take(n)
            .map(|c| ValueCount {
                value: c.value.clone(),
                count: c.count,
                exact: c.exact,
            })
            .collect()
    }
}

fn cut(value: &str) -> &str {
    if value.len() <= MAX_VALUE_BYTES {
        return value;
    }
    let mut end = MAX_VALUE_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topk_exact_under_k() {
        let mut top = TopK::new(5);
        top.add("a", 5);
        top.add("b", 3);
        top.add("c", 1);
        let got = top.top(5);
        let counts: Vec<(&str, u64)> = got.iter().map(|v| (v.value.as_str(), v.count)).collect();
        assert_eq!(counts, [("a", 5), ("b", 3), ("c", 1)]);
        assert!(got.iter().all(|v| v.exact));
    }

    #[test]
    fn topk_bound_over_k() {
        let mut top = TopK::new(2);
        top.add("a", 5);
        top.add("b", 1);
        top.add("c", 1);
        let got = top.top(5);
        assert_eq!(got.len(), 2);
        assert_eq!(
            (got[0].value.as_str(), got[0].count, got[0].exact),
            ("a", 5, true)
        );
        assert_eq!(
            (got[1].value.as_str(), got[1].count, got[1].exact),
            ("c", 2, false)
        );
    }

    #[test]
    fn topk_cuts_long_values() {
        let mut top = TopK::new(2);
        top.add(&"é".repeat(150), 1);
        let got = top.top(1);
        assert!(got[0].value.len() <= 128);
        assert!(got[0].value.chars().all(|c| c == 'é'));
    }

    #[test]
    fn topk_evicts_the_oldest_minimum() {
        let mut top = TopK::new(2);
        top.add("a", 1);
        top.add("b", 1);
        top.add("c", 1);
        let got = top.top(5);
        let v: Vec<_> = got
            .iter()
            .map(|v| (v.value.as_str(), v.count, v.exact))
            .collect();
        assert_eq!(v, [("c", 2, false), ("b", 1, true)]);
    }

    #[test]
    fn topk_add_inexact_marks_only_its_value() {
        let mut top = TopK::new(4);
        top.add_inexact("Type_<*>", 3);
        top.add("Foo", 1);
        let got = top.top(5);
        let v: Vec<_> = got
            .iter()
            .map(|v| (v.value.as_str(), v.count, v.exact))
            .collect();
        assert_eq!(v, [("Type_<*>", 3, false), ("Foo", 1, true)]);
    }

    #[test]
    fn topk_equal_counts_sort_by_value() {
        let mut top = TopK::new(3);
        top.add("b", 2);
        top.add("c", 2);
        top.add("a", 2);
        let got = top.top(5);
        let v: Vec<&str> = got.iter().map(|v| v.value.as_str()).collect();
        assert_eq!(v, ["a", "b", "c"]);
    }
}
