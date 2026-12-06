//! Masks: variable parts of a log token (numbers, hex, quoted strings, paths) become `<*>`.

use std::borrow::Cow;

/// What replaces a variable part.
pub const PLACEHOLDER: &str = "<*>";

/// One whitespace token with its variable parts masked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedToken {
    pub template: String,
    /// The replaced texts, in order.
    pub values: Vec<String>,
}

/// [`MaskedToken`] borrowing from the line: the template is borrowed when it is the token
/// itself or exactly `<*>`, so the grouper's hot path allocates only for partial masks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Masked<'a> {
    /// The token as it is in the line.
    pub(crate) token: &'a str,
    pub(crate) template: Cow<'a, str>,
    /// The replaced texts, in order.
    pub(crate) values: Values<'a>,
}

impl<'a> Masked<'a> {
    /// What [`original_text`] gives for this token, borrowed from the line unless the token
    /// itself holds a `<*>`: only then can the two differ.
    pub(crate) fn original(&self) -> Cow<'a, str> {
        if self.token.contains(PLACEHOLDER) {
            Cow::Owned(original_text(self))
        } else {
            Cow::Borrowed(self.token)
        }
    }
}

/// The token text with its masked values substituted back.
pub(crate) fn original_text(t: &impl Token) -> String {
    let mut out = String::with_capacity(t.template().len());
    let mut values = t.values();
    let mut parts = t.template().split(PLACEHOLDER);
    if let Some(first) = parts.next() {
        out.push_str(first);
    }
    for part in parts {
        if let Some(v) = values.next() {
            out.push_str(v);
        }
        out.push_str(part);
    }
    out
}

/// The replaced texts of a [`Masked`] token: most tokens have at most one, which needs no
/// allocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Values<'a> {
    first: Option<&'a str>,
    more: Vec<&'a str>,
}

impl<'a> Values<'a> {
    fn one(value: &'a str) -> Self {
        Self {
            first: Some(value),
            more: Vec::new(),
        }
    }

    fn push(&mut self, value: &'a str) {
        if self.first.is_none() {
            self.first = Some(value);
        } else {
            self.more.push(value);
        }
    }

    fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &'a str> {
        self.first.into_iter().chain(self.more.iter().copied())
    }
}

/// A masked token as Drain reads it: [`MaskedToken`] or [`Masked`].
pub trait Token {
    fn template(&self) -> &str;
    /// The replaced texts, in order.
    fn values(&self) -> impl Iterator<Item = &str>;
}

impl Token for MaskedToken {
    fn template(&self) -> &str {
        &self.template
    }

    fn values(&self) -> impl Iterator<Item = &str> {
        self.values.iter().map(String::as_str)
    }
}

impl Token for Masked<'_> {
    fn template(&self) -> &str {
        &self.template
    }

    fn values(&self) -> impl Iterator<Item = &str> {
        self.values.iter()
    }
}

/// Whitespace tokens of `line`, each with numbers, hex, quoted strings and paths replaced
/// by `<*>`.
#[must_use]
pub fn mask(line: &str) -> Vec<MaskedToken> {
    line.split_whitespace()
        .map(|token| {
            let m = mask_token(token);
            MaskedToken {
                template: m.template.into_owned(),
                values: m.values.iter().map(str::to_owned).collect(),
            }
        })
        .collect()
}

/// [`mask`], borrowing from `line`, into `out` (cleared first).
pub(crate) fn mask_into<'a>(line: &'a str, out: &mut Vec<Masked<'a>>) {
    out.clear();
    out.extend(line.split_whitespace().map(mask_token));
}

/// `tokens`' buffer, emptied, for tokens of another line.
pub(crate) fn recycle<'b>(mut tokens: Vec<Masked<'_>>) -> Vec<Masked<'b>> {
    tokens.clear();
    // Collecting an emptied vector into one of the same layout usually reuses its buffer,
    // but std does not promise it: only the empty result is relied on.
    tokens.into_iter().map(|_| unreachable!()).collect()
}

fn mask_token(token: &str) -> Masked<'_> {
    let bytes = token.as_bytes();
    if !bytes
        .iter()
        .any(|&b| b.is_ascii_digit() || matches!(b, b'"' | b'\'' | b'/' | b'\\'))
    {
        return Masked {
            token,
            template: Cow::Borrowed(token),
            values: Values::default(),
        };
    }
    if is_path(bytes) {
        return Masked {
            token,
            template: Cow::Borrowed(PLACEHOLDER),
            values: Values::one(token),
        };
    }
    let mut template = String::new();
    let mut values = Values::default();
    let mut copied = 0; // token[..copied] is in `template`
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let end = if b == b'"' || b == b'\'' {
            bytes[i + 1..]
                .iter()
                .position(|&c| c == b)
                .map(|p| i + 1 + p + 1)
        } else if b.is_ascii_alphanumeric() {
            let run_end = i + bytes[i..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric())
                .count();
            if is_hex_run(&bytes[i..run_end]) {
                Some(run_end)
            } else if b.is_ascii_digit() {
                Some(number_end(bytes, i))
            } else {
                // A word led by a letter (`x64`, `abc123`): its digits are not numbers.
                i = run_end;
                continue;
            }
        } else if b == b'-'
            && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            Some(number_end(bytes, i + 1))
        } else {
            None
        };
        if let Some(end) = end {
            if i == 0 && end == bytes.len() {
                // The whole token is one value.
                return Masked {
                    token,
                    template: Cow::Borrowed(PLACEHOLDER),
                    values: Values::one(token),
                };
            }
            if template.capacity() == 0 {
                template.reserve(token.len() + PLACEHOLDER.len());
            }
            template.push_str(&token[copied..i]);
            template.push_str(PLACEHOLDER);
            values.push(&token[i..end]);
            copied = end;
            i = end;
        } else {
            i += 1;
        }
    }
    if values.is_empty() {
        return Masked {
            token,
            template: Cow::Borrowed(token),
            values,
        };
    }
    template.push_str(&token[copied..]);
    Masked {
        token,
        template: Cow::Owned(template),
        values,
    }
}

/// The number of `<*>` in `template`, quick for the common tokens: `<*>` and words.
pub(crate) fn placeholders(template: &str) -> usize {
    if template == PLACEHOLDER {
        1
    } else if !template.contains('<') {
        0
    } else {
        template.matches(PLACEHOLDER).count()
    }
}

/// A backslash, or a slash with something on both sides.
fn is_path(bytes: &[u8]) -> bool {
    bytes.contains(&b'\\')
        || bytes
            .iter()
            .enumerate()
            .any(|(i, &b)| b == b'/' && i > 0 && i + 1 < bytes.len())
}

/// `0x` + hex digits, or 8+ hex digits with at least one decimal digit.
fn is_hex_run(run: &[u8]) -> bool {
    if run.len() > 2 && run[0] == b'0' && matches!(run[1], b'x' | b'X') {
        return run[2..].iter().all(u8::is_ascii_hexdigit);
    }
    run.len() >= 8 && run.iter().all(u8::is_ascii_hexdigit) && run.iter().any(u8::is_ascii_digit)
}

/// End of `\d+(\.\d+)?(:\d+(\.\d+)?)*` starting at the digit at `start`.
fn number_end(bytes: &[u8], start: usize) -> usize {
    let digits = |from: usize| {
        from + bytes[from..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count()
    };
    let mut end = digits(start);
    loop {
        if bytes.get(end) == Some(&b'.') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
            end = digits(end + 1);
        }
        if bytes.get(end) == Some(&b':') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
            end = digits(end + 1);
        } else {
            return end;
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn templates(line: &str) -> Vec<String> {
        mask(line).into_iter().map(|t| t.template).collect()
    }

    #[test]
    fn mask_numbers() {
        let got = mask("Object 2:123 not found (message Type_136)");
        let t: Vec<&str> = got.iter().map(|t| t.template.as_str()).collect();
        assert_eq!(
            t,
            ["Object", "<*>", "not", "found", "(message", "Type_<*>)"]
        );
        assert_eq!(got[1].values, ["2:123"]);
        assert_eq!(got[5].values, ["136"]);
    }

    #[test]
    fn mask_hex() {
        assert_eq!(
            templates("sessionID: 3a60c523cc11f7d7589504bbb85297e1b491888f"),
            ["sessionID:", "<*>"]
        );
        assert_eq!(templates("at 0xDEADbeef"), ["at", "<*>"]);
    }

    #[test]
    fn mask_quoted() {
        let got = mask(r#"Class: "C_Soldier_VR_F";"#);
        assert_eq!(got[1].template, "<*>;");
        assert_eq!(got[1].values, [r#""C_Soldier_VR_F""#]);
    }

    #[test]
    fn mask_paths() {
        assert_eq!(templates(r"a3\anims_f\x.rtm differs"), ["<*>", "differs"]);
        assert_eq!(templates("a/b"), ["<*>"]);
    }

    #[test]
    fn mask_partial() {
        let got = mask("bandwidth=<16777216,16777216,16777216>");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].template, "bandwidth=<<*>,<*>,<*>>");
        assert_eq!(got[0].values.len(), 3);
    }

    #[test]
    fn words_stay() {
        for line in ["Error in expression", "MovesType", "x64", "v2"] {
            assert_eq!(templates(line).join(" "), line);
        }
    }

    #[test]
    fn negative_numbers() {
        assert_eq!(templates("offset -12"), ["offset", "<*>"]);
        assert_eq!(mask("offset -12")[1].values, ["-12"]);
        // After a letter the `-` is not a sign: it stays, only the digits mask.
        let got = mask("a-12");
        assert_eq!(got[0].template, "a-<*>");
        assert_eq!(got[0].values, ["12"]);
    }

    #[test]
    fn decimals() {
        assert_eq!(mask("0.5")[0].template, "<*>");
        assert_eq!(mask("0.5")[0].values, ["0.5"]);
        let got = mask("1.2.3");
        assert_eq!(got[0].template, "<*>.<*>");
        assert_eq!(got[0].values, ["1.2", "3"]);
        let got = mask("5.");
        assert_eq!(got[0].template, "<*>.");
        assert_eq!(got[0].values, ["5"]);
    }

    #[test]
    fn mask_single_quoted() {
        let got = mask("name='x',");
        assert_eq!(got[0].template, "name=<*>,");
        assert_eq!(got[0].values, ["'x'"]);
    }

    #[test]
    fn digits_after_a_letter_or_digit_are_not_masked() {
        assert_eq!(
            templates("abc123 Type_1 ab1"),
            ["abc123", "Type_<*>", "ab1"]
        );
        // A number followed by letters masks only the number.
        assert_eq!(templates("12abc"), ["<*>abc"]);
    }

    #[test]
    fn hex_needs_a_digit_and_valid_digits() {
        assert_eq!(templates("deadbeef facecafe"), ["deadbeef", "facecafe"]);
        // A token with a digit elsewhere still scans its letter-only hex runs.
        assert_eq!(templates("deadbeef.5"), ["deadbeef.<*>"]);
        assert_eq!(mask("0xZZ")[0].values, ["0"]);
        assert_eq!(mask("0xZZ")[0].template, "<*>xZZ");
    }

    #[test]
    fn non_ascii_text_is_kept() {
        let got = mask("\u{27a5} 12");
        assert_eq!(got[0].template, "\u{27a5}");
        assert_eq!(got[1].template, "<*>");
        let got = mask("é1 ü\"x\"");
        assert_eq!(got[0].template, "é<*>");
        assert_eq!(got[1].template, "ü<*>");
    }

    #[test]
    fn a_recycled_buffer_masks_like_a_fresh_one() {
        // Whether `recycle` keeps the allocation is std's business; what matters is that no
        // token of the previous line survives into the next one.
        let lines: Vec<String> = (0..1000)
            .map(|i| match i % 4 {
                0 => format!("a {i} b"),
                1 => format!("path /x/{i}/y \"q{i}\" 0x{i:x}f"),
                2 => String::new(),
                _ => format!("c{i}"),
            })
            .collect();
        let mut tokens = Vec::new();
        for line in &lines {
            let mut next = recycle(tokens);
            assert_eq!(next.len(), 0);
            mask_into(line, &mut next);
            let got: Vec<(String, String)> = next
                .iter()
                .map(|t| (t.template.to_string(), original_text(t)))
                .collect();
            let want: Vec<(String, String)> = mask(line)
                .into_iter()
                .map(|t| (t.template.clone(), original_text(&t)))
                .collect();
            assert_eq!(got, want, "{line:?}");
            tokens = next;
        }
    }

    proptest! {
        #[test]
        fn original_borrows_only_what_matches(line in "([a-z0-9\"'/<>*.:-]{1,8} ){1,6}") {
            let mut tokens = Vec::new();
            mask_into(&line, &mut tokens);
            for t in &tokens {
                prop_assert_eq!(t.original(), original_text(t));
            }
        }

        #[test]
        fn mask_is_stable(line in "\\PC{0,80}") {
            let once = templates(&line);
            let twice = templates(&once.join(" "));
            prop_assert_eq!(once, twice);
        }
    }
}
