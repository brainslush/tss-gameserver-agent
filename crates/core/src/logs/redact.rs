//! The redaction safety net: password values never leave the agent.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

/// `-password=<value>` on a command line: a quoted value with whatever sticks to it, or a
/// run of non-space.
static COMMAND_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)(-password=)(?:"[^"]*"?\S*|[^\s"]\S*)"#).ok());

/// `<key> = <value>` where the key is a whole word containing `password` (`passwordAdmin`,
/// `serverCommandPassword`, `_password`), not a command-line option: a quoted value runs to
/// its closing quote (a `;` inside it is part of the password), any other value to `;`, a
/// line break or the end.
static ASSIGNMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)(^|[^\w-])(\w*password\w*\s*=\s*)(?:"[^"\n]*"?|[^;\n]*)"#).ok()
});

/// `text` with every password value replaced by `***`: `-password=***` on command lines,
/// and `<key> = ***` for any key containing `password` (any case). Idempotent. Text without
/// a password is returned as it is, without a copy.
#[must_use]
pub fn redact(text: &str) -> Cow<'_, str> {
    if !may_hold_password(text) {
        return Cow::Borrowed(text);
    }
    let (Some(command_line), Some(assignment)) = (&*COMMAND_LINE, &*ASSIGNMENT) else {
        // Never pass text through unchecked.
        return Cow::Borrowed("***");
    };
    match command_line.replace_all(text, "${1}***") {
        Cow::Borrowed(text) => assignment.replace_all(text, "${1}${2}***"),
        Cow::Owned(once) => Cow::Owned(assignment.replace_all(&once, "${1}${2}***").into_owned()),
    }
}

/// Whether either pattern could match `text`: both need `password` in some case. ASCII text
/// without it is skipped without running the regexes; other text always runs them, as
/// Unicode case folding matches more than ASCII letters (`ſ` for `s`).
fn may_hold_password(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_ascii()
        || bytes
            .windows(8)
            .any(|w| (w[0] | 0x20) == b'p' && w.eq_ignore_ascii_case(b"password"))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn command_line_password() {
        assert_eq!(
            redact(r"x.exe -client -password=hunter2 -profiles=Servers\hc2"),
            r"x.exe -client -password=*** -profiles=Servers\hc2"
        );
        assert_eq!(
            redact(r#"-PASSWORD="two words" -name=hc2"#),
            "-PASSWORD=*** -name=hc2"
        );
    }

    #[test]
    fn quoted_value_is_masked_whole() {
        assert_eq!(redact(r#"x password="a;b" y"#), "x password=*** y");
        assert_eq!(redact(r#"password = "abc;def";"#), "password = ***;");
        assert_eq!(
            redact(r#"-password="ab"cd -name=x"#),
            "-password=*** -name=x"
        );
    }

    #[test]
    fn config_style_keeps_the_key() {
        assert_eq!(redact(r#"password = "abc";"#), "password = ***;");
        assert_eq!(redact(r#"passwordAdmin="abc";"#), "passwordAdmin=***;");
        assert_eq!(
            redact(r#"serverCommandPassword = "abc";"#),
            "serverCommandPassword = ***;"
        );
    }

    #[test]
    fn script_variable_stops_at_the_line() {
        assert_eq!(
            redact("_password = \"x\";\ndiag_log 1;"),
            "_password = ***;\ndiag_log 1;"
        );
    }

    #[test]
    fn already_masked_header_stays_put() {
        let l = r"-connect=127.0.0.1:2330 -password=***REDACTED*** -profiles=Servers\hc2";
        assert_eq!(
            redact(l),
            r"-connect=127.0.0.1:2330 -password=*** -profiles=Servers\hc2"
        );
    }

    #[test]
    fn other_text_is_borrowed() {
        assert!(matches!(
            redact(" 0:41:10 Initializing stats manager."),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn unicode_case_folding_still_redacts() {
        assert_eq!(redact("-paſſword=hunter2 x"), "-paſſword=*** x");
    }

    proptest! {
        /// The prefilter never lets through text the regexes would change.
        #[test]
        fn prefilter_agrees_with_the_regexes(s in "[ -~]{0,40}(?i:pass ?word)?[ -~=\"]{0,40}") {
            if !may_hold_password(&s) {
                let (Some(c), Some(a)) = (&*COMMAND_LINE, &*ASSIGNMENT) else { unreachable!() };
                prop_assert!(!c.is_match(&s) && !a.is_match(&s));
            }
        }

        #[test]
        fn idempotent(s in ".{0,200}") {
            let once = redact(&s).into_owned();
            prop_assert_eq!(redact(&once), once.as_str());
        }

        #[test]
        fn no_password_value_survives(v in "[a-z0-9]{6,20}") {
            let out = redact(&format!("a -password={v} b; password = {v};")).into_owned();
            prop_assert!(!out.contains(&v));
        }

        #[test]
        fn no_quoted_value_survives(a in "[a-z ;=]{0,6}", d in "[0-9]{6,10}") {
            for text in [
                format!(r#"password = "{a};{d}";"#),
                format!(r#"-password="{a};{d}" -name=x"#),
                format!(r#"-password="{a}"{d}"#),
            ] {
                let out = redact(&text).into_owned();
                prop_assert!(!out.contains(&d), "{}", out);
            }
        }
    }
}
