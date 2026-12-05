//! Windows command-line splitting (the MSVC runtime's rules) and its inverse.

/// Splits the arguments of a Windows command line (without the program name) with the rules
/// of the MSVC runtime since 2008, which Arma's `argv` comes from. `CommandLineToArgvW` agrees
/// except for `""` inside quotes, which it reads as the end of quoting:
/// - space and tab separate arguments, except inside `"…"`;
/// - `2n` backslashes before `"` give `n` backslashes, and the quote toggles quoting;
/// - `2n+1` backslashes before `"` give `n` backslashes and a literal `"`;
/// - backslashes not before `"` are literal;
/// - inside quotes, `""` gives a literal `"` and quoting stays on.
#[must_use]
pub fn split(s: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_arg = false;
    let mut quoted = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' if !quoted => {
                if in_arg {
                    args.push(std::mem::take(&mut cur));
                    in_arg = false;
                }
            }
            '\\' => {
                in_arg = true;
                let mut n = 1;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    n += 1;
                }
                if chars.peek() == Some(&'"') {
                    cur.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        chars.next();
                        cur.push('"');
                    }
                } else {
                    cur.extend(std::iter::repeat_n('\\', n));
                }
            }
            '"' => {
                in_arg = true;
                if quoted && chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    quoted = !quoted;
                }
            }
            _ => {
                in_arg = true;
                cur.push(c);
            }
        }
    }
    if in_arg {
        args.push(cur);
    }
    args
}

/// Joins arguments into a command line that [`split`] turns back into the same arguments.
#[must_use]
pub fn quote(args: &[String]) -> String {
    let mut out = String::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0;
        for c in arg.chars() {
            match c {
                '\\' => backslashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', backslashes));
                    out.push(c);
                    backslashes = 0;
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', backslashes * 2));
        out.push('"');
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|&a| a.to_owned()).collect()
    }

    #[test]
    fn splits_on_whitespace() {
        assert_eq!(split("-a  -b\t-c"), s(&["-a", "-b", "-c"]));
        assert_eq!(split("  "), Vec::<String>::new());
    }

    #[test]
    fn quoted_value_with_spaces_is_one_argument() {
        assert_eq!(
            split(r#"-profiles="Servers\My Profile" -x"#),
            s(&[r"-profiles=Servers\My Profile", "-x"])
        );
    }

    #[test]
    fn backslash_rules() {
        for (input, expected) in [
            (r"a\\b", r"a\\b"),
            (r#"a\"b"#, r#"a"b"#),
            (r#"a\\\"b"#, r#"a\"b"#),
            (r#""a\\""#, r"a\"),
            (r#""a""b""#, r#"a"b"#),
        ] {
            assert_eq!(split(input), s(&[expected]), "{input}");
        }
    }

    #[test]
    fn real_hc_parameters() {
        let args = split(
            r"-client -name=hc1 -par=Servers\hc1\mods.cfg -connect=127.0.0.1:2330 -password=***REDACTED*** -profiles=Servers\hc1",
        );
        assert_eq!(args.len(), 6);
        assert_eq!(args[4], "-password=***REDACTED***");
        assert_eq!(args[5], r"-profiles=Servers\hc1");
    }

    proptest! {
        #[test]
        fn quote_then_split_round_trips(args in prop::collection::vec("[^\u{0}]{0,12}", 0..6)) {
            prop_assert_eq!(split(&quote(&args)), args);
        }
    }
}
