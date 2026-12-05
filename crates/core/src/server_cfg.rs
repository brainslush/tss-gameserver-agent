//! The two keys the agent reads from an Arma `server.cfg`.
//!
//! `server.cfg` holds the server and admin passwords. Only `logfile` and `timeStampFormat` are
//! ever kept; every other line is skipped without being stored.

/// How the server stamps its RPT lines (`timeStampFormat`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimeStampFormat {
    None,
    /// ` H:MM:SS`; also what a server writes before it has read `server.cfg`.
    #[default]
    Short,
    /// `YYYY/MM/DD, H:MM:SS`.
    Full,
}

/// What the agent takes from a `server.cfg`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerCfg {
    /// The console log's file name; Arma writes it as `<stem>_<pid>.<ext>` in the profiles dir.
    pub logfile: Option<String>,
    pub time_stamp_format: TimeStampFormat,
}

/// Reads `logfile` and `timeStampFormat` (`key = value;` statements, several per line or one
/// per line without `;`, the value optionally quoted, `//` and `/* */` comments outside quotes,
/// keys in any case). The last assignment wins; statements it doesn't understand are skipped.
#[must_use]
pub fn parse(text: &str) -> ServerCfg {
    let mut cfg = ServerCfg::default();
    for statement in statements(text) {
        let Some((key, value)) = statement.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"');
        if key.eq_ignore_ascii_case("logfile") {
            cfg.logfile = (!value.is_empty()).then(|| value.to_owned());
        } else if key.eq_ignore_ascii_case("timeStampFormat") {
            cfg.time_stamp_format = match value.to_ascii_lowercase().as_str() {
                "none" => TimeStampFormat::None,
                "full" => TimeStampFormat::Full,
                _ => TimeStampFormat::Short,
            };
        }
    }
    cfg
}

/// The text split into statements at `;` and line ends outside double quotes, with comments
/// outside quotes removed.
fn statements(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            current.push(c);
            quoted = c != '"';
            continue;
        }
        match c {
            '"' => {
                quoted = true;
                current.push(c);
            }
            '/' if chars.peek() == Some(&'/') => while chars.next_if(|&n| n != '\n').is_some() {},
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut previous = '\0';
                for n in chars.by_ref() {
                    if previous == '*' && n == '/' {
                        break;
                    }
                    previous = n;
                }
            }
            ';' | '\n' => out.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    out.push(current);
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn two_statements_on_one_line() {
        let cfg = parse("logfile = \"a.log\"; timeStampFormat = \"full\";\n");
        assert_eq!(cfg.logfile.as_deref(), Some("a.log"));
        assert_eq!(cfg.time_stamp_format, TimeStampFormat::Full);
    }

    #[test]
    fn slashes_inside_quotes_are_kept() {
        assert_eq!(
            parse("logfile = \"a//b.log\";").logfile.as_deref(),
            Some("a//b.log")
        );
    }

    #[test]
    fn block_comments_are_skipped() {
        for text in [
            "/* timeStampFormat = \"full\"; */ logfile = \"x.log\";",
            "/* timeStampFormat =\n \"full\"; */\nlogfile = \"x.log\";",
        ] {
            let cfg = parse(text);
            assert_eq!(cfg.time_stamp_format, TimeStampFormat::Short, "{text}");
            assert_eq!(cfg.logfile.as_deref(), Some("x.log"), "{text}");
        }
    }

    #[test]
    fn fixture_keys() {
        let cfg = parse(include_str!(
            "../../../fixtures/arma/Combat_server.cfg.relevant-keys"
        ));
        assert_eq!(cfg.logfile.as_deref(), Some("Combat_server.log"));
        assert_eq!(cfg.time_stamp_format, TimeStampFormat::Full);
    }

    #[test]
    fn comments_and_repeats() {
        let cfg = parse(
            "// logfile=\"x.log\";\nlogfile = \"a.log\"; // c\nLOGFILE=b.log;\ntimeStampFormat = none;",
        );
        assert_eq!(cfg.logfile.as_deref(), Some("b.log"));
        assert_eq!(cfg.time_stamp_format, TimeStampFormat::None);
    }

    #[test]
    fn nothing_set_defaults_to_short() {
        let cfg = parse("password = \"secret\";\n");
        assert_eq!(cfg.logfile, None);
        assert_eq!(cfg.time_stamp_format, TimeStampFormat::Short);
        assert!(!format!("{cfg:?}").contains("secret"));
    }

    proptest! {
        #[test]
        fn never_panics(text in ".{0,200}") {
            let _ = parse(&text);
        }
    }
}
