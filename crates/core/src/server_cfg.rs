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

/// Reads `logfile` and `timeStampFormat` (`key = value;`, the value optionally quoted, `//`
/// comments, keys in any case). The last assignment wins; lines it doesn't understand are
/// skipped.
#[must_use]
pub fn parse(text: &str) -> ServerCfg {
    let mut cfg = ServerCfg::default();
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or_default();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_end_matches(';').trim().trim_matches('"');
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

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
