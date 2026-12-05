//! Arma `-par=` files: one argument per line.

use crate::cmdline::split;

/// The arguments of a par file, read the way Arma reads them (tested on the host, Arma 3
/// server 2.22): a leading BOM is dropped, lines end in LF or CRLF, each line is trimmed and
/// blank lines are skipped.
/// - A line without `"` is one argument, spaces included: Arma does not split it.
/// - A line that starts with `"` is skipped: Arma silently ignores an option wrapped in quotes.
/// - Any other line with `"` is split with the command-line rules, so `-mod="C:\…\@ace"` is
///   one argument without its quotes.
#[must_use]
pub fn parse(text: &str) -> Vec<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.split('\n')
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('"'))
        .flat_map(|l| {
            if l.contains('"') {
                split(l)
            } else {
                vec![l.to_owned()]
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn fixture_par_file() {
        let text = include_str!("../../../fixtures/arma/Combat_parameters.cfg.excerpt");
        let text: String = text.split_inclusive('\n').skip(1).collect();
        let args = parse(&text);
        assert_eq!(args[0], "-port=2330");
        assert!(args.contains(&"-bandwidthAlg=2".to_owned()));
        assert!(args.contains(&r"-mod=C:\Games\Arma3\MasterRepo\TSS\@ace".to_owned()));
    }

    #[test]
    fn unquoted_line_with_spaces_is_one_argument() {
        assert_eq!(
            parse("-config=C:\\Arma 3 Server\\server.cfg\n"),
            vec!["-config=C:\\Arma 3 Server\\server.cfg"]
        );
    }

    #[test]
    fn quoted_mod_line_still_unquotes() {
        assert_eq!(parse(r#"-mod="C:\x\@a b""#), vec![r"-mod=C:\x\@a b"]);
    }

    #[test]
    fn line_wrapped_in_quotes_is_ignored_like_arma() {
        assert_eq!(
            parse("\"-config=C:\\Temp\\par test\\server2.cfg\"\n-port=2302\n"),
            vec!["-port=2302"]
        );
    }

    #[test]
    fn bom_lf_and_blank_lines() {
        assert_eq!(parse("\u{feff}-a\n\n  -b  \r\n"), vec!["-a", "-b"]);
    }

    proptest! {
        #[test]
        fn never_panics(text in ".{0,200}") {
            let _ = parse(&text);
        }
    }
}
