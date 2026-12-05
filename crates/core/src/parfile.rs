//! Arma `-par=` files: one argument per line.

use crate::cmdline::split;

/// The arguments of a par file: a leading BOM is dropped, lines end in LF or CRLF, each line
/// is trimmed, blank lines are skipped, and each line is split with the command-line rules
/// (so `-mod="C:\…\@ace"` is one argument without its quotes).
#[must_use]
pub fn parse(text: &str) -> Vec<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.split('\n')
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .flat_map(split)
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
