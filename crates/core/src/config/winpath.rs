//! Absolute Windows paths from config, compared the Windows way (ignoring ASCII case).

use std::fmt;

/// Characters Windows forbids in file and directory names (besides `\\`, `/` and `:`).
const RESERVED: [char; 6] = ['<', '>', '"', '|', '?', '*'];

/// An absolute drive path like `C:\Games\Arma3`, without `.` or `..` components.
#[derive(Clone, Debug, Eq)]
pub struct WinPath(String);

impl WinPath {
    /// Parses an absolute drive path.
    ///
    /// # Errors
    /// The input unchanged, when it is not an absolute `X:\…` path or has `.`/`..` components.
    pub fn parse(s: &str) -> Result<Self, String> {
        let b = s.as_bytes();
        let absolute = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
        let dotted = s.split('\\').any(|c| c == "." || c == "..");
        if absolute
            && !dotted
            && !s.contains('/')
            && !s.contains(RESERVED)
            && !s.chars().any(char::is_control)
        {
            Ok(Self(s.to_owned()))
        } else {
            Err(s.to_owned())
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `path` resolved against this directory, as Windows resolves a relative path against a
    /// working directory: an absolute `X:\…` path stands alone, anything else is appended one
    /// component at a time.
    ///
    /// # Errors
    /// `path` unchanged, when it is absolute but invalid, or has a `.`/`..` or otherwise
    /// invalid component.
    pub fn resolve(&self, path: &str) -> Result<Self, String> {
        if path.as_bytes().get(1) == Some(&b':') {
            return Self::parse(path);
        }
        let mut out = self.clone();
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            out = out.join(part).map_err(|_| path.to_owned())?;
        }
        Ok(out)
    }

    /// The path of `name` inside this directory.
    ///
    /// # Errors
    /// `name` unchanged, when it is empty, `.` or `..`, or contains a separator (`\`, `/`),
    /// a drive colon, a character Windows forbids in names (`<>"|?*`) or a control character: it must be one plain file or directory name.
    pub fn join(&self, name: &str) -> Result<Self, String> {
        let plain = !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains(['\\', '/', ':'])
            && !name.contains(RESERVED)
            && !name.chars().any(char::is_control);
        if !plain {
            return Err(name.to_owned());
        }
        let sep = if self.0.ends_with('\\') { "" } else { "\\" };
        Ok(Self(format!("{}{sep}{name}", self.0)))
    }
}

impl PartialEq for WinPath {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl fmt::Display for WinPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn equality_ignores_ascii_case(p in "[A-Z]:\\\\[A-Za-z0-9_]{1,10}(\\\\[A-Za-z0-9_]{1,10}){0,3}") {
            let upper = WinPath::parse(&p.to_ascii_uppercase()).unwrap();
            let lower = WinPath::parse(&p.to_ascii_lowercase()).unwrap();
            prop_assert_eq!(upper, lower);
        }
    }

    #[test]
    fn relative_dotted_and_slashed_paths_are_rejected() {
        for bad in [
            "Servers\\hc1",
            "C:\\a\\..\\b",
            "C:\\a\\.\\b",
            "C:/a",
            "\\\\host\\share",
            "C:",
        ] {
            assert!(WinPath::parse(bad).is_err(), "{bad}");
        }
        assert!(WinPath::parse("C:\\Games\\Arma3").is_ok());
    }

    #[test]
    fn join_appends_a_name() {
        let dir = WinPath::parse("C:\\Games").unwrap();
        assert_eq!(dir.join("x.rpt").unwrap().as_str(), "C:\\Games\\x.rpt");
        let root = WinPath::parse("C:\\").unwrap();
        assert_eq!(root.join("x").unwrap().as_str(), "C:\\x");
    }

    #[test]
    fn reserved_characters_are_rejected() {
        let dir = WinPath::parse("C:\\Games").unwrap();
        for bad in ["a\"b", "a<b", "a>b", "a|b", "a?b"] {
            assert!(dir.join(bad).is_err(), "{bad}");
        }
        assert!(WinPath::parse("C:\\a\" -x").is_err());
    }

    #[test]
    fn join_rejects_separators_and_dots() {
        let dir = WinPath::parse("C:\\Games").unwrap();
        for bad in ["a\\b", "a/b", "..", ".", "", "c:x", "a\nb"] {
            assert!(dir.join(bad).is_err(), "{bad:?}");
        }
    }

    proptest! {
        #[test]
        fn join_then_parse_round_trips(name in "[A-Za-z0-9_ .-]{1,30}") {
            prop_assume!(name != "." && name != "..");
            let joined = WinPath::parse("C:\\Games").unwrap().join(&name).unwrap();
            prop_assert_eq!(WinPath::parse(joined.as_str()), Ok(joined));
        }
    }

    #[test]
    fn resolve_relative_and_absolute() {
        let base = WinPath::parse("C:\\Games\\A3").unwrap();
        assert_eq!(
            base.resolve("Servers\\hc1\\mods.cfg").unwrap().as_str(),
            "C:\\Games\\A3\\Servers\\hc1\\mods.cfg"
        );
        assert_eq!(base.resolve("D:\\x").unwrap().as_str(), "D:\\x");
        assert!(base.resolve("..\\x").is_err());
        assert_eq!(
            base.resolve("Servers\\WW2server").unwrap(),
            base.resolve("Servers\\WW2Server").unwrap()
        );
    }
}
