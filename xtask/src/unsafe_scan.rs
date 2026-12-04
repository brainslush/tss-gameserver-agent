//! Finds attributes that lift the `unsafe_code` lint outside the one file allowed to.

use std::path::{Path, PathBuf};

/// The only file that may `allow` unsafe code (relative to the workspace root, `/`-separated).
pub const FFI_FILE: &str = "crates/host/src/windows/ffi.rs";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsafeViolation {
    pub file: PathBuf,
    pub line: usize,
}

impl std::fmt::Display for UnsafeViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}: lifts `unsafe_code`; only {FFI_FILE} may",
            self.file.display(),
            self.line
        )
    }
}

fn is_ffi_file(path: &Path) -> bool {
    let normalized: Vec<_> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    normalized.join("/") == FFI_FILE
}

/// Whether a source line carries an `allow`/`expect` (also inside `cfg_attr`) of `unsafe_code`.
fn lifts_unsafe(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//") {
        return false;
    }
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("unsafe_code") && (compact.contains("allow(") || compact.contains("expect("))
}

/// Checks `(path relative to the workspace root, file contents)` pairs.
#[must_use]
pub fn check(files: &[(PathBuf, String)]) -> Vec<UnsafeViolation> {
    files
        .iter()
        .filter(|(path, _)| !is_ffi_file(path))
        .flat_map(|(path, text)| {
            text.lines()
                .enumerate()
                .filter(|(_, line)| lifts_unsafe(line))
                .map(|(i, _)| UnsafeViolation {
                    file: path.clone(),
                    line: i + 1,
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(path: &str, text: &str) -> Vec<UnsafeViolation> {
        check(&[(PathBuf::from(path), text.to_string())])
    }

    #[test]
    fn allow_unsafe_outside_ffi_is_reported() {
        let v = one(
            "crates/core/src/x.rs",
            "fn a() {}\n#[allow(unsafe_code)]\nfn f() {}\n",
        );
        assert_eq!(
            v,
            vec![UnsafeViolation {
                file: "crates/core/src/x.rs".into(),
                line: 2,
            }]
        );
    }

    #[test]
    fn inner_attribute_is_reported() {
        assert_eq!(
            one("crates/host/src/lib.rs", "#![allow(unsafe_code)]\n").len(),
            1
        );
    }

    #[test]
    fn expect_is_reported() {
        assert_eq!(
            one(
                "crates/host/src/windows/scm.rs",
                "#[expect( unsafe_code, reason = \"x\")]\n"
            )
            .len(),
            1
        );
    }

    #[test]
    fn cfg_attr_and_lint_lists_are_reported() {
        assert_eq!(
            one(
                "crates/agent/src/main.rs",
                "#[cfg_attr(windows, allow(dead_code, unsafe_code))]\n"
            )
            .len(),
            1
        );
    }

    #[test]
    fn ffi_file_is_fine() {
        assert_eq!(one(FFI_FILE, "#![allow(unsafe_code)]\n"), Vec::new());
    }

    #[test]
    fn comment_mentioning_it_is_fine() {
        assert_eq!(
            one(
                "crates/core/src/x.rs",
                "  // allow(unsafe_code) is banned here\n"
            ),
            Vec::new()
        );
    }
}
