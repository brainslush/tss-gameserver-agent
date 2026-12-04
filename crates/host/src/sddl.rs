//! Reading a security descriptor in SDDL form: who besides the expected accounts may read
//! a file, or give themselves the right to.

/// What is reported when a security descriptor has no DACL at all (everyone has access).
const NO_DACL: &str = "Everyone (no DACL)";

/// Allow-ACE types; every other type (deny, audit, label, …) cannot grant read access.
const ALLOW_TYPES: &[&str] = &["A", "OA", "XA", "ZA"];

/// Rights that read the file's data (`FILE_READ_DATA`, `GENERIC_READ`, `GENERIC_ALL`) or
/// let the holder grant themselves that (`WRITE_DAC`, `WRITE_OWNER`).
const READ_BITS: u32 = 0x1 | 0x8000_0000 | 0x1000_0000 | 0x4_0000 | 0x8_0000;

/// The trustees (SID strings or SDDL aliases, as written) outside `allowed` that can read
/// the file or give themselves read access: those of allow ACEs with read, `WRITE_DAC` or
/// `WRITE_OWNER` rights, and the owner (`owner <sid>`, if `O:` is present), who may always
/// change the DACL. Each is listed once, in order.
///
/// Anything that can't be understood counts as readable: an ACE that doesn't parse is
/// reported by its text, and an unknown rights code is treated as read access.
#[must_use]
pub fn readers_outside(dacl_sddl: &str, allowed: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(owner) = owner(dacl_sddl)
        && !allowed.contains(&owner)
    {
        out.push(format!("owner {owner}"));
    }
    let Some(start) = dacl_sddl.find("D:") else {
        return vec![NO_DACL.to_owned()];
    };
    let dacl = &dacl_sddl[start + 2..];
    let flags_end = dacl.find('(').unwrap_or(dacl.len());
    if dacl[..flags_end].contains("NO_ACCESS_CONTROL") {
        return vec![NO_DACL.to_owned()];
    }
    for ace in aces(&dacl[flags_end..]) {
        let reader = match ace.split(';').collect::<Vec<_>>().as_slice() {
            [kind, _flags, rights, _object, _inherit, sid, ..] => {
                (ALLOW_TYPES.contains(kind) && grants_read(rights)).then(|| (*sid).to_owned())
            }
            _ => Some(format!("unparsed ACE ({ace})")),
        };
        if let Some(reader) = reader
            && !allowed.contains(&reader.as_str())
            && !out.contains(&reader)
        {
            out.push(reader);
        }
    }
    out
}

/// The owner of an SDDL string starting with `O:`, up to the next section.
fn owner(sddl: &str) -> Option<&str> {
    let rest = sddl.strip_prefix("O:")?;
    let end = ["G:", "D:", "S:"]
        .iter()
        .filter_map(|section| rest.find(section))
        .min()
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The parenthesised ACEs at the start of `s`, without their outer parentheses. Stops at
/// the first character outside an ACE (the next section, e.g. `S:`).
fn aces(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut open = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    open = i + 1;
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push(&s[open..i]);
                }
            }
            _ if depth == 0 => break,
            _ => {}
        }
    }
    out
}

fn grants_read(rights: &str) -> bool {
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).map_or(true, |mask| mask & READ_BITS != 0);
    }
    if !rights.is_ascii() || !rights.len().is_multiple_of(2) {
        return true;
    }
    (0..rights.len())
        .step_by(2)
        .any(|i| code_mask(&rights[i..i + 2]).is_none_or(|mask| mask & READ_BITS != 0))
}

fn code_mask(code: &str) -> Option<u32> {
    Some(match code {
        "GA" => 0x1000_0000,
        "GR" => 0x8000_0000,
        "GW" => 0x4000_0000,
        "GX" => 0x2000_0000,
        "RC" => 0x2_0000,
        "SD" => 0x1_0000,
        "WD" => 0x4_0000,
        "WO" => 0x8_0000,
        "CC" => 0x1,
        "DC" => 0x2,
        "LC" => 0x4,
        "SW" => 0x8,
        "RP" => 0x10,
        "WP" => 0x20,
        "DT" => 0x40,
        "LO" => 0x80,
        "CR" => 0x100,
        "FA" => 0x1F_01FF,
        "FR" => 0x12_0089,
        "FW" => 0x12_0116,
        "FX" => 0x12_00A0,
        "KA" => 0xF_003F,
        "KR" | "KX" => 0x2_0019,
        "KW" => 0x2_0006,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const OURS: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;S-1-5-80-1-2-3-4-5)";
    const ALLOWED: &[&str] = &["SY", "BA", "S-1-5-80-1-2-3-4-5"];

    fn with(ace: &str) -> String {
        format!("{OURS}{ace}")
    }

    #[test]
    fn our_dacl_is_clean() {
        assert_eq!(readers_outside(OURS, ALLOWED), Vec::<String>::new());
    }

    #[test]
    fn users_read_is_reported() {
        assert_eq!(readers_outside(&with("(A;;FR;;;BU)"), ALLOWED), ["BU"]);
    }

    #[test]
    fn hex_read_mask_is_reported() {
        assert_eq!(
            readers_outside(&with("(A;;0x120089;;;WD)"), ALLOWED),
            ["WD"]
        );
    }

    #[test]
    fn write_only_is_ignored() {
        assert_eq!(
            readers_outside(&with("(A;;FW;;;BU)"), ALLOWED),
            Vec::<String>::new()
        );
    }

    #[test]
    fn deny_aces_are_ignored() {
        assert_eq!(
            readers_outside(&with("(D;;FA;;;BU)"), ALLOWED),
            Vec::<String>::new()
        );
    }

    #[test]
    fn inherited_flags_are_parsed() {
        assert_eq!(
            readers_outside(&with("(A;OICIID;FA;;;BU)"), ALLOWED),
            ["BU"]
        );
    }

    #[test]
    fn null_dacl_is_reported() {
        assert_eq!(readers_outside("D:NO_ACCESS_CONTROL", ALLOWED).len(), 1);
        assert_eq!(readers_outside("O:BA", ALLOWED).len(), 1);
    }

    #[test]
    fn write_dac_is_reported() {
        assert_eq!(readers_outside(&with("(A;;WD;;;BU)"), ALLOWED), ["BU"]);
    }

    #[test]
    fn write_owner_hex_is_reported() {
        assert_eq!(readers_outside(&with("(A;;0x80000;;;BU)"), ALLOWED), ["BU"]);
    }

    #[test]
    fn foreign_owner_is_reported() {
        let sddl = format!("O:S-1-5-21-1-2-3-1001{OURS}");
        assert_eq!(
            readers_outside(&sddl, ALLOWED),
            ["owner S-1-5-21-1-2-3-1001"]
        );
    }

    #[test]
    fn allowed_owner_is_fine() {
        let sddl = format!("O:BA{OURS}");
        assert_eq!(readers_outside(&sddl, ALLOWED), Vec::<String>::new());
    }

    proptest! {
        #[test]
        fn never_panics(s in ".{0,200}") {
            let _ = readers_outside(&s, ALLOWED);
        }
    }
}
