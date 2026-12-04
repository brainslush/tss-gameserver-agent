//! The SID of a Windows virtual service account (`NT SERVICE\<name>`), computed from the
//! service name so it is known before the service is installed.

use sha1::{Digest, Sha1};

/// `S-1-5-80-` followed by the SHA-1 of the upper-cased name (UTF-16LE), read as five
/// little-endian `u32`s.
#[must_use]
pub fn service_sid(name: &str) -> String {
    let bytes: Vec<u8> = name
        .to_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let digest = Sha1::digest(&bytes);
    let mut sid = String::from("S-1-5-80");
    for word in digest.as_chunks::<4>().0 {
        sid.push('-');
        sid.push_str(&u32::from_le_bytes(*word).to_string());
    }
    sid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_installer_vector() {
        assert_eq!(
            service_sid("TrustedInstaller"),
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        );
    }

    #[test]
    fn case_is_ignored() {
        assert_eq!(
            service_sid("trustedinstaller"),
            service_sid("TrustedInstaller")
        );
    }
}
