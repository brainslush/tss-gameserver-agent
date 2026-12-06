//! The agent's Ed25519 key: proves to tss-page that it is talking to this agent.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use agent_host::private_file::{self, PrivateFileError};
use agent_protocol::{Nonce, Signature, signature_payload};
use base64::Engine as _;
use ed25519_dalek::pkcs8::{
    DecodePrivateKey as _, EncodePrivateKey as _, spki::der::pem::LineEnding,
};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// The key file's name in the config directory.
pub const KEY_FILE: &str = "agent.key";

/// Why the key could not be created, saved or loaded.
#[derive(Debug)]
pub enum KeyError {
    Exists(PathBuf),
    NotPrivate(PrivateFileError),
    Io(PathBuf, io::Error),
    Format(PathBuf, String),
    Random(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exists(path) => write!(
                f,
                "{} already exists; use --force to replace it (tss-page must then get the new public key)",
                path.display()
            ),
            Self::NotPrivate(e) => write!(f, "the agent key is not private: {e}"),
            Self::Io(path, e) => write!(f, "{}: {e}", path.display()),
            Self::Format(path, e) => {
                write!(f, "{} is not a PKCS#8 Ed25519 key: {e}", path.display())
            }
            Self::Random(e) => write!(f, "no randomness from the operating system: {e}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// The agent's signing key.
pub struct AgentKey(SigningKey);

impl fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AgentKey")
            .field(&self.public_line())
            .finish()
    }
}

impl AgentKey {
    /// A new random key.
    ///
    /// # Errors
    /// `Random` if the operating system has no randomness to give.
    pub fn generate() -> Result<Self, KeyError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| KeyError::Random(e.to_string()))?;
        let key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Ok(Self(key))
    }

    /// Loads the key, after checking that nobody else can read it.
    ///
    /// # Errors
    /// `NotPrivate` if others can read the file, `Io` or `Format` otherwise.
    pub fn load(path: &Path) -> Result<Self, KeyError> {
        private_file::check(path).map_err(|e| match e {
            PrivateFileError::Io(e) => KeyError::Io(path.to_owned(), e),
            e @ PrivateFileError::Readable { .. } => KeyError::NotPrivate(e),
        })?;
        let pem = std::fs::read_to_string(path)
            .map(Zeroizing::new)
            .map_err(|e| KeyError::Io(path.to_owned(), e))?;
        SigningKey::from_pkcs8_pem(pem.as_str())
            .map(Self)
            .map_err(|e| KeyError::Format(path.to_owned(), e.to_string()))
    }

    /// Writes the key as a private file. Without `force` an existing file is an error;
    /// with it, the file is replaced in one rename.
    ///
    /// # Errors
    /// `Exists`, `Io` or `Format`.
    pub fn save_new(&self, path: &Path, force: bool) -> Result<(), KeyError> {
        let pem = self
            .0
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| KeyError::Format(path.to_owned(), e.to_string()))?;
        let written = if force {
            private_file::replace(path, pem.as_bytes())
        } else {
            private_file::create(path, pem.as_bytes())
        };
        written.map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => KeyError::Exists(path.to_owned()),
            _ => KeyError::Io(path.to_owned(), e),
        })
    }

    /// Loads the key at `path`, or creates it there if it doesn't exist. Never replaces an
    /// existing key. The flag says whether it was created.
    ///
    /// # Errors
    /// As [`AgentKey::generate`], [`AgentKey::save_new`] and [`AgentKey::load`].
    pub fn load_or_create(path: &Path) -> Result<(Self, bool), KeyError> {
        if path
            .try_exists()
            .map_err(|e| KeyError::Io(path.to_owned(), e))?
        {
            return Ok((Self::load(path)?, false));
        }
        // Created by someone else in between: load theirs.
        let key = Self::generate()?;
        match key.save_new(path, false) {
            Ok(()) => Ok((key, true)),
            Err(KeyError::Exists(_)) => Ok((Self::load(path)?, false)),
            Err(e) => Err(e),
        }
    }

    /// The public key as tss-page expects it: `ed25519:<base64 of the 32 bytes>`.
    #[must_use]
    pub fn public_line(&self) -> String {
        let b64 =
            base64::engine::general_purpose::STANDARD.encode(self.0.verifying_key().to_bytes());
        format!("ed25519:{b64}")
    }

    /// Signs tss-page's challenge for `site_host`.
    #[must_use]
    pub fn sign_challenge(&self, nonce: &Nonce, site_host: &str) -> Signature {
        Signature::new(self.0.sign(&signature_payload(nonce, site_host)).to_bytes())
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.0.verifying_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_protocol::{Nonce, signature_payload};
    use ed25519_dalek::Verifier as _;

    fn nonce() -> Nonce {
        Nonce::new([7; 32])
    }

    #[test]
    fn public_line_format() {
        let key = AgentKey::generate().unwrap();
        let line = key.public_line();
        let b64 = line.strip_prefix("ed25519:").unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        assert_eq!(raw, key.verifying_key().to_bytes());
    }

    #[test]
    fn signature_verifies_for_the_same_host_only() {
        let key = AgentKey::generate().unwrap();
        let sig = key.sign_challenge(&nonce(), "tactical-stealth-squad.de");
        let sig = ed25519_dalek::Signature::from_bytes(sig.bytes());
        let vk = key.verifying_key();
        assert!(
            vk.verify(
                &signature_payload(&nonce(), "Tactical-Stealth-Squad.de"),
                &sig
            )
            .is_ok()
        );
        assert!(
            vk.verify(&signature_payload(&nonce(), "evil.example"), &sig)
                .is_err()
        );
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        let key = AgentKey::generate().unwrap();
        key.save_new(&path, false).unwrap();
        assert_eq!(
            AgentKey::load(&path).unwrap().public_line(),
            key.public_line()
        );
    }

    #[test]
    fn save_refuses_existing_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        AgentKey::generate()
            .unwrap()
            .save_new(&path, false)
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let err = AgentKey::generate()
            .unwrap()
            .save_new(&path, false)
            .unwrap_err();
        assert!(matches!(err, KeyError::Exists(_)));
        assert!(err.to_string().contains("--force"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn load_or_create_creates_once_then_keeps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        let (first, created) = AgentKey::load_or_create(&path).unwrap();
        assert!(created);
        let bytes = std::fs::read(&path).unwrap();
        let (again, created) = AgentKey::load_or_create(&path).unwrap();
        assert!(!created);
        assert_eq!(again.public_line(), first.public_line());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn load_or_create_reports_a_bad_existing_key() {
        // An existing file is loaded, never replaced, even when it isn't a key.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        crate::key::private_file::create(&path, b"not a key").unwrap();
        assert!(matches!(
            AgentKey::load_or_create(&path),
            Err(KeyError::Format(..))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), b"not a key");
    }

    #[cfg(unix)]
    #[test]
    fn force_replaces_and_stays_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        AgentKey::generate()
            .unwrap()
            .save_new(&path, false)
            .unwrap();
        let new = AgentKey::generate().unwrap();
        new.save_new(&path, true).unwrap();
        assert_eq!(
            AgentKey::load(&path).unwrap().public_line(),
            new.public_line()
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_group_readable_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        AgentKey::generate()
            .unwrap()
            .save_new(&path, false)
            .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            AgentKey::load(&path),
            Err(KeyError::NotPrivate(_))
        ));
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        let key = AgentKey::generate().unwrap();
        key.save_new(&path, false).unwrap();
        let pem = std::fs::read_to_string(&path).unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(!format!("{key:?}").contains(&body));
    }
}
