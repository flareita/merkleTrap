// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Post-quantum signatures for root records: OpenPGP v6 keys and detached
//! signatures through rPGP, with the rules of pqp.
//!
//! * Keys: v6 only, primary key ML-DSA-65+Ed25519, ML-DSA-87+Ed448 or
//!   SLH-DSA (RFC 9980), subkeys post-quantum too. Keys made by pqp work.
//! * Signatures: v6, detached, binary, SHA3, by the expected key, made while
//!   the key was valid. They verify with `pqp --verify` too.

use pgp::composed::{
    Deserializable, DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder,
    SignedPublicKey, SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{Signature, SignatureType, SignatureVersion};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, Password, SigningKey};
use rand::rngs::OsRng;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("OpenPGP: {0}")]
    Pgp(#[from] pgp::errors::Error),
    #[error("key refused: {0}")]
    Policy(String),
    #[error("bad signature: {0}")]
    Bad(String),
    #[error("wrong passphrase for the signing key")]
    Passphrase,
    #[error("cannot sign: {0}")]
    Sign(String),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Tolerated clock skew for signatures dated in the future, seconds.
const CLOCK_SKEW: u32 = 300;

/// Signature algorithms for new keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Suite {
    #[default]
    MlDsa65Ed25519,
    MlDsa87Ed448,
    SlhDsaShake128s,
    SlhDsaShake256s,
}

impl Suite {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "ml-dsa-65+ed25519" | "mldsa65" => Self::MlDsa65Ed25519,
            "ml-dsa-87+ed448" | "mldsa87" => Self::MlDsa87Ed448,
            "slh-dsa-shake-128s" | "slhdsa128s" => Self::SlhDsaShake128s,
            "slh-dsa-shake-256s" | "slhdsa256s" => Self::SlhDsaShake256s,
            _ => return None,
        })
    }

    fn key_type(self) -> KeyType {
        match self {
            Self::MlDsa65Ed25519 => KeyType::MlDsa65Ed25519,
            Self::MlDsa87Ed448 => KeyType::MlDsa87Ed448,
            Self::SlhDsaShake128s => KeyType::SlhDsaShake128s,
            Self::SlhDsaShake256s => KeyType::SlhDsaShake256s,
        }
    }

    fn hash(self) -> HashAlgorithm {
        match self {
            Self::MlDsa65Ed25519 | Self::SlhDsaShake128s => HashAlgorithm::Sha3_256,
            Self::MlDsa87Ed448 | Self::SlhDsaShake256s => HashAlgorithm::Sha3_512,
        }
    }
}

fn is_pq_signing(algorithm: PublicKeyAlgorithm) -> bool {
    matches!(
        algorithm,
        PublicKeyAlgorithm::MlDsa65Ed25519
            | PublicKeyAlgorithm::MlDsa87Ed448
            | PublicKeyAlgorithm::SlhDsaShake128s
            | PublicKeyAlgorithm::SlhDsaShake128f
            | PublicKeyAlgorithm::SlhDsaShake256s
    )
}

fn is_pq_kem(algorithm: PublicKeyAlgorithm) -> bool {
    matches!(
        algorithm,
        PublicKeyAlgorithm::MlKem768X25519 | PublicKeyAlgorithm::MlKem1024X448
    )
}

pub fn algorithm_name(algorithm: PublicKeyAlgorithm) -> String {
    match algorithm {
        PublicKeyAlgorithm::MlDsa65Ed25519 => "ML-DSA-65+Ed25519".into(),
        PublicKeyAlgorithm::MlDsa87Ed448 => "ML-DSA-87+Ed448".into(),
        PublicKeyAlgorithm::SlhDsaShake128s => "SLH-DSA-SHAKE-128s".into(),
        PublicKeyAlgorithm::SlhDsaShake128f => "SLH-DSA-SHAKE-128f".into(),
        PublicKeyAlgorithm::SlhDsaShake256s => "SLH-DSA-SHAKE-256s".into(),
        other => format!("{other:?}"),
    }
}

fn check_policy(cert: &SignedPublicKey) -> Result<()> {
    if cert.primary_key.version() != KeyVersion::V6 {
        return Err(Error::Policy("only OpenPGP v6 keys are accepted".into()));
    }
    let algorithm = cert.primary_key.algorithm();
    if !is_pq_signing(algorithm) {
        return Err(Error::Policy(format!(
            "primary key algorithm {} is not post-quantum (RFC 9980)",
            algorithm_name(algorithm)
        )));
    }
    for subkey in &cert.public_subkeys {
        let algorithm = subkey.key.algorithm();
        if !(is_pq_kem(algorithm) || is_pq_signing(algorithm)) {
            return Err(Error::Policy(format!(
                "subkey algorithm {} is not post-quantum (RFC 9980)",
                algorithm_name(algorithm)
            )));
        }
    }
    Ok(())
}

fn looks_armored(bytes: &[u8]) -> bool {
    bytes.trim_ascii_start().starts_with(b"-----BEGIN PGP")
}

/// The newest valid signature of `cert` satisfying `accept`, not dated after `now`.
fn newest(
    signatures: &[Signature],
    now: u32,
    accept: impl Fn(&Signature) -> bool,
) -> Option<&Signature> {
    signatures
        .iter()
        .filter(|sig| sig.created().is_some_and(|t| t.as_secs() <= now))
        .filter(|sig| accept(sig))
        .max_by_key(|sig| sig.created().map(|t| t.as_secs()))
}

fn now_secs() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX))
}

/// A public key that passed the policy and its self-signature checks.
#[derive(Clone, Debug)]
pub struct PublicKey {
    cert: SignedPublicKey,
}

/// A good signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    /// Signature creation time, seconds since the Unix epoch.
    pub created: u32,
}

impl PublicKey {
    /// Parse an armored or binary public key (a pqp `.asc` file works).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let cert = if looks_armored(bytes) {
            SignedPublicKey::from_armor_single(bytes)?.0
        } else {
            SignedPublicKey::from_bytes(bytes)?
        };
        Self::checked(cert)
    }

    fn checked(cert: SignedPublicKey) -> Result<Self> {
        cert.verify_bindings()
            .map_err(|e| Error::Policy(format!("invalid self-signatures: {e}")))?;
        check_policy(&cert)?;
        Ok(Self { cert })
    }

    /// Uppercase hex fingerprint.
    pub fn fingerprint(&self) -> String {
        self.cert
            .primary_key
            .fingerprint()
            .to_string()
            .to_uppercase()
    }

    pub fn algorithm(&self) -> String {
        algorithm_name(self.cert.primary_key.algorithm())
    }

    pub fn user_ids(&self) -> Vec<String> {
        self.cert
            .details
            .users
            .iter()
            .filter_map(|user| user.id.as_str().map(ToOwned::to_owned))
            .collect()
    }

    pub fn to_armored(&self) -> Result<String> {
        Ok(self.cert.to_armored_string(None.into())?)
    }

    fn direct_signature(&self, now: u32) -> Option<&Signature> {
        newest(&self.cert.details.direct_signatures, now, |sig| {
            sig.typ() == Some(SignatureType::Key) && sig.verify_key(&self.cert.primary_key).is_ok()
        })
    }

    fn is_revoked(&self) -> bool {
        self.cert.details.revocation_signatures.iter().any(|sig| {
            sig.typ() == Some(SignatureType::KeyRevocation)
                && sig.verify_key(&self.cert.primary_key).is_ok()
        })
    }

    /// Check a detached signature (binary or armored) over `data`.
    pub fn verify(&self, signature: &[u8], data: &[u8]) -> Result<Verified> {
        self.verify_at(signature, data, now_secs())
    }

    fn verify_at(&self, signature: &[u8], data: &[u8], now: u32) -> Result<Verified> {
        let bad = |why: &str| Err(Error::Bad(why.into()));
        let detached = if looks_armored(signature) {
            DetachedSignature::from_armor_single(signature)?.0
        } else {
            DetachedSignature::from_bytes(signature)?
        };
        let sig = &detached.signature;
        if sig.version() != SignatureVersion::V6 {
            return bad("not a v6 signature");
        }
        if sig.typ() != Some(SignatureType::Binary) {
            return bad("not a signature over binary data");
        }
        if !matches!(
            sig.hash_alg(),
            Some(HashAlgorithm::Sha3_256 | HashAlgorithm::Sha3_512)
        ) {
            return bad("hash is not SHA3");
        }
        let own = self.cert.primary_key.fingerprint();
        let issuers = sig.issuer_fingerprint();
        if issuers.is_empty() || issuers.iter().any(|issuer| **issuer != own) {
            return bad("made by another key");
        }
        detached
            .verify(&self.cert.primary_key, data)
            .map_err(|_| Error::Bad("does not match the data".into()))?;

        let Some(created) = sig.created().map(|t| t.as_secs()) else {
            return bad("no creation time");
        };
        if created > now.saturating_add(CLOCK_SKEW) {
            return bad("dated in the future");
        }
        if created < self.cert.primary_key.created_at().as_secs() {
            return bad("older than the key");
        }
        if let Some(duration) = sig.signature_expiration_time().map(|d| d.as_secs())
            && duration > 0
            && created.saturating_add(duration) <= now
        {
            return bad("expired");
        }
        if self.is_revoked() {
            return bad("the key is revoked");
        }
        let Some(direct) = self.direct_signature(now.max(created)) else {
            return bad("the key has no valid self-signature");
        };
        if !direct.key_flags().sign() {
            return bad("the key may not sign data");
        }
        let expiry = direct
            .key_expiration_time()
            .map(|d| d.as_secs())
            .filter(|secs| *secs > 0)
            .map(|secs| {
                self.cert
                    .primary_key
                    .created_at()
                    .as_secs()
                    .saturating_add(secs)
            });
        if expiry.is_some_and(|at| created >= at) {
            return bad("made after the key expired");
        }
        Ok(Verified { created })
    }
}

/// A secret key that passed the policy and its self-signature checks.
#[derive(Clone, Debug)]
pub struct SecretKey {
    key: SignedSecretKey,
}

impl SecretKey {
    /// A new signing-only key. `passphrase` protects it (AES-256-OCB with Argon2).
    pub fn generate(user_id: &str, suite: Suite, passphrase: Option<&str>) -> Result<Self> {
        let params = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(suite.key_type())
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id(user_id.to_string())
            .passphrase(passphrase.map(ToOwned::to_owned))
            .preferred_hash_algorithms(smallvec::smallvec![suite.hash()])
            .build()
            .map_err(|e| Error::Policy(format!("key parameters: {e}")))?;
        let key = params.generate(OsRng)?;
        let key = Self { key };
        PublicKey::checked(key.key.to_public_key())?;
        Ok(key)
    }

    /// Parse an armored or binary secret key (a pqp `.sec.asc` file works).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let key = if looks_armored(bytes) {
            SignedSecretKey::from_armor_single(bytes)?.0
        } else {
            SignedSecretKey::from_bytes(bytes)?
        };
        key.verify_bindings()
            .map_err(|e| Error::Policy(format!("invalid self-signatures: {e}")))?;
        check_policy(&key.to_public_key())?;
        Ok(Self { key })
    }

    pub fn public(&self) -> PublicKey {
        PublicKey {
            cert: self.key.to_public_key(),
        }
    }

    /// The key needs a passphrase to sign.
    pub fn is_protected(&self) -> bool {
        self.key.primary_key.secret_params().is_encrypted()
    }

    /// Whether `passphrase` unlocks the key, without signing anything.
    pub fn check_passphrase(&self, passphrase: Option<&str>) -> Result<()> {
        let password = passphrase.map_or_else(Password::empty, Password::from);
        self.key
            .primary_key
            .unlock(&password, |_, _| Ok(()))
            .map_err(|_| Error::Passphrase)?
            .map_err(|e| Error::Sign(e.to_string()))
    }

    pub fn to_armored(&self) -> Result<String> {
        Ok(self.key.to_armored_string(None.into())?)
    }

    /// A binary detached signature over `data`.
    pub fn sign(&self, passphrase: Option<&str>, data: &[u8]) -> Result<Vec<u8>> {
        let password = passphrase.map_or_else(Password::empty, Password::from);
        let key = &self.key.primary_key;
        let signature =
            DetachedSignature::sign_binary_data(OsRng, key, &password, key.hash_alg(), data)
                .map_err(|e| match self.check_passphrase(passphrase) {
                    Err(error) => error,
                    Ok(()) => Error::Sign(e.to_string()),
                })?;
        let mut out = Vec::new();
        signature.to_writer(&mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let key = SecretKey::generate("merkletrap test", Suite::default(), Some("pw")).unwrap();
        assert!(key.is_protected());
        let public = key.public();
        assert_eq!(public.fingerprint().len(), 64);
        let signature = key.sign(Some("pw"), b"record").unwrap();
        assert!(public.verify(&signature, b"record").is_ok());
        assert!(matches!(
            public.verify(&signature, b"other"),
            Err(Error::Bad(_))
        ));
        assert!(matches!(
            key.sign(Some("wrong"), b"record"),
            Err(Error::Passphrase)
        ));
        assert!(matches!(
            key.check_passphrase(Some("wrong")),
            Err(Error::Passphrase)
        ));
        assert!(key.check_passphrase(Some("pw")).is_ok());

        // Round trip through armor.
        let public = PublicKey::parse(public.to_armored().unwrap().as_bytes()).unwrap();
        assert!(public.verify(&signature, b"record").is_ok());
        let again = SecretKey::parse(key.to_armored().unwrap().as_bytes()).unwrap();
        assert_eq!(again.public().fingerprint(), public.fingerprint());

        // Another key is refused even with a valid signature.
        let other = SecretKey::generate("other", Suite::default(), None).unwrap();
        let foreign = other.sign(None, b"record").unwrap();
        assert!(public.verify(&foreign, b"record").is_err());

        // Future signatures are refused.
        assert!(public.verify_at(&signature, b"record", 0).is_err());
    }

    /// Keys from the RFC 9980 test vectors, as used by pqp.
    #[test]
    fn rfc_9980_sample_key() {
        let secret =
            SecretKey::parse(include_bytes!("../tests/v6-mldsa-65-sample-sk.asc")).unwrap();
        let public =
            PublicKey::parse(include_bytes!("../tests/v6-mldsa-65-sample-pk.asc")).unwrap();
        assert_eq!(secret.public().fingerprint(), public.fingerprint());
        assert_eq!(public.algorithm(), "ML-DSA-65+Ed25519");
        let signature = secret.sign(None, b"data").unwrap();
        assert!(public.verify(&signature, b"data").is_ok());
    }
}
