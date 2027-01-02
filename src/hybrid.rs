//! Scaffolding for hybrid (Ed25519 + ML-DSA-65) v2 signatures.
//!
//! Not yet used by commits, member lists, votes or server auth, so existing
//! formats are unchanged. The rules here follow Hybrid-PQ-Signatures-Proposal.md:
//! both halves must verify, signatures are bound to a domain tag, and the
//! encoding is canonical Base64 with exact lengths.
#![allow(dead_code)] // not called from production code until the board approves

use anyhow::{Result, anyhow, ensure};
use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const ED25519_PUBLIC_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_PUBLIC_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const MLDSA65_PRIVATE_LEN: usize = 4032;

/// identity.key v2: magic, version, Ed25519 seed, ML-DSA-65 private key (FIPS 204 expanded form), ML-DSA-65 public key, SHA-256 checksum.
pub const KEY_FILE_MAGIC: &[u8; 4] = b"PVK2";
pub const KEY_FILE_VERSION: u8 = 1;
pub const ED25519_SEED_LEN: usize = 32;
pub const KEY_FILE_CHECKSUM_LEN: usize = 32;
pub const KEY_FILE_LEN: usize =
    4 + 1 + ED25519_SEED_LEN + MLDSA65_PRIVATE_LEN + MLDSA65_PUBLIC_LEN + KEY_FILE_CHECKSUM_LEN;

pub const TAG_ED25519: &str = "ed25519";
pub const TAG_MLDSA65: &str = "mldsa65";

// Hybrid domains are v3. Classical signatures keep their v1/v2 tags:
// COMMIT:v2, MEMBERS:v1, PROPOSAL-VOTE:v1, PUSH:v2, MERGE:v2.
pub const DOMAIN_COMMIT: &str = "PROTOVCS:COMMIT:v3";
pub const DOMAIN_MEMBERS: &str = "PROTOVCS:MEMBERS:v3";
pub const DOMAIN_VOTE: &str = "PROTOVCS:PROPOSAL-VOTE:v3";
pub const DOMAIN_PUSH: &str = "PROTOVCS:PUSH:v3";
pub const DOMAIN_MERGE: &str = "PROTOVCS:MERGE:v3";

const FINGERPRINT_DOMAIN: &[u8] = b"PROTOVCS:FINGERPRINT:v2\0";

/// Both halves of a hybrid identity. Seeds come from the key file.
pub struct HybridKeyPair {
    ed: SigningKey,
    pq: PqdsaKeyPair,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublicKey {
    pub ed: [u8; ED25519_PUBLIC_LEN],
    pub pq: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed: [u8; ED25519_SIG_LEN],
    pub pq: Vec<u8>,
}

impl HybridKeyPair {
    /// Rebuild both halves from their 32-byte seeds. The same seeds always give the same keys.
    pub fn from_seeds(ed_seed: &[u8; 32], pq_seed: &[u8; 32]) -> Result<Self> {
        let pq = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, pq_seed)
            .map_err(|_| anyhow!("ML-DSA-65 key generation failed"))?;
        Ok(Self {
            ed: SigningKey::from_bytes(ed_seed),
            pq,
        })
    }

    pub fn public(&self) -> HybridPublicKey {
        HybridPublicKey {
            ed: self.ed.verifying_key().to_bytes(),
            pq: self.pq.public_key().as_ref().to_vec(),
        }
    }

    pub fn sign(&self, domain: &str, message: &[u8]) -> Result<HybridSignature> {
        let signed = signed_bytes(domain, message);
        let ed = self.ed.sign(&signed).to_bytes();
        let mut pq = vec![0u8; MLDSA65_SIG_LEN];
        let used = self
            .pq
            .sign(&signed, &mut pq)
            .map_err(|_| anyhow!("ML-DSA-65 signing failed"))?;
        ensure!(used == MLDSA65_SIG_LEN, "unexpected ML-DSA-65 signature length");
        Ok(HybridSignature { ed, pq })
    }
}

impl HybridKeyPair {
    /// A new random identity: random Ed25519 seed, fresh ML-DSA-65 key from the library's FIPS 204 generator.
    pub fn generate() -> Result<Self> {
        let mut ed_seed = [0u8; ED25519_SEED_LEN];
        rand::rngs::OsRng.fill_bytes(&mut ed_seed);
        let pair = Self::with_ed25519_seed(&ed_seed);
        ed_seed.zeroize();
        pair
    }

    /// Keep an existing Ed25519 identity and add a new ML-DSA-65 key. The Ed25519 public key is unchanged.
    pub fn with_ed25519_seed(ed_seed: &[u8; ED25519_SEED_LEN]) -> Result<Self> {
        let ed = SigningKey::from_bytes(ed_seed);
        let pq = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| anyhow!("ML-DSA-65 key generation failed"))?;
        Ok(Self { ed, pq })
    }

    /// The Ed25519 half, which existing code still uses for signing.
    pub fn ed25519_signing_key(&self) -> SigningKey {
        self.ed.clone()
    }

    /// Serialize as identity.key v2. The result holds secret key material, so the
    /// caller must store it with private-file permissions.
    pub fn to_key_file(&self) -> Result<Zeroizing<Vec<u8>>> {
        let private = self
            .pq
            .private_key()
            .as_raw_bytes()
            .map_err(|_| anyhow!("cannot export the ML-DSA-65 private key"))?;
        ensure!(
            private.as_ref().len() == MLDSA65_PRIVATE_LEN,
            "unexpected ML-DSA-65 private key length"
        );
        let mut ed_seed = self.ed.to_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(KEY_FILE_LEN));
        out.extend_from_slice(KEY_FILE_MAGIC);
        out.push(KEY_FILE_VERSION);
        out.extend_from_slice(&ed_seed);
        out.extend_from_slice(private.as_ref());
        drop(private);
        out.extend_from_slice(self.pq.public_key().as_ref());
        let checksum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &out);
        out.extend_from_slice(checksum.as_ref());
        ed_seed.zeroize();
        Ok(out)
    }

    /// Load identity.key v2. Rejects the legacy 32-byte file, a wrong magic or
    /// version, a wrong length, a bad checksum, and a stored public key that does
    /// not match the private key.
    pub fn from_key_file(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() != ED25519_SEED_LEN,
            "legacy 32-byte identity.key found; migrate to identity.key v2"
        );
        ensure!(bytes.len() == KEY_FILE_LEN, "identity.key v2 has the wrong length");
        ensure!(&bytes[..4] == KEY_FILE_MAGIC, "not an identity.key v2 file");
        ensure!(bytes[4] == KEY_FILE_VERSION, "unsupported identity.key version {}", bytes[4]);
        let payload_len = KEY_FILE_LEN - KEY_FILE_CHECKSUM_LEN;
        let (payload, stored_checksum) = bytes.split_at(payload_len);
        let actual_checksum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, payload);
        ensure!(
            actual_checksum.as_ref() == stored_checksum,
            "identity.key v2 checksum mismatch"
        );
        let seed_end = 5 + ED25519_SEED_LEN;
        let private_end = seed_end + MLDSA65_PRIVATE_LEN;
        let mut ed_seed: [u8; ED25519_SEED_LEN] = payload[5..seed_end].try_into()?;
        let pq = PqdsaKeyPair::from_raw_private_key(&ML_DSA_65_SIGNING, &payload[seed_end..private_end])
            .map_err(|_| anyhow!("invalid ML-DSA-65 private key in identity.key"))?;
        ensure!(
            pq.public_key().as_ref() == &payload[private_end..],
            "ML-DSA-65 public key does not match the private key"
        );
        let ed = SigningKey::from_bytes(&ed_seed);
        ed_seed.zeroize();
        Ok(Self { ed, pq })
    }
}

impl HybridPublicKey {
    /// Domain-separated SHA-256 of both public keys, as 64 lowercase hex characters.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(FINGERPRINT_DOMAIN);
        hasher.update(self.ed);
        hasher.update(&self.pq);
        hex::encode(hasher.finalize())
    }
}

/// Check an ML-DSA-65 signature alone, over the exact bytes the caller signed.
pub fn verify_mldsa65(public: &[u8], message: &[u8], sig: &[u8]) -> Result<()> {
    ensure!(
        public.len() == MLDSA65_PUBLIC_LEN && sig.len() == MLDSA65_SIG_LEN,
        "bad ML-DSA-65 length"
    );
    UnparsedPublicKey::new(&ML_DSA_65, public)
        .verify(message, sig)
        .map_err(|_| anyhow!("bad ML-DSA-65 signature"))
}

/// Valid only if both the Ed25519 and the ML-DSA-65 signature verify.
pub fn verify(
    key: &HybridPublicKey,
    domain: &str,
    message: &[u8],
    sig: &HybridSignature,
) -> Result<()> {
    ensure!(key.pq.len() == MLDSA65_PUBLIC_LEN, "bad ML-DSA-65 public key length");
    ensure!(sig.pq.len() == MLDSA65_SIG_LEN, "bad ML-DSA-65 signature length");
    let signed = signed_bytes(domain, message);
    VerifyingKey::from_bytes(&key.ed)?.verify_strict(&signed, &Signature::from_bytes(&sig.ed))?;
    UnparsedPublicKey::new(&ML_DSA_65, &key.pq)
        .verify(&signed, &sig.pq)
        .map_err(|_| anyhow!("bad ML-DSA-65 signature"))
}

/// Domain tag, a NUL byte, then the message, so a signature made for one purpose
/// cannot be replayed for another.
fn signed_bytes(domain: &str, message: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(domain.len() + 1 + message.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(message);
    bytes
}

/// Encode as `tag:base64`, for example `mldsa65:...`.
pub fn encode_tagged(tag: &str, bytes: &[u8]) -> String {
    format!("{tag}:{}", STANDARD.encode(bytes))
}

/// Decode `tag:base64` strictly: the tag must match, the Base64 must be canonical,
/// and the decoded length must be exact.
pub fn decode_tagged(tag: &str, text: &str, expected_len: usize) -> Result<Vec<u8>> {
    let body = text
        .strip_prefix(tag)
        .and_then(|rest| rest.strip_prefix(':'))
        .ok_or_else(|| anyhow!("expected a {tag}: value"))?;
    let bytes = STANDARD
        .decode(body)
        .map_err(|e| anyhow!("invalid base64: {e}"))?;
    ensure!(STANDARD.encode(&bytes) == body, "non-canonical base64");
    ensure!(bytes.len() == expected_len, "wrong decoded length for {tag}");
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn keys() -> HybridKeyPair {
        HybridKeyPair::from_seeds(&[7u8; 32], &[9u8; 32]).unwrap()
    }

    #[test]
    fn sign_then_verify() {
        let k = keys();
        let sig = k.sign(DOMAIN_COMMIT, b"commit body").unwrap();
        verify(&k.public(), DOMAIN_COMMIT, b"commit body", &sig).unwrap();
    }

    #[test]
    fn same_seeds_give_same_public_key() {
        assert_eq!(keys().public(), keys().public());
    }

    #[test]
    fn tampered_ed25519_half_is_rejected() {
        let k = keys();
        let mut sig = k.sign(DOMAIN_VOTE, b"vote").unwrap();
        sig.ed[0] ^= 1;
        assert!(verify(&k.public(), DOMAIN_VOTE, b"vote", &sig).is_err());
    }

    #[test]
    fn tampered_ml_dsa_half_is_rejected() {
        let k = keys();
        let mut sig = k.sign(DOMAIN_VOTE, b"vote").unwrap();
        sig.pq[0] ^= 1;
        assert!(verify(&k.public(), DOMAIN_VOTE, b"vote", &sig).is_err());
    }

    #[test]
    fn signature_is_bound_to_its_domain() {
        let k = keys();
        let sig = k.sign(DOMAIN_VOTE, b"payload").unwrap();
        assert!(verify(&k.public(), DOMAIN_COMMIT, b"payload", &sig).is_err());
        let v1 = k.sign("PROTOVCS:MEMBERS:v1", b"payload").unwrap();
        assert!(verify(&k.public(), DOMAIN_MEMBERS, b"payload", &v1).is_err());
    }

    #[test]
    fn domain_tags_are_distinct_v3_values() {
        let tags = [DOMAIN_COMMIT, DOMAIN_MEMBERS, DOMAIN_VOTE, DOMAIN_PUSH, DOMAIN_MERGE];
        for (i, a) in tags.iter().enumerate() {
            assert!(a.ends_with(":v3"));
            for b in &tags[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn fingerprint_is_64_hex_and_separates_keys() {
        let a = keys().public().fingerprint();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        let other = HybridKeyPair::from_seeds(&[8u8; 32], &[9u8; 32])
            .unwrap()
            .public()
            .fingerprint();
        assert_ne!(a, other);
    }

    #[test]
    fn tagged_base64_round_trips() {
        let bytes = vec![0xabu8; ED25519_SIG_LEN];
        let text = encode_tagged(TAG_ED25519, &bytes);
        assert!(text.starts_with("ed25519:"));
        assert_eq!(decode_tagged(TAG_ED25519, &text, ED25519_SIG_LEN).unwrap(), bytes);
    }

    #[test]
    fn tagged_base64_rejects_bad_input() {
        let bytes = vec![0xabu8; ED25519_SIG_LEN];
        let good = encode_tagged(TAG_ED25519, &bytes);
        // wrong tag
        assert!(decode_tagged(TAG_MLDSA65, &good, ED25519_SIG_LEN).is_err());
        // wrong length
        assert!(decode_tagged(TAG_ED25519, &good, ED25519_SIG_LEN + 1).is_err());
        // embedded whitespace
        let spaced = format!("ed25519:{} ", &good["ed25519:".len()..]);
        assert!(decode_tagged(TAG_ED25519, &spaced, ED25519_SIG_LEN).is_err());
        // non-canonical: same length, but the unused trailing bits of the last
        // data character are set, so re-encoding gives different text
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let body = &good["ed25519:".len()..];
        let mut chars: Vec<u8> = body.bytes().collect();
        let last = chars.len() - 3; // final data char: its low 4 bits are unused padding
        let index = ALPHABET.iter().position(|&c| c == chars[last]).unwrap();
        chars[last] = ALPHABET[index ^ 1];
        let tampered = String::from_utf8(chars).unwrap();
        assert!(decode_tagged(TAG_ED25519, &format!("ed25519:{tampered}"), ED25519_SIG_LEN).is_err());
    }

    /// Recompute the trailing checksum so a test can reach the check after it.
    fn refresh_checksum(file: &mut [u8]) {
        let payload_len = KEY_FILE_LEN - KEY_FILE_CHECKSUM_LEN;
        let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &file[..payload_len]);
        file[payload_len..].copy_from_slice(sum.as_ref());
    }

    #[test]
    fn key_file_round_trips_and_keeps_signing() {
        let k = HybridKeyPair::generate().unwrap();
        let file = k.to_key_file().unwrap();
        assert_eq!(file.len(), KEY_FILE_LEN);
        let loaded = HybridKeyPair::from_key_file(&file).unwrap();
        assert_eq!(loaded.public(), k.public());
        let sig = loaded.sign(DOMAIN_VOTE, b"vote").unwrap();
        verify(&k.public(), DOMAIN_VOTE, b"vote", &sig).unwrap();
    }

    #[test]
    fn key_file_rejects_legacy_and_malformed_files() {
        let k = HybridKeyPair::generate().unwrap();
        let file = k.to_key_file().unwrap();
        // legacy identity.key: 32 raw Ed25519 bytes
        assert!(HybridKeyPair::from_key_file(&[0u8; 32]).is_err());
        // wrong magic
        let mut bad_magic = file.to_vec();
        bad_magic[0] ^= 1;
        assert!(HybridKeyPair::from_key_file(&bad_magic).is_err());
        // unknown version
        let mut bad_version = file.to_vec();
        bad_version[4] = 2;
        assert!(HybridKeyPair::from_key_file(&bad_version).is_err());
        // truncated
        assert!(HybridKeyPair::from_key_file(&file[..file.len() - 1]).is_err());
        // public key that no longer matches the private key
        let mut bad_pub = file.to_vec();
        bad_pub[KEY_FILE_LEN - KEY_FILE_CHECKSUM_LEN - 1] ^= 1;
        refresh_checksum(&mut bad_pub);
        let err = HybridKeyPair::from_key_file(&bad_pub).err().unwrap();
        assert!(err.to_string().contains("does not match"), "{err}");
        // tampered Ed25519 seed (caught by checksum)
        let mut bad_seed = file.to_vec();
        bad_seed[5] ^= 1;
        assert!(HybridKeyPair::from_key_file(&bad_seed).is_err());
        // tampered checksum
        let mut bad_checksum = file.to_vec();
        bad_checksum[KEY_FILE_LEN - 1] ^= 1;
        assert!(HybridKeyPair::from_key_file(&bad_checksum).is_err());
    }

    #[test]
    fn key_file_rejects_tampered_private_key() {
        let k = HybridKeyPair::generate().unwrap();
        let file = k.to_key_file().unwrap();
        let mut bad = file.to_vec();
        bad[5 + ED25519_SEED_LEN + 100] ^= 1;
        refresh_checksum(&mut bad);
        assert!(HybridKeyPair::from_key_file(&bad).is_err());
    }
}
