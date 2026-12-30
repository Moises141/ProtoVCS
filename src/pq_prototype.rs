//! Prototype, built only for tests: Ed25519 + ML-DSA-65 hybrid signatures tried
//! against the real commit, vote and request formats. It changes no behaviour.
//! Run: cargo test --release pq_prototype -- --nocapture

use crate::objects::{Commit, Person};
use crate::proposals::Vote;
use crate::remote::MAX_RESPONSE_BYTES;
use crate::server::{MAX_MERGE_BYTES, MAX_VOTE_BYTES, Signed};
use anyhow::{Result, anyhow, ensure};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use ed25519_dalek::{Signature, Signer, SigningKey};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::time::Instant;

const ED_SIG: usize = 64;
const PQ_SIG: usize = 3309;
const PQ_KEY: usize = 1952;

struct Hybrid {
    ed: SigningKey,
    pq: PqdsaKeyPair,
}

impl Hybrid {
    /// Two independent random seeds; one is never reused for the other.
    fn generate() -> Result<Self> {
        let mut seeds = [[0u8; 32]; 2];
        for seed in &mut seeds {
            rand::rngs::OsRng.fill_bytes(seed);
        }
        Ok(Hybrid {
            ed: SigningKey::from_bytes(&seeds[0]),
            pq: PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seeds[1])
                .map_err(|e| anyhow!("{e}"))?,
        })
    }

    /// Ed25519 public key followed by the ML-DSA-65 public key.
    fn public(&self) -> Vec<u8> {
        let mut key = self.ed.verifying_key().to_bytes().to_vec();
        key.extend_from_slice(self.pq.public_key().as_ref());
        key
    }

    /// A 64-character name for the key pair, the same length as today's keys.
    fn fingerprint(&self) -> String {
        hex::encode(Sha256::digest(self.public()))
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut signature = self.ed.sign(message).to_bytes().to_vec();
        let mut pq = vec![0; PQ_SIG];
        let used = self.pq.sign(message, &mut pq).map_err(|_| anyhow!("ML-DSA signing failed"))?;
        ensure!(used == PQ_SIG, "unexpected signature length");
        signature.extend(pq);
        Ok(signature)
    }
}

/// Both signatures must be valid.
fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    ensure!(public.len() == 32 + PQ_KEY, "bad key length");
    ensure!(signature.len() == ED_SIG + PQ_SIG, "bad signature length");
    let ed_key = ed25519_dalek::VerifyingKey::from_bytes(&public[..32].try_into()?)?;
    ed_key.verify_strict(message, &Signature::from_slice(&signature[..ED_SIG])?)?;
    UnparsedPublicKey::new(&ML_DSA_65, &public[32..])
        .verify(message, &signature[ED_SIG..])
        .map_err(|_| anyhow!("bad ML-DSA signature"))
}

fn commit(key: String) -> Commit {
    let person = Person {
        name: "Test User".into(),
        email: "test@example.com".into(),
        key: Some(key),
        time: 1_800_000_000,
        offset: 0,
    };
    Commit {
        tree: "a".repeat(64),
        parents: vec!["b".repeat(64)],
        author: person.clone(),
        committer: person,
        message: "A typical commit message".into(),
        signature: String::new(),
    }
}

fn vote(voter: String, comment: String) -> Vote {
    Vote {
        tip: "a".repeat(64),
        root: "b".repeat(64),
        approve: true,
        time: 1_800_000_000_000,
        voter,
        comment,
        signature: String::new(),
    }
}

#[test]
fn hybrid_signs_commits_and_votes_and_needs_both_halves() -> Result<()> {
    let key = Hybrid::generate()?;
    let other = Hybrid::generate()?;
    for message in [
        commit(key.fingerprint()).signing_bytes(),
        vote(key.fingerprint(), String::new()).message()?,
    ] {
        let signature = key.sign(&message)?;
        verify(&key.public(), &message, &signature)?;
        assert!(verify(&other.public(), &message, &signature).is_err());
        let mut changed = message.clone();
        changed[0] ^= 1;
        assert!(verify(&key.public(), &changed, &signature).is_err());
        for broken in [0, ED_SIG] {
            let mut bad = signature.clone();
            bad[broken] ^= 1;
            assert!(verify(&key.public(), &message, &bad).is_err());
        }
        assert!(verify(&key.public(), &message, &signature[..ED_SIG]).is_err());
    }
    Ok(())
}

#[test]
fn todays_code_rejects_hybrid_signatures() -> Result<()> {
    let key = Hybrid::generate()?;
    let mut c = commit(hex::encode(key.ed.verifying_key().to_bytes()));
    c.signature = hex::encode(key.sign(&c.signing_bytes())?);
    let parsed = Commit::parse(&c.encode())?;
    assert!(parsed.verify_signature().is_err(), "the object parses but cannot verify");

    let mut v = vote(c.committer.key.clone().unwrap_or_default(), String::new());
    v.signature = hex::encode(key.sign(&v.message()?)?);
    assert!(v.verify().is_err());
    Ok(())
}

#[test]
fn measure_sizes_against_limits() -> Result<()> {
    let key = Hybrid::generate()?;
    let inline = hex::encode(key.public());
    let short = key.fingerprint();
    let sig = hex::encode(key.sign(b"size probe")?);

    let file = std::env::temp_dir().join(&inline);
    let long_name = std::fs::write(&file, b"x");
    println!("full key as file name ({} chars): {}", inline.len(),
        long_name.err().map_or("accepted".into(), |e| e.to_string()));

    let ed = SigningKey::from_bytes(&[7; 32]);
    let old_key = hex::encode(ed.verifying_key().to_bytes());
    let old_sig = "0".repeat(ED_SIG * 2);
    for (label, id, signature) in [
        ("today", &old_key, &old_sig),
        ("hybrid, fingerprint", &short, &sig),
        ("hybrid, full key", &inline, &sig),
    ] {
        let mut c = commit(id.clone());
        c.signature = signature.clone();
        let mut v = vote(id.clone(), String::new());
        v.signature = signature.clone();
        let mut long = vote(id.clone(), "\"".repeat(2000));
        long.signature = signature.clone();
        let mut control = vote(id.clone(), "\u{1}".repeat(2000));
        control.signature = signature.clone();
        let mut merge = Signed::new("MERGE", &"b".repeat(64), &"a".repeat(64), &ed);
        merge.key = id.clone();
        merge.signature = signature.clone();
        let (vote_len, merge_len) = (serde_json::to_vec(&v)?.len(), serde_json::to_vec(&merge)?.len());
        // /info sends every approval record, each as a JSON string.
        let record = serde_json::to_string(&serde_json::json!({
            "previous": "c".repeat(64), "tip": v.tip, "members": v.root, "votes": [v],
        }))?;
        let sent = serde_json::to_string(&record)?.len() + 1;
        println!("\n{label}: commit {} B, vote {vote_len} B, merge request {merge_len} B (limit {MAX_MERGE_BYTES})",
            c.encode().len());
        println!("  vote with 2000-byte comment: {} B quoted, {} B control chars (limit {MAX_VOTE_BYTES})",
            serde_json::to_vec(&long)?.len(), serde_json::to_vec(&control)?.len());
        println!("  one-vote approvals before /info passes {} MiB: about {}",
            MAX_RESPONSE_BYTES / 1024 / 1024, MAX_RESPONSE_BYTES / sent);
    }
    Ok(())
}

#[test]
fn measure_speed() -> Result<()> {
    let key = Hybrid::generate()?;
    let public = key.public();
    let message = commit(key.fingerprint()).signing_bytes();
    const N: u32 = 500;
    let start = Instant::now();
    for _ in 0..N {
        key.sign(&message)?;
    }
    let signing = start.elapsed() / N;
    let signature = key.sign(&message)?;
    let start = Instant::now();
    for _ in 0..N {
        verify(&public, &message, &signature)?;
    }
    println!("hybrid sign {signing:?}, verify {:?}", start.elapsed() / N);
    Ok(())
}
