//! Cryptography for p2p-voicechats.
//!
//! Security model (see `ARCHITECTURE.md` §5):
//!
//! * Every user has a long-term **identity**: an Ed25519 signing keypair (used
//!   to authenticate to the server via challenge-response) and an X25519
//!   key-agreement keypair (used to receive sealed channel keys). Private keys
//!   never leave the client.
//! * Each channel has a symmetric **epoch key**. Messages are AEAD-encrypted
//!   under the current epoch key. The server only ever stores ciphertext.
//! * An epoch key is distributed to a member by **sealing** it to that member's
//!   X25519 public key (anonymous-sender sealed box). The server stores the
//!   wrapped blobs and serves each member only their own.
//! * Membership changes rotate the epoch, which is how "new members see history
//!   from join onward" is enforced: pre-join messages live under an epoch whose
//!   key was never sealed to the newcomer.
//!
//! What this protects against: a passive / honest-but-curious server operator
//! who is not a channel member learns nothing about message content. What it
//! does NOT protect against: an active operator substituting public keys in the
//! directory (MITM) — mitigated out-of-band by fingerprint verification
//! (`PublicIdentity::fingerprint`).

use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};
use zeroize::Zeroize;

mod b64 {
    use super::{Error, B64};
    use base64::Engine as _;
    pub fn enc(bytes: &[u8]) -> String {
        B64.encode(bytes)
    }
    pub fn dec32(s: &str) -> Result<[u8; 32], Error> {
        let v = B64.decode(s).map_err(|_| Error::Encoding)?;
        v.try_into().map_err(|_| Error::Encoding)
    }
    pub fn dec(s: &str) -> Result<Vec<u8>, Error> {
        B64.decode(s).map_err(|_| Error::Encoding)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid signature")]
    Signature,
    #[error("malformed encoding")]
    Encoding,
    #[error("malformed key material")]
    KeyMaterial,
}

/// The public half of a user's identity, safe to publish in the server directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    pub ed25519: [u8; 32],
    pub x25519: [u8; 32],
}

impl PublicIdentity {
    pub fn ed25519_b64(&self) -> String {
        b64::enc(&self.ed25519)
    }
    pub fn x25519_b64(&self) -> String {
        b64::enc(&self.x25519)
    }
    pub fn from_b64(ed25519: &str, x25519: &str) -> Result<Self, Error> {
        Ok(Self {
            ed25519: b64::dec32(ed25519)?,
            x25519: b64::dec32(x25519)?,
        })
    }
    /// Short human-comparable fingerprint for out-of-band MITM verification.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"p2pvc-identity-v1");
        h.update(self.ed25519);
        h.update(self.x25519);
        let digest = h.finalize();
        digest[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// A user's full identity. The secret keys are zeroized on drop.
pub struct Identity {
    signing: SigningKey,
    x_secret: XSecret,
}

impl Identity {
    /// Generate a fresh identity from the OS CSPRNG.
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let x_secret = XSecret::from(seed);
        seed.zeroize();
        Self { signing, x_secret }
    }

    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            ed25519: self.signing.verifying_key().to_bytes(),
            x25519: XPublicKey::from(&self.x_secret).to_bytes(),
        }
    }

    /// Sign a server-issued challenge (proves possession of the identity key).
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    /// Serialize the private identity for storage in the OS keystore.
    /// Layout: 32-byte Ed25519 seed || 32-byte X25519 scalar (both base64).
    pub fn export_b64(&self) -> String {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&self.signing.to_bytes());
        buf[32..].copy_from_slice(&self.x_secret.to_bytes());
        let s = b64::enc(&buf);
        buf.zeroize();
        s
    }

    pub fn import_b64(s: &str) -> Result<Self, Error> {
        let bytes = b64::dec(s)?;
        if bytes.len() != 64 {
            return Err(Error::KeyMaterial);
        }
        let mut ed = [0u8; 32];
        let mut xs = [0u8; 32];
        ed.copy_from_slice(&bytes[..32]);
        xs.copy_from_slice(&bytes[32..]);
        let identity = Self {
            signing: SigningKey::from_bytes(&ed),
            x_secret: XSecret::from(xs),
        };
        ed.zeroize();
        xs.zeroize();
        Ok(identity)
    }
}

/// Verify a challenge signature against a published Ed25519 public key.
/// Used server-side; no secret material involved.
pub fn verify_signature(ed25519_pub: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(ed25519_pub) else {
        return false;
    };
    vk.verify(message, &ed25519_dalek::Signature::from_bytes(signature))
        .is_ok()
}

// ---------------------------------------------------------------------------
// Sealed box: anonymous-sender public-key encryption (libsodium-style).
// Output = ephemeral_pk (32 bytes) || XChaCha20Poly1305 ciphertext.
// ---------------------------------------------------------------------------

fn sealed_box_kdf(shared: &[u8; 32], eph_pk: &[u8; 32], recipient_pk: &[u8; 32]) -> ([u8; 32], [u8; 24]) {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pk);
    salt[32..].copy_from_slice(recipient_pk);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut key = [0u8; 32];
    hk.expand(b"p2pvc-sealedbox-v1-key", &mut key)
        .expect("hkdf key");
    // Nonce is deterministic from the ephemeral/recipient pair; the ephemeral
    // key is fresh per call, so the (key, nonce) pair never repeats.
    let mut nonce = [0u8; 24];
    let mut h = Sha256::new();
    h.update(b"p2pvc-sealedbox-v1-nonce");
    h.update(eph_pk);
    h.update(recipient_pk);
    nonce.copy_from_slice(&h.finalize()[..24]);
    (key, nonce)
}

/// Seal `plaintext` to a recipient's X25519 public key. Anyone can do this with
/// only the public key; only the holder of the matching secret can open it.
pub fn seal(recipient_x25519_pub: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut eph_seed = [0u8; 32];
    OsRng.fill_bytes(&mut eph_seed);
    let eph_secret = XSecret::from(eph_seed);
    eph_seed.zeroize();
    let eph_pk = XPublicKey::from(&eph_secret).to_bytes();
    let recipient = XPublicKey::from(*recipient_x25519_pub);
    let shared = eph_secret.diffie_hellman(&recipient).to_bytes();
    let (key, nonce) = sealed_box_kdf(&shared, &eph_pk, recipient_x25519_pub);
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext)
        .expect("seal encrypt");
    let mut out = Vec::with_capacity(32 + ct.len());
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(&ct);
    out
}

/// Open a sealed box with the recipient's identity.
pub fn unseal(identity: &Identity, sealed: &[u8]) -> Result<Vec<u8>, Error> {
    if sealed.len() < 32 {
        return Err(Error::Encoding);
    }
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&sealed[..32]);
    let recipient_pk = XPublicKey::from(&identity.x_secret).to_bytes();
    let shared = identity
        .x_secret
        .diffie_hellman(&XPublicKey::from(eph_pk))
        .to_bytes();
    let (key, nonce) = sealed_box_kdf(&shared, &eph_pk, &recipient_pk);
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    cipher
        .decrypt(XNonce::from_slice(&nonce), &sealed[32..])
        .map_err(|_| Error::Decrypt)
}

// ---------------------------------------------------------------------------
// Channel message encryption under a per-epoch symmetric key.
// ---------------------------------------------------------------------------

/// A symmetric channel epoch key. Zeroized on drop. Distribute by sealing
/// `as_bytes()` to each member's X25519 public key.
pub struct ChannelKey([u8; 32]);

impl Drop for ChannelKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Ciphertext + the random nonce it was produced with.
pub struct SealedMessage {
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl ChannelKey {
    pub fn generate() -> Self {
        let mut k = [0u8; 32];
        OsRng.fill_bytes(&mut k);
        Self(k)
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encrypt a message. The channel id and epoch are bound as associated data
    /// so a ciphertext cannot be replayed into a different channel/epoch.
    pub fn encrypt(&self, channel_id: &str, epoch: u64, plaintext: &[u8]) -> SealedMessage {
        let cipher = XChaCha20Poly1305::new(self.0.as_ref().into());
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let aad = Self::aad(channel_id, epoch);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .expect("message encrypt");
        SealedMessage { nonce, ciphertext }
    }

    pub fn decrypt(
        &self,
        channel_id: &str,
        epoch: u64,
        nonce: &[u8; 24],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let cipher = XChaCha20Poly1305::new(self.0.as_ref().into());
        let aad = Self::aad(channel_id, epoch);
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Decrypt)
    }

    fn aad(channel_id: &str, epoch: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(channel_id.len() + 9);
        aad.extend_from_slice(channel_id.as_bytes());
        aad.push(0);
        aad.extend_from_slice(&epoch.to_be_bytes());
        aad
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_export_roundtrip_preserves_public_keys() {
        let id = Identity::generate();
        let exported = id.export_b64();
        let restored = Identity::import_b64(&exported).unwrap();
        assert_eq!(id.public(), restored.public());
    }

    #[test]
    fn signature_verifies_with_published_key_and_rejects_tampering() {
        let id = Identity::generate();
        let pubid = id.public();
        let challenge = b"server-nonce-1234";
        let sig = id.sign(challenge);
        assert!(verify_signature(&pubid.ed25519, challenge, &sig));
        assert!(!verify_signature(&pubid.ed25519, b"different", &sig));
        let other = Identity::generate().public();
        assert!(!verify_signature(&other.ed25519, challenge, &sig));
    }

    #[test]
    fn sealed_box_roundtrips_for_recipient_only() {
        let recipient = Identity::generate();
        let secret = b"32-byte channel epoch key here!!";
        let sealed = seal(&recipient.public().x25519, secret);
        // ephemeral pk prefix + ciphertext + tag, never the plaintext.
        assert!(sealed.len() > 32 + secret.len());
        assert_eq!(unseal(&recipient, &sealed).unwrap(), secret);

        let stranger = Identity::generate();
        assert!(matches!(unseal(&stranger, &sealed), Err(Error::Decrypt)));
    }

    #[test]
    fn epoch_key_distribution_then_message_decrypt() {
        // Sender generates an epoch key, seals it to a member, member opens it
        // and decrypts a message — the full chat data path.
        let member = Identity::generate();
        let key = ChannelKey::generate();
        let wrapped = seal(&member.public().x25519, key.as_bytes());

        let msg = "gg, that was a clutch round".as_bytes();
        let sealed = key.encrypt("chan-1", 3, msg);

        let unwrapped = unseal(&member, &wrapped).unwrap();
        let member_key = ChannelKey::from_bytes(unwrapped.try_into().unwrap());
        let plain = member_key
            .decrypt("chan-1", 3, &sealed.nonce, &sealed.ciphertext)
            .unwrap();
        assert_eq!(plain, msg);
    }

    #[test]
    fn message_is_bound_to_channel_and_epoch() {
        let key = ChannelKey::generate();
        let sealed = key.encrypt("chan-1", 3, b"hello");
        // Wrong epoch or channel must fail the AEAD tag check.
        assert!(key.decrypt("chan-1", 4, &sealed.nonce, &sealed.ciphertext).is_err());
        assert!(key.decrypt("chan-2", 3, &sealed.nonce, &sealed.ciphertext).is_err());
        assert_eq!(
            key.decrypt("chan-1", 3, &sealed.nonce, &sealed.ciphertext).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn fingerprint_is_stable_and_distinct() {
        let a = Identity::generate().public();
        let b = Identity::generate().public();
        assert_eq!(a.fingerprint(), a.fingerprint());
        assert_ne!(a.fingerprint(), b.fingerprint());
    }
}
