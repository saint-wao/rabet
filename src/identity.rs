//! Identities: the public bundle, the identity secret, fingerprints, and the
//! five algorithms behind them (SPEC §3, §5).

use openssl::derive::Deriver;
use openssl::pkey::{Id, PKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::kdf::{dd, DD_LEN};
use crate::oqs::{Kem, Sig};
use crate::Error;

pub const SUITE: u16 = 1;

pub const MLKEM: &str = "ML-KEM-1024";
pub const FRODO: &str = "FrodoKEM-1344-SHAKE";
pub const MLDSA: &str = "ML-DSA-87";
pub const SLHDSA: &str = "SLH_DSA_PURE_SHA2_256S";

pub const MLKEM_PK: usize = 1568;
pub const MLKEM_SK: usize = 3168;
pub const MLKEM_CT: usize = 1568;
pub const FRODO_PK: usize = 21520;
pub const FRODO_SK: usize = 43088;
pub const FRODO_CT: usize = 21696;
pub const X448_LEN: usize = 56;
pub const MLDSA_PK: usize = 2592;
pub const MLDSA_SK: usize = 4896;
pub const MLDSA_SIG: usize = 4627;
pub const SLHDSA_PK: usize = 64;
pub const SLHDSA_SK: usize = 128;
pub const SLHDSA_SIG: usize = 29792;

const PK_MAGIC: &[u8; 8] = b"RABET3PK";
const SK_MAGIC: &[u8; 8] = b"RABET3SK";
pub const BUNDLE_LEN: usize = 8 + 2 + MLKEM_PK + FRODO_PK + X448_LEN + MLDSA_PK + SLHDSA_PK;
pub const SECRET_LEN: usize =
    8 + 2 + MLKEM_SK + FRODO_SK + X448_LEN + MLDSA_SK + SLHDSA_SK + BUNDLE_LEN;

/// The five algorithm handles, checked once against the sizes this format
/// fixes, so a liboqs that changed a parameter set is refused rather than
/// silently producing incompatible files.
pub struct Algorithms {
    pub mlkem: Kem,
    pub frodo: Kem,
    pub mldsa: Sig,
    pub slhdsa: Sig,
}

impl Algorithms {
    pub fn load() -> Result<Self, Error> {
        let a = Self {
            mlkem: Kem::new(MLKEM)?,
            frodo: Kem::new(FRODO)?,
            mldsa: Sig::new(MLDSA)?,
            slhdsa: Sig::new(SLHDSA)?,
        };
        let sizes_match = (
            a.mlkem.public_key_len(),
            a.mlkem.secret_key_len(),
            a.mlkem.ciphertext_len(),
        ) == (MLKEM_PK, MLKEM_SK, MLKEM_CT)
            && (
                a.frodo.public_key_len(),
                a.frodo.secret_key_len(),
                a.frodo.ciphertext_len(),
            ) == (FRODO_PK, FRODO_SK, FRODO_CT)
            && a.mlkem.shared_secret_len() == 32
            && a.frodo.shared_secret_len() == 32
            && (
                a.mldsa.public_key_len(),
                a.mldsa.secret_key_len(),
                a.mldsa.signature_len(),
            ) == (MLDSA_PK, MLDSA_SK, MLDSA_SIG)
            && (
                a.slhdsa.public_key_len(),
                a.slhdsa.secret_key_len(),
                a.slhdsa.signature_len(),
            ) == (SLHDSA_PK, SLHDSA_SK, SLHDSA_SIG);
        if !sizes_match {
            return Err(Error::Backend(
                "liboqs parameter sizes differ from the Rabet 3 format",
            ));
        }
        Ok(a)
    }
}

// ---------------------------------------------------------------- X448 KEM

fn x448_public(secret: &[u8]) -> Result<Vec<u8>, Error> {
    let key = PKey::private_key_from_raw_bytes(secret, Id::X448)
        .map_err(|_| Error::Backend("bad X448 secret"))?;
    key.raw_public_key()
        .map_err(|_| Error::Backend("X448 failed"))
}

fn x448_dh(secret: &[u8], public: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let ours = PKey::private_key_from_raw_bytes(secret, Id::X448).ok()?;
    let theirs = PKey::public_key_from_raw_bytes(public, Id::X448).ok()?;
    let mut deriver = Deriver::new(&ours).ok()?;
    deriver.set_peer(&theirs).ok()?;
    let shared = Zeroizing::new(deriver.derive_to_vec().ok()?);
    // OpenSSL already rejects an all-zero result; check again regardless.
    if shared.len() != X448_LEN || bool::from(shared.ct_eq(&[0u8; X448_LEN][..])) {
        return None;
    }
    Some(shared)
}

/// The secret is 56 bytes from the operating system, not from OpenSSL's own
/// generator (SPEC §5.2, §8). X448 clamps it whenever it is used.
fn x448_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let mut secret = Zeroizing::new(vec![0u8; X448_LEN]);
    crate::random(&mut secret)?;
    Ok((x448_public(&secret)?, secret))
}

/// X448 used as a KEM: returns (ciphertext, shared secret).
pub fn x448_encapsulate(public: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let (ct, eph) = x448_keypair()?;
    let ss = x448_dh(&eph, public).ok_or(Error::Format("recipient X448 key is invalid"))?;
    Ok((ct, ss))
}

pub fn x448_decapsulate(ct: &[u8], secret: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    x448_dh(secret, ct)
}

// ---------------------------------------------------------------- Bundle

/// A public identity bundle (SPEC §5.1).
#[derive(Clone, PartialEq, Eq)]
pub struct Bundle {
    bytes: Vec<u8>,
}

impl std::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bundle({})", self.short_fingerprint())
    }
}

const O_MLKEM: usize = 10;
const O_FRODO: usize = O_MLKEM + MLKEM_PK;
const O_X448: usize = O_FRODO + FRODO_PK;
const O_MLDSA: usize = O_X448 + X448_LEN;
const O_SLHDSA: usize = O_MLDSA + MLDSA_PK;

impl Bundle {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != BUNDLE_LEN {
            return Err(Error::Format("public key has the wrong length"));
        }
        if &bytes[..8] != PK_MAGIC {
            return Err(Error::Format("not a Rabet 3 public key"));
        }
        if bytes[8..10] != SUITE.to_be_bytes() {
            return Err(Error::Format("unsupported public key suite"));
        }
        let b = Self {
            bytes: bytes.to_vec(),
        };
        // Reject X448 keys OpenSSL will not load.
        PKey::public_key_from_raw_bytes(b.x448(), Id::X448)
            .map_err(|_| Error::Format("public key has an invalid X448 component"))?;
        Ok(b)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn mlkem(&self) -> &[u8] {
        &self.bytes[O_MLKEM..O_FRODO]
    }
    pub fn frodo(&self) -> &[u8] {
        &self.bytes[O_FRODO..O_X448]
    }
    pub fn x448(&self) -> &[u8] {
        &self.bytes[O_X448..O_MLDSA]
    }
    pub fn mldsa(&self) -> &[u8] {
        &self.bytes[O_MLDSA..O_SLHDSA]
    }
    pub fn slhdsa(&self) -> &[u8] {
        &self.bytes[O_SLHDSA..]
    }

    pub fn fingerprint(&self) -> [u8; DD_LEN] {
        dd(b"rabet3/fingerprint", &[&self.bytes])
    }

    /// First 16 bytes of the fingerprint in hex, for people to compare.
    pub fn short_fingerprint(&self) -> String {
        hex::encode(&self.fingerprint()[..16])
    }
}

// ---------------------------------------------------------------- Identity

const S_MLKEM: usize = 10;
const S_FRODO: usize = S_MLKEM + MLKEM_SK;
const S_X448: usize = S_FRODO + FRODO_SK;
const S_MLDSA: usize = S_X448 + X448_LEN;
const S_SLHDSA: usize = S_MLDSA + MLDSA_SK;
const S_BUNDLE: usize = S_SLHDSA + SLHDSA_SK;

/// An identity secret (SPEC §5.3). The bytes are zeroed when dropped.
pub struct Identity {
    secret: Zeroizing<Vec<u8>>,
    bundle: Bundle,
}

impl Identity {
    pub fn generate(alg: &Algorithms) -> Result<Self, Error> {
        let (kp, ks) = alg.mlkem.keypair()?;
        let (fp, fs) = alg.frodo.keypair()?;
        let (xp, xs) = x448_keypair()?;
        let (dp, ds) = alg.mldsa.keypair()?;
        let (sp, ss) = alg.slhdsa.keypair()?;

        let mut public = Vec::with_capacity(BUNDLE_LEN);
        public.extend_from_slice(PK_MAGIC);
        public.extend_from_slice(&SUITE.to_be_bytes());
        for part in [&kp, &fp, &xp, &dp, &sp] {
            public.extend_from_slice(part);
        }
        let bundle = Bundle::from_bytes(&public)?;

        let mut secret = Zeroizing::new(Vec::with_capacity(SECRET_LEN));
        secret.extend_from_slice(SK_MAGIC);
        secret.extend_from_slice(&SUITE.to_be_bytes());
        for part in [&ks, &fs, &xs, &ds, &ss] {
            secret.extend_from_slice(part);
        }
        secret.extend_from_slice(bundle.as_bytes());
        debug_assert_eq!(secret.len(), SECRET_LEN);
        Ok(Self { secret, bundle })
    }

    /// Parse an identity secret and check that its embedded bundle really
    /// belongs to it, so a tampered key file cannot pair secret keys with
    /// someone else's public keys.
    pub fn from_bytes(alg: &Algorithms, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SECRET_LEN || &bytes[..8] != SK_MAGIC {
            return Err(Error::KeyFile("not a Rabet 3 identity secret"));
        }
        if bytes[8..10] != SUITE.to_be_bytes() {
            return Err(Error::KeyFile("unsupported identity suite"));
        }
        let secret = Zeroizing::new(bytes.to_vec());
        let bundle = Bundle::from_bytes(&secret[S_BUNDLE..])
            .map_err(|_| Error::KeyFile("identity secret has a damaged public part"))?;
        let id = Self { secret, bundle };
        id.check_consistency(alg)?;
        Ok(id)
    }

    fn check_consistency(&self, alg: &Algorithms) -> Result<(), Error> {
        let bad = Err(Error::KeyFile(
            "identity secret does not match its public key",
        ));
        // X448: derive the public key directly.
        if x448_public(self.x448())? != self.bundle.x448() {
            return bad;
        }
        // KEMs: a round trip must agree.
        for (kem, pk, sk) in [
            (&alg.mlkem, self.bundle.mlkem(), self.mlkem()),
            (&alg.frodo, self.bundle.frodo(), self.frodo()),
        ] {
            let (ct, ss) = kem.encapsulate(pk)?;
            let back = kem.decapsulate(&ct, sk)?;
            if !bool::from(ss.ct_eq(&back)) {
                return bad;
            }
        }
        // ML-DSA: sign and verify a probe (about a millisecond).
        let probe = b"rabet3/key-consistency-probe";
        if !alg.mldsa.verify(
            probe,
            &alg.mldsa.sign(probe, self.mldsa())?,
            self.bundle.mldsa(),
        ) {
            return bad;
        }
        // SLH-DSA: FIPS 205 lays the secret key out as SK.seed || SK.prf ||
        // PK.seed || PK.root, so the public key is its second half. A probe
        // signature would cost most of a second on every load; a damaged
        // SK.seed only produces signatures that every recipient rejects.
        if !bool::from(self.slhdsa()[SLHDSA_SK - SLHDSA_PK..].ct_eq(self.bundle.slhdsa())) {
            return bad;
        }
        Ok(())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.secret
    }
    pub fn bundle(&self) -> &Bundle {
        &self.bundle
    }
    pub(crate) fn mlkem(&self) -> &[u8] {
        &self.secret[S_MLKEM..S_FRODO]
    }
    pub(crate) fn frodo(&self) -> &[u8] {
        &self.secret[S_FRODO..S_X448]
    }
    pub(crate) fn x448(&self) -> &[u8] {
        &self.secret[S_X448..S_MLDSA]
    }
    pub(crate) fn mldsa(&self) -> &[u8] {
        &self.secret[S_MLDSA..S_SLHDSA]
    }
    pub(crate) fn slhdsa(&self) -> &[u8] {
        &self.secret[S_SLHDSA..S_BUNDLE]
    }
}
