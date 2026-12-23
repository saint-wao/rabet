//! A minimal safe wrapper over liboqs: the only `unsafe` code in Rabet.
//!
//! Every call checks buffer lengths against the algorithm's own descriptor
//! before handing pointers to C, and every secret output is returned in a
//! zeroizing buffer.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString};
use std::ptr::NonNull;
use std::sync::Once;

use zeroize::Zeroizing;

use crate::Error;

#[allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code,
    clippy::all
)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/oqs_bindings.rs"));
}

static INIT: Once = Once::new();

/// Randomness for liboqs, straight from the operating system. There is no way
/// to report a failure from here, and nothing safe to do without randomness,
/// so failure ends the process.
unsafe extern "C" fn os_random(out: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: liboqs passes a buffer of `len` writable bytes.
    let buf = unsafe { std::slice::from_raw_parts_mut(out, len) };
    if crate::random(buf).is_err() {
        eprintln!("rabet: the operating system's random generator failed");
        std::process::abort();
    }
}

/// Start liboqs and give it the operating system's generator. When built
/// with OpenSSL, as it is by default, it would otherwise use OpenSSL's,
/// against SPEC §8. Its own "system" mode is no better: it can read
/// /dev/urandom through a C buffer that is freed without being wiped, leaving
/// key seeds in memory.
fn init() {
    INIT.call_once(|| unsafe {
        ffi::OQS_init();
        ffi::OQS_randombytes_custom_algorithm(Some(os_random));
    });
}

/// The liboqs version string, for diagnostics.
pub fn version() -> String {
    init();
    unsafe { CStr::from_ptr(ffi::OQS_version()) }
        .to_string_lossy()
        .into_owned()
}

fn ok(status: ffi::OQS_STATUS) -> bool {
    status == ffi::OQS_STATUS_OQS_SUCCESS
}

/// A post-quantum KEM.
pub struct Kem {
    raw: NonNull<ffi::OQS_KEM>,
}

// The descriptor is an immutable table of lengths and function pointers.
unsafe impl Send for Kem {}
unsafe impl Sync for Kem {}

impl Drop for Kem {
    fn drop(&mut self) {
        unsafe { ffi::OQS_KEM_free(self.raw.as_ptr()) }
    }
}

impl Kem {
    pub fn new(name: &str) -> Result<Self, Error> {
        init();
        let name = CString::new(name).map_err(|_| Error::Backend("bad algorithm name"))?;
        let raw = unsafe { ffi::OQS_KEM_new(name.as_ptr()) };
        NonNull::new(raw)
            .map(|raw| Self { raw })
            .ok_or(Error::Backend(
                "this liboqs build does not provide a required KEM",
            ))
    }

    fn descriptor(&self) -> &ffi::OQS_KEM {
        unsafe { self.raw.as_ref() }
    }

    pub fn public_key_len(&self) -> usize {
        self.descriptor().length_public_key
    }
    pub fn secret_key_len(&self) -> usize {
        self.descriptor().length_secret_key
    }
    pub fn ciphertext_len(&self) -> usize {
        self.descriptor().length_ciphertext
    }
    pub fn shared_secret_len(&self) -> usize {
        self.descriptor().length_shared_secret
    }

    pub fn keypair(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let mut public = vec![0u8; self.public_key_len()];
        let mut secret = Zeroizing::new(vec![0u8; self.secret_key_len()]);
        let status = unsafe {
            ffi::OQS_KEM_keypair(self.raw.as_ptr(), public.as_mut_ptr(), secret.as_mut_ptr())
        };
        if ok(status) {
            Ok((public, secret))
        } else {
            Err(Error::Backend("KEM key generation failed"))
        }
    }

    pub fn encapsulate(&self, public: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        if public.len() != self.public_key_len() {
            return Err(Error::Format("KEM public key has the wrong length"));
        }
        let mut ciphertext = vec![0u8; self.ciphertext_len()];
        let mut shared = Zeroizing::new(vec![0u8; self.shared_secret_len()]);
        let status = unsafe {
            ffi::OQS_KEM_encaps(
                self.raw.as_ptr(),
                ciphertext.as_mut_ptr(),
                shared.as_mut_ptr(),
                public.as_ptr(),
            )
        };
        if ok(status) {
            Ok((ciphertext, shared))
        } else {
            Err(Error::Backend("KEM encapsulation failed"))
        }
    }

    /// Decapsulate. ML-KEM and FrodoKEM use implicit rejection, so an invalid
    /// ciphertext yields a pseudorandom secret rather than an error; the
    /// caller learns of it only at the key-commitment check.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
        secret: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if ciphertext.len() != self.ciphertext_len() || secret.len() != self.secret_key_len() {
            return Err(Error::Open);
        }
        let mut shared = Zeroizing::new(vec![0u8; self.shared_secret_len()]);
        let status = unsafe {
            ffi::OQS_KEM_decaps(
                self.raw.as_ptr(),
                shared.as_mut_ptr(),
                ciphertext.as_ptr(),
                secret.as_ptr(),
            )
        };
        if ok(status) {
            Ok(shared)
        } else {
            Err(Error::Open)
        }
    }
}

/// A post-quantum signature scheme, used in pure mode with an empty context.
pub struct Sig {
    raw: NonNull<ffi::OQS_SIG>,
}

unsafe impl Send for Sig {}
unsafe impl Sync for Sig {}

impl Drop for Sig {
    fn drop(&mut self) {
        unsafe { ffi::OQS_SIG_free(self.raw.as_ptr()) }
    }
}

impl Sig {
    pub fn new(name: &str) -> Result<Self, Error> {
        init();
        let name = CString::new(name).map_err(|_| Error::Backend("bad algorithm name"))?;
        let raw = unsafe { ffi::OQS_SIG_new(name.as_ptr()) };
        NonNull::new(raw)
            .map(|raw| Self { raw })
            .ok_or(Error::Backend(
                "this liboqs build does not provide a required signature scheme",
            ))
    }

    fn descriptor(&self) -> &ffi::OQS_SIG {
        unsafe { self.raw.as_ref() }
    }

    pub fn public_key_len(&self) -> usize {
        self.descriptor().length_public_key
    }
    pub fn secret_key_len(&self) -> usize {
        self.descriptor().length_secret_key
    }
    pub fn signature_len(&self) -> usize {
        self.descriptor().length_signature
    }

    pub fn keypair(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
        let mut public = vec![0u8; self.public_key_len()];
        let mut secret = Zeroizing::new(vec![0u8; self.secret_key_len()]);
        let status = unsafe {
            ffi::OQS_SIG_keypair(self.raw.as_ptr(), public.as_mut_ptr(), secret.as_mut_ptr())
        };
        if ok(status) {
            Ok((public, secret))
        } else {
            Err(Error::Backend("signature key generation failed"))
        }
    }

    /// Sign. Rabet's signatures have fixed lengths; anything else is a
    /// backend error rather than something to encode.
    pub fn sign(&self, message: &[u8], secret: &[u8]) -> Result<Vec<u8>, Error> {
        if secret.len() != self.secret_key_len() {
            return Err(Error::Backend("signing key has the wrong length"));
        }
        let mut signature = vec![0u8; self.signature_len()];
        let mut written: usize = 0;
        let status = unsafe {
            ffi::OQS_SIG_sign(
                self.raw.as_ptr(),
                signature.as_mut_ptr(),
                &mut written,
                message.as_ptr(),
                message.len(),
                secret.as_ptr(),
            )
        };
        if !ok(status) || written != signature.len() {
            return Err(Error::Backend("signing failed"));
        }
        Ok(signature)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8], public: &[u8]) -> bool {
        if signature.len() != self.signature_len() || public.len() != self.public_key_len() {
            return false;
        }
        let status = unsafe {
            ffi::OQS_SIG_verify(
                self.raw.as_ptr(),
                message.as_ptr(),
                message.len(),
                signature.as_ptr(),
                signature.len(),
                public.as_ptr(),
            )
        };
        ok(status)
    }
}
