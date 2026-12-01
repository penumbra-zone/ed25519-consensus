#![doc(html_root_url = "https://docs.rs/ed25519-consensus/2.1.0")]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
pub mod batch;
mod error;
mod signature;
mod signing_key;
mod verification_key;

pub use error::Error;
pub use signature::Signature;
pub use signing_key::SigningKey;
pub use verification_key::{VerificationKey, VerificationKeyBytes};

use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

/// Hash the concatenation of `parts` with SHA-512 and reduce the 64-byte
/// digest modulo the group order.
///
/// This is what `Scalar::from_hash::<Sha512>` does, but that function only
/// accepts hashers implementing `digest` 0.9 (the version curve25519-dalek-ng
/// is built against), so the reduction is done here directly.
pub(crate) fn sha512_to_scalar(parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new();
    for part in parts {
        h.update(part);
    }
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
}
