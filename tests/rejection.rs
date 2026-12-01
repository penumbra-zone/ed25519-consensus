//! Tests for the decoding checks that make verification reject a signature
//! before the verification equation is evaluated:
//!
//! * `s_bytes` must encode an integer less than `l`;
//! * `R_bytes` must be an encoding of a curve point;
//! * `A_bytes` must be an encoding of a curve point.
//!
//! Every case is checked through individual verification, `Item::verify_single`
//! and batch verification, which must all agree.

use std::convert::TryFrom;

use curve25519_dalek::{
    constants::{BASEPOINT_ORDER, ED25519_BASEPOINT_POINT},
    edwards::CompressedEdwardsY,
    scalar::Scalar,
};
use ed25519_consensus::{Error, SigningKey, VerificationKey, VerificationKeyBytes};

mod util;
use util::verify_all_ways;

const MSG: &[u8] = b"ed25519-consensus rejection test";

/// The canonical encoding of the identity point, (0, 1).
const IDENTITY: [u8; 32] = {
    let mut bytes = [0u8; 32];
    bytes[0] = 1;
    bytes
};

/// A valid signature on `MSG` from a fixed key.
fn valid_signature() -> ([u8; 32], [u8; 64]) {
    let sk = SigningKey::from([7u8; 32]);
    let vk_bytes = VerificationKeyBytes::from(&sk).to_bytes();
    let sig_bytes = sk.sign(MSG).to_bytes();
    (vk_bytes, sig_bytes)
}

fn with_s(sig_bytes: [u8; 64], s_bytes: [u8; 32]) -> [u8; 64] {
    let mut sig = sig_bytes;
    sig[32..].copy_from_slice(&s_bytes);
    sig
}

fn with_r(sig_bytes: [u8; 64], r_bytes: [u8; 32]) -> [u8; 64] {
    let mut sig = sig_bytes;
    sig[..32].copy_from_slice(&r_bytes);
    sig
}

fn s_bytes(sig_bytes: &[u8; 64]) -> [u8; 32] {
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig_bytes[32..]);
    s
}

/// Adds two little-endian 256-bit integers, panicking on overflow.
fn add_le(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "256-bit overflow");
    out
}

/// `s + j*l` for `j = 1..=14`: every non-canonical encoding of the scalar `s`
/// that fits in 32 bytes (`15*l > 2^256`). Encodings with `j >= 8` also have
/// the top bit set.
fn non_canonical_scalar_encodings(s: [u8; 32]) -> Vec<[u8; 32]> {
    assert!(Scalar::from_canonical_bytes(s).is_some());
    let l = BASEPOINT_ORDER.to_bytes();
    let mut encodings = Vec::new();
    let mut acc = s;
    for _ in 1..=14 {
        acc = add_le(acc, l);
        encodings.push(acc);
    }
    encodings
}

/// 32-byte strings that are not encodings of any curve point: small `y` values
/// (with both sign bits) for which `x^2 = (y^2 - 1) / (d y^2 + 1)` has no
/// square root, plus non-canonical `y >= p` encodings that fail to decode.
fn off_curve_encodings() -> Vec<[u8; 32]> {
    let mut encodings = Vec::new();
    for y in 2..=64u8 {
        let mut bytes = [0u8; 32];
        bytes[0] = y;
        for &sign in &[0u8, 0x80] {
            bytes[31] = sign;
            if CompressedEdwardsY(bytes).decompress().is_none() {
                encodings.push(bytes);
            }
        }
    }
    for mut bytes in util::non_canonical_field_encodings() {
        for &sign in &[0u8, 0x80] {
            bytes[31] = (bytes[31] & 0x7f) | sign;
            if CompressedEdwardsY(bytes).decompress().is_none() {
                encodings.push(bytes);
            }
        }
    }
    assert!(
        encodings.len() >= 20,
        "expected plenty of off-curve encodings"
    );
    encodings
}

#[test]
fn baseline_signature_is_valid() {
    // The fixture must be valid, so that the failures below are caused by
    // the mutation under test and not by the fixture.
    let (vk_bytes, sig_bytes) = valid_signature();
    assert_eq!(verify_all_ways(vk_bytes, sig_bytes, MSG), Ok(()));
}

#[test]
fn non_canonical_s_is_rejected() {
    // `s + j*l` is congruent to `s`, so an implementation that reduced `s`
    // instead of rejecting it would accept these malleated signatures.
    let (vk_bytes, sig_bytes) = valid_signature();
    let s = s_bytes(&sig_bytes);
    for encoding in non_canonical_scalar_encodings(s) {
        assert_eq!(
            Scalar::from_bytes_mod_order(encoding),
            Scalar::from_canonical_bytes(s).unwrap()
        );
        assert_eq!(
            verify_all_ways(vk_bytes, with_s(sig_bytes, encoding), MSG),
            Err(Error::InvalidSignature),
            "accepted s = {}",
            hex::encode(encoding)
        );
    }
}

#[test]
fn non_canonical_zero_s_is_rejected() {
    // With A and R both the identity, s = 0 satisfies the verification
    // equation. Every non-canonical encoding of 0, starting with `l` itself,
    // must be rejected.
    let zero_sig = with_r(with_s([0u8; 64], [0u8; 32]), IDENTITY);
    assert_eq!(verify_all_ways(IDENTITY, zero_sig, MSG), Ok(()));

    for encoding in non_canonical_scalar_encodings([0u8; 32]) {
        assert_eq!(
            verify_all_ways(IDENTITY, with_s(zero_sig, encoding), MSG),
            Err(Error::InvalidSignature),
            "accepted s = {}",
            hex::encode(encoding)
        );
    }
}

#[test]
fn s_with_all_bits_set_is_rejected() {
    let (vk_bytes, sig_bytes) = valid_signature();
    assert_eq!(
        verify_all_ways(vk_bytes, with_s(sig_bytes, [0xff; 32]), MSG),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn largest_canonical_s_is_accepted() {
    // s = l - 1 is the largest scalar that passes the canonicity check.
    // With A the identity, R = [s]B satisfies the verification equation.
    let s = -Scalar::one();
    assert_eq!(
        add_le(s.to_bytes(), Scalar::one().to_bytes()),
        BASEPOINT_ORDER.to_bytes()
    );
    let r = (s * ED25519_BASEPOINT_POINT).compress().to_bytes();
    let sig = with_r(with_s([0u8; 64], s.to_bytes()), r);
    assert_eq!(verify_all_ways(IDENTITY, sig, MSG), Ok(()));
}

#[test]
fn off_curve_verification_key_is_rejected() {
    let (_, sig_bytes) = valid_signature();
    for encoding in off_curve_encodings() {
        assert_eq!(
            VerificationKey::try_from(encoding),
            Err(Error::MalformedPublicKey)
        );
        assert_eq!(
            VerificationKey::try_from(&encoding[..]),
            Err(Error::MalformedPublicKey)
        );
        assert_eq!(
            VerificationKey::try_from(VerificationKeyBytes::from(encoding)),
            Err(Error::MalformedPublicKey)
        );
        assert_eq!(
            verify_all_ways(encoding, sig_bytes, MSG),
            Err(Error::MalformedPublicKey),
            "accepted A = {}",
            hex::encode(encoding)
        );
    }
}

#[test]
fn off_curve_r_is_rejected() {
    let (vk_bytes, sig_bytes) = valid_signature();
    for encoding in off_curve_encodings() {
        assert_eq!(
            verify_all_ways(vk_bytes, with_r(sig_bytes, encoding), MSG),
            Err(Error::InvalidSignature),
            "accepted R = {}",
            hex::encode(encoding)
        );
    }
}
