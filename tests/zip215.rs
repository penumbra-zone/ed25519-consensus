//! ZIP215 edge cases built from signatures with known secret keys.
//!
//! `small_order.rs` covers signatures where `A` and `R` are both torsion
//! points and `s = 0`. The cases here combine torsion with honest keys and
//! nonces, roughly following the edge-case categories used by the
//! ed25519-speccheck and CCTV test vectors:
//!
//! * low-order component in `R` (`R = [r]B + T`);
//! * low-order component in `A` (`A = [a]B + T`);
//! * low-order `R`, including non-canonical encodings, with an honest `A`;
//! * low-order `A`, including non-canonical encodings, with an honest `R`;
//! * `k` computed over a re-encoded `R` instead of the bytes as given;
//! * non-canonical encodings of `A` preserved by `VerificationKey`.
//!
//! Each case states whether it is valid under ZIP215 (cofactored equation,
//! non-canonical encodings accepted) and under the legacy libsodium 1.0.15
//! rules implemented by ed25519-zebra 1.x (cofactorless equation, `R`
//! recompressed and compared bytewise), and checks both. ZIP215 validity is
//! also checked through batch verification.

use std::convert::TryFrom;

use curve25519_dalek::{
    constants::{ED25519_BASEPOINT_POINT as B, EIGHT_TORSION},
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use ed25519_consensus::{Error, VerificationKey, VerificationKeyBytes};
use sha2::{Digest, Sha512};

mod util;
use util::{verify_all_ways, TestCase};

/// `util::TestCase::check` verifies against this message.
const MSG: &[u8] = b"Zcash";

fn scalar(seed: u8) -> Scalar {
    Scalar::from_bytes_mod_order([seed; 32])
}

#[allow(non_snake_case)]
fn challenge(R_bytes: &[u8; 32], A_bytes: &[u8; 32]) -> Scalar {
    Scalar::from_hash(
        Sha512::default()
            .chain(&R_bytes[..])
            .chain(&A_bytes[..])
            .chain(MSG),
    )
}

#[allow(non_snake_case)]
fn sig_bytes(R_bytes: &[u8; 32], s: &Scalar) -> [u8; 64] {
    let mut bytes = [0u8; 64];
    bytes[..32].copy_from_slice(&R_bytes[..]);
    bytes[32..].copy_from_slice(s.as_bytes());
    bytes
}

/// Checks the case against ZIP215, the legacy rules, and batch verification.
fn check(case: TestCase) {
    if let Err(e) = case.check() {
        panic!("{:?}: {:?}", case, e);
    }
    assert_eq!(
        verify_all_ways(case.vk_bytes, case.sig_bytes, MSG).is_ok(),
        case.valid_zip215,
        "{:?}",
        case
    );
}

/// The 8 canonical torsion encodings followed by the 6 non-canonical
/// encodings of torsion points.
fn low_order_encodings() -> Vec<[u8; 32]> {
    let non_canonical: Vec<_> = util::non_canonical_point_encodings()
        .into_iter()
        .filter(|e| {
            CompressedEdwardsY(*e)
                .decompress()
                .unwrap()
                .is_small_order()
        })
        .collect();
    assert_eq!(non_canonical.len(), 6);
    EIGHT_TORSION
        .iter()
        .map(|p| p.compress().to_bytes())
        .chain(non_canonical)
        .collect()
}

fn is_canonical(encoding: &[u8; 32]) -> bool {
    CompressedEdwardsY(*encoding)
        .decompress()
        .map(|p| p.compress().to_bytes() == *encoding)
        .unwrap_or(false)
}

#[test]
#[allow(non_snake_case)]
fn low_order_component_in_r() {
    // R = [r]B + T is not equal to [s]B - [k]A, but [8]R is equal to
    // [8]([s]B - [k]A), so only the cofactored equation accepts it.
    let a = scalar(1);
    let A_bytes = (a * B).compress().to_bytes();
    for (i, T) in EIGHT_TORSION.iter().enumerate() {
        let r = scalar(10 + i as u8);
        let R_bytes = (r * B + T).compress().to_bytes();
        let s = r + challenge(&R_bytes, &A_bytes) * a;
        check(TestCase {
            vk_bytes: A_bytes,
            sig_bytes: sig_bytes(&R_bytes, &s),
            valid_legacy: T.is_identity(),
            valid_zip215: true,
        });
    }
}

#[test]
#[allow(non_snake_case)]
fn low_order_component_in_a() {
    // A = [a]B + T: the cofactorless equation fails unless [k]T = 0, which
    // depends on k mod the order of T. Several nonces per torsion point give
    // both outcomes.
    let a = scalar(2);
    let mut legacy_outcomes = (0, 0);
    for T in EIGHT_TORSION.iter() {
        let A = a * B + T;
        let A_bytes = A.compress().to_bytes();
        for nonce in 0..8u8 {
            let r = scalar(20 + nonce);
            let R_bytes = (r * B).compress().to_bytes();
            let k = challenge(&R_bytes, &A_bytes);
            let s = r + k * a;
            let valid_legacy = (k * T).is_identity();
            if valid_legacy {
                legacy_outcomes.0 += 1;
            } else {
                legacy_outcomes.1 += 1;
            }
            check(TestCase {
                vk_bytes: A_bytes,
                sig_bytes: sig_bytes(&R_bytes, &s),
                valid_legacy,
                valid_zip215: true,
            });
        }
    }
    assert!(legacy_outcomes.0 > 0 && legacy_outcomes.1 > 0);
}

#[test]
#[allow(non_snake_case)]
fn low_order_r_with_honest_key() {
    // R is a torsion point and s = [k]a, so [8][s]B = [8][k]A and [8]R = 0.
    // k is computed over R exactly as encoded, including non-canonical
    // encodings. The legacy check recomputes R as the identity and compares
    // encodings, and the identity's canonical encoding is excluded, so it
    // rejects every case.
    let a = scalar(3);
    let A_bytes = (a * B).compress().to_bytes();
    for R_bytes in low_order_encodings() {
        let s = challenge(&R_bytes, &A_bytes) * a;
        check(TestCase {
            vk_bytes: A_bytes,
            sig_bytes: sig_bytes(&R_bytes, &s),
            valid_legacy: false,
            valid_zip215: true,
        });
    }
}

#[test]
#[allow(non_snake_case)]
fn k_is_computed_over_r_as_encoded() {
    // Same as above, but the signer computes k over the canonical
    // re-encoding of a non-canonically encoded R. ZIP215 hashes R_bytes as
    // given, so verification must fail.
    let a = scalar(4);
    let A_bytes = (a * B).compress().to_bytes();
    let non_canonical = low_order_encodings()
        .into_iter()
        .filter(|e| !is_canonical(e))
        .collect::<Vec<_>>();
    assert_eq!(non_canonical.len(), 6);
    for R_bytes in non_canonical {
        let reencoded = CompressedEdwardsY(R_bytes)
            .decompress()
            .unwrap()
            .compress()
            .to_bytes();
        assert_ne!(R_bytes, reencoded);
        let s = challenge(&reencoded, &A_bytes) * a;
        check(TestCase {
            vk_bytes: A_bytes,
            sig_bytes: sig_bytes(&R_bytes, &s),
            valid_legacy: false,
            valid_zip215: false,
        });
    }
}

#[test]
#[allow(non_snake_case)]
fn low_order_a_with_honest_r() {
    // A is a torsion point (possibly non-canonically encoded), R = [r]B and
    // s = r. [8][k]A = 0, so the cofactored equation holds for any k. The
    // cofactorless equation holds only if [k]A = 0, and the legacy rules
    // also reject the all-zero encoding of A.
    for (i, A_bytes) in low_order_encodings().into_iter().enumerate() {
        let A = CompressedEdwardsY(A_bytes).decompress().unwrap();
        let r = scalar(30 + i as u8);
        let R_bytes = (r * B).compress().to_bytes();
        let k = challenge(&R_bytes, &A_bytes);
        check(TestCase {
            vk_bytes: A_bytes,
            sig_bytes: sig_bytes(&R_bytes, &r),
            valid_legacy: A_bytes != [0u8; 32] && (k * A).is_identity(),
            valid_zip215: true,
        });
    }
}

#[test]
#[allow(non_snake_case)]
fn non_canonical_verification_keys_keep_their_encoding() {
    // ZIP215 accepts all 26 non-canonical point encodings as verification
    // keys. Since k is hashed over A_bytes, VerificationKey must keep the
    // original encoding rather than re-encoding the decoded point.
    let encodings = util::non_canonical_point_encodings();
    assert_eq!(encodings.len(), 26);
    for A_bytes in encodings {
        let vk = VerificationKey::try_from(A_bytes).expect("ZIP215 accepts non-canonical A");
        assert_eq!(vk.to_bytes(), A_bytes);
        assert_eq!(vk.as_bytes(), &A_bytes);
        assert_eq!(VerificationKeyBytes::from(vk).to_bytes(), A_bytes);

        let canonical_bytes: [u8; 32] = CompressedEdwardsY(A_bytes)
            .decompress()
            .unwrap()
            .compress()
            .to_bytes();
        let canonical = VerificationKey::try_from(canonical_bytes).unwrap();
        assert_ne!(vk, canonical);
    }
}

#[test]
#[allow(non_snake_case)]
fn non_canonical_points_of_large_order_reach_the_equation() {
    // The 20 non-canonical encodings of points of order 8p have unknown
    // discrete logs, so no valid signature can be built with them. Using
    // them as A or R must still get past decoding, and individual and batch
    // verification must agree on the result.
    let large_order: Vec<[u8; 32]> = util::non_canonical_point_encodings()
        .into_iter()
        .filter(|e| {
            !CompressedEdwardsY(*e)
                .decompress()
                .unwrap()
                .is_small_order()
        })
        .collect();
    assert_eq!(large_order.len(), 20);

    let a = scalar(5);
    let honest_A_bytes = (a * B).compress().to_bytes();
    let r = scalar(6);
    let honest_R_bytes = (r * B).compress().to_bytes();

    for bytes in large_order {
        // As A: decodes, then fails the equation.
        let s = r + challenge(&honest_R_bytes, &bytes) * a;
        assert_eq!(
            verify_all_ways(bytes, sig_bytes(&honest_R_bytes, &s), MSG),
            Err(Error::InvalidSignature)
        );
        // As R: decodes, then fails the equation.
        let s = r + challenge(&bytes, &honest_A_bytes) * a;
        assert_eq!(
            verify_all_ways(honest_A_bytes, sig_bytes(&bytes, &s), MSG),
            Err(Error::InvalidSignature)
        );
    }
}

#[test]
#[allow(non_snake_case)]
fn mixed_order_a_and_r_together() {
    // Both A and R have torsion components, with non-identity torsion in
    // each.
    let a = scalar(7);
    for (i, T_A) in EIGHT_TORSION.iter().enumerate().skip(1) {
        let T_R = &EIGHT_TORSION[(i * 3) % 8];
        let A: EdwardsPoint = a * B + T_A;
        let A_bytes = A.compress().to_bytes();
        let r = scalar(40 + i as u8);
        let R_bytes = (r * B + T_R).compress().to_bytes();
        let k = challenge(&R_bytes, &A_bytes);
        let s = r + k * a;
        check(TestCase {
            vk_bytes: A_bytes,
            sig_bytes: sig_bytes(&R_bytes, &s),
            valid_legacy: (T_R + k * T_A).is_identity(),
            valid_zip215: true,
        });
    }
}
