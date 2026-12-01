use rand::thread_rng;

use ed25519_consensus::*;

#[test]
fn batch_verify() {
    let mut batch = batch::Verifier::new();
    for _ in 0..32 {
        let sk = SigningKey::new(thread_rng());
        let pk_bytes = VerificationKeyBytes::from(&sk);
        let msg = b"BatchVerifyTest";
        let sig = sk.sign(&msg[..]);
        batch.queue((pk_bytes, sig, msg));
    }
    assert!(batch.verify(thread_rng()).is_ok());
}

#[test]
fn batch_verify_with_one_bad_sig() {
    let bad_index = 10;
    let mut batch = batch::Verifier::new();
    let mut items = Vec::new();
    for i in 0..32 {
        let sk = SigningKey::new(thread_rng());
        let pk_bytes = VerificationKeyBytes::from(&sk);
        let msg = b"BatchVerifyTest";
        let sig = if i != bad_index {
            sk.sign(&msg[..])
        } else {
            sk.sign(b"badmsg")
        };
        let item: batch::Item = (pk_bytes, sig, msg).into();
        items.push(item.clone());
        batch.queue(item);
    }
    assert!(batch.verify(thread_rng()).is_err());
    for (i, item) in items.drain(..).enumerate() {
        if i != bad_index {
            assert!(item.verify_single().is_ok());
        } else {
            assert!(item.verify_single().is_err());
        }
    }
}

/// Signs `msgs` with the key derived from `seed`, signing `bad_msg` in place
/// of `msgs[i]` for every `i` in `bad`.
fn signed_items(seed: u8, msgs: &[[u8; 8]], bad: &[usize]) -> Vec<batch::Item> {
    let sk = SigningKey::from([seed; 32]);
    let vk_bytes = VerificationKeyBytes::from(&sk);
    msgs.iter()
        .enumerate()
        .map(|(i, msg)| {
            let sig = if bad.contains(&i) {
                sk.sign(b"badmsg")
            } else {
                sk.sign(&msg[..])
            };
            (vk_bytes, sig, &msg[..]).into()
        })
        .collect()
}

fn messages(n: usize) -> Vec<[u8; 8]> {
    (0..n as u64).map(|i| i.to_le_bytes()).collect()
}

fn verify_batch(items: &[batch::Item]) -> Result<(), Error> {
    let mut batch = batch::Verifier::new();
    for item in items {
        batch.queue(item.clone());
    }
    batch.verify(thread_rng())
}

#[test]
fn empty_batch_is_valid() {
    assert_eq!(batch::Verifier::new().verify(thread_rng()), Ok(()));
}

#[test]
fn many_signatures_from_one_key() {
    // All terms for the key are coalesced into a single coefficient.
    let items = signed_items(1, &messages(32), &[]);
    assert_eq!(verify_batch(&items), Ok(()));
}

#[test]
fn duplicate_items() {
    let item = signed_items(2, &messages(1), &[]).remove(0);
    assert_eq!(verify_batch(&vec![item; 4]), Ok(()));
}

#[test]
fn one_bad_signature_from_a_coalesced_key() {
    let msgs = messages(8);
    for bad_index in 0..msgs.len() {
        let items = signed_items(3, &msgs, &[bad_index]);
        assert_eq!(verify_batch(&items), Err(Error::InvalidSignature));
        for (i, item) in items.into_iter().enumerate() {
            assert_eq!(item.verify_single().is_ok(), i != bad_index);
        }
    }
}

#[test]
fn keys_with_different_numbers_of_signatures() {
    // Keys 10..18 sign 1..=8 messages each.
    let groups: Vec<Vec<batch::Item>> = (0..8u8)
        .map(|i| signed_items(10 + i, &messages(i as usize + 1), &[]))
        .collect();
    let all: Vec<batch::Item> = groups.iter().flatten().cloned().collect();
    assert_eq!(verify_batch(&all), Ok(()));

    // One bad signature in any group, at any position, fails the batch.
    for (g, group) in groups.iter().enumerate() {
        for bad_index in 0..group.len() {
            let mut items: Vec<batch::Item> = Vec::new();
            for (h, other) in groups.iter().enumerate() {
                if h == g {
                    items.extend(signed_items(10 + g as u8, &messages(g + 1), &[bad_index]));
                } else {
                    items.extend(other.iter().cloned());
                }
            }
            assert_eq!(
                verify_batch(&items),
                Err(Error::InvalidSignature),
                "group {} bad index {}",
                g,
                bad_index
            );
        }
    }
}

#[test]
fn signatures_queued_under_the_wrong_key() {
    // Two keys sign the same messages; swapping one signature between them
    // must fail even though every signature is valid for some key in the
    // batch.
    let msgs = messages(3);
    let sk1 = SigningKey::from([20u8; 32]);
    let sk2 = SigningKey::from([21u8; 32]);
    let vk1 = VerificationKeyBytes::from(&sk1);
    let vk2 = VerificationKeyBytes::from(&sk2);

    let mut items: Vec<batch::Item> = Vec::new();
    for msg in &msgs {
        items.push((vk1, sk1.sign(&msg[..]), &msg[..]).into());
        items.push((vk2, sk2.sign(&msg[..]), &msg[..]).into());
    }
    assert_eq!(verify_batch(&items), Ok(()));

    items[0] = (vk1, sk2.sign(&msgs[0][..]), &msgs[0][..]).into();
    items[1] = (vk2, sk1.sign(&msgs[0][..]), &msgs[0][..]).into();
    assert_eq!(verify_batch(&items), Err(Error::InvalidSignature));
}
