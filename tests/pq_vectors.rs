use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, KeyInit},
};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, KeyExport, MlKem1024, ml_kem_1024::DecapsulationKey};
use openless_cloud_sync::{
    pq::{Bundle, Domain},
    protocol, usage,
};
use serde_json::Value;
use sha2::Sha512;
use zeroize::Zeroizing;

fn bytes(value: &Value) -> Vec<u8> {
    let hex = value.as_str().unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn key(root: &[u8], shared: &[u8], aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha512>::new(Some(root), shared)
        .expand(aad, key.as_mut())
        .unwrap();
    key
}

fn unframe(frame: &[u8], max_json: usize, max_frame: usize) -> Option<&[u8]> {
    if !(65_536..=max_frame).contains(&frame.len()) || !frame.len().is_multiple_of(65_536) {
        return None;
    }
    let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    if len > max_json || len > frame.len() - 4 {
        return None;
    }
    Some(&frame[4..4 + len])
}

#[test]
fn rustcrypto_matches_independent_ml_kem_hkdf_and_aead() {
    let fixture: Value = serde_json::from_str(include_str!("vectors/v2.json")).unwrap();
    let wire = &fixture["bundle"];
    let bundle: Bundle = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(bundle.validate(&bundle.owner_github_id).unwrap(), 65_552);
    let root = Zeroizing::new(bytes(&fixture["recoveryRootHex"]));
    let seed = Zeroizing::new(bytes(&fixture["kemSeedHex"]));
    let private = DecapsulationKey::from_seed(seed.as_slice().try_into().unwrap());
    let public = private.encapsulation_key();
    assert_eq!(
        public.to_bytes().as_slice(),
        bytes(&fixture["encapsulationKeyHex"])
    );
    let coins = bytes(&fixture["kemRandomnessHex"]);
    let (encapsulation, shared) =
        public.encapsulate_deterministic(&coins.as_slice().try_into().unwrap());
    let shared = Zeroizing::new(shared);
    assert_eq!(shared.as_slice(), bytes(&fixture["sharedSecretHex"]));
    assert_eq!(
        URL_SAFE_NO_PAD.encode(encapsulation.as_slice()),
        bundle.kem_ciphertext
    );
    assert_eq!(private.decapsulate(&encapsulation), *shared);
    let origin = fixture["origin"].as_str().unwrap();

    for (domain, field, payload, max_json, max_frame) in [
        (
            Domain::Snapshot,
            "snapshot",
            &bundle.snapshot,
            protocol::MAX_JSON,
            protocol::MAX_CIPHERTEXT - 16,
        ),
        (
            Domain::Usage,
            "usage",
            bundle.usage.as_ref().unwrap(),
            usage::MAX_CIPHERTEXT - 20,
            usage::MAX_CIPHERTEXT - 16,
        ),
    ] {
        let expected = &fixture["domains"][field];
        let aad = bundle.aad(origin, domain).unwrap();
        assert_eq!(aad, bytes(&expected["aadHex"]));
        let secret = key(&root, shared.as_slice(), &aad);
        assert_eq!(secret.as_slice(), bytes(&expected["keyHex"]));
        let cipher = XChaCha20Poly1305::new((&*secret).into());
        let nonce = protocol::decode(&payload.nonce, Some(24)).unwrap();
        let nonce = XNonce::from_slice(&nonce);
        let ciphertext = protocol::decode(&payload.ciphertext, None).unwrap();
        let mut frame = Zeroizing::new(ciphertext.clone());
        cipher.decrypt_in_place(nonce, &aad, &mut *frame).unwrap();
        let json = bytes(&expected["jsonHex"]);
        assert_eq!(unframe(&frame, max_json, max_frame).unwrap(), json);
        let mut plaintext = Zeroizing::new((json.len() as u32).to_be_bytes().to_vec());
        plaintext.extend_from_slice(&json);
        let padding = 65_536 - plaintext.len();
        plaintext.extend((0..padding).map(|i| (i % 251) as u8));
        assert_eq!(*plaintext, *frame);
        cipher
            .encrypt_in_place(nonce, &aad, &mut *plaintext)
            .unwrap();
        assert_eq!(*plaintext, ciphertext);

        let reject = |aad: &[u8], ciphertext: &[u8], secret: &[u8]| {
            let mut buffer = Zeroizing::new(ciphertext.to_vec());
            assert!(
                XChaCha20Poly1305::new_from_slice(secret)
                    .unwrap()
                    .decrypt_in_place(nonce, aad, &mut *buffer)
                    .is_err()
            );
        };
        reject(&aad, &ciphertext[..ciphertext.len() - 1], secret.as_slice());
        let mut altered = ciphertext.clone();
        altered[0] ^= 1;
        reject(&aad, &altered, secret.as_slice());
        let mut elements: Vec<Value> = serde_json::from_slice(&aad).unwrap();
        elements.swap(3, 4);
        reject(
            &serde_json::to_vec(&elements).unwrap(),
            &ciphertext,
            secret.as_slice(),
        );
        for (name, value) in [
            ("ownerGithubId", "54321".into()),
            ("vaultId", "ad8940b8-854c-4e37-9d74-77d01c5877e2".into()),
            ("protocolVersion", 1.into()),
            ("keyId", wire["vaultId"].clone()),
        ] {
            let mut changed = wire.clone();
            changed[name] = value;
            let changed: Bundle = serde_json::from_value(changed).unwrap();
            reject(
                &changed.aad(origin, domain).unwrap(),
                &ciphertext,
                secret.as_slice(),
            );
        }
        let other = if field == "snapshot" {
            Domain::Usage
        } else {
            Domain::Snapshot
        };
        let mut missing = wire.clone();
        missing["usage"] = Value::Null;
        let missing: Bundle = serde_json::from_value(missing).unwrap();
        reject(
            &missing.aad(origin, Domain::Snapshot).unwrap(),
            &ciphertext,
            secret.as_slice(),
        );
        assert!(missing.aad(origin, Domain::Usage).is_none());
        reject(
            &bundle.aad(origin, other).unwrap(),
            &ciphertext,
            secret.as_slice(),
        );
        reject(
            &bundle.aad("https://other.example", domain).unwrap(),
            &ciphertext,
            secret.as_slice(),
        );
        reject(
            &aad,
            &ciphertext,
            key(&[0; 32], shared.as_slice(), &aad).as_slice(),
        );
        let mut changed_kem: ml_kem::Ciphertext<MlKem1024> = encapsulation;
        changed_kem[0] ^= 1;
        let mut changed = wire.clone();
        changed["kemCiphertext"] = URL_SAFE_NO_PAD.encode(changed_kem.as_slice()).into();
        let changed: Bundle = serde_json::from_value(changed).unwrap();
        let changed_aad = changed.aad(origin, domain).unwrap();
        let changed_shared = Zeroizing::new(private.decapsulate(&changed_kem));
        reject(
            &changed_aad,
            &ciphertext,
            key(&root, changed_shared.as_slice(), &changed_aad).as_slice(),
        );
        frame[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(unframe(&frame, max_json, max_frame).is_none());
        assert!(unframe(&vec![0; max_frame + 65_536], max_json, max_frame).is_none());
        for encoded in [
            format!("{}=", payload.ciphertext),
            format!("{}B", &payload.ciphertext[..payload.ciphertext.len() - 1]),
        ] {
            let mut bad = wire.clone();
            bad[field]["ciphertext"] = encoded.into();
            let bad: Bundle = serde_json::from_value(bad).unwrap();
            assert_eq!(
                bad.validate(&bundle.owner_github_id).unwrap_err().code,
                "invalid_crypto_header"
            );
        }
    }
}
