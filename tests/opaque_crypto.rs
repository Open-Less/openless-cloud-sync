use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, KeyInit},
};
use flate2::{Decompress, FlushDecompress, Status};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, KeyExport, ml_kem_1024::DecapsulationKey};
use openless_cloud_sync::{opaque::HEADER_BYTES, protocol};
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

const BLOCK: usize = 65_536;
const KEM_END: usize = 1569;
const LIMITS: [usize; 3] = [15 << 20, BLOCK - 9, 1 << 20];

fn hex(value: &Value) -> Vec<u8> {
    let value = value.as_str().unwrap();
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

struct Context<'a> {
    origin: &'a [u8],
    header: &'a [u8],
    prefix: &'a [u8],
    psk: &'a [u8],
    shared: &'a [u8],
}

impl Context<'_> {
    fn aad(&self, slot: usize, nonce: &[u8], length: &[u8]) -> Vec<u8> {
        let mut aad = b"openless-cloud-sync/v2/section\0".to_vec();
        aad.extend_from_slice(&(self.origin.len() as u16).to_be_bytes());
        for item in [
            self.origin,
            self.header,
            self.prefix,
            &[slot as u8],
            nonce,
            length,
        ] {
            aad.extend_from_slice(item);
        }
        aad
    }

    fn cipher(&self, aad: &[u8]) -> XChaCha20Poly1305 {
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(self.psk), self.shared)
            .expand_multi_info(&[b"openless-cloud-sync/v2/key\0", aad], key.as_mut())
            .unwrap();
        XChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap()
    }

    fn seal(
        &self,
        slot: usize,
        nonce: &[u8],
        plaintext: &[u8],
        reorder_aad: bool,
    ) -> (Vec<u8>, String) {
        let length = ((plaintext.len() + 16) as u32).to_be_bytes();
        let mut aad = self.aad(slot, nonce, &length);
        let cipher = self.cipher(&aad);
        if reorder_aad {
            let start = b"openless-cloud-sync/v2/section\0".len() + 2 + self.origin.len();
            let (left, right) = aad[start + 13..start + 45].split_at_mut(16);
            left.swap_with_slice(right);
        }
        let mut sealed = plaintext.to_vec();
        cipher
            .encrypt_in_place(XNonce::from_slice(nonce), &aad, &mut sealed)
            .unwrap();
        (
            [nonce, &length, sealed.as_slice()].concat(),
            protocol::hash(&aad),
        )
    }
}

fn frame(codec: u8, data: &[u8], decoded: u32) -> Vec<u8> {
    let mut frame = vec![codec];
    frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
    frame.extend_from_slice(&decoded.to_be_bytes());
    frame.extend_from_slice(data);
    frame.extend((0..(frame.len().next_multiple_of(BLOCK) - frame.len())).map(|i| (i % 251) as u8));
    frame
}

fn unframe(slot: usize, bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (head, data) = bytes.split_first_chunk::<9>()?;
    let encoded = u32::from_be_bytes(head[1..5].try_into().ok()?) as usize;
    let decoded = u32::from_be_bytes(head[5..9].try_into().ok()?) as usize;
    if decoded > LIMITS[slot]
        || encoded > data.len()
        || (encoded + 9).next_multiple_of(BLOCK) != bytes.len()
    {
        return None;
    }
    let data = &data[..encoded];
    match head[0] {
        0 if encoded == decoded => Some(Zeroizing::new(data.to_vec())),
        1 if slot != 1 => {
            let mut output = Zeroizing::new(vec![0; decoded + 1]);
            let mut decoder = Decompress::new(false);
            if decoder
                .decompress(data, &mut output, FlushDecompress::Finish)
                .ok()?
                != Status::StreamEnd
                || decoder.total_in() != encoded as u64
                || decoder.total_out() != decoded as u64
            {
                return None;
            }
            output.truncate(decoded);
            Some(output)
        }
        _ => None,
    }
}

fn open_blob(
    origin: &[u8],
    expected_header: &[u8],
    header: &[u8],
    blob: &[u8],
    dk: &DecapsulationKey,
    psk: &[u8],
) -> Option<Vec<Zeroizing<Vec<u8>>>> {
    if header != expected_header
        || header.len() != HEADER_BYTES
        || &header[..4] != b"OLS2"
        || blob.len() > protocol::MAX_CIPHERTEXT
    {
        return None;
    }
    let (prefix, mut rest) = blob.split_first_chunk::<KEM_END>()?;
    if prefix[0] != 1 {
        return None;
    }
    let mut shared = dk.decapsulate(&prefix[1..].try_into().ok()?);
    let shared = Zeroizing::new(std::mem::take(&mut shared.0));
    let context = Context {
        origin,
        header,
        prefix,
        psk,
        shared: shared.as_ref(),
    };
    let mut sections = Vec::with_capacity(3);
    for slot in 0..3 {
        let (fields, ciphertext) = rest.split_first_chunk::<28>()?;
        let (nonce, wire_len) = fields.split_at(24);
        let len = u32::from_be_bytes(wire_len.try_into().ok()?) as usize;
        if len < BLOCK + 16 || !(len - 16).is_multiple_of(BLOCK) || (slot == 1 && len != BLOCK + 16)
        {
            return None;
        }
        let (body, next) = ciphertext.split_at_checked(len)?;
        rest = next;
        let aad = context.aad(slot, nonce, wire_len);
        let mut plaintext = Zeroizing::new(body.to_vec());
        context
            .cipher(&aad)
            .decrypt_in_place(XNonce::from_slice(nonce), &aad, &mut *plaintext)
            .ok()?;
        sections.push(unframe(slot, &plaintext)?);
    }
    rest.is_empty().then_some(sections)
}

#[test]
fn rust_matches_python_ml_kem_aead_and_bounded_framing() {
    let v: Value = serde_json::from_str(include_str!("vectors/v2.json")).unwrap();
    let origin = v["origin"].as_str().unwrap().as_bytes();
    let header = hex(&v["header"]);
    let psk = Zeroizing::new(hex(&v["psk"]));
    let dk = DecapsulationKey::from_seed(hex(&v["seed"]).as_slice().try_into().unwrap());
    let ek = dk.encapsulation_key();
    let (kem, shared) =
        ek.encapsulate_deterministic(&hex(&v["randomness"]).as_slice().try_into().unwrap());
    assert_eq!(
        protocol::hash(&ek.to_bytes()),
        v["expected"]["publicKeySha256"]
    );
    assert_eq!(protocol::hash(&kem), v["expected"]["kemCiphertextSha256"]);
    assert_eq!(&shared[..], hex(&v["expected"]["sharedSecret"]));
    let prefix = [&[1][..], &kem[..]].concat();
    let context = Context {
        origin,
        header: &header,
        prefix: &prefix,
        psk: &psk,
        shared: &shared,
    };
    let mut sections = vec![];
    let mut expected = vec![];
    for (slot, vector) in v["sections"].as_array().unwrap().iter().enumerate() {
        let plain = hex(&vector["plain"]);
        let (codec, data) = match vector.get("deflate") {
            Some(encoded) => (1, hex(encoded)),
            None => (0, plain.clone()),
        };
        let (sealed, hash) = context.seal(
            slot,
            &hex(&vector["nonce"]),
            &frame(codec, &data, plain.len() as u32),
            false,
        );
        assert_eq!(hash, v["expected"]["sectionAadSha256"][slot]);
        sections.push(sealed);
        expected.push(plain);
    }
    let blob = [&prefix[..], &sections[0], &sections[1], &sections[2]].concat();
    assert_eq!(protocol::hash(&blob), v["expected"]["blobSha256"]);
    let opened = |blob: &[u8]| open_blob(origin, &header, &header, blob, &dk, &psk);
    assert_eq!(
        opened(&blob)
            .unwrap()
            .iter()
            .map(|v| v.as_slice())
            .collect::<Vec<_>>(),
        expected
    );
    for offset in [4, 12, 13, 29, 52, 53, 69] {
        let mut altered = header.clone();
        altered[offset] ^= 1;
        assert!(open_blob(origin, &header, &altered, &blob, &dk, &psk).is_none());
        assert!(open_blob(origin, &altered, &altered, &blob, &dk, &psk).is_none());
    }
    assert!(open_blob(b"https://other.example", &header, &header, &blob, &dk, &psk).is_none());
    assert!(open_blob(origin, &header, &header, &blob, &dk, &[0; 32]).is_none());
    for offset in [0, 17, KEM_END + 24, blob.len() - 1] {
        let mut altered = blob.clone();
        altered[offset] ^= 1;
        assert!(opened(&altered).is_none());
    }
    assert!(opened(&blob[..blob.len() - 1]).is_none());
    assert!(opened(&[&blob[..], &[0]].concat()).is_none());
    assert!(opened(&vec![0; protocol::MAX_CIPHERTEXT + 1]).is_none());
    assert!(opened(&[&prefix[..], &sections[2], &sections[1], &sections[0]].concat()).is_none());

    use std::io::Write;
    let mut bomb = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    bomb.write_all(&vec![0; 1 << 20]).unwrap();
    let compressed = hex(&v["sections"][0]["deflate"]);
    let plain_len = expected[0].len() as u32;
    for (malformed, reorder) in [
        (frame(1, &bomb.finish().unwrap(), 10), false),
        (frame(0, b"x", 0), false),
        (frame(0, b"x", 16 << 20), false),
        (
            frame(1, &[compressed.as_slice(), &[0]].concat(), plain_len),
            false,
        ),
        (
            frame(1, &compressed[..compressed.len() - 1], plain_len),
            false,
        ),
        (frame(0, &expected[0], plain_len), true),
    ] {
        let (bad, _) = context.seal(0, &hex(&v["sections"][0]["nonce"]), &malformed, reorder);
        assert!(opened(&[&prefix[..], &bad, &sections[1], &sections[2]].concat()).is_none());
    }
}
