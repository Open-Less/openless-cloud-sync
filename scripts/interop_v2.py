#!/usr/bin/env python3
"""Independent V2 fixture oracle (kyber-py, libsodium and Python zlib). Public test inputs only."""
import argparse
import hashlib
import hmac
import json
from pathlib import Path
import struct
import uuid
import zlib

from kyber_py.ml_kem import ML_KEM_1024
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_encrypt as encrypt,
    crypto_aead_xchacha20poly1305_ietf_decrypt as decrypt,
)
from nacl.exceptions import CryptoError

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "tests/vectors/v2.json"
BLOCK = 65_536
MAX_BLOB = 16_777_232
KEM_END = 1 + 1568
HEADER = struct.Struct(">4sBQ16s16sQ16s32s")
AAD_DOMAIN = b"openless-cloud-sync/v2/section\0"
KEY_DOMAIN = b"openless-cloud-sync/v2/key\0"
LIMITS = (15 << 20, BLOCK - 9, 1 << 20)


def sha(value):
    return hashlib.sha256(value).hexdigest()


def context(origin, header, prefix, slot, nonce, length):
    return (AAD_DOMAIN + struct.pack(">H", len(origin)) + origin + header + prefix
            + bytes([slot]) + nonce + struct.pack(">I", length))


def key(secret, psk, aad):
    prk = hmac.digest(psk, secret, "sha256")
    return hmac.digest(prk, KEY_DOMAIN + aad + b"\x01", "sha256")


def frame(codec, encoded, size):
    result = struct.pack(">BII", codec, len(encoded), size) + encoded
    return result + bytes(i % 251 for i in range(-len(result) % BLOCK))


def unframe(slot, data):
    codec, used, size = struct.unpack_from(">BII", data)
    if (size > LIMITS[slot] or used > len(data) - 9
            or len(data) != ((used + 9 + BLOCK - 1) // BLOCK) * BLOCK):
        raise ValueError("invalid section size")
    content = data[9:9 + used]
    if codec == 0 and used == size:
        return content
    if codec != 1 or slot == 1:
        raise ValueError("unsupported codec or invalid identity size")
    decoder = zlib.decompressobj(-15)
    result = decoder.decompress(content, size + 1)
    if len(result) != size or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError("invalid or oversize DEFLATE")
    return result


def open_blob(origin, expected_header, header, blob, sk, psk):
    if (expected_header != header or len(header) != HEADER.size or header[:4] != b"OLS2"
            or len(blob) > MAX_BLOB or len(blob) < KEM_END or blob[0] != 1):
        raise ValueError("unsupported or unbound envelope")
    prefix = blob[:KEM_END]
    secret = ML_KEM_1024.decaps(sk, prefix[1:])
    position = KEM_END
    result = []
    for slot in range(3):
        nonce, length = struct.unpack_from(">24sI", blob, position)
        position += 28
        end = position + length
        if (end > len(blob) or length < BLOCK + 16 or (length - 16) % BLOCK
                or (slot == 1 and length != BLOCK + 16)):
            raise ValueError("invalid ciphertext length")
        aad = context(origin, header, prefix, slot, nonce, length)
        result.append(unframe(slot, decrypt(blob[position:end], aad, nonce, key(secret, psk, aad))))
        position = end
    if position != len(blob):
        raise ValueError("trailing data")
    return result


def rejected(operation):
    try:
        operation()
    except (ValueError, CryptoError, struct.error, zlib.error):
        return
    raise AssertionError("malformed envelope accepted")


def verify():
    vector = json.loads(PATH.read_text(encoding="utf-8"))
    origin = vector["origin"].encode("ascii")
    seed, psk, randomness = (bytes.fromhex(vector[name]) for name in ("seed", "psk", "randomness"))
    header = bytes.fromhex(vector["header"])
    assert HEADER.unpack(header)[:3] == (b"OLS2", 3, 12345)
    assert uuid.UUID(bytes=header[13:29]).version == 4
    pk, sk = ML_KEM_1024.key_derive(seed)
    secret, kem = ML_KEM_1024._encaps_internal(pk, randomness)
    prefix = b"\x01" + kem

    def seal(slot, plaintext, aad_override=None):
        nonce = bytes.fromhex(vector["sections"][slot]["nonce"])
        length = len(plaintext) + 16
        aad = context(origin, header, prefix, slot, nonce, length)
        combined = encrypt(plaintext, aad if aad_override is None else aad_override, nonce, key(secret, psk, aad))
        return nonce + struct.pack(">I", length) + combined, sha(aad)

    frames = []
    expected = []
    for slot, item in enumerate(vector["sections"]):
        seed_data = bytes.fromhex(item["plain"])
        expected.append(seed_data)
        encoded = bytes.fromhex(item.get("deflate", item["plain"]))
        frames.append(seal(slot, frame(int("deflate" in item), encoded, len(seed_data))))
    wire_sections = [item[0] for item in frames]
    blob = prefix + b"".join(wire_sections)
    assert open_blob(origin, header, header, blob, sk, psk) == expected

    def opened(body):
        return open_blob(origin, header, header, body, sk, psk)

    for offset in (4, 12, 13, 29, 52, 53, 69):
        changed = header[:offset] + bytes([header[offset] ^ 1]) + header[offset + 1:]
        rejected(lambda: open_blob(origin, header, changed, blob, sk, psk))
        rejected(lambda: open_blob(origin, changed, changed, blob, sk, psk))
    rejected(lambda: open_blob(b"https://other.example", header, header, blob, sk, psk))
    rejected(lambda: open_blob(origin, header, header, blob, sk, bytes(32)))
    for broken in (b"\x02" + blob[1:], blob[:-1], blob + b"\0", blob[:KEM_END - 1],
                   blob[:17] + bytes([blob[17] ^ 1]) + blob[18:],
                   blob[:KEM_END + 24] + b"\xff" * 4 + blob[KEM_END + 28:],
                   prefix + wire_sections[2] + wire_sections[1] + wire_sections[0],
                   bytes(MAX_BLOB + 1)):
        rejected(lambda: opened(broken))
    bomb = zlib.compressobj(wbits=-15)
    compressed = bomb.compress(bytes(1 << 20)) + bomb.flush()
    for malformed in (frame(1, compressed, 10), frame(0, b"x", 0), frame(0, b"x", 16 << 20),
                      frame(1, bytes.fromhex(vector["sections"][0]["deflate"]) + b"\0", len(expected[0])),
                      frame(1, bytes.fromhex(vector["sections"][0]["deflate"])[:-1], len(expected[0]))):
        rejected(lambda: opened(prefix + seal(0, malformed)[0] + b"".join(wire_sections[1:])))
    first = frame(0, expected[0], len(expected[0]))
    nonce = bytes.fromhex(vector["sections"][0]["nonce"])
    aad = context(origin, header, prefix, 0, nonce, len(first) + 16)
    reordered = aad.replace(header, header[:13] + header[29:45] + header[13:29] + header[45:])
    rejected(lambda: opened(prefix + seal(0, first, reordered)[0] + b"".join(wire_sections[1:])))
    return vector, {"publicKeySha256": sha(pk), "kemCiphertextSha256": sha(kem), "sharedSecret": secret.hex(),
                    "sectionAadSha256": [item[1] for item in frames], "blobSha256": sha(blob)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Regenerate public test commitments")
    args = parser.parse_args()
    vector, expected = verify()
    if args.write:
        vector["expected"] = expected
        PATH.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")
    else:
        assert vector["expected"] == expected
    print("PASS: V2 ML-KEM-1024 + HKDF + libsodium + DEFLATE shared vector and negative cases")


if __name__ == "__main__":
    main()
