#!/usr/bin/env python3
"""Writes vectors.json. The values come from this script (HMAC, SHA-256 and its own AES-GCM), not from the app, so a
test that checks the app against them compares two separate implementations. Run: python3 make_vectors.py"""
import hashlib, json, os, struct, uuid
import keymora_decrypt as k

HERE = os.path.dirname(os.path.abspath(__file__))

def gcm_seal(key, nonce, plain, aad):
    rk = k._expand(key); h = int.from_bytes(k._encrypt_block(rk, bytes(16)), "big")
    out = bytearray()
    for i in range(0, len(plain), 16):
        stream = k._encrypt_block(rk, nonce + (2 + i // 16).to_bytes(4, "big"))
        out += bytes(a ^ b for a, b in zip(plain[i:i + 16], stream))
    pad = lambda b: b + bytes(-len(b) % 16)
    data = pad(aad) + pad(bytes(out)) + struct.pack(">QQ", len(aad) * 8, len(out) * 8); y = 0
    for i in range(0, len(data), 16): y = k._ghash_mul(y ^ int.from_bytes(data[i:i + 16], "big"), h)
    tag = (y ^ int.from_bytes(k._encrypt_block(rk, nonce + b"\0\0\0\1"), "big")).to_bytes(16, "big")
    return bytes(out), tag

def words_for(entropy, path):
    wl = [l.strip() for l in open(path, encoding="utf-8") if l.strip()]
    bits = "".join(format(b, "08b") for b in entropy) + format(hashlib.sha256(entropy).digest()[0] >> 4, "04b")
    return " ".join(wl[int(bits[i:i + 11], 2)] for i in range(0, 132, 11))

secret = bytes(range(32))
key = bytes(range(1, 33)); item = uuid.UUID("6F1C2D3E-4A5B-4C6D-8E7F-90A1B2C3D4E5"); other = uuid.UUID("6F1C2D3E-4A5B-4C6D-8E7F-90A1B2C3D4E6")
plain = b"Keymora test vector: 40 bytes here."
plain = plain.ljust(40, b".")[:40]
chunk = 16; length = len(plain); count = -(-length // chunk)
header = b"KMB1" + bytes([1, 0, 0, 0]) + struct.pack(">IQ", chunk, length) + bytes(12)
blob = header
for i in range(count):
    part = plain[i * chunk:(i + 1) * chunk]
    aad = header + item.bytes + struct.pack(">Q", i) + (b"\1" if i == count - 1 else b"\0")
    c, t = gcm_seal(key, bytes(4) + struct.pack(">Q", i), part, aad); blob += c + t
assert k.blob_open(key, item, blob) == plain

entropy = bytes([0x7f] * 16)
document = bytes(range(100))
vectors = {
    "about": "Known-answer tests for the Keymora file format version 1. Made by make_vectors.py, not by the app.",
    "hkdf": [{"secret": secret.hex(), "label": label, "key": k.hkdf(secret, label).hex()} for label in ("recovery", "meta", "phrase", "thumb")],
    "words": [{"list": "english", "words": words_for(entropy, os.path.join(HERE, "wordlists/english.txt")), "entropy": entropy.hex()},
              {"list": "spanish", "words": words_for(entropy, os.path.join(HERE, "wordlists/spanish.txt")), "entropy": entropy.hex()}],
    "blob": {"key": key.hex(), "itemID": str(item).upper(), "swappedItemID": str(other).upper(), "chunkSize": chunk,
             "plaintext": plain.hex(), "file": blob.hex()},
    "golden": {"archive": "golden-v1.vault", "words": words_for(entropy, os.path.join(HERE, "wordlists/english.txt")),
               "files": 1, "sha256": hashlib.sha256(document).hexdigest(),
               "note": "A backup made by app version 1.0 (see KeymoraTests/GoldenVaultV1.swift). One file, IDs/passport.pdf, bytes 0 to 99."},
}
json.dump(vectors, open(os.path.join(HERE, "vectors.json"), "w"), indent=2); print("wrote vectors.json")
