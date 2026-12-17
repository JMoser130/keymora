#!/usr/bin/env python3
"""Keymora reference decryptor: opens a Keymora backup with the 12 recovery words, using only this file.

Reads the format published at site/format.html (version 1). It needs Python 3.8+ and no packages: AES-256-GCM is
written out below so each step can be read. It is slow (about 150 KB/s), fine for checking a backup and for small
files; if the `cryptography` package is installed it is used instead, and the output is identical.

    python3 keymora_decrypt.py BACKUP "word1 word2 ... word12" OUT_DIR     BACKUP is a <vault UUID>/ folder or a .vault file
    python3 keymora_decrypt.py --selftest vectors.json                       checks this file against the test vectors
"""
import argparse, base64, hashlib, hmac, json, os, struct, sys, unicodedata, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
WORDLISTS = [os.path.join(HERE, "wordlists", "english.txt"), os.path.join(HERE, "wordlists", "spanish.txt")]

# ---------------------------------------------------------------- AES-256-GCM (encrypt direction only; GCM never needs more)

def _tables():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)) & 0xFF          # p = p * 3
        q ^= (q << 1) & 0xFF; q ^= (q << 2) & 0xFF; q ^= (q << 4) & 0xFF         # q = q / 3
        if q & 0x80: q ^= 0x09
        r = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xFF
        sbox[p] = q ^ r(q, 1) ^ r(q, 2) ^ r(q, 3) ^ r(q, 4) ^ 0x63
        if p == 1: break
    sbox[0] = 0x63
    return sbox

SBOX = _tables()

def _xtime(a): return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

def _expand(key):                       # 32-byte key -> 15 round keys of 16 bytes
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for i in range(8, 60):
        t = list(words[i - 1])
        if i % 8 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]; t[0] ^= rcon; rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        words.append([a ^ b for a, b in zip(words[i - 8], t)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(15)]

def _encrypt_block(round_keys, block):
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, 15):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]                       # ShiftRows (column-major)
        if rnd < 14:                                                            # MixColumns
            out = []
            for c in range(0, 16, 4):
                a = s[c:c + 4]; t = a[0] ^ a[1] ^ a[2] ^ a[3]
                out += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = out
        s = [b ^ k for b, k in zip(s, round_keys[rnd])]
    return bytes(s)

def _ghash_mul(x, h):                   # multiplication in GF(2^128), bit-reflected as GCM defines it
    z, v = 0, h
    for i in range(127, -1, -1):
        if (x >> i) & 1: z ^= v
        v = (v >> 1) ^ (0xE1 << 120) if v & 1 else v >> 1
    return z

def _pure_gcm_open(key, nonce, ciphertext, tag, aad):
    rk = _expand(key)
    h = int.from_bytes(_encrypt_block(rk, bytes(16)), "big")
    def ghash(data):
        y = 0
        for i in range(0, len(data), 16):
            y = _ghash_mul(y ^ int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big"), h)
        return y
    pad = lambda b: b + bytes(-len(b) % 16)
    s = ghash(pad(aad) + pad(ciphertext) + struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8))
    j0 = nonce + b"\0\0\0\1"
    expected = (s ^ int.from_bytes(_encrypt_block(rk, j0), "big")).to_bytes(16, "big")
    if not hmac.compare_digest(expected, tag): raise ValueError("authentication failed")
    out, counter = bytearray(), 2
    for i in range(0, len(ciphertext), 16):
        stream = _encrypt_block(rk, nonce + counter.to_bytes(4, "big")); counter += 1
        out += bytes(a ^ b for a, b in zip(ciphertext[i:i + 16], stream))
    return bytes(out)

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    def gcm_open(key, nonce, ciphertext, tag, aad):
        try: return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
        except Exception: raise ValueError("authentication failed")
except ImportError:
    gcm_open = _pure_gcm_open

# ---------------------------------------------------------------- the format

def hkdf(secret, label):                # HKDF-SHA256, empty salt, info "keymora.v1.<label>", 32 bytes (one block)
    prk = hmac.new(bytes(32), secret, hashlib.sha256).digest()
    return hmac.new(prk, b"keymora.v1." + label.encode() + b"\x01", hashlib.sha256).digest()

def open_box(key, box, aad):            # nonce (12) | ciphertext | tag (16)
    return gcm_open(key, box[:12], box[12:-16], box[-16:], aad)

def fold(word):
    return "".join(c for c in unicodedata.normalize("NFD", word.strip().lower()) if not unicodedata.combining(c))

def entropy_from_words(words, lists=None):
    lists = lists or [[l.strip() for l in open(p, encoding="utf-8") if l.strip()] for p in WORDLISTS if os.path.exists(p)]
    typed = [fold(w) for w in words if w.strip()]
    if len(typed) != 12: raise ValueError("12 words are needed")
    for wl in lists:
        index = {fold(w): i for i, w in enumerate(wl)}
        if all(w in index for w in typed):
            bits = "".join(format(index[w], "011b") for w in typed)
            entropy = int(bits[:128], 2).to_bytes(16, "big")
            if int(bits[128:], 2) == hashlib.sha256(entropy).digest()[0] >> 4: return entropy
    raise ValueError("these words are not a valid Keymora recovery phrase")

def blob_open(key, item_id, blob):      # item_id: uuid.UUID
    if blob[:4] != b"KMB1" or blob[4] != 1: raise ValueError("not a version 1 blob")
    header = blob[:32]
    chunk, length = struct.unpack(">IQ", header[8:20])
    count = max(1, -(-length // chunk))
    if len(blob) != 32 + length + 16 * count: raise ValueError("blob has the wrong size")
    out, pos = bytearray(), 32
    for i in range(count):
        plain = min(chunk, length - i * chunk)
        aad = header + item_id.bytes + struct.pack(">Q", i) + (b"\1" if i == count - 1 else b"\0")
        out += gcm_open(key, bytes(4) + struct.pack(">Q", i), blob[pos:pos + plain], blob[pos + plain:pos + plain + 16], aad)
        pos += plain + 16
    return bytes(out)

def read_backup(source):                # -> {file name: bytes}
    if os.path.isdir(source):
        return {n: open(os.path.join(source, n), "rb").read() for n in os.listdir(source) if not n.startswith(".")}
    data = open(source, "rb").read()
    if data[:4] != b"KMV1": raise ValueError("not a Keymora backup")
    files, pos = {}, 4
    while pos < len(data):
        (n,) = struct.unpack(">H", data[pos:pos + 2]); name = data[pos + 2:pos + 2 + n].decode(); pos += 2 + n
        (size,) = struct.unpack(">Q", data[pos:pos + 8]); files[name] = data[pos + 8:pos + 8 + size]; pos += 8 + size
    return files

def master_key(files, entropy):
    header = json.loads(files["recovery.json"])
    vault = header["vaultID"].upper()
    return open_box(hkdf(entropy, "recovery"), base64.b64decode(header["recovery"]), ("recovery." + vault).encode())

def items(files, master):
    meta_key = hkdf(master, "meta")
    for name in sorted(n for n in files if n.endswith(".meta")):
        item_id = name[:-5].upper()
        if files[name][:4] != b"KMM1": raise ValueError(name + ": not a Keymora description")
        yield json.loads(open_box(meta_key, files[name][4:], item_id.encode()))

def extract(source, words, out_dir, log=print):
    files = read_backup(source)
    master = master_key(files, entropy_from_words(words))
    listed = list(items(files, master))
    byid = {i["id"].upper(): i for i in listed}
    def path_of(item):
        parts = [item["name"].replace("/", "-")]
        while item.get("folder"):
            item = byid[item["folder"].upper()]; parts.insert(0, item["name"].replace("/", "-"))
        return os.path.join(*parts)
    done = bad = 0
    for item in listed:
        if item["kind"] != "file": continue
        target = os.path.join(out_dir, path_of(item))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        try:
            data = blob_open(base64.b64decode(item["fileKey"]), uuid.UUID(item["id"]), files[item["id"].upper() + ".blob"])
            if hashlib.sha256(data).digest() != base64.b64decode(item["sha256"]): raise ValueError("checksum differs")
            open(target, "wb").write(data); done += 1; log("ok   " + path_of(item))
        except (ValueError, KeyError) as e:
            bad += 1; log("FAIL %s: %s" % (path_of(item), e))
    log("%d files written, %d failed" % (done, bad))
    return done, bad

# ---------------------------------------------------------------- self-test against vectors.json

def selftest(vectors_path):
    v = json.load(open(vectors_path)); failures = 0
    def check(name, ok):
        nonlocal failures; failures += not ok; print(("ok   " if ok else "FAIL ") + name)
    key = bytes(range(32)); plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    check("AES-256 block (FIPS-197 C.3)", _encrypt_block(_expand(key), plain).hex() == "8ea2b7ca516745bfeafc49904b496089")
    k = bytes.fromhex("feffe9928665731c6d6a8f9467308308" * 2); iv = bytes.fromhex("cafebabefacedbaddecaf888")
    p = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
    c = bytes.fromhex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad")
    check("AES-256-GCM (McGrew-Viega test case 15)", _pure_gcm_open(k, iv, c, bytes.fromhex("b094dac5d93471bdec1a502270e3cc6c"), b"") == p)
    for case in v["hkdf"]:
        check("HKDF " + case["label"], hkdf(bytes.fromhex(case["secret"]), case["label"]).hex() == case["key"])
    for case in v["words"]:
        check("words -> entropy (%s)" % case["list"], entropy_from_words(case["words"].split()).hex() == case["entropy"])
    b = v["blob"]
    blob = bytes.fromhex(b["file"])
    check("blob opens", blob_open(bytes.fromhex(b["key"]), uuid.UUID(b["itemID"]), blob) == bytes.fromhex(b["plaintext"]))
    try: blob_open(bytes.fromhex(b["key"]), uuid.UUID(b["swappedItemID"]), blob); swapped = False
    except ValueError: swapped = True
    check("blob refused under another item's ID", swapped)
    g = v["golden"]; import tempfile
    with tempfile.TemporaryDirectory() as out:
        done, bad = extract(os.path.join(os.path.dirname(os.path.abspath(vectors_path)), g["archive"]), g["words"].split(), out, log=lambda s: None)
        text = open(os.path.join(out, "IDs", "passport.pdf"), "rb").read()
        check("golden backup opens with its words", (done, bad) == (g["files"], 0) and hashlib.sha256(text).hexdigest() == g["sha256"])
    return failures

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--selftest", metavar="vectors.json"); ap.add_argument("args", nargs="*")
    a = ap.parse_args()
    if a.selftest: sys.exit(1 if selftest(a.selftest) else 0)
    if len(a.args) != 3: ap.error("give BACKUP, the 12 words in quotes, and OUT_DIR")
    try: _, bad = extract(a.args[0], a.args[1].split(), a.args[2])
    except (ValueError, KeyError) as e: sys.exit("could not open the backup: %s" % e)
    sys.exit(1 if bad else 0)
