"""Hand-written SHA-256, AES-GCM, RSA-OAEP and RSA-PSS for ZERO//LINK.
No crypto libraries. os.urandom is used only to get random bytes from the OS.
For learning: not constant-time, so not safe for protecting real secrets."""
import os

# ---------------- SHA-256 (FIPS 180-4) ----------------
def _primes(count):
    found, n = [], 2
    while len(found) < count:
        if all(n % p for p in found):
            found.append(n)
        n += 1
    return found

def _iroot(n, k):
    lo, hi = 0, 1 << (n.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if mid ** k <= n else (lo, mid - 1)
    return lo

_M = 0xFFFFFFFF
_H = [_iroot(p << 64, 2) & _M for p in _primes(8)]
_K = [_iroot(p << 96, 3) & _M for p in _primes(64)]

def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & _M

def sha256(data):
    data = bytes(data)
    msg = data + b"\x80" + b"\0" * ((55 - len(data)) % 64) + (len(data) * 8).to_bytes(8, "big")
    h = list(_H)
    for off in range(0, len(msg), 64):
        w = [int.from_bytes(msg[off + i:off + i + 4], "big") for i in range(0, 64, 4)]
        for i in range(16, 64):
            s0 = _rotr(w[i-15], 7) ^ _rotr(w[i-15], 18) ^ (w[i-15] >> 3)
            s1 = _rotr(w[i-2], 17) ^ _rotr(w[i-2], 19) ^ (w[i-2] >> 10)
            w.append((w[i-16] + s0 + w[i-7] + s1) & _M)
        a, b, c, d, e, f, g, x = h
        for i in range(64):
            t1 = x + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)) + ((e & f) ^ (~e & g)) + _K[i] + w[i]
            t2 = (_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))
            a, b, c, d, e, f, g, x = (t1 + t2) & _M, a, b, c, (d + t1) & _M, e, f, g
        h = [(u + v) & _M for u, v in zip(h, (a, b, c, d, e, f, g, x))]
    return b"".join(v.to_bytes(4, "big") for v in h)

# ---------------- AES (FIPS 197) ----------------
def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

def _make_sbox():
    exp, x = [], 1
    for _ in range(255):
        exp.append(x)
        x ^= _xtime(x)
    log = {v: i for i, v in enumerate(exp)}
    box = []
    for a in range(256):
        q = exp[(255 - log[a]) % 255] if a else 0
        r = q
        for s in range(1, 5):
            r ^= ((q << s) | (q >> (8 - s))) & 0xFF
        box.append(r ^ 0x63)
    return box

_S = _make_sbox()

def _expand_key(key):
    nk = len(key) // 4
    words, rcon = [list(key[i:i + 4]) for i in range(0, len(key), 4)], 1
    for i in range(nk, 4 * (nk + 7)):
        t = list(words[-1])
        if i % nk == 0:
            t = [_S[v] for v in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk == 8 and i % nk == 4:
            t = [_S[v] for v in t]
        words.append([u ^ v for u, v in zip(words[i - nk], t)])
    return [sum(words[i:i + 4], []) for i in range(0, len(words), 4)]

def _mix(v):
    return (_xtime(v) << 24) | (v << 16) | (v << 8) | (_xtime(v) ^ v)

_T0 = [_mix(v) for v in _S]
_T1, _T2, _T3 = ([((t >> n) | (t << (32 - n))) & _M for t in _T0] for n in (8, 16, 24))

def _encrypt_block(rk, block):
    k = [int.from_bytes(bytes(r), "big") for r in rk] if isinstance(rk[0], list) else rk
    s = int.from_bytes(block, "big") ^ k[0]
    for r in range(1, len(k) - 1):
        b = s.to_bytes(16, "big")
        s = 0
        for c in (0, 4, 8, 12):
            s = (s << 32) | (_T0[b[c]] ^ _T1[b[(c + 5) % 16]] ^ _T2[b[(c + 10) % 16]] ^ _T3[b[(c + 15) % 16]])
        s ^= k[r]
    b = s.to_bytes(16, "big")
    last = bytes(_S[b[(i + 4 * (i % 4)) % 16]] for i in range(16))
    return (int.from_bytes(last, "big") ^ k[-1]).to_bytes(16, "big")

# ---------------- GCM (NIST SP 800-38D) ----------------
def _ghash_tables(h):
    powers = []
    for _ in range(128):  # h times each single bit, highest bit first
        powers.append(h)
        h = (h >> 1) ^ (0xE1 << 120) if h & 1 else h >> 1
    tables = []
    for byte in range(16):
        t = [0]
        for bit in range(8):
            v = powers[127 - (8 * byte + bit)]
            t += [x ^ v for x in t]
        tables.append(t)
    return tables

def _gcm(key, nonce, data, aad, decrypting):
    assert len(nonce) == 12
    rk = [int.from_bytes(bytes(r), "big") for r in _expand_key(key)]
    out = bytearray()
    for i in range(0, len(data), 16):
        stream = _encrypt_block(rk, nonce + (i // 16 + 2).to_bytes(4, "big"))
        chunk = data[i:i + 16]
        n = len(chunk)
        out += (int.from_bytes(chunk, "big") ^ int.from_bytes(stream[:n], "big")).to_bytes(n, "big")
    cipher = data if decrypting else bytes(out)
    pad = lambda b: b + bytes(-len(b) % 16)
    blob = pad(aad) + pad(cipher) + (len(aad) * 8).to_bytes(8, "big") + (len(cipher) * 8).to_bytes(8, "big")
    tables = _ghash_tables(int.from_bytes(_encrypt_block(rk, bytes(16)), "big"))
    y = 0
    for i in range(0, len(blob), 16):
        x = y ^ int.from_bytes(blob[i:i + 16], "big")
        y = 0
        for t, byte in zip(tables, x.to_bytes(16, "little")):
            y ^= t[byte]
    mask = _encrypt_block(rk, nonce + (1).to_bytes(4, "big"))
    return bytes(out), (y ^ int.from_bytes(mask, "big")).to_bytes(16, "big")

def _same(a, b):
    diff = len(a) ^ len(b)
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0

def aes_gcm_encrypt(key, nonce, plaintext, aad=b""):
    return _gcm(key, nonce, bytes(plaintext), aad, False)  # (ciphertext, tag)

def aes_gcm_decrypt(key, nonce, ciphertext, tag, aad=b""):
    plain, expected = _gcm(key, nonce, bytes(ciphertext), aad, True)
    if not _same(expected, tag):
        raise ValueError("GCM authentication failed: message was tampered with")
    return plain

# ---------------- RSA (RFC 8017) ----------------
_SMALL = _primes(300)

def _is_prime(n, rounds=40):
    if any(n % p == 0 for p in _SMALL):
        return n in _SMALL
    d, r = n - 1, 0
    while not d & 1:
        d, r = d >> 1, r + 1
    for _ in range(rounds):
        a = 2 + int.from_bytes(os.urandom((n.bit_length() + 7) // 8), "big") % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True

def _prime(bits):
    while True:
        n = int.from_bytes(os.urandom(bits // 8), "big") | (3 << (bits - 2)) | 1
        if (n - 1) % 65537 and _is_prime(n):
            return n

def rsa_keygen(bits=2048):
    """Returns (public, private) as ((n, e), (n, d))."""
    p, q = _prime(bits // 2), _prime(bits // 2)
    while p == q:
        q = _prime(bits // 2)
    n, e = p * q, 65537
    return (n, e), (n, pow(e, -1, (p - 1) * (q - 1)))

def _mgf1(seed, length):
    out = b"".join(sha256(seed + i.to_bytes(4, "big")) for i in range((length + 31) // 32))
    return out[:length]

def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def oaep_encrypt(public, message):
    n, e = public
    k = (n.bit_length() + 7) // 8
    if len(message) > k - 66:
        raise ValueError("message too long for RSA-OAEP")
    db = sha256(b"") + b"\0" * (k - len(message) - 66) + b"\x01" + message
    seed = os.urandom(32)
    masked_db = _xor(db, _mgf1(seed, k - 33))
    em = b"\0" + _xor(seed, _mgf1(masked_db, 32)) + masked_db
    return pow(int.from_bytes(em, "big"), e, n).to_bytes(k, "big")

def oaep_decrypt(private, ciphertext):
    n, d = private
    k = (n.bit_length() + 7) // 8
    c = int.from_bytes(ciphertext, "big")
    if len(ciphertext) != k or c >= n:
        raise ValueError("RSA decryption failed")
    em = pow(c, d, n).to_bytes(k, "big")
    seed = _xor(em[1:33], _mgf1(em[33:], 32))
    db = _xor(em[33:], _mgf1(seed, k - 33))
    rest = db[32:].lstrip(b"\0")
    if em[0] or db[:32] != sha256(b"") or rest[:1] != b"\x01":
        raise ValueError("RSA decryption failed")
    return rest[1:]

def pss_sign(private, message):
    n, d = private
    em_bits = n.bit_length() - 1
    size = (em_bits + 7) // 8
    salt = os.urandom(32)
    h = sha256(b"\0" * 8 + sha256(message) + salt)
    db = b"\0" * (size - 66) + b"\x01" + salt
    masked = bytearray(_xor(db, _mgf1(h, size - 33)))
    masked[0] &= 0xFF >> (8 * size - em_bits)
    em = bytes(masked) + h + b"\xbc"
    return pow(int.from_bytes(em, "big"), d, n).to_bytes((n.bit_length() + 7) // 8, "big")

def pss_verify(public, message, signature):
    n, e = public
    em_bits = n.bit_length() - 1
    size = (em_bits + 7) // 8
    s = int.from_bytes(signature, "big")
    if len(signature) != (n.bit_length() + 7) // 8 or s >= n:
        return False
    m = pow(s, e, n)
    if m.bit_length() > em_bits:
        return False
    em = m.to_bytes(size, "big")
    if em[-1] != 0xBC:
        return False
    masked, h = em[:size - 33], em[size - 33:-1]
    db = bytearray(_xor(masked, _mgf1(h, size - 33)))
    db[0] &= 0xFF >> (8 * size - em_bits)
    if bytes(db[:-32]) != b"\0" * (size - 66) + b"\x01":
        return False
    return _same(sha256(b"\0" * 8 + sha256(message) + bytes(db[-32:])), h)
