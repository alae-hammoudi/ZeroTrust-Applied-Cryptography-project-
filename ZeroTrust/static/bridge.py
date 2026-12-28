"""Connects the web page to crypto_core.py. Runs inside the browser; keys never go to the server."""
import hashlib, json, os
import crypto_core as c

def handle(text):
    a = json.loads(text)
    op = a["op"]
    b = lambda name: bytes.fromhex(a.get(name, ""))
    if op == "keygen":
        (n, e), (_, d) = c.rsa_keygen(a["bits"])
        out = {"n": format(n, "x"), "e": e, "d": format(d, "x")}
    elif op == "random":
        out = os.urandom(a["length"]).hex()
    elif op == "sha256":
        out = c.sha256(b("data")).hex()
    elif op == "pbkdf2":  # Python's built-in: hand-written is far too slow for 200,000 rounds
        out = hashlib.pbkdf2_hmac("sha256", b("password"), b("salt"), a["iterations"], a["length"]).hex()
    elif op == "gcm_encrypt":
        out = b"".join(c.aes_gcm_encrypt(b("key"), b("iv"), b("data"), b("aad"))).hex()
    elif op == "gcm_decrypt":
        data = b("data")
        out = c.aes_gcm_decrypt(b("key"), b("iv"), data[:-16], data[-16:], b("aad")).hex()
    else:
        key = (int(a["n"], 16), int(a["d"], 16) if op in ("oaep_decrypt", "sign") else a["e"])
        if op == "oaep_encrypt":
            out = c.oaep_encrypt(key, b("data")).hex()
        elif op == "oaep_decrypt":
            out = c.oaep_decrypt(key, b("data")).hex()
        elif op == "sign":
            out = c.pss_sign(key, b("data")).hex()
        elif op == "verify":
            out = c.pss_verify(key, b("data"), b("signature"))
    return json.dumps(out)
