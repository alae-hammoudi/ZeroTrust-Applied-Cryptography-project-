// Passes every cryptography request from app.js to Python. It only converts data formats.
(() => {
    const worker = new Worker("/worker.js");
    const waiting = new Map();
    let nextId = 0;
    worker.onmessage = ({ data }) => {
        const job = waiting.get(data.id);
        waiting.delete(data.id);
        data.error ? job.reject(new Error(data.error)) : job.resolve(data.result);
    };
    const call = (args) => new Promise((resolve, reject) => {
        waiting.set(++nextId, { resolve, reject });
        worker.postMessage({ id: nextId, args });
    });

    const hex = (buf) => {
        const view = ArrayBuffer.isView(buf) ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) : new Uint8Array(buf);
        return Array.from(view, (v) => v.toString(16).padStart(2, "0")).join("");
    };
    const bytes = (h) => Uint8Array.from(h.match(/../g) || [], (v) => parseInt(v, 16));
    const toB64u = (h) => btoa(String.fromCharCode(...bytes(h.length % 2 ? "0" + h : h))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const fromB64u = (s) => hex(Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0)));
    const gcm = async (op, alg, key, data) =>
        bytes(await call({ op, key: key.raw, iv: hex(alg.iv), aad: hex(alg.additionalData || new Uint8Array()), data: hex(data) })).buffer;

    const subtle = {
        async generateKey(alg) {
            const key = await call({ op: "keygen", bits: alg.modulusLength });
            return { publicKey: { n: key.n, e: key.e }, privateKey: key };
        },
        async exportKey(_format, key) { return { kty: "RSA", n: toB64u(key.n), e: "AQAB" }; },
        async importKey(format, data, alg) {
            if (format === "jwk") return { n: fromB64u(data.n), e: parseInt(fromB64u(data.e), 16) };
            return { raw: hex(data), alg };
        },
        async deriveKey(alg, base, target) {
            return { raw: await call({ op: "pbkdf2", password: base.raw, salt: hex(alg.salt), iterations: alg.iterations, length: target.length / 8 }) };
        },
        async digest(_alg, data) { return bytes(await call({ op: "sha256", data: hex(data) })).buffer; },
        async encrypt(alg, key, data) {
            if (alg.name === "AES-GCM") return gcm("gcm_encrypt", alg, key, data);
            return bytes(await call({ op: "oaep_encrypt", ...key, data: hex(data) })).buffer;
        },
        async decrypt(alg, key, data) {
            if (alg.name === "AES-GCM") return gcm("gcm_decrypt", alg, key, data);
            return bytes(await call({ op: "oaep_decrypt", ...key, data: hex(data) })).buffer;
        },
        async sign(_alg, key, data) { return bytes(await call({ op: "sign", ...key, data: hex(data) })).buffer; },
        async verify(_alg, key, signature, data) { return call({ op: "verify", ...key, data: hex(data), signature: hex(signature) }); },
    };
    // Random bytes also come from Python (os.urandom), so this one is async.
    const randomBytes = async (length) => bytes(await call({ op: "random", length }));
    globalThis.PyCrypto = { subtle, randomBytes };
})();
