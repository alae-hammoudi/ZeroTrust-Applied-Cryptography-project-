(() => {
    "use strict";

    const ARCHIVE_MAGIC = new TextEncoder().encode("E2EESESS");
    const MAX_VOICE_SECONDS = 60;
    const MAX_MEDIA_BYTES = 10 * 1024 * 1024;
    const MAX_IMAGE_DIM = 1280;

    // ============================================================
    // APP STATE
    // ============================================================
    const state = {
        currentUser: null,
        mode: "create",
        ws: null,
        pingTimer: null,
        wsOpenedOnce: false,
        myId: "",
        peerId: "",
        sessionId: "",
        oaepPair: null,
        pssPair: null,
        myPubBundle: null,
        peerPubBundle: null,
        peerOaepKey: null,
        peerPssKey: null,
        sessionKey: null,
        suite: { rsa: 2048, aes: 128, hardened: false },
        rekey: null,
        fingerprint: "",
        e2eeVerified: false,
        myVerifiedSent: false,
        peerVerifiedReceived: false,
        startedAt: "",
        messages: [],
        objectUrls: [],
        mediaRecorder: null,
        mediaStream: null,
        recChunks: [],
        recStartMs: 0,
        recTimerId: null,
        recVizId: null,
        audioCtx: null,
        recCanceled: false,
        recMime: "",
        call: null,
        ringer: null,
    };

    const $ = (id) => document.getElementById(id);
    let packetChain = Promise.resolve();

    // ============================================================
    // AMBIENT UI
    // ============================================================
    function glitchTitles() {
        document.querySelectorAll(".brand-title").forEach((title) => {
            title.classList.add("glitching");
            setTimeout(() => title.classList.remove("glitching"), 320);
        });
    }

    function initVisualEffects() {
        document.addEventListener("mousemove", (e) => {
            const x = ((e.clientX / window.innerWidth) * 100).toFixed(1) + "%";
            const y = ((e.clientY / window.innerHeight) * 100).toFixed(1) + "%";
            document.documentElement.style.setProperty("--mouse-x", x);
            document.documentElement.style.setProperty("--mouse-y", y);
        });

        const container = $("particles");
        for (let i = 0; i < 28; i++) {
            const p = document.createElement("div");
            p.className = "particle";
            const size = 3 + Math.random() * 5;
            p.style.width = `${size}px`;
            p.style.height = `${size}px`;
            p.style.left = `${Math.random() * 100}%`;
            p.style.top = `${Math.random() * 100}%`;
            p.style.setProperty("--tx", `${(Math.random() - 0.5) * 240}px`);
            p.style.setProperty("--ty", `${(Math.random() - 0.5) * 240}px`);
            p.style.animationDuration = `${8 + Math.random() * 10}s`;
            p.style.animationDelay = `${Math.random() * 6}s`;
            container.appendChild(p);
        }

        setInterval(glitchTitles, 4500);

        document.querySelectorAll("[data-ripple]").forEach((btn) => {
            btn.addEventListener("click", (e) => {
                const rect = btn.getBoundingClientRect();
                const r = document.createElement("span");
                r.className = "ripple";
                r.style.left = `${e.clientX - rect.left}px`;
                r.style.top = `${e.clientY - rect.top}px`;
                btn.appendChild(r);
                setTimeout(() => r.remove(), 620);
            });
        });

        if (!window.PyCrypto) {
            $("secure-warning").classList.remove("hidden");
        }
    }

    // ============================================================
    // VIEW & ALERT HELPERS
    // ============================================================
    const VIEW_IDS = [
        "view-landing", "view-auth", "view-welcome", "view-setup",
        "view-waiting", "view-verify", "view-chat", "view-archive"
    ];
    let archiveUrls = [];

    function showView(id) {
        $("btn-return-chat").classList.toggle("hidden", !state.e2eeVerified);
        // one history entry, so the phone's back button leaves the chat view, not the page
        if (id === "view-chat" && !history.state?.chat) history.pushState({ chat: true }, "");
        VIEW_IDS.forEach((v) => $(v).classList.toggle("hidden", v !== id));
        if (id !== "view-archive") {
            revokeArchiveUrls();
        }
    }

    function revokeArchiveUrls() {
        archiveUrls.forEach((u) => URL.revokeObjectURL(u));
        archiveUrls = [];
    }

    function setAlert(elId, msg) {
        const el = $(elId);
        if (!msg) {
            el.textContent = "";
            el.classList.add("hidden");
        } else {
            el.textContent = msg;
            el.classList.remove("hidden");
        }
    }

    function utcTimeNow() {
        return new Date().toISOString().slice(11, 19);
    }

    function formatBytes(bytes) {
        if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
        if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        return `${bytes} B`;
    }

    // ============================================================
    // AUTHENTICATION FLOW
    // ============================================================
    function switchAuthTab(tab) {
        const isLogin = tab === "login";
        $("auth-tab-login").classList.toggle("active", isLogin);
        $("auth-tab-login").setAttribute("aria-selected", String(isLogin));
        $("auth-tab-register").classList.toggle("active", !isLogin);
        $("auth-tab-register").setAttribute("aria-selected", String(!isLogin));
        $("login-form").classList.toggle("hidden", !isLogin);
        $("register-form").classList.toggle("hidden", isLogin);
        $("auth-heading").textContent = isLogin ? "Sign In" : "Create Account";
        setAlert("auth-alert", "");
    }

    function evaluatePasswordStrength(pw) {
        let score = 0;
        if (pw.length >= 8) score++;
        if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
        if (/\d/.test(pw)) score++;
        if (/[^a-zA-Z0-9]/.test(pw)) score++;
        const labels = ["Enter 8+ characters", "Weak", "Fair", "Strong", "Very Strong"];
        const bars = Array.from($("pw-strength-bars").children);
        bars.forEach((bar, i) => {
            bar.className = "pw-bar" + (i < score ? ` active-${score}` : "");
        });
        $("pw-strength-label").textContent = pw.length === 0 ? labels[0] : labels[Math.max(1, score)];
    }

    function enterAuthenticatedHub(user) {
        state.currentUser = user;
        state.myId = user.username;
        $("welcome-user-name").textContent = user.full_name;
        $("welcome-user-handle").textContent = `@${user.username}`;
        $("input-user-id").value = user.username;
        showView("view-welcome");
    }

    async function checkAuthStatus() {
        try {
            const resp = await fetch("/api/auth/me", { credentials: "same-origin" });
            if (resp.ok) {
                const data = await resp.json();
                if (data.authenticated && data.user) {
                    enterAuthenticatedHub(data.user);
                    return;
                }
            }
        } catch (_) {}
        state.currentUser = null;
        showView("view-landing");
    }

    async function submitLogin(e) {
        e.preventDefault();
        setAlert("auth-alert", "");
        const identifier = $("login-identifier").value.trim();
        const password = $("login-password").value;
        if (!identifier || !password) return setAlert("auth-alert", "Please enter your email/username and password.");

        const btn = $("btn-login-submit");
        btn.disabled = true;
        try {
            const resp = await fetch("/api/auth/login", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                credentials: "same-origin",
                body: JSON.stringify({ identifier, password }),
            });
            const data = await resp.json();
            if (!resp.ok) {
                return setAlert("auth-alert", data.error || "Sign in failed.");
            }
            $("login-password").value = "";
            enterAuthenticatedHub(data.user);
        } catch (err) {
            setAlert("auth-alert", `Network error: ${err.message}`);
        } finally {
            btn.disabled = false;
        }
    }

    async function submitRegister(e) {
        e.preventDefault();
        setAlert("auth-alert", "");
        const full_name = $("reg-fullname").value.trim();
        const username = $("reg-username").value.trim();
        const email = $("reg-email").value.trim().toLowerCase();
        const password = $("reg-password").value;
        const confirm = $("reg-confirm").value;

        if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(username)) {
            return setAlert("auth-alert", "Username must be 3-24 characters (letters, numbers, _, ., -).");
        }
        if (password.length < 8) {
            return setAlert("auth-alert", "Password must be at least 8 characters.");
        }
        if (password !== confirm) {
            return setAlert("auth-alert", "Passwords do not match.");
        }

        const btn = $("btn-register-submit");
        btn.disabled = true;
        try {
            const resp = await fetch("/api/auth/register", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                credentials: "same-origin",
                body: JSON.stringify({ full_name, username, email, password }),
            });
            const data = await resp.json();
            if (!resp.ok) {
                return setAlert("auth-alert", data.error || "Registration failed.");
            }
            $("reg-password").value = "";
            $("reg-confirm").value = "";
            evaluatePasswordStrength("");
            enterAuthenticatedHub(data.user);
        } catch (err) {
            setAlert("auth-alert", `Network error: ${err.message}`);
        } finally {
            btn.disabled = false;
        }
    }

    async function logoutUser() {
        resetSessionState();
        try {
            await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
        } catch (_) {}
        state.currentUser = null;
        state.myId = "";
        switchAuthTab("login");
        showView("view-landing");
    }

    // ============================================================
    // SAFE BINARY <-> HEX / BASE64 HELPERS
    // ============================================================
    function bytesToHex(bytes) {
        const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        let out = "";
        for (let i = 0; i < arr.length; i++) out += arr[i].toString(16).padStart(2, "0");
        return out;
    }

    function hexToBytes(hex) {
        const out = new Uint8Array(hex.length / 2);
        for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
        return out;
    }

    function bytesToBase64(bytes) {
        const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        const chunkSize = 0x2000;
        const parts = [];
        for (let i = 0; i < arr.length; i += chunkSize) {
            parts.push(String.fromCharCode.apply(null, arr.subarray(i, i + chunkSize)));
        }
        return btoa(parts.join(""));
    }

    function base64ToBytes(b64) {
        const bin = atob(b64);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }

    function concatBytes(...arrays) {
        const total = arrays.reduce((sum, a) => sum + a.length, 0);
        const out = new Uint8Array(total);
        let offset = 0;
        for (const a of arrays) {
            out.set(a, offset);
            offset += a.length;
        }
        return out;
    }

    // ============================================================
    // WEB CRYPTO: RSA-2048 (OAEP + PSS) & AES-128-GCM + AAD
    // ============================================================
    async function generateIdentityKeypairs(modulusLength = 2048) {
        const oaep = await PyCrypto.subtle.generateKey(
            { name: "RSA-OAEP", modulusLength, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
                                                     true,
                                                     ["encrypt", "decrypt"]
        );
        const pss = await PyCrypto.subtle.generateKey(
            { name: "RSA-PSS", modulusLength, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
                                                    true,
                                                    ["sign", "verify"]
        );
        const oaepJwk = await PyCrypto.subtle.exportKey("jwk", oaep.publicKey);
        const pssJwk = await PyCrypto.subtle.exportKey("jwk", pss.publicKey);
        return {
            oaep,
            pss,
            pubBundle: {
                oaep: { kty: "RSA", n: oaepJwk.n, e: oaepJwk.e },
                pss: { kty: "RSA", n: pssJwk.n, e: pssJwk.e },
            },
        };
    }

    async function importPeerPublicBundle(bundle) {
        const peerOaepKey = await PyCrypto.subtle.importKey(
            "jwk", { kty: "RSA", n: bundle.oaep.n, e: bundle.oaep.e },
            { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]
        );
        const peerPssKey = await PyCrypto.subtle.importKey(
            "jwk", { kty: "RSA", n: bundle.pss.n, e: bundle.pss.e },
            { name: "RSA-PSS", hash: "SHA-256" }, false, ["verify"]
        );
        return { peerOaepKey, peerPssKey };
    }

    function buildSignMaterial(sessionId, joinerId, creatorId, creatorPubBundle, encryptedKeyBytes) {
        const prefix = new TextEncoder().encode(
            `RSA-KEY-EXCHANGE|${sessionId}|${joinerId}|${creatorId}|${creatorPubBundle.oaep.n}|${creatorPubBundle.pss.n}|`
        );
        return concatBytes(prefix, encryptedKeyBytes);
    }

    async function computeSafetyFingerprint(sessionId, idA, pubA, idB, pubB) {
        const entryA = `${idA}|${pubA.oaep.n}|${pubA.pss.n}`;
        const entryB = `${idB}|${pubB.oaep.n}|${pubB.pss.n}`;
        const ordered = entryA <= entryB ? [entryA, entryB] : [entryB, entryA];
        const material = new TextEncoder().encode(`E2EE-V1|${sessionId}|${ordered[0]}|${ordered[1]}`);
        const digest = new Uint8Array(await PyCrypto.subtle.digest("SHA-256", material));
        const hex = bytesToHex(digest).toUpperCase().slice(0, 32);
        return hex.match(/.{4}/g).join("-");
    }

    async function aesGcmEncrypt(plainBytes, key, aadString) {
        const nonce = await PyCrypto.randomBytes(12);
        const aad = new TextEncoder().encode(aadString);
        const combined = new Uint8Array(
            await PyCrypto.subtle.encrypt(
                { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
                key,
                plainBytes
            )
        );
        return {
            nonce,
            ciphertext: combined.subarray(0, combined.length - 16),
 tag: combined.subarray(combined.length - 16),
        };
    }

    async function aesGcmDecrypt(ciphertext, key, nonce, tag, aadString) {
        const aad = new TextEncoder().encode(aadString);
        const combined = concatBytes(ciphertext, tag);
        const buf = await PyCrypto.subtle.decrypt(
            { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
            key,
            combined
        );
        return new Uint8Array(buf);
    }

    async function deriveArchiveKey(passphrase, salt) {
        const baseKey = await PyCrypto.subtle.importKey(
            "raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]
        );
        return PyCrypto.subtle.deriveKey(
            { name: "PBKDF2", salt, iterations: 200000, hash: "SHA-256" },
            baseKey,
            { name: "AES-GCM", length: 128 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    function updateTelemetry(direction, aad, nonceHex, tagHex) {
        $("tele-dir").textContent = direction;
        $("tele-aad").textContent = aad;
        $("tele-iv").textContent = nonceHex.slice(0, 12) + "...";
        $("tele-tag").textContent = tagHex.slice(0, 12) + "...";
    }

    // ============================================================
    // WEBSOCKET & PROTOCOL FLOW
    // ============================================================
    // Shows each packet exactly as it crosses the network.
    function wireLog(dir, pkt) {
        if (pkt.type === "ping" || pkt.type === "pong") return;
        const sealed = pkt.ciphertext && pkt.nonce && pkt.tag;
        const hidden = ["type", "to", "from", "session_id", "nonce", "tag", "ciphertext", "id", "seq", "phase"];
        const exposed = Object.keys(pkt).filter((k) => !hidden.includes(k));
        const what = `${dir} ${utcTimeNow()} ${String(pkt.type).toUpperCase()}`;
        if (sealed) {
            termLine(`${what}  [ENCRYPTED] AES-${state.suite.aes}-GCM`, "ok");
            termLine(`   data ${String(pkt.ciphertext).slice(0, 48)}...`);
            if (exposed.length) termLine(`   readable by server: ${exposed.map((k) => `${k}=${String(pkt[k]).slice(0, 40)}`).join(", ")}`, "warn");
        } else {
            termLine(`${what}  [setup] ${exposed.join(", ") || "no content"}`);
        }
    }

    function termLine(text, cls) {
        const box = $("wire-term");
        const line = document.createElement("div");
        line.className = cls || "";
        line.textContent = text;
        box.appendChild(line);
        while (box.childElementCount > 300) box.firstChild.remove();
        box.scrollTop = box.scrollHeight;
    }

    function wsSend(obj) {
        if (state.ws && state.ws.readyState === WebSocket.OPEN) {
            wireLog("TX", obj);
            state.ws.send(JSON.stringify(obj));
        }
    }

    function resetSessionState() {
        stopVoiceRecording(true);
        teardownCall();
        dropTransfers("Session ended");
        if (state.pingTimer) {
            clearInterval(state.pingTimer);
            state.pingTimer = null;
        }
        if (state.ws) {
            try { state.ws.close(); } catch (_) {}
            state.ws = null;
        }
        state.wsOpenedOnce = false;
        state.objectUrls.forEach((u) => URL.revokeObjectURL(u));
        state.objectUrls = [];
        state.peerId = "";
        state.sessionId = "";
        state.peerPubBundle = null;
        state.peerOaepKey = null;
        state.peerPssKey = null;
        state.sessionKey = null;
        if (state.rekey && state.rekey.timer) clearTimeout(state.rekey.timer);
        state.rekey = null;
        state.suite = { ...SUITE_STANDARD };
        hideSecurityToast();
        state.fingerprint = "";
        state.e2eeVerified = false;
        state.myVerifiedSent = false;
        state.peerVerifiedReceived = false;
        state.messages = [];
        $("chat-messages").textContent = "";
        $("wire-term").textContent = "";
        $("verify-waiting").classList.add("hidden");
        $("verify-actions").classList.remove("hidden");
    }

    async function startSessionFlow(mode, targetSessionId) {
        if (!state.currentUser) {
            showView("view-auth");
            return;
        }
        if (!window.PyCrypto) {
            setAlert("setup-alert", "Secure HTTPS context required for Web Crypto API.");
            return;
        }

        const btn = $("btn-setup-submit");
        btn.disabled = true;
        $("setup-submit-label").textContent = "Generating RSA-2048 Keys...";
        setAlert("setup-alert", "");

        try {
            resetSessionState();
            const { oaep, pss, pubBundle } = await generateIdentityKeypairs();
            state.mode = mode;
            state.myId = state.currentUser.username;
            state.oaepPair = oaep;
            state.pssPair = pss;
            state.myPubBundle = pubBundle;
            state.startedAt = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";

            const proto = location.protocol === "https:" ? "wss:" : "ws:";
            const wsUrl = `${proto}//${location.host}/ws`;
            const ws = new WebSocket(wsUrl);
            state.ws = ws;

            ws.addEventListener("open", () => {
                state.wsOpenedOnce = true;
                state.pingTimer = setInterval(() => wsSend({ type: "ping" }), 20000);
                if (mode === "create") {
                    wsSend({ type: "create_session", pubkey: pubBundle });
                } else {
                    wsSend({ type: "join_session", session_id: targetSessionId, pubkey: pubBundle });
                }
            });

            ws.addEventListener("message", (ev) => {
                packetChain = packetChain.then(async () => {
                    try {
                        const pkt = JSON.parse(ev.data);
                        wireLog("RX", pkt);
                        await handlePacket(pkt);
                    } catch (err) {
                        console.error("Packet error:", err);
                    }
                });
            });

            ws.addEventListener("close", async (ev) => {
                if (state.pingTimer) {
                    clearInterval(state.pingTimer);
                    state.pingTimer = null;
                }
                if (!state.wsOpenedOnce) {
                    try {
                        const authCheck = await fetch("/api/auth/me", { credentials: "same-origin" });
                        if (authCheck.status === 401) {
                            setAlert("auth-alert", "Session expired. Please sign in again.");
                            showView("view-auth");
                            return;
                        }
                    } catch (_) {}
                    setAlert(
                        "setup-alert",
                        `WebSocket (${wsUrl}) failed to open (code ${ev.code}${ev.reason ? `: ${ev.reason}` : ""}). Check the server terminal [TLS]/[WS] log and accept the TLS certificate.`
                    );
                    return;
                }
                dropTransfers("Relay disconnected");
                if (!$("view-chat").classList.contains("hidden")) {
                    endCall({ reason: "Call ended: relay disconnected" });
                    addSystemPill("Disconnected from relay server. Save your archive if needed.");
                }
            });
        } catch (err) {
            setAlert("setup-alert", err.message || "Failed to initialize session.");
        } finally {
            btn.disabled = false;
            $("setup-submit-label").textContent = mode === "create" ? "Generate Keys & Start" : "Generate Keys & Join";
        }
    }

    async function handlePacket(pkt) {
        switch (pkt.type) {
            case "pong":
                return;
            case "error":
                setAlert("setup-alert", pkt.msg);
                showView("view-setup");
                resetSessionState();
                return;
            case "session_created":
                state.sessionId = pkt.session_id;
                $("waiting-session-id").textContent = pkt.session_id;
                $("waiting-status-text").textContent = "Waiting for peer to join...";
                showView("view-waiting");
                return;
            case "peer_joined":
                state.peerId = pkt.peer_id;
                state.peerPubBundle = pkt.peer_pubkey;
                Object.assign(state, await importPeerPublicBundle(pkt.peer_pubkey));
                $("waiting-status-text").textContent = `@${pkt.peer_id} joined! Verifying RSA-2048 handshake...`;
                return;
            case "session_joined":
                state.sessionId = pkt.session_id;
                state.peerId = pkt.peer_id;
                state.peerPubBundle = pkt.peer_pubkey;
                Object.assign(state, await importPeerPublicBundle(pkt.peer_pubkey));
                await initiateKeyExchange();
                return;
            case "key_exchange":
                await handleKeyExchange(pkt);
                return;
            case "verify_ack":
                await handleVerifyAck(pkt);
                return;
            case "message":
            case "voice":
            case "image":
                if (!state.e2eeVerified) return;
                await handleIncomingMedia(pkt);
            return;
            case "file":
                if (state.e2eeVerified) await handleFilePacket(pkt);
                return;
            case "call":
                if (!state.e2eeVerified) return;
                callRecvChain = callRecvChain
                .then(() => handleIncomingCall(pkt))
                .catch((err) => console.error("Call packet error:", err));
                return;
            case "rekey":
                if (!state.e2eeVerified) return;
                await handleRekeyPacket(pkt);
                return;
            case "peer_left":
                dropTransfers("Peer disconnected");
                endCall({ reason: "Call ended: peer disconnected" });
                addSystemPill(`Peer '@${pkt.peer_id}' disconnected. Session closed & purged from server RAM.`);
                return;
            case "system":
                addSystemPill(`[SERVER] ${pkt.msg}`);
                return;
        }
    }

    async function initiateKeyExchange() {
        const rawAes = await PyCrypto.randomBytes(16);
        state.sessionKey = await PyCrypto.subtle.importKey(
            "raw", rawAes, { name: "AES-GCM", length: 128 }, false, ["encrypt", "decrypt"]
        );
        const encKeyBytes = new Uint8Array(
            await PyCrypto.subtle.encrypt({ name: "RSA-OAEP" }, state.peerOaepKey, rawAes)
        );
        const signMaterial = buildSignMaterial(state.sessionId, state.myId, state.peerId, state.peerPubBundle, encKeyBytes);
        const sigBytes = new Uint8Array(
            await PyCrypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 }, state.pssPair.privateKey, signMaterial)
        );
        state.fingerprint = await computeSafetyFingerprint(
            state.sessionId, state.myId, state.myPubBundle, state.peerId, state.peerPubBundle
        );
        wsSend({
            type: "key_exchange",
            to: state.peerId,
            encrypted_key: bytesToHex(encKeyBytes),
               signature: bytesToHex(sigBytes),
        });
        openVerifyGate();
    }

    async function handleKeyExchange(pkt) {
        if (pkt.from !== state.peerId || !state.peerPssKey) {
            resetSessionState();
            setAlert("setup-alert", "SECURITY ABORT: Unexpected key exchange sender.");
            showView("view-setup");
            return;
        }
        const encKeyBytes = hexToBytes(pkt.encrypted_key);
        const sigBytes = hexToBytes(pkt.signature);
        const signMaterial = buildSignMaterial(state.sessionId, pkt.from, state.myId, state.myPubBundle, encKeyBytes);
        const valid = await PyCrypto.subtle.verify(
            { name: "RSA-PSS", saltLength: 32 }, state.peerPssKey, sigBytes, signMaterial
        );
        if (!valid) {
            resetSessionState();
            setAlert("setup-alert", "SECURITY ABORT: RSA-PSS signature verification failed! Possible MITM attack.");
            showView("view-setup");
            return;
        }
        const rawAes = new Uint8Array(
            await PyCrypto.subtle.decrypt({ name: "RSA-OAEP" }, state.oaepPair.privateKey, encKeyBytes)
        );
        state.sessionKey = await PyCrypto.subtle.importKey(
            "raw", rawAes, { name: "AES-GCM", length: 128 }, false, ["encrypt", "decrypt"]
        );
        state.fingerprint = await computeSafetyFingerprint(
            state.sessionId, state.myId, state.myPubBundle, state.peerId, state.peerPubBundle
        );
        openVerifyGate();
    }

    function openVerifyGate() {
        $("verify-sid").textContent = state.sessionId;
        $("verify-my-id").textContent = `@${state.myId}`;
        $("verify-peer-id").textContent = `@${state.peerId}`;
        $("verify-fingerprint").textContent = state.fingerprint;
        $("verify-waiting").classList.add("hidden");
        $("verify-actions").classList.remove("hidden");
        showView("view-verify");
    }

    async function confirmFingerprint() {
        $("verify-actions").classList.add("hidden");
        $("verify-waiting").classList.remove("hidden");
        const aad = `VERIFY|${state.sessionId}|${state.myId}|${state.peerId}`;
        const enc = await aesGcmEncrypt(new TextEncoder().encode("E2EE_VERIFIED_OK"), state.sessionKey, aad);
        wsSend({
            type: "verify_ack",
            to: state.peerId,
            nonce: bytesToHex(enc.nonce),
               ciphertext: bytesToHex(enc.ciphertext),
               tag: bytesToHex(enc.tag),
        });
        state.myVerifiedSent = true;
        maybeEnterChat();
    }

    async function handleVerifyAck(pkt) {
        const aad = `VERIFY|${state.sessionId}|${pkt.from}|${state.myId}`;
        try {
            const plain = await aesGcmDecrypt(
                hexToBytes(pkt.ciphertext), state.sessionKey, hexToBytes(pkt.nonce), hexToBytes(pkt.tag), aad
            );
            if (new TextDecoder().decode(plain) === "E2EE_VERIFIED_OK") {
                state.peerVerifiedReceived = true;
                maybeEnterChat();
            }
        } catch (_) {
            resetSessionState();
            setAlert("setup-alert", "SECURITY ABORT: Peer verification packet failed GCM authentication.");
            showView("view-setup");
        }
    }

    function maybeEnterChat() {
        if (!state.myVerifiedSent || !state.peerVerifiedReceived) return;
        state.e2eeVerified = true;
        $("chat-peer-name").textContent = `@${state.peerId}`;
        $("chat-peer-avatar").textContent = state.peerId.charAt(0).toUpperCase();
        $("chat-sid").textContent = state.sessionId;
        showView("view-chat");
        updateSuiteUi();
        addSystemPill(`End-to-end encrypted channel verified. Text, voice & images are protected with AES-${state.suite.aes}-GCM.`);
    }

    // ============================================================
    // TAMPER-ATTACK SIMULATION & AUTOMATIC CIPHER HARDENING
    // ============================================================
    // SIMULATION ONLY: a fake attacker forges/tampers packets locally. The real
    // AES-GCM authentication check detects every one of them, the forged packets are
    // dropped, and both peers rotate to AES-256-GCM + RSA-3072. The rotation handshake
    // is authenticated by the previously verified RSA-2048 identity keys, so the relay
    // (or a MITM) cannot inject or downgrade it.
    const SUITE_STANDARD = { rsa: 2048, aes: 128, hardened: false };
    const SUITE_HARDENED = { rsa: 3072, aes: 256, hardened: true };
    const REKEY_TIMEOUT_MS = 120000;
    const PSS_PARAMS = { name: "RSA-PSS", saltLength: 32 };
    let securityToastTimer = null;
    let simBusy = false;

    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

    function updateSuiteUi() {
        const badge = $("chat-suite-badge");
        badge.textContent = `AES-${state.suite.aes}-GCM \u2022 RSA-${state.suite.rsa}`;
        badge.classList.toggle("hardened", state.suite.hardened);
        $("btn-sim-attack").classList.toggle("hardened", state.suite.hardened);
    }

    function updateSimButton() {
        $("btn-sim-attack").disabled = simBusy || !!state.rekey;
    }

    function showSecurityToast(title, body, kind) {
        const toast = $("security-toast");
        $("security-toast-title").textContent = title;
        $("security-toast-body").textContent = body;
        toast.className = `security-toast ${kind || "danger"}`;
        clearTimeout(securityToastTimer);
        securityToastTimer = setTimeout(hideSecurityToast, 10000);
    }

    function hideSecurityToast() {
        clearTimeout(securityToastTimer);
        $("security-toast").classList.add("hidden");
    }

    function logSecurityEvent(text, cls) {
        state.messages.push({ kind: "security", timestamp: utcTimeNow(), from: state.myId, text });
        addSystemPill(text, cls || "alert");
    }

    function sendingBlocked() {
        if (state.rekey) {
            addSystemPill("Encryption upgrade in progress - please retry in a moment.");
            return true;
        }
        return false;
    }

    async function waitForRekey() {
        const deadline = Date.now() + REKEY_TIMEOUT_MS;
        while (state.rekey && Date.now() < deadline) await sleep(60);
    }

    // ---- simulated attack (real GCM detection) --------------------------------
    async function runTamperProbe() {
        const findings = [];
        const peerToMeAad = `TEXT|${state.sessionId}|${state.peerId}|${state.myId}`;
        const meToPeerAad = `TEXT|${state.sessionId}|${state.myId}|${state.peerId}`;
        const probe = new TextEncoder().encode("SIMULATED_ATTACK_PROBE");

        const attempt = async (name, fn) => {
            await sleep(350);
            let detected = false;
            try { await fn(); } catch (_) { detected = true; }
            findings.push({ name, detected });
        };

        const legit = await aesGcmEncrypt(probe, state.sessionKey, peerToMeAad);

        await attempt("Ciphertext bit-flip", async () => {
            const forged = new Uint8Array(legit.ciphertext);
            forged[0] ^= 0x01;
            await aesGcmDecrypt(forged, state.sessionKey, legit.nonce, legit.tag, peerToMeAad);
        });
        await attempt("Forged authentication tag", async () => {
            const forgedTag = new Uint8Array(legit.tag);
            forgedTag[forgedTag.length - 1] ^= 0xff;
            await aesGcmDecrypt(legit.ciphertext, state.sessionKey, legit.nonce, forgedTag, peerToMeAad);
        });
        await attempt("Reflected / re-bound packet", async () => {
            const mine = await aesGcmEncrypt(probe, state.sessionKey, meToPeerAad);
            await aesGcmDecrypt(mine.ciphertext, state.sessionKey, mine.nonce, mine.tag, peerToMeAad);
        });

        updateTelemetry("ATTACK BLOCKED", peerToMeAad, bytesToHex(legit.nonce), bytesToHex(legit.tag));
        return findings;
    }

    async function triggerTamperSimulation() {
        if (!state.e2eeVerified || simBusy || state.rekey) return;
        simBusy = true;
        updateSimButton();
        try {
            addSystemPill("[SIMULATION] Attacker is injecting tampered packets into the channel...", "alert");
            const findings = await runTamperProbe();
            const blocked = findings.filter((f) => f.detected);
            if (!blocked.length) {
                addSystemPill("[SIMULATION] No tampering detected.");
                return;
            }
            addSystemPill(
                `[SIMULATION] ${blocked.length}/${findings.length} forged packets rejected: ${blocked.map((f) => f.name).join(", ")}.`,
                "alert"
            );

            if (state.suite.hardened) {
                logSecurityEvent(
                    `ATTACK DETECTED & BLOCKED - channel already runs AES-${state.suite.aes}-GCM + RSA-${state.suite.rsa}.`,
                    "success"
                );
                showSecurityToast(
                    "Attack detected and blocked",
                    `Tampered packets were dropped. The channel is already hardened (AES-${state.suite.aes}-GCM + RSA-${state.suite.rsa}).`,
                    "success"
                );
                return;
            }

            logSecurityEvent("ATTACK DETECTED - tampered packets were dropped and blocked. Upgrading encryption...", "alert");
            showSecurityToast(
                "Attack detected and blocked",
                "Tampered packets were dropped. Upgrading to AES-256-GCM + RSA-3072...",
                "danger"
            );
            await startRekeyAsInitiator("tamper_detected");
        } catch (err) {
            console.error("Simulation error:", err);
            addSystemPill(`Simulation error: ${err.message}`);
        } finally {
            simBusy = false;
            updateSimButton();
        }
    }

    // ---- rekey bookkeeping -------------------------------------------------------
    function beginRekey(role) {
        const rk = {
            role, stage: "start", reason: "",
            newPairs: null, newBundle: null,
            peerNewBundle: null, peerNewOaepKey: null, peerNewPssKey: null,
            newSessionKey: null, timer: null,
        };
        rk.timer = setTimeout(() => onRekeyTimeout(rk), REKEY_TIMEOUT_MS);
        state.rekey = rk;
        updateSimButton();
        return rk;
    }

    function endRekey(rk) {
        clearTimeout(rk.timer);
        if (state.rekey === rk) state.rekey = null;
        updateSimButton();
    }

    function failRekey(rk, msg, fatal) {
        endRekey(rk);
        if (fatal) {
            resetSessionState();
            setAlert("setup-alert", `SECURITY ABORT: encryption upgrade failed (${msg}). Start a new session.`);
            showView("view-setup");
            return;
        }
        logSecurityEvent(`Encryption upgrade failed: ${msg}. Still protected by AES-${state.suite.aes}-GCM + RSA-${state.suite.rsa}.`);
        showSecurityToast("Upgrade failed", msg, "danger");
    }

    function onRekeyTimeout(rk) {
        if (state.rekey !== rk) return;
        failRekey(rk, "peer did not answer in time", rk.stage === "key_sent");
    }

    function rejectRekeyPacket(why) {
        logSecurityEvent(`SECURITY: rejected an encryption-upgrade packet (${why}).`);
        showSecurityToast("Packet rejected", why, "danger");
    }

    // Downgrade protection: only accept exactly RSA-3072 public keys (512 base64url chars, e = 65537).
    function validHardenedBundle(b) {
        const ok = (k) => k && typeof k.n === "string" && k.n.length === 512 && k.e === "AQAB";
        return !!b && ok(b.oaep) && ok(b.pss);
    }

    function rekeyBundleMaterial(phase, from, to, bundle, bindBundle) {
        const bind = bindBundle ? `${bindBundle.oaep.n}|${bindBundle.pss.n}` : "";
        return new TextEncoder().encode(
            `REKEY|${phase}|${state.sessionId}|${from}|${to}|${SUITE_HARDENED.rsa}|${SUITE_HARDENED.aes}|${bundle.oaep.n}|${bundle.pss.n}|${bind}`
        );
    }

    function rekeyKeyMaterial(from, to, receiverBundle, encryptedKeyBytes) {
        const prefix = new TextEncoder().encode(
            `REKEY|key|${state.sessionId}|${from}|${to}|${SUITE_HARDENED.rsa}|${SUITE_HARDENED.aes}|${receiverBundle.oaep.n}|${receiverBundle.pss.n}|`
        );
        return concatBytes(prefix, encryptedKeyBytes);
    }

    // ---- handshake: init -> reply -> key -> done -----------------------------------
    async function startRekeyAsInitiator(reason) {
        const rk = beginRekey("initiator");
        try {
            rk.stage = "generating";
            const { oaep, pss, pubBundle } = await generateIdentityKeypairs(SUITE_HARDENED.rsa);
            if (state.rekey !== rk) return;
            rk.newPairs = { oaep, pss };
            rk.newBundle = pubBundle;
            // Signed with the OLD, fingerprint-verified RSA-2048 identity key.
            const sig = new Uint8Array(await PyCrypto.subtle.sign(
                PSS_PARAMS, state.pssPair.privateKey,
                rekeyBundleMaterial("init", state.myId, state.peerId, pubBundle, null)
            ));
            rk.stage = "init_sent";
            wsSend({
                type: "rekey", phase: "init", to: state.peerId, reason,
                rsa: SUITE_HARDENED.rsa, aes: SUITE_HARDENED.aes,
                bundle: pubBundle, signature: bytesToHex(sig),
            });
        } catch (err) {
            failRekey(rk, err.message || "key generation failed", false);
        }
    }

    async function handleRekeyPacket(pkt) {
        if (pkt.from !== state.peerId) return;
        try {
            switch (pkt.phase) {
                case "init": await handleRekeyInit(pkt); break;
                case "reply": await handleRekeyReply(pkt); break;
                case "key": await handleRekeyKey(pkt); break;
                case "done": await handleRekeyDone(pkt); break;
            }
        } catch (err) {
            console.error("Rekey error:", err);
            const rk = state.rekey;
            if (rk) failRekey(rk, err.message || "handshake error", rk.stage === "key_sent");
        }
    }

    async function handleRekeyInit(pkt) {
        if (state.suite.hardened) return rejectRekeyPacket("channel is already hardened");
        if (pkt.rsa !== SUITE_HARDENED.rsa || pkt.aes !== SUITE_HARDENED.aes || !validHardenedBundle(pkt.bundle)) {
            return rejectRekeyPacket("unsupported or downgraded cipher parameters");
        }
        if (state.rekey) {
            // Both sides triggered at once: the lexicographically smaller username wins.
            if (state.rekey.role === "responder" || state.myId < state.peerId) return;
            endRekey(state.rekey);
        }
        const valid = await PyCrypto.subtle.verify(
            PSS_PARAMS, state.peerPssKey, hexToBytes(pkt.signature),
            rekeyBundleMaterial("init", pkt.from, state.myId, pkt.bundle, null)
        );
        if (!valid) return rejectRekeyPacket("RSA-PSS signature on the upgrade request is invalid");

        const rk = beginRekey("responder");
        rk.reason = String(pkt.reason || "").slice(0, 40);
        rk.stage = "generating";
        logSecurityEvent(`ATTACK DETECTED by @${pkt.from} - tampered packets were dropped and blocked. Upgrading encryption...`, "alert");
        showSecurityToast(
            "Attack detected and blocked",
            `@${pkt.from} detected tampering. Upgrading to AES-256-GCM + RSA-3072...`,
            "danger"
        );

        const imported = await importPeerPublicBundle(pkt.bundle);
        rk.peerNewBundle = pkt.bundle;
        rk.peerNewOaepKey = imported.peerOaepKey;
        rk.peerNewPssKey = imported.peerPssKey;

        const { oaep, pss, pubBundle } = await generateIdentityKeypairs(SUITE_HARDENED.rsa);
        if (state.rekey !== rk) return;
        rk.newPairs = { oaep, pss };
        rk.newBundle = pubBundle;
        const sig = new Uint8Array(await PyCrypto.subtle.sign(
            PSS_PARAMS, state.pssPair.privateKey,
            rekeyBundleMaterial("reply", state.myId, pkt.from, pubBundle, pkt.bundle)
        ));
        rk.stage = "reply_sent";
        wsSend({ type: "rekey", phase: "reply", to: pkt.from, bundle: pubBundle, signature: bytesToHex(sig) });
    }

    async function handleRekeyReply(pkt) {
        const rk = state.rekey;
        if (!rk || rk.role !== "initiator" || rk.stage !== "init_sent") return;
        if (!validHardenedBundle(pkt.bundle)) return rejectRekeyPacket("unsupported or downgraded cipher parameters");
        const valid = await PyCrypto.subtle.verify(
            PSS_PARAMS, state.peerPssKey, hexToBytes(pkt.signature),
            rekeyBundleMaterial("reply", pkt.from, state.myId, pkt.bundle, rk.newBundle)
        );
        if (!valid) return rejectRekeyPacket("RSA-PSS signature on the upgrade reply is invalid");

        const imported = await importPeerPublicBundle(pkt.bundle);
        rk.peerNewBundle = pkt.bundle;
        rk.peerNewOaepKey = imported.peerOaepKey;
        rk.peerNewPssKey = imported.peerPssKey;

        const rawAes = await PyCrypto.randomBytes(SUITE_HARDENED.aes / 8);
        rk.newSessionKey = await PyCrypto.subtle.importKey(
            "raw", rawAes, { name: "AES-GCM", length: SUITE_HARDENED.aes }, false, ["encrypt", "decrypt"]
        );
        const encKeyBytes = new Uint8Array(await PyCrypto.subtle.encrypt({ name: "RSA-OAEP" }, rk.peerNewOaepKey, rawAes));
        rawAes.fill(0);
        const sig = new Uint8Array(await PyCrypto.subtle.sign(
            PSS_PARAMS, rk.newPairs.pss.privateKey,
            rekeyKeyMaterial(state.myId, pkt.from, rk.peerNewBundle, encKeyBytes)
        ));
        rk.stage = "key_sent";
        wsSend({ type: "rekey", phase: "key", to: pkt.from, encrypted_key: bytesToHex(encKeyBytes), signature: bytesToHex(sig) });
    }

    async function handleRekeyKey(pkt) {
        const rk = state.rekey;
        if (!rk || rk.role !== "responder" || rk.stage !== "reply_sent") return;
        const encKeyBytes = hexToBytes(pkt.encrypted_key);
        // Authenticated by the initiator's NEW RSA-3072 PSS key, itself vouched for by the old verified key.
        const valid = await PyCrypto.subtle.verify(
            PSS_PARAMS, rk.peerNewPssKey, hexToBytes(pkt.signature),
            rekeyKeyMaterial(pkt.from, state.myId, rk.newBundle, encKeyBytes)
        );
        if (!valid) return rejectRekeyPacket("RSA-PSS signature on the new session key is invalid");

        const rawAes = new Uint8Array(await PyCrypto.subtle.decrypt({ name: "RSA-OAEP" }, rk.newPairs.oaep.privateKey, encKeyBytes));
        if (rawAes.length !== SUITE_HARDENED.aes / 8) throw new Error("unexpected session key length");
        rk.newSessionKey = await PyCrypto.subtle.importKey(
            "raw", rawAes, { name: "AES-GCM", length: SUITE_HARDENED.aes }, false, ["encrypt", "decrypt"]
        );
        rawAes.fill(0);

        const aad = `REKEY-DONE|${state.sessionId}|${state.myId}|${pkt.from}`;
        const enc = await aesGcmEncrypt(new TextEncoder().encode("REKEY_DONE_OK"), rk.newSessionKey, aad);
        wsSend({
            type: "rekey", phase: "done", to: pkt.from,
            nonce: bytesToHex(enc.nonce), ciphertext: bytesToHex(enc.ciphertext), tag: bytesToHex(enc.tag),
        });
        await commitRekey(rk);
    }

    async function handleRekeyDone(pkt) {
        const rk = state.rekey;
        if (!rk || rk.role !== "initiator" || rk.stage !== "key_sent") return;
        const aad = `REKEY-DONE|${state.sessionId}|${pkt.from}|${state.myId}`;
        const plain = await aesGcmDecrypt(
            hexToBytes(pkt.ciphertext), rk.newSessionKey, hexToBytes(pkt.nonce), hexToBytes(pkt.tag), aad
        );
        if (new TextDecoder().decode(plain) !== "REKEY_DONE_OK") throw new Error("peer confirmation mismatch");
        await commitRekey(rk);
    }

    async function commitRekey(rk) {
        const fingerprint = await computeSafetyFingerprint(
            state.sessionId, state.myId, rk.newBundle, state.peerId, rk.peerNewBundle
        );
        state.oaepPair = rk.newPairs.oaep;
        state.pssPair = rk.newPairs.pss;
        state.myPubBundle = rk.newBundle;
        state.peerPubBundle = rk.peerNewBundle;
        state.peerOaepKey = rk.peerNewOaepKey;
        state.peerPssKey = rk.peerNewPssKey;
        state.sessionKey = rk.newSessionKey;
        state.fingerprint = fingerprint;
        state.suite = { ...SUITE_HARDENED };
        endRekey(rk);
        updateSuiteUi();
        logSecurityEvent(
            `ATTACK BLOCKED - session upgraded to AES-256-GCM + RSA-3072. New safety fingerprint: ${fingerprint}`,
            "success"
        );
        showSecurityToast(
            "Attack blocked - channel hardened",
            "Encryption upgraded to AES-256-GCM + RSA-3072. Messaging has resumed.",
            "success"
        );
    }

    // ============================================================
    // ENCRYPTED MESSAGING: TEXT, VOICE, IMAGES
    // ============================================================
    async function sendTextMessage() {
        const input = $("input-message");
        const text = input.value.trim();
        if (!text || !state.e2eeVerified) return;
        if (sendingBlocked()) return;
        input.value = "";
        input.style.height = "auto";

        const aad = `TEXT|${state.sessionId}|${state.myId}|${state.peerId}`;
        const enc = await aesGcmEncrypt(new TextEncoder().encode(text), state.sessionKey, aad);
        const nonceHex = bytesToHex(enc.nonce);
        const tagHex = bytesToHex(enc.tag);

        wsSend({ type: "message", to: state.peerId, nonce: nonceHex, ciphertext: bytesToHex(enc.ciphertext), tag: tagHex });
        updateTelemetry("TX TEXT", aad, nonceHex, tagHex);
        const ts = utcTimeNow();
        state.messages.push({ kind: "text", timestamp: ts, from: state.myId, text });
        renderTextBubble($("chat-messages"), state.myId, text, ts, true);
    }

    async function compressImageIfNeeded(file) {
        if (file.size <= 1.5 * 1024 * 1024 && /png|gif|webp/i.test(file.type)) {
            return { bytes: new Uint8Array(await file.arrayBuffer()), mime: file.type || "image/png" };
        }
        return new Promise((resolve, reject) => {
            const img = new Image();
            const url = URL.createObjectURL(file);
            img.onload = () => {
                URL.revokeObjectURL(url);
                let { width, height } = img;
                if (width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM) {
                    const scale = MAX_IMAGE_DIM / Math.max(width, height);
                    width = Math.round(width * scale);
                    height = Math.round(height * scale);
                }
                const canvas = document.createElement("canvas");
                canvas.width = width;
                canvas.height = height;
                canvas.getContext("2d").drawImage(img, 0, 0, width, height);
                canvas.toBlob(
                    async (blob) => {
                        if (!blob) return reject(new Error("Image encoding failed."));
                        resolve({ bytes: new Uint8Array(await blob.arrayBuffer()), mime: "image/jpeg" });
                    },
                    "image/jpeg",
                    0.82
                );
            };
            img.onerror = () => {
                URL.revokeObjectURL(url);
                reject(new Error("Could not decode image file."));
            };
            img.src = url;
        });
    }

    async function sendImageFile(file) {
        if (!state.e2eeVerified || !file) return;
        if (sendingBlocked()) return;
        if (!file.type.startsWith("image/")) return addSystemPill("Selected file is not a supported image.");
        try {
            const { bytes, mime } = await compressImageIfNeeded(file);
            if (bytes.length > MAX_MEDIA_BYTES) return addSystemPill(`Image too large (${formatBytes(bytes.length)}). Max is 10 MB.`);
            const aad = `IMAGE|${state.sessionId}|${state.myId}|${state.peerId}`;
            const enc = await aesGcmEncrypt(bytes, state.sessionKey, aad);
            const nonceHex = bytesToHex(enc.nonce);
            const tagHex = bytesToHex(enc.tag);

            wsSend({
                type: "image", to: state.peerId, name: file.name.slice(0, 80), mime, size: bytes.length,
                   nonce: nonceHex, ciphertext: bytesToHex(enc.ciphertext), tag: tagHex,
            });
            updateTelemetry("TX IMAGE", aad, nonceHex, tagHex);
            const ts = utcTimeNow();
            state.messages.push({
                kind: "image", timestamp: ts, from: state.myId, name: file.name, mime, size: bytes.length, image_b64: bytesToBase64(bytes)
            });
            renderImageBubble($("chat-messages"), state.myId, bytes, mime, file.name, bytes.length, ts, true, state.objectUrls);
        } catch (err) {
            addSystemPill(`Image error: ${err.message}`);
        }
    }

    async function sendAudioBytes(bytes, mime, durationSec, label = "Voice Note") {
        if (!state.e2eeVerified) return;
        if (sendingBlocked()) return;
        if (bytes.length > MAX_MEDIA_BYTES) return addSystemPill(`Audio too large (${formatBytes(bytes.length)}). Max is 10 MB.`);
        const aad = `VOICE|${state.sessionId}|${state.myId}|${state.peerId}`;
        const enc = await aesGcmEncrypt(bytes, state.sessionKey, aad);
        const nonceHex = bytesToHex(enc.nonce);
        const tagHex = bytesToHex(enc.tag);

        wsSend({
            type: "voice", to: state.peerId, mime, duration: durationSec, label,
            nonce: nonceHex, ciphertext: bytesToHex(enc.ciphertext), tag: tagHex,
        });
        updateTelemetry("TX VOICE", aad, nonceHex, tagHex);
        const ts = utcTimeNow();
        state.messages.push({
            kind: "voice", timestamp: ts, from: state.myId, mime, duration: durationSec, audio_b64: bytesToBase64(bytes)
        });
        renderVoiceBubble($("chat-messages"), state.myId, bytes, mime, durationSec, ts, true, state.objectUrls);
    }

    async function handleIncomingMedia(pkt) {
        const aadKind = { message: "TEXT", voice: "VOICE", image: "IMAGE" }[pkt.type];
        const aad = `${aadKind}|${state.sessionId}|${pkt.from}|${state.myId}`;
        try {
            const plainBytes = await aesGcmDecrypt(
                hexToBytes(pkt.ciphertext), state.sessionKey, hexToBytes(pkt.nonce), hexToBytes(pkt.tag), aad
            );
            updateTelemetry(`RX ${aadKind}`, aad, pkt.nonce, pkt.tag);
            const ts = utcTimeNow();

            if (pkt.type === "message") {
                const text = new TextDecoder().decode(plainBytes);
                state.messages.push({ kind: "text", timestamp: ts, from: pkt.from, text });
                renderTextBubble($("chat-messages"), pkt.from, text, ts, false);
            } else if (pkt.type === "image") {
                const mime = (pkt.mime || "image/jpeg").startsWith("image/") ? pkt.mime : "image/jpeg";
                const name = String(pkt.name || "image.jpg").slice(0, 80);
                state.messages.push({
                    kind: "image", timestamp: ts, from: pkt.from, name, mime, size: plainBytes.length, image_b64: bytesToBase64(plainBytes)
                });
                renderImageBubble($("chat-messages"), pkt.from, plainBytes, mime, name, plainBytes.length, ts, false, state.objectUrls);
            } else if (pkt.type === "voice") {
                const mime = (pkt.mime || "audio/webm").startsWith("audio/") ? pkt.mime : "audio/webm";
                const dur = pkt.duration || "?";
                state.messages.push({
                    kind: "voice", timestamp: ts, from: pkt.from, mime, duration: dur, audio_b64: bytesToBase64(plainBytes)
                });
                renderVoiceBubble($("chat-messages"), pkt.from, plainBytes, mime, dur, ts, false, state.objectUrls);
            }
        } catch (_) {
            addSystemPill(`[GCM SECURITY ALERT] Dropped tampered or invalid ${aadKind} packet from '@${pkt.from}'.`);
        }
    }

    // ============================================================
    // VOICE RECORDING
    // ============================================================
    function pickAudioMime() {
        if (typeof MediaRecorder === "undefined") return "";
        return ["audio/webm;codecs=opus", "audio/webm", "audio/mp4", "audio/ogg;codecs=opus"]
        .find((m) => MediaRecorder.isTypeSupported(m)) || "";
    }

    async function startVoiceRecording() {
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === "undefined") {
            return addSystemPill("Microphone recording is unavailable in this browser. Use the audio upload button instead.");
        }
        try {
            const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
            state.mediaStream = stream;
            state.recChunks = [];
            state.recCanceled = false;
            state.recMime = pickAudioMime();
            const recorder = state.recMime ? new MediaRecorder(stream, { mimeType: state.recMime }) : new MediaRecorder(stream);
            state.mediaRecorder = recorder;

            recorder.ondataavailable = (ev) => {
                if (ev.data && ev.data.size > 0) state.recChunks.push(ev.data);
            };
                recorder.onstop = async () => {
                    const canceled = state.recCanceled;
                    const mime = recorder.mimeType || state.recMime || "audio/webm";
                    const dur = Math.max(0.5, Number(((Date.now() - state.recStartMs) / 1000).toFixed(1)));
                    cleanupRecordingUi();
                    if (!canceled && state.recChunks.length > 0) {
                        const blob = new Blob(state.recChunks, { type: mime });
                        await sendAudioBytes(new Uint8Array(await blob.arrayBuffer()), mime, dur);
                    }
                };

                $("composer-normal").classList.add("hidden");
                $("composer-recording").classList.remove("hidden");
                state.recStartMs = Date.now();
                recorder.start();

                const updateTimer = () => {
                    const elapsed = Math.floor((Date.now() - state.recStartMs) / 1000);
                    $("rec-timer").textContent = `${Math.floor(elapsed / 60)}:${String(elapsed % 60).padStart(2, "0")} / 1:00`;
                    if (elapsed >= MAX_VOICE_SECONDS) stopVoiceRecording(false);
                };
                    updateTimer();
                    state.recTimerId = setInterval(updateTimer, 250);

                    try {
                        const AudioCtx = window.AudioContext || window.webkitAudioContext;
                        if (AudioCtx) {
                            const ctx = new AudioCtx();
                            state.audioCtx = ctx;
                            const analyser = ctx.createAnalyser();
                            analyser.fftSize = 32;
                            ctx.createMediaStreamSource(stream).connect(analyser);
                            const data = new Uint8Array(analyser.frequencyBinCount);
                            const bars = Array.from($("rec-bars").children);
                            const draw = () => {
                                if (!state.audioCtx) return;
                                analyser.getByteFrequencyData(data);
                                bars.forEach((b, idx) => { b.style.height = `${Math.max(4, Math.round(((data[idx % data.length] || 0) / 255) * 22))}px`; });
                                state.recVizId = requestAnimationFrame(draw);
                            };
                            draw();
                        }
                    } catch (_) {}
        } catch (err) {
            addSystemPill(`Microphone permission denied: ${err.message}`);
        }
    }

    function stopVoiceRecording(cancel) {
        state.recCanceled = cancel;
        if (state.mediaRecorder && state.mediaRecorder.state !== "inactive") {
            state.mediaRecorder.stop();
        } else {
            cleanupRecordingUi();
        }
    }

    function cleanupRecordingUi() {
        if (state.recTimerId) { clearInterval(state.recTimerId); state.recTimerId = null; }
        if (state.recVizId) { cancelAnimationFrame(state.recVizId); state.recVizId = null; }
        if (state.audioCtx) { state.audioCtx.close().catch(() => {}); state.audioCtx = null; }
        if (state.mediaStream) { state.mediaStream.getTracks().forEach((t) => t.stop()); state.mediaStream = null; }
        $("composer-recording").classList.add("hidden");
        $("composer-normal").classList.remove("hidden");
    }

    // ============================================================
    // E2EE VOICE CALLS (WebRTC audio, signaling over the E2EE relay)
    // ============================================================
    // Every signaling message (invite / accept / SDP offer+answer / ICE / hangup) is
    // AES-128-GCM encrypted with the verified session key before it reaches the relay.
    // Audio then flows peer-to-peer over DTLS-SRTP. The DTLS fingerprints sit inside the
    // encrypted SDP, so the server cannot swap them to MITM the media.
    //
    // ICE_SERVERS is empty on purpose: calls stay on the LAN and no third-party STUN server
    // learns your IP. For calls across the internet, add STUN/TURN here, e.g.
    //   [{ urls: "stun:stun.l.google.com:19302" }]
    const ICE_SERVERS = [];
    const CALL_RING_TIMEOUT_MS = 35000;
    const CALL_CONNECT_TIMEOUT_MS = 20000;
    const CALL_DISCONNECT_GRACE_MS = 8000;
    let callSendChain = Promise.resolve();
    let callRecvChain = Promise.resolve();

    function callsSupported() {
        return typeof RTCPeerConnection !== "undefined" &&
        !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia);
    }

    function formatDuration(ms) {
        const s = Math.max(0, Math.floor(ms / 1000));
        return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
    }

    function logCall(text) {
        state.messages.push({ kind: "call", timestamp: utcTimeNow(), from: state.myId, text });
        addSystemPill(text);
    }

    // Serialized so offer/ICE packets are always encrypted and sent in order.
    function sendCallSignal(msg) {
        callSendChain = callSendChain.then(async () => {
            await waitForRekey();
            if (!state.e2eeVerified || !state.sessionKey) return;
            const aad = `CALL|${state.sessionId}|${state.myId}|${state.peerId}`;
            const enc = await aesGcmEncrypt(new TextEncoder().encode(JSON.stringify(msg)), state.sessionKey, aad);
            const nonceHex = bytesToHex(enc.nonce);
            const tagHex = bytesToHex(enc.tag);
            wsSend({ type: "call", to: state.peerId, nonce: nonceHex, ciphertext: bytesToHex(enc.ciphertext), tag: tagHex });
            updateTelemetry("TX CALL", aad, nonceHex, tagHex);
        }).catch((err) => console.error("Call signal error:", err));
        return callSendChain;
    }

    async function getCallMedia(video) {
        try {
            return await navigator.mediaDevices.getUserMedia({
                audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
                video: video ? { facingMode: "user", width: { ideal: 1280 }, height: { ideal: 720 } } : false,
            });
        } catch (err) {
            const denied = err && (err.name === "NotAllowedError" || err.name === "SecurityError");
            addSystemPill(denied
            ? `${video ? "Camera or microphone" : "Microphone"} permission denied. Allow access to place or answer calls.`
            : `Could not open ${video ? "camera or microphone" : "microphone"}: ${err && (err.message || err.name)}`);
            return null;
        }
    }

    // ---- ringtone (WebAudio, no asset files) ----
    function startRinger(incoming) {
        stopRinger();
        const AC = window.AudioContext || window.webkitAudioContext;
        if (!AC) return;
        const ctx = new AC();
        if (ctx.resume) ctx.resume().catch(() => {});
        const beep = () => {
            const o = ctx.createOscillator();
            const g = ctx.createGain();
            o.type = "sine";
            o.frequency.value = incoming ? 880 : 440;
            g.gain.setValueAtTime(0, ctx.currentTime);
            g.gain.linearRampToValueAtTime(incoming ? 0.18 : 0.1, ctx.currentTime + 0.03);
            g.gain.linearRampToValueAtTime(0, ctx.currentTime + 0.4);
            o.connect(g);
            g.connect(ctx.destination);
            o.start();
            o.stop(ctx.currentTime + 0.45);
            if (incoming && navigator.vibrate) navigator.vibrate([200, 100, 200]);
        };
            beep();
            state.ringer = { ctx, id: setInterval(beep, 2000) };
    }

    function stopRinger() {
        if (!state.ringer) return;
        clearInterval(state.ringer.id);
        state.ringer.ctx.close().catch(() => {});
        state.ringer = null;
        if (navigator.vibrate) navigator.vibrate(0);
    }

    // ---- call object / UI ----
    function makeCall(role, stream, video) {
        return {
            video, camOff: false, facing: "user",
            role, status: "", pc: null, localStream: stream, pendingIce: [],
            startMs: 0, timerId: null, ringTimeoutId: null, graceId: null,
            wakeLock: null, muted: false, accepting: false, reconnecting: false,
        };
    }

    function callTick() {
        const call = state.call;
        if (!call || call.status !== "active") return;
        $("call-status").textContent = call.reconnecting ? "Reconnecting…" : formatDuration(Date.now() - call.startMs);
    }

    function renderCallUi() {
        const call = state.call;
        const overlay = $("call-overlay");
        if (!call) { overlay.classList.add("hidden"); return; }
        const ringing = call.status === "ringing-out" || call.status === "ringing-in";
        overlay.classList.remove("hidden");
        overlay.classList.toggle("video", call.video);
        overlay.classList.toggle("mini", !!call.mini && call.status !== "ringing-in");
        $("btn-call-camera").classList.toggle("is-on", call.camOff);
        if (call.video && $("call-local-video").srcObject !== call.localStream) $("call-local-video").srcObject = call.localStream;
        overlay.classList.toggle("ringing", ringing);
        overlay.classList.toggle("active", call.status === "active");
        $("call-avatar").textContent = state.peerId.charAt(0).toUpperCase();
        $("call-peer-name").textContent = `@${state.peerId}`;
        $("btn-call-accept").classList.toggle("hidden", call.status !== "ringing-in");
        $("btn-call-mute").classList.toggle("hidden", ringing);
        $("btn-call-mute").classList.toggle("is-on", call.muted);
        $("btn-call-mute").setAttribute("aria-label", call.muted ? "Unmute microphone" : "Mute microphone");
        $("btn-call-hangup").setAttribute("aria-label", call.status === "ringing-in" ? "Decline call" : "End call");
        $("btn-call-hangup").title = call.status === "ringing-in" ? "Decline" : "End call";
        if (call.status === "active") callTick();
        else $("call-status").textContent = {
            "ringing-out": "Calling…",
            "ringing-in": `Incoming ${call.video ? "video" : "voice"} call`,
            "connecting": "Connecting…",
        }[call.status] || "";
    }

    function teardownCall() {
        stopRinger();
        const call = state.call;
        if (!call) return;
        state.call = null;
        clearTimeout(call.ringTimeoutId);
        clearTimeout(call.graceId);
        clearInterval(call.timerId);
        if (call.pc) {
            call.pc.onicecandidate = null;
            call.pc.ontrack = null;
            call.pc.onconnectionstatechange = null;
            try { call.pc.close(); } catch (_) {}
        }
        if (call.localStream) call.localStream.getTracks().forEach((t) => t.stop());
        if (call.wakeLock) call.wakeLock.release().catch(() => {});
        const audio = $("call-remote-audio");
        audio.srcObject = null;
        $("call-remote-video").srcObject = null;
        $("call-local-video").srcObject = null;
        $("call-overlay").classList.add("hidden");
    }

    function endCall({ notify = false, reason = "Call ended" } = {}) {
        const call = state.call;
        if (!call) return;
        const wasActive = call.status === "active";
        const dur = wasActive ? formatDuration(Date.now() - call.startMs) : "";
        if (notify) sendCallSignal({ t: call.role === "in" && call.status === "ringing-in" ? "decline" : "hangup" });
        teardownCall();
        logCall(wasActive ? `${call.video ? "Video" : "Voice"} call ended • ${dur}` : reason);
    }

    function markCallActive(call) {
        stopRinger();
        clearTimeout(call.ringTimeoutId);
        clearTimeout(call.graceId);
        call.status = "active";
        termLine("CALL media: DTLS-SRTP, direct between devices (not through the server)", "ok");
        call.reconnecting = false;
        call.startMs = Date.now();
        call.timerId = setInterval(callTick, 500);
        if (navigator.wakeLock) {
            navigator.wakeLock.request("screen").then((lock) => {
                if (state.call === call) call.wakeLock = lock; else lock.release().catch(() => {});
            }).catch(() => {});
        }
        renderCallUi();
    }

    function createCallPeerConnection(call) {
        const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
        call.pc = pc;
        call.localStream.getTracks().forEach((t) => pc.addTrack(t, call.localStream));

        pc.onicecandidate = (ev) => {
            if (ev.candidate && state.call === call) sendCallSignal({ t: "ice", candidate: ev.candidate.toJSON() });
        };
        pc.ontrack = (ev) => {
            const audio = $("call-remote-audio");
            audio.srcObject = ev.streams[0] || new MediaStream([ev.track]);
            audio.play().catch(() => {});
            if (call.video) $("call-remote-video").srcObject = audio.srcObject;
        };
        pc.onconnectionstatechange = () => {
            if (state.call !== call) return;
            const s = pc.connectionState;
            if (s === "connected") {
                clearTimeout(call.graceId);
                if (call.status !== "active") markCallActive(call);
                else { call.reconnecting = false; callTick(); }
            } else if (s === "disconnected") {
                call.reconnecting = true;
                callTick();
                clearTimeout(call.graceId);
                call.graceId = setTimeout(() => {
                    if (state.call === call) endCall({ notify: true, reason: "Call dropped: connection lost" });
                }, CALL_DISCONNECT_GRACE_MS);
            } else if (s === "failed") {
                endCall({
                    notify: true,
                    reason: "Call failed: no direct route to peer. Both devices must be on the same network with Wi-Fi client isolation off.",
                });
            }
        };
        // Give up if media never connects.
        call.graceId = setTimeout(() => {
            if (state.call === call && call.status !== "active") {
                endCall({ notify: true, reason: "Call failed: connection timed out." });
            }
        }, CALL_CONNECT_TIMEOUT_MS);
    }

    async function flushPendingIce(call) {
        const queued = call.pendingIce.splice(0);
        for (const c of queued) {
            try { await call.pc.addIceCandidate(c); } catch (_) {}
        }
    }

    async function addRemoteIce(call, candidate) {
        if (call.pc && call.pc.remoteDescription) {
            try { await call.pc.addIceCandidate(candidate); } catch (_) {}
        } else {
            call.pendingIce.push(candidate);
        }
    }

    // ---- caller side ----
    async function startOutgoingCall(video) {
        if (!state.e2eeVerified || state.call) return;
        if (!callsSupported()) {
            return addSystemPill("Calls need WebRTC and a secure (HTTPS) context, which this browser/page does not provide.");
        }
        if (!$("composer-recording").classList.contains("hidden")) {
            return addSystemPill("Finish or cancel your voice note before calling.");
        }
        const stream = await getCallMedia(video);
        if (!stream) return;
        if (state.call || !state.e2eeVerified) {
            stream.getTracks().forEach((t) => t.stop());
            return;
        }
        const call = makeCall("out", stream, video);
        call.status = "ringing-out";
        state.call = call;
        startRinger(false);
        call.ringTimeoutId = setTimeout(() => {
            if (state.call === call) endCall({ notify: true, reason: `No answer from @${state.peerId}` });
        }, CALL_RING_TIMEOUT_MS);
        renderCallUi();
        await sendCallSignal({ t: "invite", video });
    }

    async function onCallAccepted(call) {
        clearTimeout(call.ringTimeoutId);
        stopRinger();
        call.status = "connecting";
        createCallPeerConnection(call);
        renderCallUi();
        const offer = await call.pc.createOffer();
        await call.pc.setLocalDescription(offer);
        await sendCallSignal({ t: "offer", sdp: call.pc.localDescription.sdp });
    }

    async function onCallAnswer(call, sdp) {
        await call.pc.setRemoteDescription({ type: "answer", sdp });
        await flushPendingIce(call);
    }

    // ---- callee side ----
    function beginIncomingCall(autoAccept, video) {
        const call = makeCall("in", null, video);
        call.status = "ringing-in";
        state.call = call;
        renderCallUi();
        if (autoAccept) return acceptIncomingCall();
        startRinger(true);
        call.ringTimeoutId = setTimeout(() => {
            if (state.call === call) endCall({ notify: true, reason: `Missed call from @${state.peerId}` });
        }, CALL_RING_TIMEOUT_MS);
    }

    function onCallInvite(video) {
        const call = state.call;
        if (!call) return beginIncomingCall(false, video);
        if (call.status === "ringing-out") {
            // Both sides dialed at once: the higher-sorted ID yields and answers the other's call.
            if (state.myId > state.peerId) {
                teardownCall();
                return beginIncomingCall(true, video);
            }
            return; // we keep our outgoing call; the peer will answer it
        }
        sendCallSignal({ t: "busy" });
    }

    async function acceptIncomingCall() {
        const call = state.call;
        if (!call || call.role !== "in" || call.status !== "ringing-in" || call.accepting) return;
        call.accepting = true;
        stopRinger();
        clearTimeout(call.ringTimeoutId);
        const stream = await getCallMedia(call.video);
        if (state.call !== call) {
            if (stream) stream.getTracks().forEach((t) => t.stop());
            return;
        }
        if (!stream) {
            endCall({ notify: true, reason: "Call declined: camera or microphone unavailable." });
            return;
        }
        call.localStream = stream;
        call.status = "connecting";
        createCallPeerConnection(call);
        renderCallUi();
        await sendCallSignal({ t: "accept" });
    }

    async function onCallOffer(call, sdp) {
        await call.pc.setRemoteDescription({ type: "offer", sdp });
        await flushPendingIce(call);
        const answer = await call.pc.createAnswer();
        await call.pc.setLocalDescription(answer);
        await sendCallSignal({ t: "answer", sdp: call.pc.localDescription.sdp });
    }

    // ---- incoming signaling ----
    async function handleIncomingCall(pkt) {
        const aad = `CALL|${state.sessionId}|${pkt.from}|${state.myId}`;
        let msg;
        try {
            const plain = await aesGcmDecrypt(
                hexToBytes(pkt.ciphertext), state.sessionKey, hexToBytes(pkt.nonce), hexToBytes(pkt.tag), aad
            );
            updateTelemetry("RX CALL", aad, pkt.nonce, pkt.tag);
            msg = JSON.parse(new TextDecoder().decode(plain));
        } catch (_) {
            addSystemPill(`[GCM SECURITY ALERT] Dropped tampered or invalid CALL packet from '@${pkt.from}'.`);
            return;
        }
        if (pkt.from !== state.peerId || !msg || typeof msg.t !== "string") return;

        const call = state.call;
        try {
            switch (msg.t) {
                case "invite":
                    onCallInvite(msg.video === true);
                    return;
                case "accept":
                    if (call && call.role === "out" && call.status === "ringing-out") await onCallAccepted(call);
                    return;
                case "offer":
                    if (call && call.role === "in" && call.pc && typeof msg.sdp === "string") await onCallOffer(call, msg.sdp);
                    return;
                case "answer":
                    if (call && call.role === "out" && call.pc && typeof msg.sdp === "string") await onCallAnswer(call, msg.sdp);
                    return;
                case "ice":
                    if (call && msg.candidate && typeof msg.candidate === "object") await addRemoteIce(call, msg.candidate);
                    return;
                case "decline":
                    if (call && call.role === "out" && call.status === "ringing-out") {
                        endCall({ reason: `@${state.peerId} declined the call` });
                    }
                    return;
                case "busy":
                    if (call && call.role === "out" && call.status === "ringing-out") {
                        endCall({ reason: `@${state.peerId} is busy on another call` });
                    }
                    return;
                case "hangup":
                    if (call) {
                        endCall({ reason: call.status === "ringing-in" ? `Missed call from @${state.peerId}` : "Call ended" });
                    }
                    return;
            }
        } catch (err) {
            console.error("Call setup error:", err);
            endCall({ notify: true, reason: `Call failed: ${err.message || "setup error"}` });
        }
    }

    function toggleCallMute() {
        const call = state.call;
        if (!call || !call.localStream) return;
        call.muted = !call.muted;
        call.localStream.getAudioTracks().forEach((t) => { t.enabled = !call.muted; });
        renderCallUi();
    }

    function toggleCamera() {
        const call = state.call;
        if (!call?.localStream) return;
        call.camOff = !call.camOff;
        call.localStream.getVideoTracks().forEach((t) => { t.enabled = !call.camOff; });
        renderCallUi();
    }

    async function flipCamera() {
        const call = state.call;
        const old = call?.localStream?.getVideoTracks()[0];
        if (!old || call.flipping) return;
        call.flipping = true;
        const open = (facing) => navigator.mediaDevices.getUserMedia({ video: { facingMode: facing } });
        const next = call.facing === "user" ? "environment" : "user";
        old.stop(); // many phones cannot open two cameras at once
        let fresh = null;
        try {
            fresh = await open(next);
            call.facing = next;
        } catch (_) {
            fresh = await open(call.facing).catch(() => null);
        }
        call.flipping = false;
        const track = fresh?.getVideoTracks()[0];
        if (!track) return addSystemPill("Could not switch camera.");
        if (state.call !== call) return track.stop();
        track.enabled = !call.camOff;
        call.localStream.removeTrack(old);
        call.localStream.addTrack(track);
        const sender = call.pc?.getSenders().find((x) => x.track?.kind === "video");
        if (sender) await sender.replaceTrack(track);
        $("call-local-video").srcObject = call.localStream;
    }

    function hangupButton() {
        const call = state.call;
        if (!call) return;
        if (call.status === "ringing-in") endCall({ notify: true, reason: `Declined call from @${state.peerId}` });
        else if (call.status === "ringing-out") endCall({ notify: true, reason: "Call cancelled" });
        else endCall({ notify: true });
    }

    function renderCallLog(container, text, ts) {
        const pill = document.createElement("div");
        pill.className = "sys-pill";
        pill.textContent = ts ? `${text} • ${ts}` : text;
        container.appendChild(pill);
    }

    // ============================================================
    // SAFE DOM RENDERERS
    // ============================================================
    function scrollToBottom(c) { c.scrollTop = c.scrollHeight; }

    function addSystemPill(text, extraClass) {
        const pill = document.createElement("div");
        pill.className = extraClass ? `sys-pill ${extraClass}` : "sys-pill";
        pill.textContent = text;
        const feed = $("chat-messages");
        feed.appendChild(pill);
        scrollToBottom(feed);
    }

    function renderTextBubble(container, sender, text, ts, isMine) {
        const row = document.createElement("div");
        row.className = `msg-row ${isMine ? "mine" : "peer"}`;
        const bubble = document.createElement("div");
        bubble.className = "msg-bubble";
        bubble.textContent = text;
        const meta = document.createElement("div");
        meta.className = "msg-meta";
        meta.textContent = `@${sender} • ${ts}`;
        row.append(bubble, meta);
        container.appendChild(row);
        scrollToBottom(container);
    }

    function renderImageBubble(container, sender, bytes, mime, name, sizeBytes, ts, isMine, urlStore) {
        const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
        urlStore.push(url);
        const row = document.createElement("div");
        row.className = `msg-row ${isMine ? "mine" : "peer"}`;
        const bubble = document.createElement("div");
        bubble.className = "msg-bubble msg-image-bubble";
        const img = document.createElement("img");
        img.className = "msg-image";
        img.src = url;
        img.alt = name;
        img.addEventListener("click", () => openLightbox(url, name));
        const cap = document.createElement("div");
        cap.className = "msg-caption";
        cap.textContent = `${name} (${formatBytes(sizeBytes)})`;
        bubble.append(img, cap);
        const meta = document.createElement("div");
        meta.className = "msg-meta";
        meta.textContent = `@${sender} • ${ts} • E2EE Image`;
        row.append(bubble, meta);
        container.appendChild(row);
        scrollToBottom(container);
    }

    function renderVoiceBubble(container, sender, bytes, mime, duration, ts, isMine, urlStore) {
        const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
        urlStore.push(url);
        const row = document.createElement("div");
        row.className = `msg-row ${isMine ? "mine" : "peer"}`;
        const bubble = document.createElement("div");
        bubble.className = "msg-bubble msg-voice-bubble";
        const label = document.createElement("div");
        label.className = "voice-label";
        const left = document.createElement("span");
        left.textContent = "E2EE Voice Note";
        const right = document.createElement("span");
        right.textContent = duration === "?" ? "Audio" : `${duration}s`;
        label.append(left, right);
        const audio = document.createElement("audio");
        audio.controls = true;
        audio.setAttribute("playsinline", "");
        audio.preload = "metadata";
        audio.src = url;
        bubble.append(label, audio);
        const meta = document.createElement("div");
        meta.className = "msg-meta";
        meta.textContent = `@${sender} • ${ts}`;
        row.append(bubble, meta);
        container.appendChild(row);
        scrollToBottom(container);
    }

    function openLightbox(url, caption) {
        $("lightbox-img").src = url;
        $("lightbox-caption").textContent = caption;
        const dl = $("lightbox-download");
        dl.href = url;
        dl.download = caption || "image.jpg";
        $("modal-lightbox").classList.remove("hidden");
    }

    // ============================================================
    // CLIENT-SIDE .ENC ARCHIVE EXPORT & DECRYPTION
    // ============================================================
    async function exportEncryptedArchive(passphrase) {
        const record = {
            session_id: state.sessionId,
            my_id: state.myId,
            peer_id: state.peerId,
            e2ee_verified: state.e2eeVerified,
            safety_fingerprint: state.fingerprint,
            cipher_suite: `AES-${state.suite.aes}-GCM + RSA-${state.suite.rsa}`,
            started_at: state.startedAt,
            messages: state.messages,
        };
        const salt = await PyCrypto.randomBytes(16);
        const key = await deriveArchiveKey(passphrase, salt);
        const enc = await aesGcmEncrypt(
            new TextEncoder().encode(JSON.stringify(record, null, 2)),
                                        key,
                                        `SESSION_ARCHIVE|${state.sessionId}`
        );
        const blob = new Blob([concatBytes(ARCHIVE_MAGIC, salt, enc.nonce, enc.ciphertext, enc.tag)], {
            type: "application/octet-stream",
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `${state.sessionId}.enc`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        addSystemPill(`Encrypted archive downloaded: ${state.sessionId}.enc`);
    }

    async function decryptArchiveFile(file, passphrase) {
        setAlert("archive-alert", "");
        $("archive-result").classList.add("hidden");
        revokeArchiveUrls();

        const buf = new Uint8Array(await file.arrayBuffer());
        if (buf.length < 52 || new TextDecoder().decode(buf.subarray(0, 8)) !== "E2EESESS") {
            return setAlert("archive-alert", "Invalid archive header (expected E2EESESS).");
        }
        const salt = buf.subarray(8, 24);
        const nonce = buf.subarray(24, 36);
        const ciphertext = buf.subarray(36, buf.length - 16);
        const tag = buf.subarray(buf.length - 16);
        const sessionIdGuess = file.name.replace(/\.enc$/i, "");
        const key = await deriveArchiveKey(passphrase, salt);

        try {
            const plainBytes = await aesGcmDecrypt(ciphertext, key, nonce, tag, `SESSION_ARCHIVE|${sessionIdGuess}`);
            renderArchiveRecord(JSON.parse(new TextDecoder().decode(plainBytes)));
        } catch (_) {
            setAlert("archive-alert", "Decryption failed: wrong passphrase, renamed .enc file, or tampered archive.");
        }
    }

    function renderArchiveRecord(record) {
        const meta = $("archive-meta");
        meta.textContent = "";
        [
            ["Session ID", record.session_id],
            ["Participants", `@${record.my_id} <-> @${record.peer_id}`],
            ["E2EE Verified", record.e2ee_verified ? "YES" : "NO"],
            ["Cipher Suite", record.cipher_suite || "AES-128-GCM + RSA-2048"],
            ["Started (UTC)", record.started_at],
 ["Safety Fingerprint", record.safety_fingerprint],
        ].forEach(([k, v]) => {
            const tile = document.createElement("div");
            tile.className = "meta-tile";
            const kEl = document.createElement("div"); kEl.className = "k"; kEl.textContent = k;
            const vEl = document.createElement("div"); vEl.className = "v"; vEl.textContent = String(v);
            tile.append(kEl, vEl);
            meta.appendChild(tile);
        });

        const msgBox = $("archive-messages");
        msgBox.textContent = "";
        const msgs = record.messages || [];
        if (!msgs.length) {
            const empty = document.createElement("div");
            empty.className = "sys-pill";
            empty.textContent = "No messages recorded in this session.";
            msgBox.appendChild(empty);
        } else {
            msgs.forEach((m) => {
                const isMine = m.from === record.my_id;
                if (m.kind === "call" || m.kind === "security" || m.kind === "file") {
                    renderCallLog(msgBox, m.text || "Call", m.timestamp || "");
                    return;
                }
                if (m.kind === "voice" && m.audio_b64) {
                    renderVoiceBubble(msgBox, m.from, base64ToBytes(m.audio_b64), m.mime || "audio/webm", m.duration || "?", m.timestamp || "", isMine, archiveUrls);
                } else if (m.kind === "image" && m.image_b64) {
                    renderImageBubble(msgBox, m.from, base64ToBytes(m.image_b64), m.mime || "image/jpeg", m.name || "image", m.size || 0, m.timestamp || "", isMine, archiveUrls);
                } else {
                    renderTextBubble(msgBox, m.from, m.text || "", m.timestamp || "", isMine);
                }
            });
        }
        $("archive-result").classList.remove("hidden");
    }

    // ============================================================
    // ENCRYPTED FILE TRANSFER (offer -> accept -> chunks + acks)
    // Names, sizes and contents are encrypted. Held in RAM only.
    // ============================================================
    const MAX_FILE_BYTES = 100 * 1024 * 1024;
    const CHUNK_BYTES = 256 * 1024;
    const CHUNK_WINDOW = 8; // unacknowledged chunks, bounds relay RAM
    const transfers = new Map();
    let fileSendChain = Promise.resolve();

    const fileAad = (from, to, id, seq) => `FILE|${state.sessionId}|${from}|${to}|${id}|${seq}`;

    // seq -1 is a control message; 0+ is a data chunk.
    function sendFilePacket(id, seq, getBytes) {
        const sid = state.sessionId;
        fileSendChain = fileSendChain.then(async () => {
            const bytes = await getBytes();
            let key, enc;
            do {
                await waitForRekey();
                if (!state.sessionKey || state.sessionId !== sid) return;
                key = state.sessionKey;
                enc = await aesGcmEncrypt(bytes, key, fileAad(state.myId, state.peerId, id, seq));
            } while (state.rekey || key !== state.sessionKey);
            wsSend({
                type: "file", to: state.peerId, id, seq,
                nonce: bytesToHex(enc.nonce), ciphertext: bytesToBase64(enc.ciphertext), tag: bytesToHex(enc.tag),
            });
        }).catch((err) => failTransfer(transfers.get(id), err.message, true));
    }

    function sendFileControl(id, msg) {
        sendFilePacket(id, -1, async () => new TextEncoder().encode(JSON.stringify(msg)));
    }

    function makeCard(t) {
        const el = (tag, cls, text) => {
            const n = document.createElement(tag);
            n.className = cls;
            if (text) n.textContent = text;
            return n;
        };
        const row = el("div", `msg-row ${t.mine ? "mine" : "peer"}`);
        const card = el("div", "msg-bubble file-card");
        const ext = t.name.includes(".") ? t.name.split(".").pop().slice(0, 4) : "file";
        const info = el("div", "file-info");
        t.statusEl = el("div", "file-status");
        info.append(el("div", "file-name", t.name), t.statusEl);
        t.bar = el("div", "file-progress");
        t.bar.append(el("i", ""));
        t.actions = el("div", "file-actions");
        card.append(el("div", "file-ext", ext), info, t.bar, t.actions);
        row.append(card, el("div", "msg-meta", `@${t.mine ? state.myId : state.peerId} • ${utcTimeNow()} • E2EE File`));
        $("chat-messages").appendChild(row);
        scrollToBottom($("chat-messages"));
        t.card = card;
    }

    function setCard(t, status, done, buttons = []) {
        const pct = t.size ? Math.floor((done / t.size) * 100) : 0;
        t.statusEl.textContent = `${formatBytes(t.size)} • ${status}`;
        t.bar.firstChild.style.width = `${pct}%`;
        t.actions.textContent = "";
        buttons.forEach(([label, fn]) => {
            const b = document.createElement("button");
            b.type = "button";
            b.textContent = label;
            b.addEventListener("click", fn);
            t.actions.appendChild(b);
        });
    }

    const cancelButton = (t) => ["Cancel", () => failTransfer(t, "Cancelled", true)];

    function progress(t, count) {
        const done = Math.min(count * CHUNK_BYTES, t.size);
        const verb = t.mine ? "Sending" : "Receiving";
        setCard(t, `${verb} ${t.size ? Math.floor((done / t.size) * 100) : 100}%`, done, [cancelButton(t)]);
    }

    function failTransfer(t, reason, notify) {
        if (!t || t.over) return;
        t.over = true;
        t.parts = null;
        t.file = null;
        t.card.classList.add("failed");
        setCard(t, reason, 0);
        if (notify) sendFileControl(t.id, { op: "cancel" });
    }

    function dropTransfers(reason) {
        transfers.forEach((t) => failTransfer(t, reason, false));
        transfers.clear();
    }

    function finishTransfer(t) {
        t.over = true;
        t.card.classList.add("complete");
        state.messages.push({
            kind: "file", timestamp: utcTimeNow(), from: t.mine ? state.myId : state.peerId,
            text: `File "${t.name}" (${formatBytes(t.size)}) from @${t.mine ? state.myId : state.peerId}. Contents not archived.`,
        });
        if (t.mine) {
            t.file = null;
            return setCard(t, "Delivered", t.size);
        }
        // octet-stream: a received file is only ever saved, never rendered by the page
        const url = URL.createObjectURL(new Blob(t.parts, { type: "application/octet-stream" }));
        state.objectUrls.push(url);
        t.parts = null;
        setCard(t, "Verified and decrypted", t.size);
        const a = document.createElement("a");
        a.href = url;
        a.download = t.name;
        a.textContent = "Save file";
        t.actions.appendChild(a);
    }

    async function offerFile(file) {
        if (!state.e2eeVerified || !file) return;
        if (file.size > MAX_FILE_BYTES) return addSystemPill(`"${file.name}" is too large. Max is 100 MB.`);
        const id = bytesToHex(await PyCrypto.randomBytes(8));
        const t = {
            id, file, mine: true, name: file.name.slice(0, 120), size: file.size,
            total: Math.ceil(file.size / CHUNK_BYTES), next: 0, acked: 0,
        };
        transfers.set(id, t);
        makeCard(t);
        setCard(t, "Waiting for peer to accept", 0, [cancelButton(t)]);
        sendFileControl(id, { op: "offer", name: t.name, size: t.size });
    }

    function pumpFile(t) {
        while (!t.over && t.next < t.total && t.next - t.acked < CHUNK_WINDOW) {
            const seq = t.next++;
            const slice = t.file.slice(seq * CHUNK_BYTES, (seq + 1) * CHUNK_BYTES);
            sendFilePacket(t.id, seq, async () => new Uint8Array(await slice.arrayBuffer()));
        }
    }

    function acceptFile(t) {
        if (t.over) return;
        t.accepted = true;
        progress(t, 0);
        sendFileControl(t.id, { op: "accept" });
        if (!t.total) finishTransfer(t);
    }

    async function handleFilePacket(pkt) {
        if (pkt.from !== state.peerId) return;
        const id = String(pkt.id);
        const seq = Number(pkt.seq);
        let t = transfers.get(id);
        try {
            const aad = fileAad(pkt.from, state.myId, id, seq);
            const plain = await aesGcmDecrypt(
                base64ToBytes(pkt.ciphertext), state.sessionKey, hexToBytes(pkt.nonce), hexToBytes(pkt.tag), aad
            );
            updateTelemetry("RX FILE", aad, pkt.nonce, pkt.tag);

            if (seq >= 0) {
                if (!t || t.over || t.mine || !t.accepted) return;
                const expected = Math.min(CHUNK_BYTES, t.size - seq * CHUNK_BYTES);
                if (seq !== t.parts.length || plain.length !== expected) throw new Error("bad chunk");
                t.parts.push(plain);
                sendFileControl(id, { op: "ack", count: t.parts.length });
                return t.parts.length === t.total ? finishTransfer(t) : progress(t, t.parts.length);
            }

            const msg = JSON.parse(new TextDecoder().decode(plain));
            if (msg.op === "offer") {
                if (t || !Number.isInteger(msg.size) || msg.size < 0 || msg.size > MAX_FILE_BYTES) return;
                const name = String(msg.name).replace(/[\\/\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "_").slice(0, 120) || "file";
                t = { id, name, size: msg.size, total: Math.ceil(msg.size / CHUNK_BYTES), mine: false, parts: [] };
                transfers.set(id, t);
                makeCard(t);
                setCard(t, "Incoming file", 0, [
                    ["Accept", () => acceptFile(t)],
                    ["Decline", () => failTransfer(t, "Declined", true)],
                ]);
            } else if (!t || t.over) {
                return;
            } else if (msg.op === "cancel") {
                failTransfer(t, "Cancelled by peer", false);
            } else if (t.mine && (msg.op === "accept" || msg.op === "ack")) {
                if (msg.op === "ack") t.acked = msg.count;
                if (t.acked >= t.total) return finishTransfer(t);
                progress(t, t.acked);
                pumpFile(t);
            }
        } catch (_) {
            failTransfer(t, "Failed integrity check", true);
            addSystemPill("[GCM SECURITY ALERT] Dropped tampered or invalid file packet.");
        }
    }

    // ============================================================
    // EVENT WIRING
    // ============================================================
    function bindEvents() {
        // Signed-out welcome page
        const openAuth = (tab) => { setAlert("auth-alert", ""); switchAuthTab(tab); showView("view-auth"); };
        $("btn-land-login").addEventListener("click", () => openAuth("login"));
        $("btn-land-signup").addEventListener("click", () => openAuth("register"));
        $("btn-land-glitch").addEventListener("click", glitchTitles);
        $("btn-auth-back").addEventListener("click", () => showView("view-landing"));

        // Auth events
        $("auth-tab-login").addEventListener("click", () => switchAuthTab("login"));
        $("auth-tab-register").addEventListener("click", () => switchAuthTab("register"));
        $("login-form").addEventListener("submit", submitLogin);
        $("register-form").addEventListener("submit", submitRegister);
        $("reg-password").addEventListener("input", (e) => evaluatePasswordStrength(e.target.value));
        $("btn-logout").addEventListener("click", logoutUser);

        document.querySelectorAll(".toggle-pw").forEach((btn) => {
            btn.addEventListener("click", () => {
                const input = $(btn.dataset.target);
                input.type = input.type === "password" ? "text" : "password";
            });
        });

        // Welcome hub navigation
        $("btn-go-create").addEventListener("click", () => {
            state.mode = "create";
            $("setup-title").textContent = "Create Session";
            $("setup-subtitle").textContent = "Isolated 2-Participant Room";
            $("group-session-id").classList.add("hidden");
            $("input-session-id").required = false;
            $("setup-submit-label").textContent = "Generate Keys & Start";
            setAlert("setup-alert", "");
            showView("view-setup");
        });

        $("btn-go-join").addEventListener("click", () => {
            state.mode = "join";
            $("setup-title").textContent = "Join Session";
            $("setup-subtitle").textContent = "Connect to Existing 2-Peer Room";
            $("group-session-id").classList.remove("hidden");
            $("input-session-id").required = true;
            $("setup-submit-label").textContent = "Generate Keys & Join";
            setAlert("setup-alert", "");
            showView("view-setup");
        });

        $("btn-go-archive").addEventListener("click", () => {
            setAlert("archive-alert", "");
            showView("view-archive");
        });

        $("btn-setup-back").addEventListener("click", () => showView("view-welcome"));
        $("btn-archive-back").addEventListener("click", () => showView("view-welcome"));

        $("setup-form").addEventListener("submit", async (e) => {
            e.preventDefault();
            const sid = $("input-session-id").value.trim().toLowerCase();
            if (state.mode === "join" && !sid) return setAlert("setup-alert", "Please enter the Session ID to join.");
            if (state.e2eeVerified && !confirm("This ends your current chat. Continue?")) return;
            await startSessionFlow(state.mode, sid);
        });

        // Waiting room controls
        $("btn-copy-sid").addEventListener("click", async () => {
            try {
                await navigator.clipboard.writeText(state.sessionId);
                $("btn-copy-sid").querySelector("span").textContent = "Copied!";
                setTimeout(() => { $("btn-copy-sid").querySelector("span").textContent = "Copy ID"; }, 1600);
            } catch (_) {}
        });
        $("btn-share-sid").addEventListener("click", async () => {
            const shareText = `Join my ZERO//LINK E2EE session: ${state.sessionId}\n${location.origin}`;
            if (navigator.share) {
                try { await navigator.share({ title: "ZERO//LINK Session", text: shareText }); } catch (_) {}
            } else if (navigator.clipboard) {
                try {
                    await navigator.clipboard.writeText(shareText);
                    $("btn-share-sid").querySelector("span").textContent = "Link Copied";
                    setTimeout(() => { $("btn-share-sid").querySelector("span").textContent = "Share"; }, 1600);
                } catch (_) {}
            }
        });
        $("btn-cancel-waiting").addEventListener("click", () => { resetSessionState(); showView("view-welcome"); });

        // Verify gate
        $("btn-verify-confirm").addEventListener("click", confirmFingerprint);
        $("btn-verify-reject").addEventListener("click", () => {
            resetSessionState();
            setAlert("setup-alert", "Session aborted: safety fingerprint rejected.");
            showView("view-setup");
        });

        // Info menu: opens from the header, closes on any other click
        document.addEventListener("click", (e) => {
            const btn = $("btn-chat-menu"), menu = $("chat-menu");
            const toggle = btn.contains(e.target);
            const keep = menu.contains(e.target) && !e.target.closest("button");
            const open = toggle ? menu.classList.contains("hidden") : keep;
            menu.classList.toggle("hidden", !open);
            btn.setAttribute("aria-expanded", String(open));
        });

        // Chat header controls
        $("btn-sim-attack").addEventListener("click", triggerTamperSimulation);
        $("security-toast").addEventListener("click", hideSecurityToast);
        $("btn-toggle-telemetry").addEventListener("click", () => {
            $("wire-term").classList.toggle("hidden");
            $("wire-term").scrollTop = $("wire-term").scrollHeight;
        });
        const toHub = () => showView("view-welcome");
        $("btn-chat-back").addEventListener("click", () => history.state?.chat ? history.back() : toHub());
        window.addEventListener("popstate", () => {
            if (!$("view-chat").classList.contains("hidden")) toHub();
        });
        $("btn-return-chat").addEventListener("click", () => {
            showView("view-chat");
            scrollToBottom($("chat-messages"));
        });
        window.addEventListener("beforeunload", (e) => { if (state.e2eeVerified) e.preventDefault(); });
        const setMini = (mini) => { if (state.call) { state.call.mini = mini; renderCallUi(); } };
        $("btn-call-min").addEventListener("click", (e) => { e.stopPropagation(); setMini(true); });
        $("call-overlay").addEventListener("click", (e) => {
            if (state.call?.mini && !e.target.closest("button")) setMini(false);
        });
        $("btn-show-info").addEventListener("click", () => {
            const box = $("info-details");
            box.textContent = "";
            [
                ["Session ID", state.sessionId],
                ["Participants", `@${state.myId} <-> @${state.peerId}`],
                ["Key Exchange", `RSA-${state.suite.rsa} OAEP + PSS`],
                ["Cipher", `AES-${state.suite.aes}-GCM + AAD`],
                ["Threat Status", state.suite.hardened ? "Attack blocked - hardened" : "Normal"],
                ["Messages in RAM", String(state.messages.length)],
            ].forEach(([k, v]) => {
                const line = document.createElement("div"); line.className = "check-line";
                const s = document.createElement("span"); s.textContent = k;
                const st = document.createElement("strong"); st.textContent = v;
                line.append(s, st);
                box.appendChild(line);
            });
            $("info-fingerprint").textContent = state.fingerprint;
            $("modal-info").classList.remove("hidden");
        });
        $("btn-info-close").addEventListener("click", () => $("modal-info").classList.add("hidden"));

        $("btn-open-save").addEventListener("click", () => {
            setAlert("save-alert", "");
            $("save-filename").textContent = `${state.sessionId}.enc`;
            $("save-pass").value = "";
            $("save-pass-confirm").value = "";
            $("modal-save").classList.remove("hidden");
        });
        $("btn-save-cancel").addEventListener("click", () => $("modal-save").classList.add("hidden"));
        $("save-form").addEventListener("submit", async (e) => {
            e.preventDefault();
            const p1 = $("save-pass").value;
            const p2 = $("save-pass-confirm").value;
            if (p1.length < 4) return setAlert("save-alert", "Passphrase must be at least 4 characters.");
            if (p1 !== p2) return setAlert("save-alert", "Passphrases do not match.");
            const btn = $("btn-save-confirm");
            btn.disabled = true;
            try {
                await exportEncryptedArchive(p1);
                $("modal-save").classList.add("hidden");
            } catch (err) {
                setAlert("save-alert", err.message);
            } finally {
                btn.disabled = false;
            }
        });

        $("btn-chat-quit").addEventListener("click", () => {
            if (confirm("Leave this session? Save your encrypted archive first if you want to keep history.")) {
                resetSessionState();
                showView("view-welcome");
            }
        });

        // Composer & attachments
        const msgInput = $("input-message");
        msgInput.addEventListener("input", () => {
            msgInput.style.height = "auto";
            msgInput.style.height = `${Math.min(msgInput.scrollHeight, 110)}px`;
        });
        msgInput.addEventListener("keydown", (e) => {
            if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendTextMessage(); }
        });
        $("btn-send-text").addEventListener("click", sendTextMessage);

        $("btn-pick-image").addEventListener("click", () => $("file-image").click());
        $("file-image").addEventListener("change", async (e) => {
            const file = e.target.files?.[0]; e.target.value = "";
            if (file) await sendImageFile(file);
        });
            $("btn-pick-audio").addEventListener("click", () => $("file-audio").click());
            $("file-audio").addEventListener("change", async (e) => {
                const file = e.target.files?.[0]; e.target.value = "";
                if (!file) return;
                if (!file.type.startsWith("audio/")) return addSystemPill("Selected file is not a supported audio format.");
                await sendAudioBytes(new Uint8Array(await file.arrayBuffer()), file.type, "?", file.name);
            });

            $("btn-record-voice").addEventListener("click", startVoiceRecording);
            $("btn-rec-cancel").addEventListener("click", () => stopVoiceRecording(true));
            $("btn-rec-send").addEventListener("click", () => stopVoiceRecording(false));

            // Files: picker, drag and drop, paste
            $("btn-pick-file").addEventListener("click", () => $("file-any").click());
            $("file-any").addEventListener("change", (e) => {
                [...e.target.files].forEach(offerFile); e.target.value = "";
            });
            const chat = $("view-chat"), zone = $("drop-zone");
            const hasFiles = (e) => e.dataTransfer?.types.includes("Files");
            let depth = 0;
            chat.addEventListener("dragenter", (e) => { if (hasFiles(e)) { depth++; zone.classList.remove("hidden"); } });
            chat.addEventListener("dragleave", (e) => { if (hasFiles(e) && --depth <= 0) zone.classList.add("hidden"); });
            window.addEventListener("dragover", (e) => { if (hasFiles(e)) e.preventDefault(); });
            window.addEventListener("drop", (e) => {
                if (!hasFiles(e)) return;
                e.preventDefault(); depth = 0; zone.classList.add("hidden");
                if (!chat.classList.contains("hidden")) [...e.dataTransfer.files].forEach(offerFile);
            });
            $("input-message").addEventListener("paste", (e) => {
                const files = [...(e.clipboardData?.files || [])];
                if (files.length) { e.preventDefault(); files.forEach(offerFile); }
            });

            // Voice calls
            $("btn-call-start").addEventListener("click", () => startOutgoingCall(false));
            $("btn-video-start").addEventListener("click", () => startOutgoingCall(true));
            $("btn-call-camera").addEventListener("click", toggleCamera);
            $("btn-call-flip").addEventListener("click", flipCamera);
            $("btn-call-accept").addEventListener("click", acceptIncomingCall);
            $("btn-call-hangup").addEventListener("click", hangupButton);
            $("btn-call-mute").addEventListener("click", toggleCallMute);

            // Archive decryptor
            $("archive-form").addEventListener("submit", async (e) => {
                e.preventDefault();
                const file = $("archive-file-input").files?.[0];
                const pass = $("archive-pass-input").value;
                if (file && pass) await decryptArchiveFile(file, pass);
            });

                // Lightbox
                $("btn-lightbox-close").addEventListener("click", () => $("modal-lightbox").classList.add("hidden"));
                $("modal-lightbox").addEventListener("click", (e) => {
                    if (e.target === $("modal-lightbox")) $("modal-lightbox").classList.add("hidden");
                });
    }

    initVisualEffects();
    bindEvents();
    checkAuthStatus();
})();
