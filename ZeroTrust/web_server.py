import argparse
import base64
import hashlib
import hmac
import http.cookies
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlparse

# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
CERTS_DIR = BASE_DIR / "certs"
CERT_FILE = CERTS_DIR / "cert.pem"
KEY_FILE = CERTS_DIR / "key.pem"
CERT_META_FILE = CERTS_DIR / ".cert_meta"
CERT_VERSION = "v2"

DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "users.db"

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_HEADER_BYTES = 64 * 1024
MAX_JSON_BODY_BYTES = 64 * 1024
MAX_RT_BODY_BYTES = 25 * 1024 * 1024  # 25 MB cap for encrypted media JSON

AUTH_COOKIE_NAME = "zl_session"
SESSION_TTL_SECONDS = 7 * 24 * 3600  # 7 days
PBKDF2_ITERATIONS = 260_000
DUMMY_SALT = b"\x00" * 16

POLL_TIMEOUT_SECONDS = 20.0
CLIENT_IDLE_TIMEOUT = 35.0
CLIENT_HARD_TIMEOUT = 95.0

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9.\[\]:-]+$")
HTTP_START_BYTES = {ord("G"), ord("P"), ord("H"), ord("O"), ord("D"), ord("C"), ord("T")}

MIME_TYPES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/pyshim.js": ("pyshim.js", "application/javascript; charset=utf-8"),
    "/worker.js": ("worker.js", "application/javascript; charset=utf-8"),
    "/crypto_core.py": ("crypto_core.py", "text/x-python; charset=utf-8"),
    "/bridge.py": ("bridge.py", "text/x-python; charset=utf-8"),
}

# Active zero-knowledge relay state (RAM only, zero message persistence)
relay_lock = threading.Lock()
clients = {}   # conn_id -> client entry
sessions = {}  # session_id -> {"members": {username: {"conn_id", "outbox", "pubkey"}}, "locked": bool}

# SQLite auth database lock
auth_lock = threading.Lock()
db_conn = None

CLOSE_SENTINEL = {"__close__": True}


# ============================================================
# SQLITE AUTHENTICATION STORE (SALTED PBKDF2-HMAC-SHA256)
# ============================================================

def init_auth_db():
    global db_conn
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    db_conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    db_conn.row_factory = sqlite3.Row
    with auth_lock:
        db_conn.execute("PRAGMA foreign_keys = ON;")
        db_conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name     TEXT NOT NULL,
                username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                iterations    INTEGER NOT NULL,
                created_at    TEXT NOT NULL
            )
        """)
        db_conn.execute("""
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash    TEXT PRIMARY KEY,
                user_id       INTEGER NOT NULL,
                created_at    INTEGER NOT NULL,
                expires_at    INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        db_conn.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (int(time.time()),))
        db_conn.commit()


def hash_password(password, salt=None, iterations=PBKDF2_ITERATIONS):
    if salt is None:
        salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=32,
    )
    return salt, digest, iterations


def hash_token(raw_token):
    return hashlib.sha256(raw_token.encode("ascii")).hexdigest()


def create_auth_session(user_id):
    raw_token = secrets.token_urlsafe(32)
    token_digest = hash_token(raw_token)
    now = int(time.time())
    expires = now + SESSION_TTL_SECONDS
    with auth_lock:
        db_conn.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (now,))
        db_conn.execute(
            "INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (token_digest, user_id, now, expires),
        )
        db_conn.commit()
    return raw_token


def serialize_user(row):
    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "username": row["username"],
        "email": row["email"],
    }


def register_user(data):
    full_name = str(data.get("full_name", "")).strip()
    username = str(data.get("username", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    if not (2 <= len(full_name) <= 80):
        return False, 400, {"error": "Full name must be between 2 and 80 characters."}, None
    if not USERNAME_RE.match(username):
        return False, 400, {"error": "Username must be 3-24 characters (letters, numbers, _, ., -)."}, None
    if len(email) > 120 or not EMAIL_RE.match(email):
        return False, 400, {"error": "Please enter a valid email address."}, None
    if not (8 <= len(password) <= 128):
        return False, 400, {"error": "Password must be between 8 and 128 characters."}, None

    salt, pw_hash, iters = hash_password(password)
    created_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

    with auth_lock:
        existing_email = db_conn.execute(
            "SELECT 1 FROM users WHERE LOWER(email) = LOWER(?)", (email,)
        ).fetchone()
        if existing_email:
            return False, 409, {"error": "That email address is already registered."}, None

        existing_user = db_conn.execute(
            "SELECT 1 FROM users WHERE LOWER(username) = LOWER(?)", (username,)
        ).fetchone()
        if existing_user:
            return False, 409, {"error": "That username is already taken."}, None

        try:
            cur = db_conn.execute(
                """
                INSERT INTO users (full_name, username, email, password_salt, password_hash, iterations, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (full_name, username, email, salt, pw_hash, iters, created_at),
            )
            db_conn.commit()
            user_id = cur.lastrowid
        except sqlite3.IntegrityError:
            return False, 409, {"error": "Email or username is already in use."}, None

    token = create_auth_session(user_id)
    user = {"id": user_id, "full_name": full_name, "username": username, "email": email}
    print(f"[AUTH] Registered new user '@{username}' ({email})")
    return True, 201, {"user": user}, token


def login_user(data):
    identifier = str(data.get("identifier", "")).strip()
    password = str(data.get("password", ""))

    if not identifier or not password:
        return False, 400, {"error": "Email/username and password are required."}, None
    if len(password) > 128:
        return False, 401, {"error": "Invalid credentials."}, None

    with auth_lock:
        row = db_conn.execute(
            "SELECT * FROM users WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?)",
            (identifier, identifier),
        ).fetchone()

    if not row:
        hash_password(password, salt=DUMMY_SALT, iterations=PBKDF2_ITERATIONS)
        return False, 401, {"error": "Invalid email/username or password."}, None

    _, candidate_hash, _ = hash_password(
        password,
        salt=bytes(row["password_salt"]),
        iterations=int(row["iterations"]),
    )
    if not hmac.compare_digest(candidate_hash, bytes(row["password_hash"])):
        return False, 401, {"error": "Invalid email/username or password."}, None

    token = create_auth_session(row["id"])
    print(f"[AUTH] Login ok: '@{row['username']}'")
    return True, 200, {"user": serialize_user(row)}, token


def parse_cookie_token(headers):
    cookie_header = headers.get("cookie")
    if not cookie_header:
        return None
    jar = http.cookies.SimpleCookie()
    try:
        jar.load(cookie_header)
    except http.cookies.CookieError:
        return None
    morsel = jar.get(AUTH_COOKIE_NAME)
    return morsel.value if morsel else None


def get_user_from_headers(headers):
    raw_token = parse_cookie_token(headers)
    if not raw_token:
        return None
    token_digest = hash_token(raw_token)
    now = int(time.time())
    with auth_lock:
        row = db_conn.execute(
            """
            SELECT u.id, u.full_name, u.username, u.email
            FROM auth_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (token_digest, now),
        ).fetchone()
    return serialize_user(row) if row else None


def revoke_token_from_headers(headers):
    raw_token = parse_cookie_token(headers)
    if not raw_token:
        return
    token_digest = hash_token(raw_token)
    with auth_lock:
        db_conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_digest,))
        db_conn.commit()


def build_session_cookie(token, use_tls, clear=False):
    parts = [
        f"{AUTH_COOKIE_NAME}={'' if clear else token}",
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        f"Max-Age={0 if clear else SESSION_TTL_SECONDS}",
    ]
    if use_tls:
        parts.append("Secure")
    return "; ".join(parts)


# ============================================================
# NETWORK & SELF-SIGNED X.509 v3 TLS CERTIFICATE
# ============================================================

def get_lan_ip():
    for target in (("10.255.255.255", 1), ("8.8.8.8", 80)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(target)
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        except OSError:
            pass
        finally:
            sock.close()
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"


def get_all_lan_ipv4s():
    found = []
    if shutil.which("ip"):
        try:
            out = subprocess.check_output(
                ["ip", "-4", "-o", "addr", "show", "scope", "global"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[2] == "inet":
                    iface = parts[1]
                    ip_addr = parts[3].split("/", 1)[0]
                    found.append((iface, ip_addr))
        except (OSError, subprocess.SubprocessError):
            pass
    return found


def normalize_ip(ip_str):
    return ip_str[7:] if ip_str.startswith("::ffff:") else ip_str


def ensure_tls_certificate(lan_ip, extra_ips=None):
    if not shutil.which("openssl"):
        raise RuntimeError(
            "OpenSSL was not found. Install it (e.g., sudo pacman -S openssl / sudo apt install openssl) "
            "or run with --http behind an HTTPS tunnel."
        )

    all_ips = []
    for ip in [lan_ip, "127.0.0.1", *(extra_ips or [])]:
        if ip and ip not in all_ips:
            all_ips.append(ip)
    if "::1" not in all_ips:
        all_ips.append("::1")

    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    expected_meta = f"{CERT_VERSION}|{','.join(all_ips)}"
    cached_meta = CERT_META_FILE.read_text(encoding="utf-8").strip() if CERT_META_FILE.is_file() else ""
    if CERT_FILE.is_file() and KEY_FILE.is_file() and cached_meta == expected_meta:
        return

    print(f"[TLS] Generating X.509 v3 self-signed certificate for {', '.join(all_ips)}, localhost...")
    ip_lines = "\n".join(f"IP.{idx + 1} = {ip}" for idx, ip in enumerate(all_ips))
    cnf_text = f"""[req]
default_bits = 2048
prompt = no
default_md = sha256
distinguished_name = dn
x509_extensions = v3_ext

[dn]
CN = {lan_ip}

[v3_ext]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
{ip_lines}
DNS.1 = localhost
"""
    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as tf:
        tf.write(cnf_text)
        cnf_path = tf.name

    try:
        result = subprocess.run(
            [
                "openssl", "req", "-x509", "-nodes",
                "-days", "30",
                "-newkey", "rsa:2048",
                "-keyout", str(KEY_FILE),
                "-out", str(CERT_FILE),
                "-config", cnf_path,
                "-extensions", "v3_ext",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"OpenSSL certificate generation failed:\n{result.stderr}")
    finally:
        if os.path.exists(cnf_path):
            os.remove(cnf_path)

    CERT_META_FILE.write_text(expected_meta, encoding="utf-8")


def create_listening_socket(host, port):
    if host == "0.0.0.0":
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            sock.bind(("::", port))
            sock.listen(64)
            return sock, True
        except OSError:
            pass
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(64)
    return sock, False


# ============================================================
# SHARED ZERO-KNOWLEDGE SESSION RELAY (HTTPS POLL + WS)
# ============================================================

def generate_session_id():
    while True:
        sid = os.urandom(4).hex()
        if sid not in sessions:
            return sid


def create_client_entry(auth_user, client_ip, mode="poll"):
    cid = secrets.token_hex(16)
    entry = {
        "conn_id": cid,
        "user_id": auth_user["id"],
        "username": auth_user["username"],
        "client_ip": client_ip,
        "mode": mode,
        "outbox": queue.Queue(),
        "session_id": None,
        "last_seen": time.time(),
        "active_polls": 0,
        "closed": False,
    }
    with relay_lock:
        clients[cid] = entry
    print(f"[RELAY] Connected ({mode}): '@{auth_user['username']}' ({client_ip})")
    return entry


def cleanup_client(cid, reason="closed"):
    peer_outbox = None
    session_id = None
    username = "?"
    client_ip = "?"
    mode = "?"

    with relay_lock:
        entry = clients.pop(cid, None)
        if not entry:
            return
        entry["closed"] = True
        entry["outbox"].put(CLOSE_SENTINEL)
        username = entry["username"]
        client_ip = entry["client_ip"]
        mode = entry["mode"]
        session_id = entry["session_id"]

        if session_id:
            room = sessions.get(session_id)
            if room:
                member = room["members"].get(username)
                if member and member["conn_id"] == cid:
                    del room["members"][username]
                    if room["members"]:
                        _, peer_info = next(iter(room["members"].items()))
                        peer_outbox = peer_info["outbox"]
                    del sessions[session_id]

    if session_id:
        print(f"[SESSION {session_id}] '@{username}' left ({reason}). Room purged from RAM.")
        if peer_outbox:
            peer_outbox.put({
                "type": "peer_left",
                "session_id": session_id,
                "peer_id": username,
            })
    else:
        print(f"[RELAY] Disconnected ({mode}): '@{username}' ({client_ip}) | {reason}")


def process_relay_packet(entry, packet):
    """Processes one client relay packet into RAM outboxes. Never stores or decrypts payloads."""
    if not isinstance(packet, dict):
        entry["outbox"].put({"type": "error", "msg": "Invalid packet format."})
        return

    client_id = entry["username"]
    client_ip = entry["client_ip"]
    outbox = entry["outbox"]
    pkt_type = packet.get("type")

    if pkt_type == "ping":
        outbox.put({"type": "pong"})
        return

    # 1. Create isolated 2-person session
    if pkt_type == "create_session":
        with relay_lock:
            if entry["session_id"]:
                outbox.put({"type": "error", "msg": "Already inside a session."})
                return
            pubkey = packet.get("pubkey")
            if not pubkey:
                outbox.put({"type": "error", "msg": "RSA-2048 public keys are required."})
                return
            sid = generate_session_id()
            sessions[sid] = {
                "members": {
                    client_id: {"conn_id": entry["conn_id"], "outbox": outbox, "pubkey": pubkey}
                },
                "locked": False,
            }
            entry["session_id"] = sid

        print(f"[SESSION {sid}] Created by '@{client_id}' ({client_ip}) [1/2]")
        outbox.put({
            "type": "session_created",
            "session_id": sid,
            "id": client_id,
        })
        return

    # 2. Join existing session & lock at 2/2 participants
    if pkt_type == "join_session":
        sid = str(packet.get("session_id", "")).strip().lower()
        pubkey = packet.get("pubkey")
        if not sid or not pubkey:
            outbox.put({"type": "error", "msg": "Session ID and public keys are required."})
            return

        with relay_lock:
            if entry["session_id"]:
                outbox.put({"type": "error", "msg": "Already inside a session."})
                return
            room = sessions.get(sid)
            if not room:
                outbox.put({"type": "error", "msg": f"Session '{sid}' does not exist."})
                return
            if room["locked"] or len(room["members"]) >= 2:
                print(f"[SECURITY] Blocked 3rd user '@{client_id}' from locked session '{sid}'.")
                outbox.put({
                    "type": "error",
                    "msg": f"Access denied: Session '{sid}' is locked (max 2 participants)."
                })
                return
            if client_id in room["members"]:
                outbox.put({
                    "type": "error",
                    "msg": f"Your account '@{client_id}' is already inside session '{sid}'. Sign in as a different user on the second device."
                })
                return

            creator_id, creator_info = next(iter(room["members"].items()))
            room["members"][client_id] = {"conn_id": entry["conn_id"], "outbox": outbox, "pubkey": pubkey}
            room["locked"] = True
            entry["session_id"] = sid

        print(f"[SESSION {sid}] '@{client_id}' joined '@{creator_id}' ({client_ip}) -> LOCKED [2/2]")
        creator_info["outbox"].put({
            "type": "peer_joined",
            "session_id": sid,
            "peer_id": client_id,
            "peer_pubkey": pubkey,
        })
        outbox.put({
            "type": "session_joined",
            "session_id": sid,
            "peer_id": creator_id,
            "peer_pubkey": creator_info["pubkey"],
        })
        return

    # 3. Relay encrypted handshake, text, voice, and image payloads
    if pkt_type in ("key_exchange", "verify_ack", "message", "voice", "image", "file", "call", "rekey"):
        target_id = packet.get("to")
        with relay_lock:
            sid = entry["session_id"]
            if not sid:
                outbox.put({"type": "error", "msg": "No active session."})
                return
            room = sessions.get(sid)
            if not room or client_id not in room["members"]:
                outbox.put({"type": "error", "msg": "Invalid session state."})
                return
            target_info = room["members"].get(target_id)

        if not target_info:
            outbox.put({"type": "system", "msg": f"Peer '@{target_id}' is not connected."})
            return

        if pkt_type == "key_exchange":
            print(f"[SESSION {sid}] RSA-2048 Signed Key Exchange: @{client_id} -> @{target_id}")
        elif pkt_type == "verify_ack":
            print(f"[SESSION {sid}] Encrypted Fingerprint Ack: @{client_id} -> @{target_id}")
        elif pkt_type == "rekey":
            # Signed key-rotation handshake (simulated tamper attack -> AES-256-GCM + RSA-3072).
            phase = str(packet.get("phase", ""))[:12]
            if phase == "done":
                room["aes_bits"] = 256  # log labels only; the server never sees keys
            reason = str(packet.get("reason", "-"))[:40]
            print(f"[SESSION {sid}] SECURITY REKEY phase={phase!r} reason={reason!r}: @{client_id} -> @{target_id}")
        elif pkt_type == "call":
            # Opaque AES-128-GCM blob (invite/accept/SDP/ICE/hangup). The relay cannot read it.
            ct_len = len(packet.get("ciphertext", "")) // 2
            print(f"[SESSION {sid}] AES-{room.get('aes_bits', 128)}-GCM CALL signal ({ct_len} B): @{client_id} -> @{target_id}")
        elif pkt_type in ("message", "voice", "image"):
            ct_len = len(packet.get("ciphertext", "")) // 2
            label = {"message": "TEXT", "voice": "VOICE", "image": "IMAGE"}[pkt_type]
            preview = packet.get("ciphertext", "")[:20]
            size_str = f"{ct_len / 1024:.1f} KB" if ct_len >= 1024 else f"{ct_len} B"
            print(
                f"[SESSION {sid}] AES-{room.get('aes_bits', 128)}-GCM {label} ({size_str}): "
                f"@{client_id} -> @{target_id} | {preview}..."
            )

        relay_pkt = dict(packet)
        relay_pkt["session_id"] = sid
        relay_pkt["from"] = client_id
        target_info["outbox"].put(relay_pkt)


def reap_stale_clients():
    while True:
        time.sleep(10)
        now = time.time()
        stale = []
        with relay_lock:
            for cid, entry in list(clients.items()):
                if entry["mode"] != "poll":
                    continue
                idle = now - entry["last_seen"]
                if (entry["active_polls"] == 0 and idle > CLIENT_IDLE_TIMEOUT) or idle > CLIENT_HARD_TIMEOUT:
                    stale.append(cid)
        for cid in stale:
            cleanup_client(cid, reason="heartbeat timeout")


# ============================================================
# OPTIONAL RFC 6455 STREAM (KEPT FOR /ws COMPATIBILITY)
# ============================================================

class BufferedStream:
    def __init__(self, conn, initial=b"", on_idle=None):
        self.conn = conn
        self.buf = bytearray(initial)
        self.on_idle = on_idle

    def read_until(self, delimiter, max_bytes):
        while True:
            idx = self.buf.find(delimiter)
            if idx != -1:
                end = idx + len(delimiter)
                data = bytes(self.buf[:end])
                del self.buf[:end]
                return data
            if len(self.buf) > max_bytes:
                raise ValueError("HTTP header exceeded limit.")
            chunk = self.conn.recv(4096)
            if not chunk:
                return None
            self.buf.extend(chunk)

    def read_exact(self, n):
        while len(self.buf) < n:
            if self.on_idle:
                self.on_idle()
            needed = min(65536, n - len(self.buf))
            try:
                chunk = self.conn.recv(needed)
            except ssl.SSLWantReadError:
                time.sleep(0.01)
                continue
            except (socket.timeout, TimeoutError):
                if self.on_idle:
                    continue
                raise
            if not chunk:
                return None
            self.buf.extend(chunk)
        data = bytes(self.buf[:n])
        del self.buf[:n]
        return data


def unmask_payload(data, mask):
    n = len(data)
    if n == 0:
        return b""
    full_mask = (mask * ((n + 3) // 4))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(full_mask, "big")).to_bytes(n, "big")


def ws_send_frame(conn, opcode, payload=b""):
    length = len(payload)
    header = bytearray([0x80 | opcode])
    if length < 126:
        header.append(length)
    elif length <= 0xFFFF:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))

    prev_timeout = conn.gettimeout()
    try:
        conn.settimeout(30)
        conn.sendall(bytes(header) + payload)
    finally:
        conn.settimeout(prev_timeout)


def ws_read_message(stream, conn):
    message_buf = bytearray()
    assembling = False

    while True:
        head = stream.read_exact(2)
        if head is None:
            return "eof", "EOF while reading frame header"

        fin = (head[0] & 0x80) != 0
        opcode = head[0] & 0x0F
        masked = (head[1] & 0x80) != 0
        payload_len = head[1] & 0x7F

        if payload_len == 126:
            ext = stream.read_exact(2)
            if ext is None:
                return "eof", "EOF while reading 16-bit frame length"
            payload_len = struct.unpack("!H", ext)[0]
        elif payload_len == 127:
            ext = stream.read_exact(8)
            if ext is None:
                return "eof", "EOF while reading 64-bit frame length"
            payload_len = struct.unpack("!Q", ext)[0]

        if payload_len > MAX_RT_BODY_BYTES or (len(message_buf) + payload_len) > MAX_RT_BODY_BYTES:
            raise ValueError("WebSocket message exceeds maximum allowed size.")

        mask_key = b""
        if masked:
            mask_key = stream.read_exact(4)
            if mask_key is None:
                return "eof", "EOF while reading mask key"

        payload = stream.read_exact(payload_len) if payload_len > 0 else b""
        if payload is None:
            return "eof", "EOF while reading frame payload"

        if masked:
            payload = unmask_payload(payload, mask_key)

        if opcode == 0x8:
            code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
            reason = payload[2:].decode("utf-8", errors="replace") if len(payload) > 2 else ""
            try:
                ws_send_frame(conn, 0x8, payload[:2] if len(payload) >= 2 else b"")
            except OSError:
                pass
            return "close", f"client close frame (code={code}, reason={reason!r})"
        if opcode == 0x9:
            ws_send_frame(conn, 0xA, payload)
            continue
        if opcode == 0xA:
            continue

        if opcode == 0x1:
            message_buf = bytearray(payload)
            assembling = True
        elif opcode == 0x0 and assembling:
            message_buf.extend(payload)
        else:
            continue

        if fin and assembling:
            return "text", message_buf.decode("utf-8")


def handle_websocket(stream, conn, client_ip, auth_user):
    entry = create_client_entry(auth_user, client_ip, mode="ws")
    outbox = entry["outbox"]
    exit_reason = "normal exit"

    def flush_outbox():
        while True:
            try:
                payload = outbox.get_nowait()
            except queue.Empty:
                break
            if payload is CLOSE_SENTINEL:
                continue
            ws_send_frame(conn, 0x1, json.dumps(payload).encode("utf-8"))

    stream.on_idle = flush_outbox
    conn.settimeout(0.05)

    try:
        while True:
            flush_outbox()
            event, data = ws_read_message(stream, conn)
            if event != "text":
                exit_reason = data
                break
            packet = json.loads(data)
            process_relay_packet(entry, packet)
    except (OSError, ValueError, json.JSONDecodeError) as err:
        exit_reason = f"{type(err).__name__}: {err}"
    finally:
        cleanup_client(entry["conn_id"], reason=exit_reason)


# ============================================================
# HTTP + TLS DISPATCHER (WITH AUTO HTTP -> HTTPS REDIRECT)
# ============================================================

def redirect_plain_http(raw_conn, client_ip, lan_ip, port):
    try:
        stream = BufferedStream(raw_conn)
        raw_header = stream.read_until(b"\r\n\r\n", 16 * 1024)
        if not raw_header:
            return
        lines = raw_header.decode("iso-8859-1").split("\r\n")
        parts = lines[0].split(" ")
        req_path = parts[1] if len(parts) >= 2 else "/"
        if not req_path.startswith("/") or req_path.startswith("//") or any(ord(c) < 0x20 for c in req_path):
            req_path = "/"

        host = ""
        for line in lines[1:]:
            if line.lower().startswith("host:"):
                candidate = line.split(":", 1)[1].strip()
                if SAFE_HOST_RE.match(candidate):
                    host = candidate
                break
        if not host:
            host = f"{lan_ip}:{port}"

        location = f"https://{host}{req_path}"
        resp = (
            "HTTP/1.1 307 Temporary Redirect\r\n"
            f"Location: {location}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Content-Length: 0\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        raw_conn.sendall(resp)
        print(f"[HTTP->HTTPS] Redirected {client_ip} -> {location}")
    except (OSError, ValueError):
        pass


def is_same_origin(headers):
    origin = headers.get("origin")
    if not origin:
        return True
    host = headers.get("host", "").lower()
    if not host:
        return False
    return urlparse(origin).netloc.lower() == host


def send_http_response(conn, status, content_type, body, extra_headers=None):
    lines = [
        f"HTTP/1.1 {status}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Cache-Control: no-store",
        "X-Content-Type-Options: nosniff",
    ]
    if extra_headers:
        lines.extend(extra_headers)
    lines.append("Connection: close")
    header = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    conn.sendall(header + body)


def send_json(conn, status_code, payload, extra_headers=None):
    status_text = {
        200: "200 OK",
        201: "201 Created",
        400: "400 Bad Request",
        401: "401 Unauthorized",
        403: "403 Forbidden",
        409: "409 Conflict",
        410: "410 Gone",
    }.get(status_code, f"{status_code} Status")
    body = json.dumps(payload).encode("utf-8")
    send_http_response(conn, status_text, "application/json; charset=utf-8", body, extra_headers)


def read_request_body(stream, conn, headers, max_bytes):
    try:
        content_len = int(headers.get("content-length", "0"))
    except ValueError:
        send_json(conn, 400, {"error": "Invalid Content-Length."})
        return None
    if content_len < 0 or content_len > max_bytes:
        send_json(conn, 400, {"error": "Request body too large."})
        return None
    if content_len == 0:
        return b"{}"
    body_bytes = stream.read_exact(content_len)
    return body_bytes


def handle_connection(raw_conn, addr, ssl_context, lan_ip, iface_ips, port, use_tls):
    client_ip = normalize_ip(addr[0])
    conn = raw_conn
    path = "?"
    try:
        raw_conn.settimeout(30)
        try:
            raw_conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        if ssl_context is not None:
            try:
                first_byte = raw_conn.recv(1, socket.MSG_PEEK)
            except (ConnectionResetError, BrokenPipeError, socket.timeout, TimeoutError, OSError):
                return
            if not first_byte:
                return
            if first_byte[0] in HTTP_START_BYTES:
                redirect_plain_http(raw_conn, client_ip, lan_ip, port)
                return
            conn = ssl_context.wrap_socket(raw_conn, server_side=True)

        stream = BufferedStream(conn)
        raw_header = stream.read_until(b"\r\n\r\n", MAX_HEADER_BYTES)
        if not raw_header:
            return

        lines = raw_header.decode("iso-8859-1").split("\r\n")
        request_parts = lines[0].split(" ")
        if len(request_parts) < 2:
            send_http_response(conn, "400 Bad Request", "text/plain", b"Bad Request")
            return

        method, full_path = request_parts[0], request_parts[1]
        if "?" in full_path:
            path, query_str = full_path.split("?", 1)
        else:
            path, query_str = full_path, ""

        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if path in ("/", "/index.html"):
            print(f"[HTTP] {client_ip} {method} {path}")

        # Optional WebSocket Upgrade on /ws
        if path == "/ws" and headers.get("upgrade", "").lower() == "websocket":
            if not is_same_origin(headers):
                send_http_response(conn, "403 Forbidden", "text/plain", b"Cross-origin WebSocket rejected")
                return
            auth_user = get_user_from_headers(headers)
            if not auth_user:
                send_http_response(conn, "401 Unauthorized", "text/plain", b"Authentication required")
                return
            ws_key = headers.get("sec-websocket-key")
            if not ws_key:
                send_http_response(conn, "400 Bad Request", "text/plain", b"Missing Sec-WebSocket-Key")
                return
            accept_val = base64.b64encode(
                hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            upgrade_resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
            ).encode("ascii")
            conn.sendall(upgrade_resp)
            handle_websocket(stream, conn, client_ip, auth_user)
            return

        # ----------------------------------------------------
        # HTTPS LONG-POLL REAL-TIME RELAY (/api/rt/*)
        # ----------------------------------------------------
        if path == "/api/rt/open" and method == "POST":
            if not is_same_origin(headers):
                send_json(conn, 403, {"error": "Cross-origin request rejected."})
                return
            auth_user = get_user_from_headers(headers)
            if not auth_user:
                send_json(conn, 401, {"error": "Authentication required."})
                return
            entry = create_client_entry(auth_user, client_ip, mode="poll")
            send_json(conn, 200, {
                "conn_id": entry["conn_id"],
                "username": entry["username"],
                "transport": "https-longpoll",
            })
            return

        if path == "/api/rt/poll" and method == "GET":
            auth_user = get_user_from_headers(headers)
            if not auth_user:
                send_json(conn, 401, {"error": "Authentication required."})
                return
            params = parse_qs(query_str)
            cid = params.get("cid", [""])[0]
            with relay_lock:
                entry = clients.get(cid)
                if not entry or entry["closed"] or entry["user_id"] != auth_user["id"]:
                    send_json(conn, 410, {"error": "Relay connection closed."})
                    return
                entry["active_polls"] += 1
                entry["last_seen"] = time.time()
                outbox = entry["outbox"]

            packets = []
            closed = False
            try:
                try:
                    first = outbox.get(timeout=POLL_TIMEOUT_SECONDS)
                    if first is CLOSE_SENTINEL:
                        closed = True
                    else:
                        packets.append(first)
                        for _ in range(49):
                            try:
                                nxt = outbox.get_nowait()
                            except queue.Empty:
                                break
                            if nxt is CLOSE_SENTINEL:
                                closed = True
                                break
                            packets.append(nxt)
                except queue.Empty:
                    pass
            finally:
                with relay_lock:
                    cur = clients.get(cid)
                    if cur:
                        cur["active_polls"] = max(0, cur["active_polls"] - 1)
                        cur["last_seen"] = time.time()
                    else:
                        closed = True

            if closed and not packets:
                send_json(conn, 410, {"error": "Relay connection closed."})
                return
            send_json(conn, 200, {"packets": packets, "server_time": int(time.time())})
            return

        if path == "/api/rt/send" and method == "POST":
            if not is_same_origin(headers):
                send_json(conn, 403, {"error": "Cross-origin request rejected."})
                return
            auth_user = get_user_from_headers(headers)
            if not auth_user:
                send_json(conn, 401, {"error": "Authentication required."})
                return
            raw_conn.settimeout(60)
            body_bytes = read_request_body(stream, conn, headers, MAX_RT_BODY_BYTES)
            if body_bytes is None:
                return
            try:
                payload = json.loads(body_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                send_json(conn, 400, {"error": "Invalid JSON body."})
                return
            cid = str(payload.get("cid", ""))
            packet = payload.get("packet")
            with relay_lock:
                entry = clients.get(cid)
                if not entry or entry["closed"] or entry["user_id"] != auth_user["id"]:
                    send_json(conn, 410, {"error": "Relay connection closed."})
                    return
                entry["last_seen"] = time.time()
            process_relay_packet(entry, packet)
            send_json(conn, 200, {"ok": True})
            return

        if path == "/api/rt/close" and method == "POST":
            if not is_same_origin(headers):
                send_json(conn, 403, {"error": "Cross-origin request rejected."})
                return
            auth_user = get_user_from_headers(headers)
            if not auth_user:
                send_json(conn, 401, {"error": "Authentication required."})
                return
            body_bytes = read_request_body(stream, conn, headers, MAX_JSON_BODY_BYTES)
            if body_bytes is None:
                return
            try:
                payload = json.loads(body_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                send_json(conn, 400, {"error": "Invalid JSON body."})
                return
            cid = str(payload.get("cid", ""))
            with relay_lock:
                entry = clients.get(cid)
                owned = bool(entry and entry["user_id"] == auth_user["id"])
            if owned:
                cleanup_client(cid, reason="client closed")
            send_json(conn, 200, {"ok": True})
            return

        # ----------------------------------------------------
        # AUTHENTICATION REST ENDPOINTS
        # ----------------------------------------------------
        if method == "POST" and path in ("/api/auth/register", "/api/auth/login", "/api/auth/logout"):
            if not is_same_origin(headers):
                send_json(conn, 403, {"error": "Cross-origin request rejected."})
                return
            body_bytes = read_request_body(stream, conn, headers, MAX_JSON_BODY_BYTES)
            if body_bytes is None:
                return

            if path == "/api/auth/logout":
                revoke_token_from_headers(headers)
                send_json(
                    conn, 200, {"ok": True},
                    extra_headers=[f"Set-Cookie: {build_session_cookie('', use_tls, clear=True)}"],
                )
                return

            try:
                data = json.loads(body_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                send_json(conn, 400, {"error": "Invalid JSON body."})
                return

            if path == "/api/auth/register":
                ok, code, payload, token = register_user(data)
            else:
                ok, code, payload, token = login_user(data)

            extra = [f"Set-Cookie: {build_session_cookie(token, use_tls)}"] if ok and token else None
            send_json(conn, code, payload, extra_headers=extra)
            return

        if method != "GET":
            send_http_response(conn, "405 Method Not Allowed", "text/plain", b"Method Not Allowed")
            return

        if path == "/favicon.ico":
            conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            return

        if path == "/api/auth/me":
            auth_user = get_user_from_headers(headers)
            if not auth_user:
                send_json(conn, 401, {"authenticated": False})
                return
            send_json(conn, 200, {"authenticated": True, "user": auth_user})
            return

        if path == "/api/info":
            auth_user = get_user_from_headers(headers)
            if not auth_user:
                send_json(conn, 401, {"error": "Authentication required."})
                return
            proto = "https" if use_tls else "http"
            with relay_lock:
                active_conns = len(clients)
                active_rooms = len(sessions)
            lan_urls = [
                {"iface": iface, "url": f"{proto}://{ip_addr}:{port}", "primary": ip_addr == lan_ip}
                for iface, ip_addr in iface_ips
            ]
            if not lan_urls:
                lan_urls = [{"iface": "default", "url": f"{proto}://{lan_ip}:{port}", "primary": True}]
            send_json(conn, 200, {
                "lan_ip": lan_ip,
                "port": port,
                "url": f"{proto}://{lan_ip}:{port}",
                "lan_urls": lan_urls,
                "active_connections": active_conns,
                "active_sessions": active_rooms,
                "transport": "https-longpoll",
                "tls": use_tls,
            })
            return

        entry = MIME_TYPES.get(path)
        if not entry:
            send_http_response(conn, "404 Not Found", "text/plain", b"Not Found")
            return

        filename, content_type = entry
        file_path = STATIC_DIR / filename
        if not file_path.is_file():
            send_http_response(conn, "404 Not Found", "text/plain", b"Missing static asset")
            return

        send_http_response(conn, "200 OK", content_type, file_path.read_bytes())

    except ssl.SSLError as err:
        msg = str(err)
        if "UNEXPECTED_EOF" not in msg and "EOF occurred" not in msg and "CERTIFICATE_UNKNOWN" not in msg:
            print(f"[TLS] {client_ip} ({path}): {msg}")
    except (ConnectionResetError, BrokenPipeError, socket.timeout, TimeoutError):
        pass
    except (OSError, ValueError) as err:
        print(f"[CONN] {client_ip} ({path}): {err}")
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description="ZERO//LINK E2EE Text, Voice & Image Web Server")
    parser.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0 for LAN)")
    parser.add_argument("--port", type=int, default=8443, help="Port to listen on (default: 8443)")
    parser.add_argument("--http", action="store_true", help="Disable TLS (use only behind an HTTPS tunnel)")
    args = parser.parse_args()

    init_auth_db()
    lan_ip = get_lan_ip()
    iface_ips = get_all_lan_ipv4s()
    extra_ips = [ip for _, ip in iface_ips]

    use_tls = not args.http
    ssl_context = None

    if use_tls:
        ensure_tls_certificate(lan_ip, extra_ips=extra_ips)
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ssl_context.set_alpn_protocols(["http/1.1"])
        except (AttributeError, NotImplementedError, ssl.SSLError):
            pass
        ssl_context.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))

    reaper = threading.Thread(target=reap_stale_clients, daemon=True)
    reaper.start()

    server, dual_stack = create_listening_socket(args.host, args.port)
    proto = "https" if use_tls else "http"

    print("===============================================================")
    print("     ZERO//LINK — E2EE TEXT, VOICE & IMAGE WEB SERVER")
    print("===============================================================")
    print(f"  This PC:       {proto}://127.0.0.1:{args.port}")
    print(f"                 {proto}://localhost:{args.port}" + (" (IPv4+IPv6)" if dual_stack else ""))
    print(f"  Phones (WiFi): {proto}://{lan_ip}:{args.port}")
    print(f"  Transport:     {'HTTPS' if use_tls else 'HTTP'} Long-Poll Relay")
    print(f"  Auth DB:       {DB_PATH}")
    print("===============================================================\n")

    try:
        while True:
            raw_conn, addr = server.accept()
            t = threading.Thread(
                target=handle_connection,
                args=(raw_conn, addr, ssl_context, lan_ip, iface_ips, args.port, use_tls),
                daemon=True,
            )
            t.start()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.close()
        if db_conn:
            db_conn.close()


if __name__ == "__main__":
    main()
