from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import math, collections, base64, logging, os, time
from werkzeug.utils import secure_filename
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

HOST = "0.0.0.0"
PORT = 8000
MAX_READ_BYTES = 512 * 1024
ENTROPY_THRESHOLD = 7.5
ROOT_DIR = os.path.dirname(__file__)
SANDBOX_DIR = os.path.join(ROOT_DIR, "sandbox")
PHISH_BLACKLIST = [
    "malicious-phish.com",
    "bad-login.example",
    "suspicious-demo.test"
]
KEY_FILE = os.path.join(SANDBOX_DIR, "key_demo.txt")

app = Flask(__name__)
CORS(app)
app.config['MAX_CONTENT_LENGTH'] = 8 * 1024 * 1024

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("cyberprotect")

phish_logs = []
os.makedirs(SANDBOX_DIR, exist_ok=True)

def file_entropy_from_bytes(data_bytes: bytes) -> float:
    if not data_bytes:
        return 0.0
    freq = collections.Counter(data_bytes)
    length = len(data_bytes)
    probs = (count / length for count in freq.values())
    return -sum(p * math.log2(p) for p in probs)

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "cyberprotect-mini"})

@app.route("/entropy", methods=["POST"])
def entropy_api():
    try:
        payload = request.get_json(force=True)
    except Exception as e:
        return jsonify({"error": "invalid_json", "message": str(e)}), 400
    if not payload or "data" not in payload:
        return jsonify({"error": "missing_field", "message": "expected JSON with 'data' base64"}), 400
    try:
        data_bytes = base64.b64decode(payload["data"])
    except Exception as e:
        return jsonify({"error": "invalid_base64", "message": str(e)}), 400
    ent = file_entropy_from_bytes(data_bytes)
    return jsonify({"entropy": ent, "length": len(data_bytes)})

@app.route("/analyze", methods=["POST"])
def analyze_file_upload():
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "no_file", "message": "upload with field name 'file'"}), 400
    filename = secure_filename(f.filename or "uploaded")
    try:
        sample = f.read(MAX_READ_BYTES)
    except Exception as e:
        logger.exception("File read failed")
        return jsonify({"error": "read_failed", "message": str(e)}), 500

    ent = file_entropy_from_bytes(sample)
    verdict = "suspect" if ent >= ENTROPY_THRESHOLD else "benign"
    rec = {
        "filename": filename,
        "entropy": ent,
        "verdict": verdict,
        "time": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    logger.info("analyze=%s file=%s ent=%.6f", verdict, filename, ent)
    return jsonify(rec)

# Legacy phish_check kept for compatibility, but main route for extension is /save-log
@app.route("/phish_check", methods=["POST"])
def phish_check():
    try:
        payload = request.get_json(force=True)
    except Exception as e:
        return jsonify({"error": "invalid_json", "message": str(e)}), 400
    url = payload.get("url", "")
    if not url:
        return jsonify({"error": "missing_url"}), 400
    lower = url.lower()
    reason = None
    phish = False
    for bad in PHISH_BLACKLIST:
        if bad in lower:
            phish = True
            reason = "blacklist"
            break
    if not phish and "@" in url:
        phish = True
        reason = "contains_@"
    if not phish:
        import re
        m = re.search(r"https?://(\d{1,3}\.){3}\d{1,3}", lower)
        if m:
            phish = True
            reason = "ip_host"
    if not phish and len(url) > 120:
        phish = True
        reason = "very_long_url"
    if not phish and lower.startswith("http://"):
        reason = reason or "no_https"
    log = {"url": url, "phishing": phish, "reason": reason or "ok", "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    phish_logs.insert(0, log)
    if len(phish_logs) > 200:
        phish_logs.pop()
    logger.info("phish_check: url=%s phishing=%s reason=%s", url, phish, reason)
    return jsonify(log)

# New canonical route that extension will POST to
@app.route("/save-log", methods=["POST"])
def save_log():
    try:
        payload = request.get_json(force=True)
    except Exception as e:
        return jsonify({"error": "invalid_json", "message": str(e)}), 400

    url = str(payload.get("url", "")).strip()
    # extension may supply `phishing` boolean, but we will re-evaluate server-side too
    client_flag = payload.get("phishing", None)

    if not url:
        return jsonify({"error": "missing_url"}), 400

    lower = url.lower()
    reason = None
    phish = False
    for bad in PHISH_BLACKLIST:
        if bad in lower:
            phish = True
            reason = "blacklist"
            break
    if not phish and "@" in url:
        phish = True
        reason = "contains_@"
    if not phish:
        import re
        m = re.search(r"https?://(\d{1,3}\.){3}\d{1,3}", lower)
        if m:
            phish = True
            reason = "ip_host"
    if not phish and len(url) > 120:
        phish = True
        reason = "very_long_url"
    if not phish and lower.startswith("http://"):
        reason = reason or "no_https"

    # Accept client hint but server decides final
    final_phish = phish or (True if client_flag else False) if client_flag is not None else phish

    log = {"url": url, "phishing": final_phish, "reason": reason or "ok", "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    phish_logs.insert(0, log)
    if len(phish_logs) > 200:
        phish_logs.pop()
    logger.info("save-log: url=%s phishing=%s reason=%s (client_hint=%s)", url, final_phish, reason, client_flag)
    return jsonify({"ok": True, "entry": log})

@app.route("/phish/logs", methods=["GET"])
def phish_logs_get():
    return jsonify(phish_logs)

# AES helpers using EAX mode (nonce+tag+ciphertext)
def aes_encrypt_bytes_eax(data: bytes, key: bytes):
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce + tag + ciphertext

def aes_decrypt_bytes_eax(payload: bytes, key: bytes):
    nonce = payload[:16]
    tag = payload[16:32]
    ciphertext = payload[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

@app.route("/simulate_encrypt_demo", methods=["POST"])
def simulate_encrypt_demo():
    created = []
    for i in range(1, 4):
        p = os.path.join(SANDBOX_DIR, f"demo_file_{i}.txt")
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(f"This is a safe demo file number {i}. For sandbox simulation only.\n")
            created.append(os.path.basename(p))

    key = get_random_bytes(16)
    key_b64 = base64.b64encode(key).decode("utf-8")
    try:
        with open(KEY_FILE, "w", encoding="utf-8") as kf:
            kf.write(key_b64)
    except Exception as e:
        logger.exception("Could not write key file: %s", e)
        return jsonify({"ok": False, "error": "could_not_write_key", "message": str(e)}), 500

    actions = []
    for fname in sorted(os.listdir(SANDBOX_DIR)):
        src = os.path.join(SANDBOX_DIR, fname)
        if os.path.basename(src) == os.path.basename(KEY_FILE) or src.endswith(".locked"):
            continue
        if not os.path.isfile(src):
            continue
        try:
            with open(src, "rb") as fh:
                data = fh.read()
            enc = aes_encrypt_bytes_eax(data, key)
            locked_path = src + ".locked"
            with open(locked_path, "wb") as fh:
                fh.write(enc)
            actions.append({"file": os.path.basename(src), "locked": os.path.basename(locked_path)})
        except Exception as e:
            logger.exception("simulate encrypt failed for %s: %s", src, e)

    sample_entropy = None
    if actions:
        sample_path = os.path.join(SANDBOX_DIR, actions[0]["locked"])
        try:
            sample_bytes = open(sample_path, "rb").read(512)
            sample_entropy = file_entropy_from_bytes(sample_bytes)
        except Exception:
            sample_entropy = None

    return jsonify({"ok": True, "created": created, "actions": actions, "locked_entropy_sample": sample_entropy})

@app.route("/simulate_decrypt_demo", methods=["POST"])
def simulate_decrypt_demo():
    if not os.path.exists(KEY_FILE):
        return jsonify({"ok": False, "error": "missing_key", "message": "key_demo.txt not found in sandbox. Run simulate_encrypt_demo first."}), 400
    try:
        with open(KEY_FILE, "r", encoding="utf-8") as kf:
            key_b64 = kf.read().strip()
        key = base64.b64decode(key_b64)
    except Exception as e:
        logger.exception("Failed to read key file")
        return jsonify({"ok": False, "error": "key_read_failed", "message": str(e)}), 500

    recovered = []
    for fname in sorted(os.listdir(SANDBOX_DIR)):
        if not fname.endswith(".locked"):
            continue
        locked_path = os.path.join(SANDBOX_DIR, fname)
        try:
            with open(locked_path, "rb") as fh:
                payload = fh.read()
            data = aes_decrypt_bytes_eax(payload, key)
            out_name = fname.replace(".locked", ".recovered.txt")
            out_path = os.path.join(SANDBOX_DIR, out_name)
            with open(out_path, "wb") as out:
                out.write(data)
            recovered.append(out_name)
        except Exception as e:
            logger.exception("decrypt failed for %s: %s", locked_path, e)

    return jsonify({"ok": True, "recovered": recovered})

@app.route("/sandbox/list", methods=["GET"])
def sandbox_list():
    files = []
    for fname in sorted(os.listdir(SANDBOX_DIR)):
        path = os.path.join(SANDBOX_DIR, fname)
        stat = os.stat(path)
        files.append({"name": fname, "size": stat.st_size})
    return jsonify(files)

@app.route("/sandbox/download/<path:fname>", methods=["GET"])
def sandbox_download(fname):
    safe = secure_filename(fname)
    return send_from_directory(SANDBOX_DIR, safe, as_attachment=True)

if __name__ == "__main__":
    app.run(host=HOST, port=PORT, debug=True)
