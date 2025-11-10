# backend/sandbox_tools/decrypt_demo.py
#!/usr/bin/env python3
import os, base64
from Crypto.Cipher import AES

BASE_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sandbox")
KEY_FILE = os.path.join(BASE_DIR, "key_demo.txt")

def aes_decrypt_bytes(payload: bytes, key: bytes):
    # payload = nonce (16) + tag (16) + ciphertext
    nonce = payload[:16]
    tag = payload[16:32]
    ciphertext = payload[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    data = cipher.decrypt_and_verify(ciphertext, tag)
    return data

def main():
    if not os.path.exists(KEY_FILE):
        print("Key file not found:", KEY_FILE)
        print("Run encrypt_demo.py first to generate sandbox files and key_demo.txt")
        return

    with open(KEY_FILE, "r", encoding="utf-8") as kf:
        key_b64 = kf.read().strip()
    key = base64.b64decode(key_b64)

    recovered = []
    for fname in os.listdir(BASE_DIR):
        if not fname.endswith(".locked"):
            continue
        locked_path = os.path.join(BASE_DIR, fname)
        try:
            with open(locked_path, "rb") as fh:
                payload = fh.read()
            data = aes_decrypt_bytes(payload, key)
            out_name = fname.replace(".locked", ".recovered.txt")
            out_path = os.path.join(BASE_DIR, out_name)
            with open(out_path, "wb") as out:
                out.write(data)
            recovered.append(out_name)
        except Exception as e:
            print("Failed to decrypt:", locked_path, e)

    if recovered:
        print("Recovered files written:")
        for r in recovered:
            print(" -", r)
    else:
        print("No .locked files found or decryption failed.")

if __name__ == "__main__":
    main()
