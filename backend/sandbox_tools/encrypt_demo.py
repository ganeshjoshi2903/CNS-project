# backend/sandbox_tools/encrypt_demo.py
#!/usr/bin/env python3
import os, base64
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

BASE_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sandbox")
os.makedirs(BASE_DIR, exist_ok=True)

def aes_encrypt_bytes(data: bytes, key: bytes):
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce + tag + ciphertext

def main():
    # create demo safe files if not exist
    created = []
    for i in range(1, 4):
        p = os.path.join(BASE_DIR, f"demo_file_{i}.txt")
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(f"This is a safe demo file number {i}. Only for sandbox demo.\n")
            created.append(p)

    # generate key (16 bytes)
    key = get_random_bytes(16)
    key_b64 = base64.b64encode(key).decode("utf-8")

    actions = []
    for fname in os.listdir(BASE_DIR):
        src = os.path.join(BASE_DIR, fname)
        # skip existing locked files and key file
        if src.endswith(".locked") or os.path.basename(src) == "key_demo.txt":
            continue
        try:
            with open(src, "rb") as fh:
                data = fh.read()
            enc = aes_encrypt_bytes(data, key)
            locked_path = src + ".locked"
            with open(locked_path, "wb") as fh:
                fh.write(enc)
            actions.append((os.path.basename(src), os.path.basename(locked_path)))
        except Exception as e:
            print("failed:", src, e)

    keyfile = os.path.join(BASE_DIR, "key_demo.txt")
    with open(keyfile, "w", encoding="utf-8") as kf:
        kf.write(key_b64)

    print("Created demo files:", created)
    print("Encrypted copies (locked):")
    for a in actions:
        print(" -", a[1])
    print("Key saved to:", keyfile)
    print("NOTE: This key is for demo only and stored in sandbox/key_demo.txt")
    
if __name__ == "__main__":
    main()
