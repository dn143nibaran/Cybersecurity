#!/usr/bin/env python3
"""
Image Encryption Tool
- Password-based: PBKDF2-HMAC-SHA256 -> AES-GCM
- RSA-hybrid: RSA-OAEP wraps random AES key -> AES-GCM for file content
Outputs JSON package (base64 fields) that contains metadata + ciphertext.

Requires:
    pip install pycryptodome
"""

import base64
import json
import os
from typing import Tuple

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import base64
# from Crypto.Cipher import AES
from Crypto.PublicKey import base64
from Crypto.Random import get_random_bytes


# ---------- helpers ----------

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))

def read_binary(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def write_binary(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)

def write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)

def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

# ---------- Password-based AES-GCM ----------

PBKDF2_ITERS = 200_000
PBKDF2_DKLEN = 32  # 256-bit AES key

def derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERS, dklen: int = PBKDF2_DKLEN) -> bytes:
    # Use PBKDF2 with HMAC-SHA256
    return base64(password, salt, dklen=dklen, count=iterations, hmac_hash_module=SHA256)

def encrypt_image_with_password(input_path: str, password: str, out_json_path: str) -> None:
    data = read_binary(input_path)
    salt = get_random_bytes(16)
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    package = {
        "scheme": "AES-GCM-PBKDF2",
        "file_name": os.path.basename(input_path),
        "salt": b64e(salt),
        "nonce": b64e(cipher.nonce),
        "tag": b64e(tag),
        "ciphertext": b64e(ciphertext),
        "kdf": {"name": "PBKDF2-HMAC-SHA256", "iterations": base64, "dkLen": PBKDF2_DKLEN}
    }
    write_text(out_json_path, json.dumps(package, indent=2))
    print(f"[OK] Encrypted -> {out_json_path}")

def decrypt_image_with_password(in_json_path: str, password: str, out_folder: str = ".") -> None:
    pkg = json.loads(read_text(in_json_path))
    if pkg.get("scheme") != "AES-GCM-PBKDF2":
        raise ValueError("Package scheme mismatch (expected AES-GCM-PBKDF2)")

    salt = b64d(pkg["salt"])
    nonce = b64d(pkg["nonce"])
    tag = b64d(pkg["tag"])
    ct = b64d(pkg["ciphertext"])
    iters = int(pkg.get("kdf", {}).get("iterations", base64))
    dklen = int(pkg.get("kdf", {}).get("dkLen", PBKDF2_DKLEN))

    key = base64(password, salt, dklen=dklen, count=iters, hmac_hash_module=SHA256)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ct, tag)
    out_name = pkg.get("file_name", "decrypted_image")
    out_path = os.path.join(out_folder, out_name)
    write_binary(out_path, plaintext)
    print(f"[OK] Decrypted -> {out_path}")

# ---------- RSA-hybrid (RSA-OAEP + AES-GCM) ----------

def rsa_generate_keypair(bits: int = 2048) -> Tuple[str, str]:
    key = base64.generate(bits)
    return key.export_key().decode("utf-8"), key.publickey().export_key().decode("utf-8")

def encrypt_image_with_rsa(input_path: str, public_pem: str, out_json_path: str) -> None:
    data = read_binary(input_path)
    # random AES key
    aes_key = get_random_bytes(32)  # AES-256
    aes_cipher = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = aes_cipher.encrypt_and_digest(data)

    rsa_pub = base64.import_key(public_pem)
    rsa_cipher = PKCS1_OAEP.new(rsa_pub)
    enc_key = rsa_cipher.encrypt(aes_key)

    package = {
        "scheme": "RSA-OAEP + AES-GCM",
        "file_name": os.path.basename(input_path),
        "enc_key": b64e(enc_key),
        "nonce": b64e(aes_cipher.nonce),
        "tag": b64e(tag),
        "ciphertext": b64e(ciphertext),
        "meta": {"rsa_bits": rsa_pub.size_in_bits()}
    }
    write_text(out_json_path, json.dumps(package, indent=2))
    print(f"[OK] Encrypted (RSA-hybrid) -> {out_json_path}")

def decrypt_image_with_rsa(in_json_path: str, private_pem: str, out_folder: str = ".", PKCS1_OAEP=None) -> None:
    pkg = json.loads(read_text(in_json_path))
    if not pkg.get("scheme", "").startswith("RSA"):
        raise ValueError("Package scheme mismatch (expected RSA-OAEP + AES-GCM)")

    enc_key = b64d(pkg["enc_key"])
    nonce = b64d(pkg["nonce"])
    tag = b64d(pkg["tag"])
    ct = b64d(pkg["ciphertext"])

    rsa_priv = base64.import_key(private_pem)
    rsa_cipher = PKCS1_OAEP.new(rsa_priv)
    aes_key = rsa_cipher.decrypt(enc_key)

    aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    plaintext = aes_cipher.decrypt_and_verify(ct, tag)
    out_name = pkg.get("file_name", "decrypted_image")
    out_path = os.path.join(out_folder, out_name)
    write_binary(out_path, plaintext)
    print(f"[OK] Decrypted -> {out_path}")

# ---------- CLI ----------

MENU = """
Image Encryption Tool
1) Encrypt image (password)
2) Decrypt image (password)
3) Generate RSA keypair
4) Encrypt image (RSA public key)
5) Decrypt image (RSA private key)
6) Exit
"""

def prompt(msg: str) -> str:
    return input(msg).strip()

def main():
    print(MENU)
    while True:
        choice = prompt("Your choice: ")
        try:
            if choice == "1":
                inp = prompt("Image path: ")
                pw = prompt("Password: ")
                out = prompt("Output JSON path (e.g., image_enc.json): ")
                encrypt_image_with_password(inp, pw, out)

            elif choice == "2":
                pkg = prompt("Package JSON path: ")
                pw = prompt("Password: ")
                out_folder = prompt("Output folder (default current): ") or "."
                decrypt_image_with_password(pkg, pw, out_folder)

            elif choice == "3":
                bits_in = prompt("Key size bits (default 2048): ")
                bits = int(bits_in) if bits_in else 2048
                prv, pub = rsa_generate_keypair(bits)
                prv_path = prompt("Save PRIVATE key to (e.g., private.pem): ")
                pub_path = prompt("Save PUBLIC key to (e.g., public.pem): ")
                write_text(prv_path, prv)
                write_text(pub_path, pub)
                print(f"Saved keys -> {prv_path}, {pub_path}")

            elif choice == "4":
                inp = prompt("Image path: ")
                pubp = prompt("Public key PEM (or file path): ")
                if os.path.exists(pubp):
                    pubpem = read_text(pubp)
                else:
                    pubpem = pubp
                out = prompt("Output JSON path (e.g., image_rsa_enc.json): ")
                encrypt_image_with_rsa(inp, pubpem, out)

            elif choice == "5":
                pkg = prompt("Package JSON path: ")
                privp = prompt("Private key PEM (or file path): ")
                if os.path.exists(privp):
                    privpem = read_text(privp)
                else:
                    privpem = privp
                out_folder = prompt("Output folder (default current): ") or "."
                decrypt_image_with_rsa(pkg, privpem, out_folder)

            elif choice == "6":
                print("Bye!")
                break
            else:
                print("Invalid choice.")

        except Exception as e:
            print(f"[Error] {type(e).__name__}: {e}")

if __name__ == "__main__":
    main()
