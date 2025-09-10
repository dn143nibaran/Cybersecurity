#!/usr/bin/env python3
"""
Image Encryptor Tool
- Password-based: PBKDF2-HMAC-SHA256 -> AES-GCM (authenticated)
- RSA-hybrid: RSA-OAEP wraps a random AES key -> AES-GCM for file content

Usage:
  python image_encryptor.py        # interactive menu
  python image_encryptor.py --help # usage
"""

from __future__ import annotations

import base64
import json
import os
import sys
from typing import Tuple

# --- Friendly import check ---
try:
    from Crypto.Cipher import AES, PKCS1_OAEP
    from Crypto.PublicKey import RSA
    from Crypto.Random import get_random_bytes
    from Crypto.Protocol.KDF import PBKDF2
    from Crypto.Hash import SHA256

except Exception as e:
    print("ERROR: PyCryptodome not found or failed to import.")
    print("Install with: pip install pycryptodome")
    print("Import error details: {e}")
    sys.exit(1)


# ---------- helpers ----------
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def read_binary(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def write_binary(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def write_text(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


# ---------- KDF / params ----------
PBKDF2_ITERS = 200_000
PBKDF2_DKLEN = 32  # 256-bit AES key


def derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERS, dklen: int = PBKDF2_DKLEN) -> bytes:
    """
    Derive key from password using PBKDF2-HMAC-SHA256
    """
    return PBKDF2(password, salt, dkLen=dklen, count=iterations, hmac_hash_module=SHA256)


# ---------- Password-based AES-GCM ----------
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
        "kdf": {"name": "PBKDF2-HMAC-SHA256", "iterations": PBKDF2_ITERS, "dkLen": PBKDF2_DKLEN},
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
    iters = int(pkg.get("kdf", {}).get("iterations", PBKDF2_ITERS))
    dklen = int(pkg.get("kdf", {}).get("dkLen", PBKDF2_DKLEN))

    from Crypto.Hash import HMAC, SHA256

    key = PBKDF2(password, salt, dkLen=dklen, count=iters, prf=lambda p, s: HMAC.new(p, s, SHA256).digest())

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext = cipher.decrypt_and_verify(ct, tag)
    except ValueError as E:
        raise ValueError("Decryption failed - wrong password or corrupted data.") from E

    out_name = pkg.get("file_name", "decrypted_image")
    out_path = os.path.join(os.getcwd(), input("Output JSON file (e.g., image_enc.json): ").strip())

    out_path = os.path.join(out_folder, out_name)
    write_binary(out_path, plaintext)
    print(f"[OK] Decrypted -> {out_path}")


# ---------- RSA-hybrid (RSA-OAEP + AES-GCM) ----------
def rsa_generate_keypair(bits: int = 2048) -> Tuple[str, str]:
    key = RSA.generate(bits)
    private_pem = key.export_key().decode("utf-8")
    public_pem = key.publickey().export_key().decode("utf-8")
    return private_pem, public_pem


def encrypt_image_with_rsa(input_path: str, public_pem_or_path: str, out_json_path: str) -> None:
    data = read_binary(input_path)

    # prepare RSA public key
    if os.path.exists(public_pem_or_path):
        public_pem = read_text(public_pem_or_path)
    else:
        public_pem = public_pem_or_path

    rsa_pub = RSA.import_key(public_pem)
    # 1) generate random AES key
    aes_key = get_random_bytes(32)  # AES-256
    aes_cipher = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = aes_cipher.encrypt_and_digest(data)

    # 2) wrap AES key with RSA-OAEP
    rsa_cipher = PKCS1_OAEP.new(rsa_pub)
    enc_key = rsa_cipher.encrypt(aes_key)

    package = {
        "scheme": "RSA-OAEP + AES-GCM",
        "file_name": os.path.basename(input_path),
        "enc_key": b64e(enc_key),
        "nonce": b64e(aes_cipher.nonce),
        "tag": b64e(tag),
        "ciphertext": b64e(ciphertext),
        "meta": {"rsa_bits": rsa_pub.size_in_bits()},
    }
    write_text(out_json_path, json.dumps(package, indent=2))
    print(f"[OK] Encrypted (RSA-hybrid) -> {out_json_path}")


def decrypt_image_with_rsa(in_json_path: str, private_pem_or_path: str, out_folder: str = ".") -> None:
    pkg = json.loads(read_text(in_json_path))
    if not pkg.get("scheme", "").startswith("RSA"):
        raise ValueError("Package scheme mismatch (expected RSA-OAEP + AES-GCM)")

    if os.path.exists(private_pem_or_path):
        private_pem = read_text(private_pem_or_path)
    else:
        private_pem = private_pem_or_path

    rsa_priv = RSA.import_key(private_pem)
    rsa_cipher = PKCS1_OAEP.new(rsa_priv)

    enc_key = b64d(pkg["enc_key"])
    nonce = b64d(pkg["nonce"])
    tag = b64d(pkg["tag"])
    ct = b64d(pkg["ciphertext"])

    try:
        aes_key = rsa_cipher.decrypt(enc_key)
    except ValueError as E:
        raise ValueError("RSA key unwrap failed - wrong private key or corrupted package.") from E

    aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext = aes_cipher.decrypt_and_verify(ct, tag)
    except ValueError as E:
        raise ValueError("AES-GCM verification failed - data corrupted or wrong key.") from E

    out_name = pkg.get("file_name", "decrypted_image")
    out_path = os.path.join(out_folder, out_name)
    write_binary(out_path, plaintext)
    print(f"[OK] Decrypted -> {out_path}")


# ---------- CLI ----------
MENU = """
Image Encryptor Tool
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
                if not os.path.exists(inp):
                    print("Input file not found.")
                    continue
                pw = prompt("Password: ")
                out = prompt("Output JSON path (e.g., image_enc.json): ")
                if not out:
                    out = "image_enc.json"
                encrypt_image_with_password(inp, pw, out)

            elif choice == "2":
                pkg = prompt("Package JSON path: ")
                if not os.path.exists(pkg):
                    print("Package file not found.")
                    continue
                pw = prompt("Password: ")
                out_folder = prompt("Output folder (default current): ") or "."
                decrypt_image_with_password(pkg, pw, out_folder)

            elif choice == "3":
                bits_in = prompt("Key size bits (default 2048): ")
                bits = int(bits_in) if bits_in else 2048
                prv, pub = rsa_generate_keypair(bits)
                prv_path = prompt("Save PRIVATE key to (e.g., private.pem): ")
                pub_path = prompt("Save PUBLIC key to (e.g., public.pem): ")
                if not prv_path:
                    prv_path = "private.pem"
                if not pub_path:
                    pub_path = "public.pem"
                write_text(prv_path, prv)
                write_text(pub_path, pub)
                print(f"Saved keys -> {prv_path}, {pub_path}")

            elif choice == "4":
                inp = prompt("Image path: ")
                if not os.path.exists(inp):
                    print("Input file not found.")
                    continue
                pubp = prompt("Public key PEM (or file path): ")
                out = prompt("Output JSON path (e.g., image_rsa_enc.json): ") or "image_rsa_enc.json"
                encrypt_image_with_rsa(inp, pubp, out)

            elif choice == "5":
                pkg = prompt("Package JSON path: ")
                if not os.path.exists(pkg):
                    print("Package file not found.")
                    continue
                privp = prompt("Private key PEM (or file path): ")
                out_folder = prompt("Output folder (default current): ") or "."
                decrypt_image_with_rsa(pkg, privp, out_folder)

            elif choice == "6":
                print("Bye!")
                break
            else:
                print("Invalid choice. Pick 1-6.")

        except Exception as E:
            print(f"[Error] {type(E).__name__}: {E}")


if __name__ == "__main__":
    main()
