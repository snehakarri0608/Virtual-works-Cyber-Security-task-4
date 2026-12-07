"""
File Protection Utility
Encrypts and decrypts individual files using a password.

Format:
    4-byte file marker + 16-byte random salt + Fernet encrypted data

Key derivation:
    PBKDF2HMAC, SHA-256, 600,000 iterations, 32-byte key
"""

import base64
import getpass
import hashlib
import os
import struct
import zlib
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


MAGIC = b"FPU1"
SALT_SIZE = 16
ITERATIONS = 600_000
KEY_LENGTH = 32


def make_fernet(password, salt):
    """Create a Fernet object from the password and stored salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=ITERATIONS,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))
    return Fernet(key)


def sha256_file(file_path):
    """Return the SHA-256 hash of a file."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def encrypt_file(source_path, password, output_path=None):
    """Encrypt a file and store the salt with the encrypted data."""
    source = Path(source_path)

    if not source.is_file():
        raise FileNotFoundError("The input file was not found.")

    if output_path is None:
        output_path = str(source) + ".encrypted"

    output = Path(output_path)
    if source.resolve() == output.resolve():
        raise ValueError("The output file must be different from the input file.")
    if output.exists():
        raise FileExistsError("The output file already exists. Choose another name.")

    # Read the source before creating any output.
    original_data = source.read_bytes()
    salt = os.urandom(SALT_SIZE)
    fernet = make_fernet(password, salt)
    encrypted_data = fernet.encrypt(original_data)

    # Exclusive creation prevents accidentally replacing an existing file.
    with open(output, "xb") as file:
        file.write(MAGIC + salt + encrypted_data)

    print("\nEncryption successful.")
    print("Encrypted file:", output)
    print("Original SHA-256:", hashlib.sha256(original_data).hexdigest())
    return output


def decrypt_file(source_path, password, output_path=None):
    """Decrypt a file. A wrong password creates no output file."""
    source = Path(source_path)

    if not source.is_file():
        raise FileNotFoundError("The encrypted file was not found.")

    if output_path is None:
        if source.name.endswith(".encrypted"):
            output_path = str(source)[:-10] + ".decrypted"
        else:
            output_path = str(source) + ".decrypted"

    output = Path(output_path)
    if source.resolve() == output.resolve():
        raise ValueError("The output file must be different from the input file.")
    if output.exists():
        raise FileExistsError("The output file already exists. Choose another name.")

    encrypted_file_data = source.read_bytes()

    if len(encrypted_file_data) <= len(MAGIC) + SALT_SIZE:
        raise ValueError("This file is too small or is not a valid encrypted file.")

    if encrypted_file_data[:len(MAGIC)] != MAGIC:
        raise ValueError("This file was not created by this File Protection Utility.")

    salt_start = len(MAGIC)
    salt = encrypted_file_data[salt_start:salt_start + SALT_SIZE]
    token = encrypted_file_data[salt_start + SALT_SIZE:]

    fernet = make_fernet(password, salt)

    try:
        # Decrypt fully before creating the output file.
        decrypted_data = fernet.decrypt(token)
    except InvalidToken:
        print("\nWrong password or damaged encrypted file. No output file was created.")
        return None

    with open(output, "xb") as file:
        file.write(decrypted_data)

    print("\nDecryption successful.")
    print("Restored file:", output)
    print("Restored SHA-256:", hashlib.sha256(decrypted_data).hexdigest())
    return output


def create_sample_png(file_path):
    """Create a tiny valid PNG image using Python's standard library."""
    width, height = 2, 2
    # Each PNG row starts with filter byte 0, followed by RGBA pixels.
    raw_rows = (
        b"\x00"
        + b"\xff\x00\x00\xff" + b"\x00\xff\x00\xff"
        + b"\x00"
        + b"\x00\x00\xff\xff" + b"\xff\xff\x00\xff"
    )

    def png_chunk(chunk_type, data):
        chunk = chunk_type + data
        crc = zlib.crc32(chunk) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk + struct.pack(">I", crc)

    png_data = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", struct.pack(">2I5B", width, height, 8, 6, 0, 0, 0))
        + png_chunk(b"IDAT", zlib.compress(raw_rows))
        + png_chunk(b"IEND", b"")
    )
    Path(file_path).write_bytes(png_data)


def run_test():
    """Test encryption/decryption on a text file and a small PNG image."""
    test_folder = Path("file_protection_test")
    test_folder.mkdir(exist_ok=True)

    text_original = test_folder / "sample.txt"
    image_original = test_folder / "sample.png"
    password = "Demo-Password-123!"

    text_original.write_text(
        "This is a sample text file for testing file encryption.\n",
        encoding="utf-8",
    )
    create_sample_png(image_original)

    all_passed = True

    for original in (text_original, image_original):
        encrypted = Path(str(original) + ".encrypted")
        restored = test_folder / (original.stem + "_restored" + original.suffix)

        # Remove only previous test outputs created with these exact names.
        for old_file in (encrypted, restored):
            if old_file.exists():
                old_file.unlink()

        encrypt_file(original, password, encrypted)
        decrypted_path = decrypt_file(encrypted, password, restored)

        original_hash = sha256_file(original)
        restored_hash = sha256_file(decrypted_path) if decrypted_path else ""

        print("\nTest:", original.name)
        print("Original SHA-256:", original_hash)
        print("Restored SHA-256:", restored_hash)

        if original_hash == restored_hash:
            print("Result: PASS - files are identical.")
        else:
            print("Result: FAIL - hashes do not match.")
            all_passed = False

    print("\nOverall test result:", "PASS" if all_passed else "FAIL")
    print("Test files are in:", test_folder.resolve())


def main():
    print("=" * 55)
    print("             FILE PROTECTION UTILITY")
    print("=" * 55)
    print("1. Encrypt a file")
    print("2. Decrypt a file")
    print("3. Run text and image test")
    print("4. Exit")

    choice = input("\nChoose an option (1-4): ").strip()

    try:
        if choice == "1":
            file_path = input("Enter the file path to encrypt: ").strip().strip('"')
            password = getpass.getpass("Create a password: ")
            confirm = getpass.getpass("Confirm the password: ")

            if not password:
                print("Password cannot be empty.")
                return
            if password != confirm:
                print("Passwords do not match. No file was encrypted.")
                return

            encrypt_file(file_path, password)

        elif choice == "2":
            file_path = input("Enter the encrypted file path: ").strip().strip('"')
            password = getpass.getpass("Enter the password: ")
            if not password:
                print("Password cannot be empty.")
                return

            decrypt_file(file_path, password)

        elif choice == "3":
            run_test()

        elif choice == "4":
            print("Goodbye!")

        else:
            print("Invalid option. Please choose 1, 2, 3, or 4.")

    except (FileNotFoundError, FileExistsError, PermissionError, ValueError) as error:
        print("Error:", error)


if __name__ == "__main__":
    main()
