import os
import hashlib
import hmac
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encrypt_lib import (
    MAGIC,
    SALT_LEN,
    TAG_LEN,
    HEADER_LEN,
    LEGACY_SALTS_DIR,
    TMP_SUFFIX,
    derive_key_from_password,
    find_legacy_salt,
    replace_file_contents,
)


# Decrypt a file in the current (v2) format, salt is read from the file itself
def decrypt_v2(file_path, content, password):
    if len(content) < HEADER_LEN + TAG_LEN:
        raise InvalidTag()

    header = content[:HEADER_LEN]
    salt = header[len(MAGIC):len(MAGIC) + SALT_LEN]
    nonce = header[len(MAGIC) + SALT_LEN:]

    key = derive_key_from_password(password, salt)
    original_data = AESGCM(key).decrypt(nonce, content[HEADER_LEN:], header)

    replace_file_contents(file_path, original_data)
    print(f"Decrypted {file_path}")


# Decrypt a file encrypted with v1.4 or older (separate salt file)
def decrypt_legacy(file_path, content, password, salt_path):
    with open(salt_path, "rb") as f:
        salt = f.read()

    # Derive the encryption and HMAC keys
    key = derive_key_from_password(password, salt)
    hmac_key = derive_key_from_password(password, salt + b"hmac")

    # Old layout: IV (12) | tag (16) | encrypted data
    iv = content[:12]
    tag = content[12:28]
    encrypted_data = content[28:]

    decrypted_data = AESGCM(key).decrypt(iv, encrypted_data + tag, None)

    # First 32 bytes are the HMAC, the rest is the actual file content
    file_hmac = decrypted_data[:32]
    original_data = decrypted_data[32:]

    hmac_obj = hmac.new(hmac_key, original_data, hashlib.sha256)
    if not hmac.compare_digest(hmac_obj.digest(), file_hmac):
        print(f"HMAC verification failed for {file_path}! Possible tampering detected.")
        return

    replace_file_contents(file_path, original_data)

    # Delete corresponding salt file after decryption
    os.remove(salt_path)
    print(f"Decrypted {file_path} (old format)")


# Decrypt a single file
def decrypt_file(file_path, password, salts_dir=LEGACY_SALTS_DIR):
    try:
        with open(file_path, "rb") as f:
            content = f.read()

        legacy_salt = find_legacy_salt(file_path, salts_dir)

        if content.startswith(MAGIC):
            try:
                decrypt_v2(file_path, content, password)
                return
            except InvalidTag:
                # Extremely unlikely: an old-format file that happens to start
                # with the same bytes. Fall back to the old format if possible.
                if legacy_salt is None:
                    raise

        if legacy_salt is None:
            print(f"Skipping {file_path}, not encrypted or old salt file missing.")
            return

        decrypt_legacy(file_path, content, password, legacy_salt)

    except InvalidTag:
        print(f"Could not decrypt {file_path}: wrong password or file is damaged.")
    except Exception as e:
        print(f"An error occurred while decrypting {file_path}: {e}")


# Decrypt all files in a folder
def decrypt_folder(folder_path, password):
    for root, _, files in os.walk(folder_path):
        for file in files:
            if file.endswith(TMP_SUFFIX):
                continue
            file_path = os.path.join(root, file)
            decrypt_file(file_path, password)

    print(f"Decryption complete for {folder_path}")
