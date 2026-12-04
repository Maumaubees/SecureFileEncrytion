import os
import hashlib
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Encrypted file format (v2):
#   MAGIC (4 bytes) | salt (16 bytes) | nonce (12 bytes) | ciphertext + GCM tag
# The salt is stored inside the file, so it can never get separated from it,
# no matter which OS, folder or path the file is decrypted from.
# The header is authenticated as associated data, so tampering with it is detected.
MAGIC = b"SFE\x02"
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN

# Location of salt files from v1.4 and older (only used to read old files)
LEGACY_SALTS_DIR = os.path.join("Data", "Salts")

# Temporary file suffix used while replacing file contents
TMP_SUFFIX = ".sfe-tmp"


def scramble_file(file_path, passes=3):
    if not os.path.exists(file_path):
        print(f"File {file_path} does not exist.")
        return

    try:
        file_size = os.path.getsize(file_path)

        with open(file_path, "r+b") as f:
            for _ in range(passes):
                f.seek(0)
                f.write(os.urandom(file_size))  # Overwrite with random bytes
                f.flush()
                os.fsync(f.fileno())

    except Exception as e:
        print(f"Error securely deleting {file_path}: {e}")


# Derive key from password using PBKDF2
def derive_key_from_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 1000000, 32)


# Check if a file is encrypted with the current (v2) format
def is_encrypted(file_path):
    try:
        with open(file_path, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


# Possible salt file locations for files encrypted with v1.4 or older.
# Old versions hashed the file path, which differs per OS (\ vs /),
# so all separator variants are tried.
def legacy_salt_paths(file_path, salts_dir=LEGACY_SALTS_DIR):
    variants = []
    for path in (file_path, os.path.abspath(file_path)):
        for variant in (path, path.replace("\\", "/"), path.replace("/", "\\")):
            if variant not in variants:
                variants.append(variant)

    return [
        os.path.join(salts_dir, hashlib.sha256(v.encode()).hexdigest() + ".salt")
        for v in variants
    ]


def find_legacy_salt(file_path, salts_dir=LEGACY_SALTS_DIR):
    for salt_path in legacy_salt_paths(file_path, salts_dir):
        if os.path.exists(salt_path):
            return salt_path
    return None


# Replace a file's contents safely: write the new data to a temporary file first,
# scramble the original, then swap the temporary file into place.
# If something fails halfway, the new data is not lost.
def replace_file_contents(file_path, new_data):
    tmp_path = file_path + TMP_SUFFIX

    with open(tmp_path, "wb") as f:
        f.write(new_data)
        f.flush()
        os.fsync(f.fileno())

    scramble_file(file_path)
    os.replace(tmp_path, file_path)


def encrypt_file(file_path, password, salts_dir=LEGACY_SALTS_DIR):
    try:
        if is_encrypted(file_path) or find_legacy_salt(file_path, salts_dir):
            print(f"Skipping {file_path}, already encrypted.")
            return

        # Read file data
        with open(file_path, "rb") as f:
            data = f.read()

        # Generate a unique salt and nonce for the file
        salt = secrets.token_bytes(SALT_LEN)
        nonce = secrets.token_bytes(NONCE_LEN)
        header = MAGIC + salt + nonce

        # Derive the encryption key
        key = derive_key_from_password(password, salt)

        # AES-GCM encrypts and authenticates the data and the header
        encrypted_data = AESGCM(key).encrypt(nonce, data, header)

        replace_file_contents(file_path, header + encrypted_data)

        print(f"Encrypted {file_path}")
    except Exception as e:
        print(f"An error occurred while encrypting {file_path}: {e}")


# Encrypt all files in a folder
def encrypt_folder(folder_path, password):
    for root, _, files in os.walk(folder_path):
        for file in files:
            if file.endswith(TMP_SUFFIX):
                continue
            file_path = os.path.join(root, file)
            encrypt_file(file_path, password)

    print(f"Encryption complete for {folder_path}")
