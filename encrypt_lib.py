import os
import hashlib
import secrets
import time
import hmac
import concurrent.futures
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend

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
    
    except Exception as e:
        print(f"Error securely deleting {file_path}: {e}")

# Derive key from password using PBKDF2
def derive_key_from_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 1000000, 32)



def encrypt_file(file_path, password, salts_dir):
    try:
        # Generate a unique salt for the file
        salt = secrets.token_bytes(16)
        salt_file_name = hashlib.sha256(file_path.encode()).hexdigest() + ".salt"
        salt_file_path = os.path.join(salts_dir, salt_file_name)
        
        if os.path.exists(salt_file_path):
            print(f"Skipping {file_path}, already encrypted.")
            return
        
        # Save the salt
        with open(salt_file_path, "wb") as f:
            f.write(salt)
        
        # Derive the encryption and HMAC keys
        key = derive_key_from_password(password, salt)
        hmac_key = derive_key_from_password(password, salt + b"hmac")  # Separate key for HMAC
        
        # Read file data
        with open(file_path, "rb") as f:
            data = f.read()

        # Compute HMAC on the plaintext BEFORE encryption
        hmac_obj = hmac.new(hmac_key, data, hashlib.sha256)
        file_hmac = hmac_obj.digest()

        # Append HMAC to the plaintext before encrypting
        data_with_hmac = file_hmac + data  # HMAC (32 bytes) || Original Data

        # Generate a random IV
        iv = secrets.token_bytes(12)  # AES-GCM recommended IV size is 12 bytes
        
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        
        encrypted_data = encryptor.update(data_with_hmac) + encryptor.finalize()
        tag = encryptor.tag  # GCM authentication tag

        scramble_file(file_path)  # Secure deletion before writing new data
        
        # Write IV, tag, and encrypted data to the file (HMAC already embedded)
        with open(file_path, "wb") as f:
            f.write(iv + tag + encrypted_data)
        
        print(f"Encrypted {file_path}")
    except Exception as e:
        print(f"An error occurred while encrypting {file_path}: {e}")

# Encrypt all files in a folder
def encrypt_folder(folder_path, password):
    salts_dir = os.path.join("Data", "Salts")
    os.makedirs(salts_dir, exist_ok=True)
    
    for root, _, files in os.walk(folder_path):
        for file in files:
            file_path = os.path.join(root, file)
            encrypt_file(file_path, password, salts_dir)
