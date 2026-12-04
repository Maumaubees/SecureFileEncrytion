import os
import hashlib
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

# Decrypt a single file with its unique salt
def decrypt_file(file_path, password, salts_dir):
    try:
        # Locate corresponding salt file
        salt_file_name = hashlib.sha256(file_path.encode()).hexdigest() + ".salt"
        salt_file_path = os.path.join(salts_dir, salt_file_name)
        
        if not os.path.exists(salt_file_path):
            print(f"Missing salt file for {file_path}, skipping decryption.")
            return
        
        with open(salt_file_path, "rb") as f:
            salt = f.read()
        
        # Derive the encryption and HMAC keys
        key = derive_key_from_password(password, salt)
        hmac_key = derive_key_from_password(password, salt + b"hmac")  # Separate key for HMAC
        
        with open(file_path, "rb") as f:
            file_content = f.read()
        
        # Extract IV, tag, and encrypted data (no extra HMAC at the end now)
        iv = file_content[:12]  # AES-GCM IV size
        tag = file_content[12:28]  # AES-GCM tag size (16 bytes)
        encrypted_data = file_content[28:]  # Remaining content is encrypted data

        # Decrypt the data
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
        decryptor = cipher.decryptor()
        
        decrypted_data = decryptor.update(encrypted_data) + decryptor.finalize()
        
        # Extract HMAC and actual data
        file_hmac = decrypted_data[:32]  # First 32 bytes are the HMAC
        original_data = decrypted_data[32:]  # Rest is the actual file content

        # Verify HMAC integrity (HMAC was computed over the plaintext before encryption)
        hmac_obj = hmac.new(hmac_key, original_data, hashlib.sha256)
        if not hmac.compare_digest(hmac_obj.digest(), file_hmac):
            print("HMAC verification failed! Possible tampering detected.")
            return
        
        # Overwrite file securely before writing decrypted content
        scramble_file(file_path)
        
        with open(file_path, "wb") as f:
            f.write(original_data)
        
        # Delete corresponding salt file after decryption
        os.remove(salt_file_path)
        print(f"Decrypted {file_path}")
    
    except Exception as e:
        print(f"An error occurred while decrypting {file_path}: {e}")

# Decrypt all files in a folder
def decrypt_folder(folder_path, password):
    salts_dir = os.path.join("Data", "Salts")
    os.makedirs(salts_dir, exist_ok=True)
    
    for root, _, files in os.walk(folder_path):
        for file in files:
            file_path = os.path.join(root, file)
            decrypt_file(file_path, password, salts_dir)
    
    print(f"Decryption complete for {folder_path}")
