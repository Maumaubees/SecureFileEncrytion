import os
import hashlib
import gc

from decrypt_lib import decrypt_folder
from encrypt_lib import encrypt_folder, encrypt_file, derive_key_from_password

def secure_wipe(data):
    """ Overwrites sensitive data in memory before deletion """
    try:
        if isinstance(data, (bytearray, bytes)):
            mutable_data = bytearray(data)  # Convert bytes to mutable bytearray
            for i in range(len(mutable_data)):
                mutable_data[i] = 0  # Overwrite with zeroes
        elif isinstance(data, str):
            mutable_data = bytearray(data.encode())  # Convert string to bytearray
            for i in range(len(mutable_data)):
                mutable_data[i] = 0
        del mutable_data
    except Exception as e:
        print(f"Error wiping memory: {e}")
    
    gc.collect()  # Force garbage collection

def memory_wipe():
    """ Securely clears encryption keys, HMACs, and passwords from RAM before exiting """
    try:
        # Securely wipe password and encryption keys if they exist in memory
        if "password" in globals():
            secure_wipe(password)
        if "key" in globals():
            secure_wipe(key)
        if "hmac_key" in globals():
            secure_wipe(hmac_key)
        
    except Exception as e:
        print(f"Error clearing memory: {e}")


# Encrypt folder
def encrypt():
    try:
        
        with open("Data/file_path.txt", "r") as f:
            folder_to_encrypt = f.read().strip()

        print(f"Encryption folder: {folder_to_encrypt}")

        password = input("Password: ")
        encrypt_folder(folder_to_encrypt, password)

        print("Encryption complete.")
    except Exception as e:
        print(f"An error occured: {e}")
    memory_wipe()

# Decrypt folder
def decrypt():
    
    with open("Data/file_path.txt", "r") as f:
        folder_to_decrypt = f.read().strip()

    print(f"Decryption folder: {folder_to_decrypt}")

    password = input("Password: ")
    decrypt_folder(folder_to_decrypt, password)
    
    memory_wipe()

# Change folder selection
def folder():
    with open("Data/file_path.txt", "r") as f:
        selected_folder = f.read().strip()

    print(f"Selected folder is: {selected_folder}")
    new_folder = input("New folder: ")

    if new_folder == "":
        print("Folder has not been changed")
        return

    with open("Data/file_path.txt", "w") as f:
        f.write(new_folder)

    print(f"Selected folder has been changed to: {new_folder}")
    
def match():
    try:
        with open("Data/file_path.txt", "r") as f:
            selected_folder = f.read().strip()
        
        if not os.path.exists(selected_folder):
            print("Selected folder does not exist.")
            return
        
        salts_dir = os.path.join("Data", "Salts")
        if not os.path.exists(salts_dir):
            print("No salt directory found.")
            return
        
        salt_files = [f for f in os.listdir(salts_dir) if f.endswith(".salt")]
        
        print("Salt files and their matching encrypted files:")
        for file in os.listdir(selected_folder):
            file_path = os.path.join(selected_folder, file)
            if os.path.isfile(file_path):
                expected_salt_name = hashlib.sha256(file_path.encode()).hexdigest() + ".salt"
                if expected_salt_name in salt_files:
                    print(f"{expected_salt_name} -> {file_path}")
    except Exception as e:
        print(f"An error occurred: {e}")

# CLI Command Interface
def main():
    while True:
        command = input("SFE > ")

        if command == "encrypt":
            encrypt()
        elif command == "decrypt":
            decrypt()
        elif command == "folder":
            folder()
        elif command == "match":
            match()
        elif command == "help":
            print("Available commands are:")
            print(" - encrypt > Encrypts all files in selected folder")
            print(" - decrypt > Decrypts all files in selected folder")
            print(" - folder > Change selected folder")
            print(" - match > List the encrypted files and their salts for selected folder")
            print(" - cls > Clear the screen")
            print(" - exit > Shut down")
            print(" - help > Show this list")
        elif command == "exit":
            memory_wipe()
            exit()
        else:
            print("Command not recognized")
        print("")

# Initialization Function
def init():
    valid = check_disk()
    print(valid)

    if not valid:
        print("Unauthorized device")
        exit()

    print("""
        _____ ______ ______ 
      / ____|  ____|  ____|
     | (___ | |__  | |__   
      \___ \|  __| |  __|  
      ____) | |    | |____ 
     |_____/|_|    |______|
        Secure File Encryption v1.4
    """)

    if not os.path.exists("Data"):
        os.makedirs("Data")

    if not os.path.exists("Data/file_path.txt"):
        with open("Data/file_path.txt", "w") as f:
            f.write("Files")

    if not os.path.exists("Files"):
        os.makedirs("Files")

    print("")
    main()

# Start program
init()
