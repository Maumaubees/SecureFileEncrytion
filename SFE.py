import os
import sys
import gc

from decrypt_lib import decrypt_folder
from encrypt_lib import (
    encrypt_folder,
    encrypt_file,
    derive_key_from_password,
    is_encrypted,
    find_legacy_salt,
    TMP_SUFFIX,
)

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

# List encrypted files in the selected folder
def match():
    try:
        with open("Data/file_path.txt", "r") as f:
            selected_folder = f.read().strip()

        if not os.path.exists(selected_folder):
            print("Selected folder does not exist.")
            return

        found = 0
        print("Encrypted files in selected folder:")

        for root, _, files in os.walk(selected_folder):
            for file in files:
                if file.endswith(TMP_SUFFIX):
                    continue
                file_path = os.path.join(root, file)

                if is_encrypted(file_path):
                    print(f" [salt in file] {file_path}")
                    found += 1
                else:
                    legacy_salt = find_legacy_salt(file_path)
                    if legacy_salt:
                        print(f" [old format]   {os.path.basename(legacy_salt)} -> {file_path}")
                        found += 1

        if found == 0:
            print(" No encrypted files found.")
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
            print(" - match > List the encrypted files in selected folder")
            print(" - exit > Shut down")
            print(" - help > Show this list")
        elif command == "exit":
            memory_wipe()
            sys.exit()
        else:
            print("Command not recognized")
        print("")

# Initialization Function
def init():
    print(r"""
        _____ ______ ______
      / ____|  ____|  ____|
     | (___ | |__  | |__
      \___ \|  __| |  __|
      ____) | |    | |____
     |_____/|_|    |______|
        Secure File Encryption v1.5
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
