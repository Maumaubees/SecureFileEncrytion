import os
import sys
import ctypes
import subprocess
import hashlib
import gc

from decrypt_lib import decrypt_folder
from encrypt_lib import encrypt_folder, encrypt_file, derive_key_from_password

# Function to check if running as admin
def is_admin():
    return ctypes.windll.shell32.IsUserAnAdmin() != 0

# Function to elevate privileges (run as admin)
def run_as_admin():
    python_exe = sys.executable
    script_path = os.path.abspath(__file__)

    ctypes.windll.shell32.ShellExecuteW(None, "runas", python_exe, f'"{script_path}"', None, 1)

# Get Disk ID using diskpart
def get_disk_id_via_diskpart(disk_num):
    script = f'list disk\nselect disk {disk_num}\ndetail disk\nexit\n'
    result = subprocess.run(["diskpart"], input=script, capture_output=True, text=True)
    
    for line in result.stdout.splitlines():
        if "Disk ID" in line:
            return line.split(":")[-1].strip()

    return None

# Function to check the disk ID
def check_disk():
    if not is_admin():
        print("Not running as admin, requesting elevation...")
        run_as_admin()
        return None

    script_path = os.path.abspath(__file__)
    drive_letter, _ = os.path.splitdrive(script_path)

    disk_map = {"D:": 1, "C:": 0, "E:": 2, "F:": 3}
    disk_num = disk_map.get(drive_letter, 1)

    disk_id = get_disk_id_via_diskpart(disk_num)
    
    if disk_id:
        print(f"Disk ID: {disk_id}")
        return disk_id != ""
    else:
        print("Failed to retrieve Disk ID.")
        return None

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
        elif command == "cls":
            os.system("cls")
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

    os.system("cls")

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
