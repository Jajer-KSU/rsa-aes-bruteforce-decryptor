#!/usr/bin/env python3
"""
Objective:
- get RSA priv keys...store in buffer
- get aes keys...store in buffer
- decrypt correct aes key with correct rsa priv key...store decrypted aes key in buffer and print it
- find the message that the aes key decrypts....print name of the message and the decrypted data and create file with decrypted data
"""

# Library imports
import os
import hashlib
import time
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES

# =========== Defaults ===========
rsa_keys_dir = "./dataset28/rsa/"
aes_keys_dir = "./dataset28/aes/"
messages_dir = "./dataset28/messages/"

# Hashes for verification
aes_md5_file = "./dataset28/hashes/plain_aes_hash.md5" 
msg_md5_file = "./dataset28/hashes/plain_master_message_hash.md5"

# ========== Helpers ===========
# Read MD5 hash from file
def read_md5_from_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip().lower()
    
# List all files in a directory
def list_files(directory: str):
    return sorted( # sorted for consistency
        os.path.join(directory, f) 
        for f in os.listdir(directory)
        if os.path.isfile(os.path.join(directory, f))
    )

# Return the MD5 hash of given bytes
def md5_bytes(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

# Progress bar ( Found online, modified slightly )
def progress_bar(prefix: str, current: int, total: int, bar_len: int = 40):
    if total <= 0:
        total = 1
    current = max(0, min(current, total))
    filled_len = int(bar_len * current / total)
    bar = "#" * filled_len + "-" * (bar_len - filled_len)
    percent = int(100 * current / total)
    print(f"\r{prefix} [{bar}] {percent:3d}%", end="")
def finalize_progress():
    print()

# PKCS7 padding stripper ( Chatgpt helped with this. This confused me, still dont fully understand it)
def pkcs7_unpad(data: bytes):
    if not data:
        return None
    pad_len = data[-1] # get last byte
    if pad_len <= 0 or pad_len > 16:
        return None
    if data[-pad_len:] != bytes([pad_len]) * pad_len: # check padding validity
        return None
    return data[:-pad_len]

# Helpers to try all decryption modes
def aes_cbc_decrypt(aes_key: bytes, iv: bytes, ciphertext: bytes):
    try:
        cipher = AES.new(aes_key, AES.MODE_CBC, iv) # create cipher
        pt = cipher.decrypt(ciphertext) # decrypt
        return pt # return plaintext
    except Exception:
        return None

def aes_ecb_decrypt(aes_key: bytes, ciphertext: bytes):
    try:
        cipher = AES.new(aes_key, AES.MODE_ECB) # create cipher
        pt = cipher.decrypt(ciphertext) # decrypt
        return pt # return plaintext
    except Exception:
        return None
    
# ==================== Main Functions ====================

def load_rsa_private_keys(directory):
    keys = [] # list of (path, key) tuples
    for path in list_files(directory): 
        with open(path, "rb") as f: 
            try:
                key = RSA.import_key(f.read()) # import key
                if key.has_private(): 
                    keys.append((path, key)) # only keep private keys
            except Exception:
                continue
    return keys

def decrypt_rsa_encrypted_aes_key(private_key: RSA.RsaKey, ciphertext: bytes):
    try:
        cipher_rsa = PKCS1_OAEP.new(private_key)
        return cipher_rsa.decrypt(ciphertext)
    except Exception:
        return None

# Try decrypt message with multiple strategies
def decrypt_message(aes_key: bytes, ciphertext: bytes, target_md5: str):

    candidates = []

    # CBC, IV is first 16 bytes, rest is ciphertext
    if len(ciphertext) > 16:
        iv1 = ciphertext[:16]
        ct1 = ciphertext[16:]
        pt1 = aes_cbc_decrypt(aes_key, iv1, ct1)
        if pt1 is not None:
            candidates.append(("CBC_iv_prefix_raw", pt1))
            unpadded = pkcs7_unpad(pt1)
            if unpadded is not None:
                candidates.append(("CBC_iv_prefix_unpadded", unpadded))

    # CBC, IV = all zeros, entire file is ciphertext
    iv_zero = b"\x00" * 16
    pt2 = aes_cbc_decrypt(aes_key, iv_zero, ciphertext) 
    if pt2 is not None:
        candidates.append(("CBC_iv_zero_raw", pt2))
        unpadded2 = pkcs7_unpad(pt2)
        if unpadded2 is not None:
            candidates.append(("CBC_iv_zero_unpadded", unpadded2))

    # ECB, entire file is ciphertext
    pt3 = aes_ecb_decrypt(aes_key, ciphertext)
    if pt3 is not None:
        candidates.append(("ECB_raw", pt3))
        unpadded3 = pkcs7_unpad(pt3)
        if unpadded3 is not None:
            candidates.append(("ECB_unpadded", unpadded3))

    # Check MD5 for every candidate
    for label, pt in candidates:
        if md5_bytes(pt) == target_md5:
            # Found a match
            return pt, label

    return None, None

# ================= Main =================

def main():
    # Start total timer
    total_start_time = time.time()

    # Read target MD5 hashes
    aes_md5_target = read_md5_from_file(aes_md5_file)
    msg_md5_target = read_md5_from_file(msg_md5_file)

    # Load RSA priv keys
    rsa_keys = load_rsa_private_keys(rsa_keys_dir)
    if not rsa_keys:
        print(f"No RSA private keys found in '{rsa_keys_dir}'")
        return
    print(f"Loaded {len(rsa_keys)} RSA private keys from '{rsa_keys_dir}'")

    # Load AES keys
    aes_key_files = list_files(aes_keys_dir)
    if not aes_key_files:
        print(f"No AES key files found in '{aes_keys_dir}'")
        return
    print(f"Loaded {len(aes_key_files)} AES key files from '{aes_keys_dir}'")

    # ============================ Find correct AES key ============================
    total_attempts = len(rsa_keys) * len(aes_key_files) # get total attempts by multiplying lengths
    attempt_count = 0

    # Initialize variables to store correct key info
    correct_aes_key = None
    correct_aes_key_file = None
    correct_rsa_key_file = None

    print("\n=== Finding correct AES key ===")
    progress_bar("AES Key Decryption", 0, total_attempts)

    # Start AES key search timer
    aes_start_time = time.time()

    for rsa_path, rsa_key in rsa_keys:
        # Try each AES key file
        for aes_path in aes_key_files:
            attempt_count += 1
            progress_bar("AES Key Decryption", attempt_count, total_attempts)

            # Read encrypted AES key
            with open(aes_path, "rb") as f:
                encrypted_aes_key = f.read()

            # Decrypt AES key with RSA private key
            aes_plain_key = decrypt_rsa_encrypted_aes_key(rsa_key, encrypted_aes_key)
            if aes_plain_key is None:
                continue

            # Check if MD5 matches target
            if md5_bytes(aes_plain_key) == aes_md5_target:
                correct_aes_key = aes_plain_key
                correct_aes_key_file = aes_path
                correct_rsa_key_file = rsa_path

                # Stop timer and print results
                aes_end_time = time.time()
                aes_time_elapsed = aes_end_time - aes_start_time

                progress_bar("AES Key Decryption", total_attempts, total_attempts)
                finalize_progress()
                print(f"\n[+] Matching AES key found!")
                print(f"    RSA Key File: {correct_rsa_key_file}")
                print(f"    AES Key File: {correct_aes_key_file}")
                print(f"    AES Key length: {len(correct_aes_key.hex())} bytes\n")
                print(f"    Time to find AES key: {aes_time_elapsed:.2f} seconds\n")
                break
            
        if correct_aes_key is not None:
            break

    if correct_aes_key is None:
        finalize_progress()
        print("\n WARNING: No AES key matched the provided AES MD5 hash.")
        return
    
    # ============================ Use AES key to find and decrypt correct message ============================
    # Load message files
    message_files = list_files(messages_dir)
    if not message_files:
        print(f"No message files found in '{messages_dir}'")
        return
    
    print("\n=== Finding message to decrypt using AES key ===")
    total_msgs = len(message_files)
    msg_count = 0

    progress_bar("Message Decryption", 0, total_msgs)

    # Start message decryption timer
    msg_start_time = time.time()

    # Initialize variables to store correct message info
    secret_message = None
    secret_message_file = None
    decrption_strategy = None

    for path in message_files:
        msg_count += 1
        progress_bar("Message Decryption", msg_count, total_msgs)

        # Read encrypted message
        with open(path, "rb") as f:
            encrypted_msg = f.read()

        # Try decrypting message with correct AES key
        decrypted_msg, strategy = decrypt_message(
            correct_aes_key, encrypted_msg, msg_md5_target
            )
        
        # Stop timer
        msg_end_time = time.time()
        msg_time_elapsed = msg_end_time - msg_start_time

        # Check if decryption was successful and print results
        if decrypted_msg is not None:
            secret_message = decrypted_msg
            secret_message_file = path
            decrption_strategy = strategy
            progress_bar("Message Decryption", total_msgs, total_msgs)
            finalize_progress()
            print(f"\n[+] Secret message decrypted!")
            print(f"    Message File: {secret_message_file}")
            print(f"    Decryption Strategy: {decrption_strategy}\n")
            print(f"    Time to decrypt message: {msg_time_elapsed:.2f} seconds\n")
            break

    if secret_message is None:
        finalize_progress()
        print("\n WARNING: No message matched the provided message MD5 hash.")
        return
    
    try:
        decoded = secret_message.decode("utf-8") # decode to string to display contents
    except UnicodeDecodeError:
        decoded = repr(secret_message)
    
    
    print("=== DECRYPTED MESSAGE ===")
    print(decoded)
    print("=========================")

    # Create output file if it doesn't exist
    output_path = f"./{os.path.splitext(os.path.basename(secret_message_file))[0]}_DECRYPTED.txt"
    with open(output_path, "wb") as f:
        f.write(secret_message)
    print(f"\n- Decrypted message saved to: {output_path}\n")

    # Cacculate and print total time elapsed
    total_end_time = time.time()
    total_time_elapsed = total_end_time - total_start_time

    print("=== TIMING SUMMARY ===")
    print(f"Time to find AES key:     {aes_time_elapsed:.2f} seconds")
    print(f"Time to find message:     {msg_time_elapsed:.2f} seconds")
    print(f"Total execution time:     {total_time_elapsed:.2f} seconds")
    print("======================\n")


if __name__ == "__main__":
    main()
