import os
import hashlib
import json
import time

HASHES_FILE = 'hashes.json'
LOG_FILE = 'intrusion.log'
FOLDER_TO_WATCH = 'watched_folder'

def calculate_sha256(filepath):
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except:
        return None

def load_hashes():
    if not os.path.exists(HASHES_FILE):
        return {}
    with open(HASHES_FILE, "r") as f:
        return json.load(f)

def save_hashes(hashes):
    with open(HASHES_FILE, "w") as f:
        json.dump(hashes, f, indent=2)

def log_intrusion(message):
    timestamp = time.strftime("[%Y-%m-%d %H:%M:%S]")
    with open(LOG_FILE, "a") as log_file:
        log_file.write(f"{timestamp} {message}\n")
    print(f" {message}")

def scan_folder():
    current_hashes = {}
    for root, _, files in os.walk(FOLDER_TO_WATCH):
        for name in files:
            filepath = os.path.join(root, name)
            file_hash = calculate_sha256(filepath)
            if file_hash:
                current_hashes[filepath] = file_hash
    return current_hashes

def detect_changes():
    print(f" Scanning folder '{FOLDER_TO_WATCH}' for changes...")
    previous_hashes = load_hashes()
    current_hashes = scan_folder()

    previous_files = set(previous_hashes.keys())
    current_files = set(current_hashes.keys())

    added_files = current_files - previous_files
    deleted_files = previous_files - current_files
    possible_modified_files = current_files & previous_files

    for f in added_files:
        log_intrusion(f"File added: {f}")

    for f in deleted_files:
        log_intrusion(f"File deleted: {f}")

    for f in possible_modified_files:
        if current_hashes[f] != previous_hashes[f]:
            log_intrusion(f"File modified: {f}")

    save_hashes(current_hashes)
    print(" Scan complete.\n")

if __name__ == "__main__":
    if not os.path.exists(FOLDER_TO_WATCH):
        os.makedirs(FOLDER_TO_WATCH)
    detect_changes()

