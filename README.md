#  Simple File-Based IDS

A simple intrusion detection system that monitors a folder for file changes (added, deleted, modified) using SHA-256 checksums.

##  Features

- File integrity monitoring
- SHA-256 checksum comparison
- Logs suspicious file changes

##  Requirements

- Python 3

##  How to Use

1. Place files to monitor inside `watched_folder/`
2. Run:

```bash
python3 ids.py
