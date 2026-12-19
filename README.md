# CryptoVault
**Cyber Security semester project — Eesha Imran (SP24-BCS-095)**

An educational, offline GUI for password-based encryption, decryption and integrity verification of individual files **or whole folders (in place)**. Works with any file type: text, Word/Excel/PDF documents, images, audio, archives, etc. (encryption is byte-level, so the format does not matter). Uses AES-256-GCM from `cryptography`, scrypt (N=131072, r=8, p=1), a random 16-byte salt and 12-byte nonce, and SQLite metadata-only history.

## Kali Linux
Extract this ZIP and enter the CryptoVault folder, then run:
```sh
bash setup.sh
bash run.sh
```
Installation needs internet and sudo for apt; normal use needs neither. Run from the graphical desktop. Reopen with `bash run.sh` only.

## Windows
Install Python 3.10 or newer from python.org, including Tcl/Tk and the Python launcher. Extract the ZIP to a writable folder. Double-click `setup.bat`, then `run.bat`. If `py` is not found, repair/install the Python launcher or use `python -m venv .venv` and `.venv\Scripts\python.exe -m pip install -r requirements.txt` in Command Prompt.

## Demonstration
1. Select Encrypt; Browse to `samples/demo.txt`. Keep suggested output `demo.txt.cvault`. Use a unique test-only password of at least 12 characters; enter it twice. Click Encrypt file.
2. Select Decrypt; Browse to the encrypted file; keep the separate `restored_demo.txt` output. Enter the same password and click Decrypt file. Compare the restored file with the original.
3. Select Verify; Browse to the encrypted file. Try an incorrect password; authentication must fail. Try the correct password; verification succeeds without creating a file.
4. View Activity history. Counts reflect recorded outcomes, not security scores. Repeat with new output filenames if outputs already exist.
5. **Folder mode (in place):** make a test folder with a few files (e.g. a .txt, a .docx and a .png, optionally a subfolder). Select Encrypt + Target *Folder*, Browse to the folder, enter the password twice and confirm. Every file becomes `name.ext.cvault` and the originals are removed. Select Decrypt + Folder, same folder and password: the files are restored under their original names and open normally. Verify + Folder checks every `.cvault` file without changing anything. A wrong password stops at the first file before anything is changed.
6. For a tamper demonstration on Kali, work only with a copy: `python3 -c "from pathlib import Path; p=Path('samples/demo.txt.cvault'); b=bytearray(p.read_bytes()); b[-1]^=1; p.with_name('tampered.cvault').write_bytes(b)"`. Verify that copy with the correct password; it must fail. Do not modify the genuine encrypted file.

## Tests
Kali: `.venv/bin/python -m unittest discover -s tests -v`
Windows: `.venv\Scripts\python.exe -m unittest discover -s tests -v`

## Format and design
V1 container = 5-byte magic/version `CVLT\x01` + 16-byte salt + 12-byte nonce + ciphertext + 16-byte GCM tag. The header is authenticated as associated data. Fixed KDF parameters are tied to version 1. The password and derived key are never written to the file or database. Verification authenticates the whole ciphertext before any output is written. Maximum plaintext size 64 MiB. Output is created exclusively and never overwrites an existing file. In File mode the source is kept. In Folder mode each original is deleted only after its encrypted (or decrypted) replacement has been fully written and flushed to disk; a file whose output name already exists is skipped and reported. Drive roots and the user's home folder are refused. The original filename is not embedded; the suggested restored name is based on the encrypted file's current filename.

## Limitations
This is an educational tool, not independently security-audited. It does not recover forgotten passwords, protect an already compromised device, guarantee secure memory erasure, hide file size/name, securely erase originals (Folder mode uses a normal delete, so data may be recoverable from disk, the Recycle Bin is bypassed but OneDrive/backup version history may still hold plaintext), or provide full disk encryption. A system crash during output writing can leave an incomplete new file. Keep backups and verify encrypted copies. The length meter is guidance only, not entropy estimation. SQLite history records only operation, UTC timestamp and success/failure; it is not a tamper-proof audit log. Use only your own files or files you are authorized to protect. No network functionality. A crash in the middle of Folder mode can leave the folder partly encrypted; run the same operation again to finish it. Installation and runtime on the target Windows/Kali computer need confirmation.

References: https://cryptography.io/en/stable/hazmat/primitives/aead/ ; https://cryptography.io/en/stable/hazmat/primitives/key-derivation-functions/ ; https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
