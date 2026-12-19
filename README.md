# CryptoVault

**Cyber Security semester project by Eesha Imran (SP24-BCS-095)**

CryptoVault is an offline desktop app for password-based encryption of files and whole folders. It uses AES-256-GCM with scrypt key derivation, and it detects wrong passwords and tampered files before any data is written.

![CryptoVault dashboard](docs/dashboard.png)

## Features

- **Encrypt, decrypt and verify single files.** The original is kept and the result goes to a separate output file.
- **Encrypt whole folders in place.** Every file in the folder and its subfolders becomes `name.ext.cvault`, and decrypting restores the original names. No copy of the folder is made.
- **Any file type.** Text, Word, Excel, PDF, images, audio, archives and so on. Encryption works on raw bytes, so the format doesn't matter.
- **Tamper detection.** AES-GCM authenticates every file. A wrong password or a single changed byte is rejected, and no output is written.
- **Safe by default.** Existing files are never overwritten. In folder mode each original is deleted only after its replacement is fully written to disk, and a wrong password stops at the first file before anything changes.
- **Activity history.** A local SQLite log records only the operation, the time and the result. No filenames, passwords or keys are stored.
- **Light and dark themes.**

## Installation

Download the code:

```sh
git clone https://github.com/emmii0/CryptoVault.git
cd CryptoVault
```

Or click **Code → Download ZIP** on this page and extract it.

### Windows

1. Install Python 3.10 or newer from [python.org](https://www.python.org/downloads/). Keep **tcl/tk** and the **py launcher** ticked.
2. Double-click `setup.bat`, then `run.bat`.

If `py` is not found, run these in Command Prompt instead:

```bat
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe main.py
```

### Kali Linux / Debian

```sh
bash setup.sh
bash run.sh
```

Setup needs internet access and `sudo` for `apt`. After that, start the app with `bash run.sh` from the graphical desktop.

## How to use

### Single file

1. **Encrypt:** select *Encrypt* and *File*, then browse to a file such as `samples/demo.txt`. Keep the suggested output `demo.txt.cvault`. Enter a password of at least 12 characters twice and click **Encrypt file**.
2. **Decrypt:** select *Decrypt*, browse to the `.cvault` file and keep the suggested output `restored_demo.txt`. Enter the same password and click **Decrypt file**. The restored file matches the original.
3. **Verify:** select *Verify* and browse to the `.cvault` file. A wrong password fails; the correct password succeeds without creating any file.

### Whole folder (in place)

1. Make a test folder with a few files, for example a `.txt`, a `.docx`, a `.png` and a subfolder.
2. Select *Encrypt* and *Folder*, browse to the folder, enter the password twice and confirm the warning. Every file becomes `name.ext.cvault` and the originals are removed.
3. Select *Decrypt* and *Folder* with the same folder and password. The files come back under their original names and open normally.
4. *Verify* with *Folder* checks every `.cvault` file without changing anything.

> **There is no password recovery.** If you forget the password, encrypted files cannot be restored. Try folder mode on test files first.

### Tamper demonstration

Make a modified **copy** of an encrypted file. Never modify the genuine one.

```sh
python -c "from pathlib import Path; p=Path('samples/demo.txt.cvault'); b=bytearray(p.read_bytes()); b[-1]^=1; p.with_name('tampered.cvault').write_bytes(b)"
```

Verify `samples/tampered.cvault` with the correct password. It must fail with "Authentication failed".

## Running the tests

```sh
# Windows
.venv\Scripts\python.exe -m unittest discover -s tests -v

# Linux
.venv/bin/python -m unittest discover -s tests -v
```

## How it works

| Step | Detail |
|---|---|
| Key derivation | scrypt (N=2^17, r=8, p=1) turns the password and a random 16-byte salt into a 256-bit key |
| Encryption | AES-256-GCM with a random 12-byte nonce and a 16-byte authentication tag |
| File format | `CVLT\x01` magic (5 bytes) + salt (16) + nonce (12) + ciphertext + tag (16) |
| Integrity | The header is authenticated as associated data, and the whole file is authenticated before any plaintext is written |
| Storage | The password and key are never written to the file or the database |

Each file gets its own salt and nonce, so encrypting the same file twice gives different output. The maximum size is 64 MiB per file. The original filename is not stored inside the file; decrypting a file named `report.docx.cvault` restores it as `report.docx`.

## Project structure

```
cryptovault/
  core.py      encryption, decryption, verification, folder mode
  gui.py       Tkinter interface
  storage.py   SQLite activity history
tests/         unit tests
samples/       demo file
main.py        entry point
```

## Limitations

This is an educational project and has not been independently security-audited.

- Forgotten passwords cannot be recovered.
- It does not protect a device that is already compromised, and it cannot guarantee that keys are erased from memory.
- File names and sizes stay visible: `report.docx.cvault` shows what the file was.
- Folder mode deletes originals normally rather than securely wiping them. Data may still be recoverable from the disk, and cloud sync or backup history (OneDrive, for example) may keep the unencrypted versions.
- A crash in the middle of folder mode can leave the folder partly encrypted. Run the same operation again to finish it.
- The password-length meter is guidance only, not a strength estimate.
- The activity history is not a tamper-proof audit log.

Use it only on your own files or files you are authorized to protect.

## References

- [cryptography: AEAD (AES-GCM)](https://cryptography.io/en/stable/hazmat/primitives/aead/)
- [cryptography: key derivation functions (scrypt)](https://cryptography.io/en/stable/hazmat/primitives/key-derivation-functions/)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
