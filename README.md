# CryptoVault

**Cyber Security semester project by Eesha Imran (SP24-BCS-095)**

CryptoVault is an offline desktop app for password-based encryption of files and whole folders. It uses AES-256-GCM with scrypt key derivation, detects wrong passwords and tampered files, and handles files of any size.

![CryptoVault dashboard](docs/dashboard.png)

## Features

- **Encrypts the file itself.** `photo.png` becomes `photo.png.cvault` and no readable copy is left beside it. Decrypting brings back `photo.png`.
- **Files or whole folders.** Folder mode does the same for every file in a folder and its subfolders.
- **Large files.** Files are processed in 1 MiB pieces, so a video or backup does not have to fit in memory.
- **Change password.** Works on a file or a whole folder. Only a small header is rewritten, so it is quick at any size.
- **Recovery key.** An optional key that opens your files if you forget a password.
- **Verify.** Checks the password and integrity of an encrypted file without changing it.
- **Any file type.** Text, Word, Excel, PDF, images, audio, archives and so on. Encryption works on raw bytes, so the format doesn't matter.
- **Tamper detection.** AES-GCM authenticates every piece and its position. A wrong password, a changed byte, or a missing or reordered piece is rejected, and no output file is left behind.
- **Safe by default.** Existing files are never overwritten. Each original is deleted only after its replacement is fully written to disk, and a wrong password changes nothing.
- **Activity history.** A local SQLite log records only the operation, the time and the result. No filenames, passwords or keys are stored.
- **Light and dark themes.**

Full project documentation: [CryptoVault_Documentation.docx](docs/CryptoVault_Documentation.docx)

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

1. **Encrypt:** select *Encrypt* and *File*, then browse to a file such as `samples/demo.txt`. Enter a password of at least 12 characters twice, click **Encrypt file** and confirm. The file becomes `demo.txt.cvault`.
2. **Verify:** select *Verify* and browse to the `.cvault` file. A wrong password fails; the correct password succeeds. The file is not changed.
3. **Decrypt:** select *Decrypt* and browse to the `.cvault` file. Enter the same password, click **Decrypt file** and confirm. The file becomes `demo.txt` again, identical to the original.

### Whole folder

1. Make a test folder with a few files, for example a `.txt`, a `.docx`, a `.png` and a subfolder.
2. Select *Encrypt* and *Folder*, browse to the folder, enter the password twice and confirm the warning. Every file becomes `name.ext.cvault` and the originals are removed.
3. Select *Decrypt* and *Folder* with the same folder and password. The files come back under their original names and open normally.
4. *Verify* with *Folder* checks every `.cvault` file without changing anything.

### Change a password

Select *Change password*, then a `.cvault` file or a folder of them. Enter the current password, then the new one twice.

If a password has leaked, decrypt the files and encrypt them again instead. Someone with the old password and an older copy of a file could still open the current one.

### Recovery key

1. Open the **Recovery key** tab and click **Create recovery key**. Save the text file on a USB stick or print it.
2. Files you encrypt from then on can be opened with their password or with this key. Files encrypted earlier cannot.
3. If you forget a password, paste the recovery key into the password box when decrypting, or use it as the current password in *Change password*.

> **Without a recovery key there is no password recovery.** If you forget the password, encrypted files cannot be restored. Try it on test files first.

### Tamper demonstration

With `samples/demo.txt` still encrypted, make a modified **copy** of the encrypted file. Never modify the genuine one.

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
| File key | Each file is encrypted with its own random 256-bit key. The password only locks that key (envelope encryption) |
| Encryption | AES-256-GCM on 1 MiB chunks, each with its own 16-byte tag |
| Chunk order | The nonce holds the chunk number and a last-chunk flag, so chunks cannot be moved, removed or cut off unnoticed |
| Recovery key | An X25519 key pair. The app stores only the public half, which can lock a file key but not unlock it |
| Storage | Passwords and unlocked keys are never written to the file or the database |

File layout, version 2:

| Part | Size |
|---|---|
| Marker `CVLT\x02` | 5 bytes |
| Password slots A and B: salt, nonce, locked file key | 76 bytes each |
| Recovery slot: one-time public key, nonce, locked file key | 92 bytes |
| Chunks: ciphertext and tag | up to 1 MiB + 16 bytes each |

A password change fills the unused slot before it clears the old one, so a crash cannot lock you out. Files made by the first version (`CVLT\x01`, up to 64 MiB) can still be decrypted and verified.

Encrypting the same file twice gives different output. The original filename is not stored inside the file; decrypting a file named `report.docx.cvault` restores it as `report.docx`.

## Project structure

```
cryptovault/
  core.py      encryption, decryption, password change, recovery key, folder mode
  gui.py       Tkinter interface
  storage.py   SQLite activity history
tests/         unit tests
samples/       demo file
main.py        entry point
```

## Limitations

This is an educational project and has not been independently security-audited.

- A forgotten password cannot be recovered unless a recovery key was set up before encrypting.
- Anyone who has the recovery key can open every file encrypted with it.
- It does not protect a device that is already compromised, and it cannot guarantee that keys are erased from memory.
- File names and sizes stay visible: `report.docx.cvault` shows what the file was.
- Originals are deleted normally rather than securely wiped. Data may still be recoverable from the disk, and cloud sync or backup history (OneDrive, for example) may keep the unencrypted versions.
- A crash in the middle of folder mode can leave the folder partly encrypted. Run the same operation again to finish it. An unfinished `.cvault-part` file may remain, and it can hold readable data if decryption was interrupted; folder mode points it out so you can delete it.
- The password-length meter is guidance only, not a strength estimate.
- The activity history is not a tamper-proof audit log.

Use it only on your own files or files you are authorized to protect.

## References

- [cryptography: AEAD (AES-GCM)](https://cryptography.io/en/stable/hazmat/primitives/aead/)
- [cryptography: key derivation functions (scrypt)](https://cryptography.io/en/stable/hazmat/primitives/key-derivation-functions/)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
