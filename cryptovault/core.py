"""CryptoVault v1: authenticated encryption for single files or whole folders (in place)."""
import os
import stat
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b'CVLT\x01'
SALT_LEN, NONCE_LEN, TAG_LEN = 16, 12, 16
HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN
MAX_BYTES = 64 * 1024 * 1024

class VaultError(ValueError):
    pass


class AuthError(VaultError):
    pass


def derive(password, salt):
    if not password or len(password) > 1024:
        raise VaultError('Enter a password of 1 to 1024 characters.')
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode('utf-8'))


def read_file(path, limit):
    path = Path(path)
    if not path.is_file():
        raise VaultError('Select a regular file.')
    with path.open('rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise VaultError('Select a regular file.')
        if os.fstat(f.fileno()).st_size > limit:
            raise VaultError('File exceeds the 64 MiB application limit.')
        data = f.read(limit + 1)
    if len(data) > limit:
        raise VaultError('File exceeds the 64 MiB application limit.')
    return data


def check_destination(source, destination):
    if Path(source).resolve() == Path(destination).resolve():
        raise VaultError('Choose a separate output file.')
    if os.path.lexists(destination):
        raise VaultError('Output already exists. Choose a new filename.')


def save_new(path, data):
    # Exclusive creation prevents overwriting even if a file appears after validation.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        # Only clean up an output created by this operation.
        try:
            Path(path).unlink()
        except OSError:
            pass
        raise


def encrypt_file(source, destination, password):
    if len(password) < 12:
        raise VaultError('Use at least 12 characters; a long unique passphrase is better.')
    check_destination(source, destination)
    data = read_file(source, MAX_BYTES)
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    header = MAGIC + salt + nonce
    key = derive(password, salt)
    encrypted = AESGCM(key).encrypt(nonce, data, header)
    save_new(destination, header + encrypted)
    return len(data)


def authenticated_bytes(source, password):
    blob = read_file(source, MAX_BYTES + HEADER_LEN + TAG_LEN)
    if len(blob) < HEADER_LEN + TAG_LEN or not blob.startswith(MAGIC):
        raise VaultError('Not a supported CryptoVault v1 file, or file is truncated.')
    header = blob[:HEADER_LEN]
    salt = header[len(MAGIC):len(MAGIC) + SALT_LEN]
    nonce = header[-NONCE_LEN:]
    try:
        return AESGCM(derive(password, salt)).decrypt(nonce, blob[HEADER_LEN:], header)
    except InvalidTag:
        raise AuthError('Authentication failed: wrong password or altered file.') from None


def decrypt_file(source, destination, password):
    check_destination(source, destination)
    data = authenticated_bytes(source, password)
    save_new(destination, data)
    return len(data)


def verify_file(source, password):
    return len(authenticated_bytes(source, password))


def _each_file(folder, encrypted, action):
    """Run action on every regular file in folder (recursively); return (done, errors)."""
    folder = Path(folder)
    if not folder.is_dir():
        raise VaultError('Select a folder.')
    real = folder.resolve()
    if real == Path(real.anchor) or real == Path.home().resolve():
        raise VaultError('Refusing to process a drive root or your whole home folder.')
    # List first: the loop creates and deletes files inside the folder.
    files = [p for p in sorted(folder.rglob('*'))
             if p.is_file() and not p.is_symlink() and (p.suffix == '.cvault') == encrypted]
    if not files:
        raise VaultError('No ' + ('.cvault' if encrypted else 'unencrypted') + ' files found in this folder.')
    done, errors = 0, []
    for p in files:
        try:
            action(p)
            done += 1
        except AuthError:
            if not done:
                raise  # wrong password on the first file: stop, nothing was changed
            errors.append(f'{p.relative_to(folder)}: authentication failed')
        except (VaultError, OSError) as e:
            errors.append(f'{p.relative_to(folder)}: {e}')
    return done, errors


def _skip_if_exists(out):
    if os.path.lexists(out):
        raise VaultError(f'skipped, {out.name} already exists (delete or move it, then run again)')


def encrypt_folder(folder, password):
    """Encrypt every file in place: name.ext -> name.ext.cvault, original removed."""
    if len(password) < 12:
        raise VaultError('Use at least 12 characters; a long unique passphrase is better.')
    def act(p):
        _skip_if_exists(p.with_name(p.name + '.cvault'))
        encrypt_file(p, p.with_name(p.name + '.cvault'), password)
        p.unlink()  # only after the encrypted copy is fully written and fsynced
    return _each_file(folder, False, act)


def decrypt_folder(folder, password):
    """Decrypt every .cvault file in place, restoring the original names."""
    def act(p):
        _skip_if_exists(p.with_suffix(''))
        decrypt_file(p, p.with_suffix(''), password)
        p.unlink()
    return _each_file(folder, True, act)


def verify_folder(folder, password):
    return _each_file(folder, True, lambda p: verify_file(p, password))


def password_hint(password):
    if not password:
        return 'Enter a unique passphrase.', 0
    if len(password) < 12:
        return 'Too short: minimum 12 characters for encryption.', 25
    if len(password) < 20:
        return 'Length accepted; prefer 20+ characters or random words.', 60
    return 'Good length; uniqueness and unpredictability still matter.', 100
