"""CryptoVault: in-place authenticated encryption for single files or whole folders.

Version 2 file layout (version 1 files can still be opened):
    marker | password slot A | password slot B | recovery slot | chunk | chunk | ...
A random file key encrypts the chunks. Each slot holds that file key, locked with a password or the
recovery key, so a password change rewrites a slot and leaves the data alone. Unused slots are zeros.
"""
import base64
import hashlib
import os
import stat
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b'CVLT\x02'
SALT_LEN, NONCE_LEN, TAG_LEN, KEY_LEN = 16, 12, 16, 32
SLOT_LEN = SALT_LEN + NONCE_LEN + KEY_LEN + TAG_LEN
RECOVERY_LEN = KEY_LEN + NONCE_LEN + KEY_LEN + TAG_LEN  # one-time public key instead of a salt
HEADER_LEN = len(MAGIC) + 2 * SLOT_LEN + RECOVERY_LEN
CHUNK = 1024 * 1024
PART = '.cvault-part'  # unfinished output; renamed only when complete

V1_MAGIC = b'CVLT\x01'
V1_HEADER_LEN = len(V1_MAGIC) + SALT_LEN + NONCE_LEN
V1_MAX_BYTES = 64 * 1024 * 1024

class VaultError(ValueError):
    pass


class AuthError(VaultError):
    pass


def derive(password, salt):
    if not password or len(password) > 1024:
        raise VaultError('Enter a password of 1 to 1024 characters.')
    return Scrypt(salt=salt, length=KEY_LEN, n=2**17, r=8, p=1).derive(password.encode('utf-8'))


def new_recovery_key():
    """Return (text for the user to keep, public half the app may store)."""
    private = X25519PrivateKey.generate()
    raw = private.private_bytes_raw()
    text = base64.b32encode(raw + hashlib.sha256(raw).digest()[:3]).decode()
    return 'CVRK-' + '-'.join(text[i:i + 4] for i in range(0, 56, 4)), private.public_key().public_bytes_raw()


def _parse_recovery_key(text):
    """Return the private key, or None if text is an ordinary password (or a mistyped key)."""
    text = ''.join(text.split()).replace('-', '').upper()
    if len(text) != 60 or not text.startswith('CVRK'):
        return None
    try:
        raw = base64.b32decode(text[4:])
    except ValueError:
        return None
    return X25519PrivateKey.from_private_bytes(raw[:32]) if hashlib.sha256(raw[:32]).digest()[:3] == raw[32:] else None


class Secret:
    """A password or recovery key. Derived keys are kept so a folder run does not repeat scrypt per file."""
    def __init__(self, text):
        self.text, self.salt, self.keys = text, os.urandom(SALT_LEN), {}
        self.recovery = _parse_recovery_key(text)

    def key(self, salt):
        if salt not in self.keys:
            self.keys[salt] = derive(self.text, salt)
        return self.keys[salt]


def _secret(value):
    return value if isinstance(value, Secret) else Secret(value)


def _new_secret(value):
    secret = _secret(value)
    if len(secret.text) < 12:
        raise VaultError('Use at least 12 characters; a long unique passphrase is better.')
    if secret.recovery:
        raise VaultError('Do not use the recovery key as a password.')
    return secret


def _open(path, mode='rb'):
    if not Path(path).is_file():
        raise VaultError('Select a regular file.')
    f = open(path, mode)
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
        f.close()
        raise VaultError('Select a regular file.')
    return f


def check_destination(source, destination):
    if Path(source).resolve() == Path(destination).resolve():
        raise VaultError('Choose a separate output file.')
    if os.path.lexists(destination):
        raise VaultError('Output already exists. Choose a new filename.')


def _create(path):
    # Exclusive creation: never overwrite, even if a file appears after validation.
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)


def _save_new(path, pieces):
    """Write pieces to a temporary file and give it its real name only once everything succeeded."""
    path = Path(path)
    part = path.with_name(os.urandom(8).hex() + PART)
    fd, total, created = _create(part), 0, [part]
    try:
        with os.fdopen(fd, 'wb') as out:
            for piece in pieces:
                total += out.write(piece)
            out.flush()
            os.fsync(out.fileno())
        os.close(_create(path))  # reserve the name
        created.append(path)
        os.replace(part, path)
    except BaseException:
        # Only clean up files created by this operation.
        for p in created:
            try:
                p.unlink()
            except OSError:
                pass
        raise
    return total


def _password_slot(secret, file_key):
    nonce = os.urandom(NONCE_LEN)
    return secret.salt + nonce + AESGCM(secret.key(secret.salt)).encrypt(nonce, file_key, MAGIC + b'password')


def _recovery_wrap_key(private, peer, one_time_public, recovery_public):
    shared = private.exchange(X25519PublicKey.from_public_bytes(peer))
    return HKDF(SHA256(), KEY_LEN, one_time_public + recovery_public, b'CryptoVault recovery v2').derive(shared)


def _recovery_slot(recovery_public, file_key):
    one_time, nonce = X25519PrivateKey.generate(), os.urandom(NONCE_LEN)
    public = one_time.public_key().public_bytes_raw()
    key = _recovery_wrap_key(one_time, recovery_public, public, recovery_public)
    return public + nonce + AESGCM(key).encrypt(nonce, file_key, MAGIC + b'recovery')


def _split(header):
    a, b = len(MAGIC), len(MAGIC) + SLOT_LEN
    return [header[a:b], header[b:b + SLOT_LEN]], header[b + SLOT_LEN:]


def _unlock(header, secret):
    """Return (file key, index of the password slot that opened it). The recovery key uses no password slot."""
    slots, recovery = _split(header)
    if secret.recovery:
        if not any(recovery):
            raise VaultError('This file was encrypted without a recovery key.')
        public, nonce, wrapped = recovery[:KEY_LEN], recovery[KEY_LEN:KEY_LEN + NONCE_LEN], recovery[KEY_LEN + NONCE_LEN:]
        try:
            key = _recovery_wrap_key(secret.recovery, public, public, secret.recovery.public_key().public_bytes_raw())
            return AESGCM(key).decrypt(nonce, wrapped, MAGIC + b'recovery'), None
        except (InvalidTag, ValueError):
            raise AuthError('Authentication failed: a different recovery key was used, or the file was altered.') from None
    for i, slot in enumerate(slots):
        if any(slot):
            salt, nonce, wrapped = slot[:SALT_LEN], slot[SALT_LEN:SALT_LEN + NONCE_LEN], slot[SALT_LEN + NONCE_LEN:]
            try:
                return AESGCM(secret.key(salt)).decrypt(nonce, wrapped, MAGIC + b'password'), i
            except InvalidTag:
                pass
    raise AuthError('Authentication failed: wrong password or altered file.')


def _chunks(f, size):
    """Yield (nonce, chunk). The nonce holds the position and a last-chunk flag, so chunks cannot be
    reordered, dropped or cut off unnoticed. It never repeats because every file has its own key."""
    i, chunk = 0, f.read(size)
    while True:
        following = f.read(size)
        yield i.to_bytes(NONCE_LEN - 1, 'big') + bytes([not following]), chunk
        if not following:
            return
        i, chunk = i + 1, following


def _encrypted(f, header, file_key):
    before = os.fstat(f.fileno())
    cipher, aad = AESGCM(file_key), MAGIC + _split(header)[1]
    yield header
    for nonce, chunk in _chunks(f, CHUNK):
        yield cipher.encrypt(nonce, chunk, aad)
    after = os.fstat(f.fileno())
    if (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns) or f.tell() != before.st_size:
        raise VaultError('The file was changed by another program while it was being read. Try again.')


def encrypt_file(source, destination, password, recovery=None):
    """Encrypt to a new file. recovery is the public half of a recovery key, if the user has one."""
    secret = _new_secret(password)
    check_destination(source, destination)
    file_key = os.urandom(KEY_LEN)
    with _open(source) as f:
        header = (MAGIC + _password_slot(secret, file_key) + bytes(SLOT_LEN) +
                  (_recovery_slot(recovery, file_key) if recovery else bytes(RECOVERY_LEN)))
        _save_new(destination, _encrypted(f, header, file_key))
        return f.tell()


def _decrypted_v1(f, header, secret):
    if secret.recovery:
        raise VaultError('This file was encrypted without a recovery key.')
    blob = header + f.read(V1_MAX_BYTES + V1_HEADER_LEN + TAG_LEN + 1 - len(header))
    if not V1_HEADER_LEN + TAG_LEN <= len(blob) <= V1_MAX_BYTES + V1_HEADER_LEN + TAG_LEN:
        raise VaultError('Not a supported CryptoVault file, or file is truncated.')
    header = blob[:V1_HEADER_LEN]
    salt, nonce = header[len(V1_MAGIC):-NONCE_LEN], header[-NONCE_LEN:]
    try:
        yield AESGCM(derive(secret.text, salt)).decrypt(nonce, blob[V1_HEADER_LEN:], header)
    except InvalidTag:
        raise AuthError('Authentication failed: wrong password or altered file.') from None


def _decrypted(f, password):
    """Yield the original contents piece by piece; every piece is authenticated first."""
    secret, header = _secret(password), f.read(HEADER_LEN)
    if header.startswith(V1_MAGIC):
        yield from _decrypted_v1(f, header, secret)
        return
    if len(header) < HEADER_LEN or not header.startswith(MAGIC):
        raise VaultError('Not a supported CryptoVault file, or file is truncated.')
    cipher, aad = AESGCM(_unlock(header, secret)[0]), MAGIC + _split(header)[1]
    for nonce, chunk in _chunks(f, CHUNK + TAG_LEN):
        try:
            yield cipher.decrypt(nonce, chunk, aad)
        except InvalidTag:
            raise VaultError('Authentication failed: the password is right, but the file was altered or is incomplete.') from None


def decrypt_file(source, destination, password):
    check_destination(source, destination)
    with _open(source) as f:
        return _save_new(destination, _decrypted(f, password))


def verify_file(source, password):
    with _open(source) as f:
        return sum(map(len, _decrypted(f, password)))


def change_password(path, old, new):
    """Lock the file key with a new password. old may be the recovery key. The data is not rewritten."""
    old, new = _secret(old), _new_secret(new)
    with _open(path, 'r+b') as f:
        header = f.read(HEADER_LEN)
        if header.startswith(V1_MAGIC):
            raise VaultError('Made by an older version: decrypt it and encrypt it again to change its password.')
        if len(header) < HEADER_LEN or not header.startswith(MAGIC):
            raise VaultError('Not a supported CryptoVault file, or file is truncated.')
        try:
            file_key, used = _unlock(header, old)
        except AuthError as error:
            try:
                file_key, used = _unlock(header, new)  # already changed by an earlier run that was interrupted
            except AuthError:
                raise error from None
        # Fill the other slot before clearing the old one: a crash at any point leaves a password that works.
        target = 1 if used == 0 else 0
        for slot, data in ((target, _password_slot(new, file_key)), (1 - target, bytes(SLOT_LEN))):
            f.seek(len(MAGIC) + slot * SLOT_LEN)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())


def _each_file(folder, encrypted, action):
    """Run action on every regular file in folder (recursively); return (done, errors)."""
    folder = Path(folder)
    if not folder.is_dir():
        raise VaultError('Select a folder.')
    real = folder.resolve()
    if real == Path(real.anchor) or real == Path.home().resolve():
        raise VaultError('Refusing to process a drive root or your whole home folder.')
    # List first: the loop creates and deletes files inside the folder.
    found = [p for p in sorted(folder.rglob('*')) if p.is_file() and not p.is_symlink()]
    files = [p for p in found if p.suffix != PART and (p.suffix == '.cvault') == encrypted]
    if not files:
        raise VaultError('No ' + ('.cvault' if encrypted else 'unencrypted') + ' files found in this folder.')
    done = 0
    errors = [f'{p.relative_to(folder)}: unfinished leftover of an interrupted run, delete it' for p in found if p.suffix == PART]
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


def _replace(source, out, action, *args):
    if source.is_symlink():
        raise VaultError('Select the real file, not a link to it.')
    _skip_if_exists(out)
    action(source, out, *args)
    try:
        source.unlink(missing_ok=True)  # after the new file is fsynced; if source already vanished, out is the only copy
    except OSError:
        out.unlink()  # source is still intact, so do not leave two versions behind
        raise VaultError(f'could not replace {source.name}: it may be open or read-only. Nothing was changed.') from None
    return out


def encrypt_in_place(path, password, recovery=None):
    """name.ext -> name.ext.cvault, original removed; return the new path."""
    path = Path(path)
    return _replace(path, path.with_name(path.name + '.cvault'), encrypt_file, password, recovery)


def decrypt_in_place(path, password):
    """name.ext.cvault -> name.ext, encrypted version removed; return the new path."""
    path = Path(path)
    if path.suffix != '.cvault':
        raise VaultError('Select a file whose name ends in .cvault.')
    return _replace(path, path.with_suffix(''), decrypt_file, password)


def encrypt_folder(folder, password, recovery=None):
    """Encrypt every file in place: name.ext -> name.ext.cvault, original removed."""
    secret = _new_secret(password)
    return _each_file(folder, False, lambda p: encrypt_in_place(p, secret, recovery))


def decrypt_folder(folder, password):
    """Decrypt every .cvault file in place, restoring the original names."""
    secret = Secret(password)
    return _each_file(folder, True, lambda p: decrypt_in_place(p, secret))


def verify_folder(folder, password):
    secret = Secret(password)
    return _each_file(folder, True, lambda p: verify_file(p, secret))


def change_folder_password(folder, old, new):
    old, new = Secret(old), _new_secret(new)
    return _each_file(folder, True, lambda p: change_password(p, old, new))


def password_hint(password):
    if not password:
        return 'Enter a unique passphrase.', 0
    if len(password) < 12:
        return 'Too short: minimum 12 characters for encryption.', 25
    if len(password) < 20:
        return 'Length accepted; prefer 20+ characters or random words.', 60
    return 'Good length; uniqueness and unpredictability still matter.', 100
