import tempfile
import unittest
from unittest import mock
from pathlib import Path
from cryptovault.core import encrypt_file, decrypt_file, verify_file, encrypt_folder, decrypt_folder, verify_folder, VaultError, HEADER_LEN, password_hint
from cryptovault.storage import History

PW='Example only: long passphrase!'

class VaultTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.dir=Path(self.temp.name); self.src=self.dir/'input.bin'; self.enc=self.dir/'input.cvault'; self.out=self.dir/'restored.bin'
        self.data=bytes(range(256))*4; self.src.write_bytes(self.data)
    def encrypt(self): encrypt_file(self.src,self.enc,PW)
    def test_round_trip(self):
        self.encrypt(); self.assertEqual(decrypt_file(self.enc,self.out,PW),len(self.data)); self.assertEqual(self.out.read_bytes(),self.data); self.assertEqual(self.src.read_bytes(),self.data)
    def test_wrong_password(self):
        self.encrypt()
        with self.assertRaisesRegex(VaultError,'Authentication failed'): decrypt_file(self.enc,self.out,'wrong password')
        self.assertFalse(self.out.exists())
    def test_tampered_ciphertext(self):
        self.encrypt(); b=bytearray(self.enc.read_bytes()); b[-1]^=1; self.enc.write_bytes(b)
        with self.assertRaisesRegex(VaultError,'Authentication failed'): decrypt_file(self.enc,self.out,PW)
        self.assertFalse(self.out.exists())
    def test_tampered_header(self):
        self.encrypt(); b=bytearray(self.enc.read_bytes()); b[5]^=1; self.enc.write_bytes(b)
        with self.assertRaises(VaultError): verify_file(self.enc,PW)
    def test_random_salt_nonce(self):
        self.encrypt(); other=self.dir/'second.cvault'; encrypt_file(self.src,other,PW)
        self.assertNotEqual(self.enc.read_bytes()[:HEADER_LEN],other.read_bytes()[:HEADER_LEN])
    def test_no_overwrite(self):
        self.out.write_bytes(b'keep me')
        with self.assertRaises(VaultError): encrypt_file(self.src,self.out,PW)
        self.encrypt()
        with self.assertRaises(VaultError): decrypt_file(self.enc,self.out,PW)
        self.assertEqual(self.out.read_bytes(),b'keep me')
    def test_same_path(self):
        with self.assertRaises(VaultError): encrypt_file(self.src,self.src,PW)
        self.assertEqual(self.src.read_bytes(),self.data)
    def test_verify_only(self):
        self.encrypt(); before=set(self.dir.iterdir()); self.assertEqual(verify_file(self.enc,PW),len(self.data)); self.assertEqual(set(self.dir.iterdir()),before)
    def test_invalid_format(self):
        with self.assertRaises(VaultError): decrypt_file(self.src,self.out,PW)
        self.assertFalse(self.out.exists())
    def test_empty_file(self):
        self.src.write_bytes(b''); self.encrypt(); decrypt_file(self.enc,self.out,PW); self.assertEqual(self.out.read_bytes(),b'')
    def test_short_password(self):
        with self.assertRaises(VaultError): encrypt_file(self.src,self.enc,'short')
        self.assertFalse(self.enc.exists()); self.assertEqual(password_hint('short')[1],25)
    def test_large_file_rejected(self):
        with self.src.open('wb') as f: f.truncate(64*1024*1024+1)
        with self.assertRaisesRegex(VaultError,'64 MiB'): self.encrypt()
        self.assertFalse(self.enc.exists())
    def make_folder(self):
        root=self.dir/'docs'; (root/'pics').mkdir(parents=True)
        files={'notes.txt':b'hello','report.docx':b'PK\x03\x04'+bytes(500),'pics/photo.png':b'\x89PNG\r\n'+bytes(range(256)),'empty.bin':b''}
        for name,data in files.items(): (root/name).write_bytes(data)
        return root,files
    def test_folder_round_trip_in_place(self):
        root,files=self.make_folder()
        self.assertEqual(encrypt_folder(root,PW),(4,[]))
        self.assertEqual(sorted(p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()),sorted(n+'.cvault' for n in files))
        self.assertEqual(verify_folder(root,PW),(4,[]))
        self.assertEqual(decrypt_folder(root,PW),(4,[]))
        self.assertEqual({p.relative_to(root).as_posix():p.read_bytes() for p in root.rglob('*') if p.is_file()},files)
    def test_folder_wrong_password_changes_nothing(self):
        root,_=self.make_folder(); encrypt_folder(root,PW); before=sorted(root.rglob('*'))
        with self.assertRaisesRegex(VaultError,'Authentication failed'): decrypt_folder(root,'wrong password here')
        self.assertEqual(sorted(root.rglob('*')),before)
    def test_folder_never_overwrites(self):
        root,_=self.make_folder(); (root/'notes.txt.cvault').write_bytes(b'keep')
        done,errors=encrypt_folder(root,PW)
        self.assertEqual(done,3); self.assertEqual(len(errors),1); self.assertIn("already exists",errors[0]); self.assertEqual((root/'notes.txt').read_bytes(),b'hello')
    def test_folder_rejects_home_and_file(self):
        root,_=self.make_folder()
        with mock.patch.object(Path,'home',return_value=root):  # never touch the real home folder
            with self.assertRaisesRegex(VaultError,'home'): encrypt_folder(root,PW)
        self.assertEqual((root/'notes.txt').read_bytes(),b'hello')
        with self.assertRaises(VaultError): encrypt_folder(self.src,PW)
    def test_history(self):
        h=History(self.dir/'db.sqlite'); h.record('Encrypt',True); h.record('Verify',False); rows=h.rows(); self.assertEqual(len(rows),2); self.assertEqual(rows[0][1:],('Verify','Failed')); self.assertEqual(len(rows[0]),3); h.clear(); self.assertEqual(h.rows(),[])

if __name__=='__main__': unittest.main()
