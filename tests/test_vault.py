import base64
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from cryptovault import core
from cryptovault.core import encrypt_file, decrypt_file, verify_file, encrypt_in_place, decrypt_in_place, encrypt_folder, decrypt_folder, verify_folder, change_password, change_folder_password, new_recovery_key, VaultError, HEADER_LEN, password_hint
from cryptovault.storage import History

PW='Example only: long passphrase!'
NEW='Example only: another passphrase!'
# Made by the first release, before chunks and password changes existed.
V1_FILE=base64.b64decode('Q1ZMVAHjT8M2sbElK8SNgBERU26/hDkDSXAWSKuCj7a3snBfo/HsknkFtX86Hc9sDxKR4DZdZSzqOYZ/tROaR4+d')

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
    def test_version_1_file_still_opens(self):
        self.enc.write_bytes(V1_FILE); self.assertEqual(verify_file(self.enc,PW),17)
        with self.assertRaisesRegex(VaultError,'Authentication failed'): verify_file(self.enc,NEW)
        with self.assertRaisesRegex(VaultError,'older version'): change_password(self.enc,PW,NEW)
        self.assertEqual(self.enc.read_bytes(),V1_FILE)
        decrypt_file(self.enc,self.out,PW); self.assertEqual(self.out.read_bytes(),b'made by version 1')
    def test_chunk_boundaries(self):
        with mock.patch.object(core,'CHUNK',16):
            for n in (0,1,15,16,17,32,33):
                self.src.write_bytes(self.data[:n]); self.encrypt(); self.assertEqual(decrypt_file(self.enc,self.out,PW),n)
                self.assertEqual(self.out.read_bytes(),self.data[:n]); self.enc.unlink(); self.out.unlink()
    def test_moved_missing_or_extra_chunks_rejected(self):
        with mock.patch.object(core,'CHUNK',16):
            self.src.write_bytes(self.data[:48]); self.encrypt(); blob=self.enc.read_bytes(); head=blob[:HEADER_LEN]
            c=[blob[i:i+32] for i in range(HEADER_LEN,len(blob),32)]; self.assertEqual(len(c),3)
            for bad in ([c[1],c[0],c[2]],[c[0],c[1]],[c[0],c[2]],[c[1],c[2]],c+[c[2]],c+[b'x'],[]):
                self.enc.write_bytes(head+b''.join(bad)); before=set(self.dir.iterdir())
                with self.assertRaisesRegex(VaultError,'Authentication failed'): decrypt_file(self.enc,self.out,PW)
                self.assertEqual(set(self.dir.iterdir()),before)  # no output and no temporary file left
    def test_source_changed_while_encrypting(self):
        def grow(f,size): yield from real(f,size); self.src.write_bytes(self.data+b'more')
        real=core._chunks
        with mock.patch.object(core,'_chunks',grow), self.assertRaisesRegex(VaultError,'changed by another program'): encrypt_in_place(self.src,PW)
        self.assertEqual(list(self.dir.iterdir()),[self.src])
    def test_change_password(self):
        self.encrypt(); body=self.enc.read_bytes()[HEADER_LEN:]
        with self.assertRaisesRegex(VaultError,'Authentication failed'): change_password(self.enc,'wrong password here',NEW)
        with self.assertRaisesRegex(VaultError,'12 characters'): change_password(self.enc,PW,'short')
        self.assertEqual(verify_file(self.enc,PW),len(self.data))
        for old,new in ((PW,NEW),(NEW,PW),(PW,NEW)):  # uses both slots
            change_password(self.enc,old,new); self.assertEqual(verify_file(self.enc,new),len(self.data))
            with self.assertRaisesRegex(VaultError,'Authentication failed'): verify_file(self.enc,old)
        self.assertEqual(self.enc.read_bytes()[HEADER_LEN:],body)
    def test_password_change_survives_a_crash(self):
        for syncs in (0,1):  # stop after writing the new slot, then after clearing the old one
            self.encrypt(); calls=[]
            def crash(fd):
                if len(calls)==syncs: raise OSError('power cut')
                calls.append(fd)
            with mock.patch('os.fsync',crash), self.assertRaises(OSError): change_password(self.enc,PW,NEW)
            self.assertEqual(verify_file(self.enc,NEW),len(self.data))
            if syncs==0: self.assertEqual(verify_file(self.enc,PW),len(self.data))
            change_password(self.enc,PW,NEW)  # running it again finishes the job
            with self.assertRaises(VaultError): verify_file(self.enc,PW)
            self.enc.unlink()
    def test_recovery_key(self):
        key,public=new_recovery_key(); encrypt_file(self.src,self.enc,PW,public)
        self.assertEqual(verify_file(self.enc,PW),len(self.data)); self.assertEqual(verify_file(self.enc,' '+key.lower()+'\n'),len(self.data))
        with self.assertRaisesRegex(VaultError,'different recovery key'): verify_file(self.enc,new_recovery_key()[0])
        with self.assertRaisesRegex(VaultError,'Authentication failed'): verify_file(self.enc,key[:-1]+('A' if key[-1]!='A' else 'B'))
        change_password(self.enc,key,NEW)  # forgotten password
        self.assertEqual(verify_file(self.enc,NEW),len(self.data)); self.assertEqual(verify_file(self.enc,key),len(self.data))
        with self.assertRaises(VaultError): verify_file(self.enc,PW)
        b=bytearray(self.enc.read_bytes()); b[HEADER_LEN-1]^=1; self.enc.write_bytes(b)
        with self.assertRaises(VaultError): verify_file(self.enc,NEW)  # a damaged recovery slot is noticed
    def test_recovery_key_needs_setup_first(self):
        key,_=new_recovery_key(); self.encrypt()
        with self.assertRaisesRegex(VaultError,'without a recovery key'): verify_file(self.enc,key)
        with self.assertRaisesRegex(VaultError,'as a password'): encrypt_file(self.src,self.out,key)
    def test_file_in_place(self):
        pic=self.dir/'photo.png'; pic.write_bytes(self.data); before=set(self.dir.iterdir())
        enc=encrypt_in_place(pic,PW)
        self.assertEqual(enc.name,'photo.png.cvault'); self.assertEqual(set(self.dir.iterdir()),before-{pic}|{enc})
        with self.assertRaisesRegex(VaultError,'Authentication failed'): decrypt_in_place(enc,'wrong password here')
        self.assertEqual(set(self.dir.iterdir()),before-{pic}|{enc})
        self.assertEqual(decrypt_in_place(enc,PW),pic); self.assertEqual(set(self.dir.iterdir()),before); self.assertEqual(pic.read_bytes(),self.data)
    def test_file_in_place_refusals_keep_file(self):
        with self.assertRaisesRegex(VaultError,'cvault'): decrypt_in_place(self.src,PW)
        clash=self.dir/'input.bin.cvault'; clash.write_bytes(b'keep')
        with self.assertRaisesRegex(VaultError,'already exists'): encrypt_in_place(self.src,PW)
        self.assertEqual(clash.read_bytes(),b'keep'); clash.unlink()
        with mock.patch.object(Path,'is_symlink',return_value=True), self.assertRaisesRegex(VaultError,'link'): encrypt_in_place(self.src,PW)
        self.assertEqual(self.src.read_bytes(),self.data)
    def test_locked_original_leaves_no_copy(self):
        real=Path.unlink
        def unlink(p,*a,**k):
            if p==self.src: raise PermissionError('in use')
            return real(p,*a,**k)
        with mock.patch.object(Path,'unlink',unlink), self.assertRaisesRegex(VaultError,'Nothing was changed'): encrypt_in_place(self.src,PW)
        self.assertEqual(list(self.dir.iterdir()),[self.src]); self.assertEqual(self.src.read_bytes(),self.data)
    def test_vanished_original_keeps_encrypted_file(self):
        def encrypt_then_vanish(src,out,*a): encrypt_file(src,out,*a); src.unlink()
        with mock.patch('cryptovault.core.encrypt_file',encrypt_then_vanish): enc=encrypt_in_place(self.src,PW)
        self.assertEqual(decrypt_in_place(enc,PW).read_bytes(),self.data)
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
    def test_folder_password_change_resumes(self):
        root,files=self.make_folder(); key,public=new_recovery_key(); encrypt_folder(root,PW,public)
        change_password(root/'empty.bin.cvault',PW,NEW)  # as if an earlier run stopped here
        with self.assertRaisesRegex(VaultError,'Authentication failed'): change_folder_password(root,'wrong password here',PW+'x')
        self.assertEqual(change_folder_password(root,PW,NEW),(4,[])); self.assertEqual(verify_folder(root,NEW),(4,[]))
        self.assertEqual(decrypt_folder(root,key),(4,[])); self.assertEqual({p.relative_to(root).as_posix():p.read_bytes() for p in root.rglob('*') if p.is_file()},files)
    def test_folder_reports_unfinished_leftovers(self):
        root,_=self.make_folder(); left=root/('abc'+core.PART); left.write_bytes(b'half')
        done,errors=encrypt_folder(root,PW); self.assertEqual(done,4); self.assertIn('leftover',errors[0]); self.assertEqual(left.read_bytes(),b'half')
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
        h=History(self.dir/'db.sqlite'); h.record('Encrypt',True); h.record('Verify',False); h.record('Change password',True); rows=h.rows(); self.assertEqual(len(rows),3); self.assertEqual(rows[1][1:],('Verify','Failed')); self.assertEqual(len(rows[0]),3); h.clear(); self.assertEqual(h.rows(),[])

if __name__=='__main__': unittest.main()
