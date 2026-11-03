import tempfile
import unittest
from pathlib import Path
from tm_hunter import Vault, digest, scan, load_iocs

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.file=self.root/'sample.bin'
        self.file.write_bytes(b'harmless test fixture')
        self.hash=digest(self.file)
        self.vault=Vault(self.root/'vault')
    def test_match(self):
        self.assertEqual(len(scan(self.root,{self.hash},self.vault.root)['matches']),1)
    def test_no_match(self):
        self.assertEqual(scan(self.root,{'0'*64},self.vault.root)['matches'],[])
    def test_roundtrip(self):
        r=self.vault.quarantine(self.file,self.hash)
        self.assertFalse(self.file.exists())
        self.vault.restore(r['id'])
        self.assertEqual(digest(self.file),self.hash)
    def test_wrong_hash(self):
        with self.assertRaises(ValueError): self.vault.quarantine(self.file,'0'*64)
        self.assertTrue(self.file.exists())
    def test_no_overwrite(self):
        r=self.vault.quarantine(self.file,self.hash)
        self.file.write_bytes(b'new content')
        with self.assertRaises(FileExistsError): self.vault.restore(r['id'])
        self.assertEqual(self.file.read_bytes(),b'new content')
    def test_tampered_payload(self):
        r=self.vault.quarantine(self.file,self.hash)
        (self.vault.root/r['id']/'payload.bin').write_bytes(b'changed')
        with self.assertRaises(ValueError): self.vault.restore(r['id'])
    def test_bad_id(self):
        with self.assertRaises(ValueError): self.vault.restore('../../etc')
    def test_invalid_ioc(self):
        p=self.root/'iocs.json'; p.write_text('{"sha256":["bad"]}')
        with self.assertRaises(ValueError): load_iocs(p)
    def test_vault_excluded(self):
        self.vault.quarantine(self.file,self.hash)
        self.assertEqual(scan(self.root,{self.hash},self.vault.root)['matches'],[])
    def test_symlink(self):
        link=self.root/'link'
        try: link.symlink_to(self.file)
        except OSError: self.skipTest('symlinks unavailable')
        with self.assertRaises(ValueError): self.vault.quarantine(link,self.hash)

if __name__=='__main__': unittest.main()
