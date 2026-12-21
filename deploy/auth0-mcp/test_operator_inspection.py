"""Root broker metadata inspection tests, no production tree reads."""
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import operator_inspection as m

class FileInspectionTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        root=Path(self.t.name)
        self.root=root/"foreword";self.root.mkdir(mode=0o700)
        self.root.chmod(0o700)
        p=patch.object(m,"ROOTS",(str(self.root),))
        p.start();self.addCleanup(p.stop)
        self.file=self.root/"releases";self.file.mkdir()
        (self.file/"manifest.json").write_text("{}")
        (self.file/"private.key").write_text("never expose")
        (self.file/"secrets.json").write_text("never expose")
    def test_mode_and_owner_and_listing(self):
        result=m.inspect(str(self.file),True)
        self.assertTrue(result["exists"])
        self.assertEqual(result["type"],"directory")
        self.assertEqual(result["uid"],os.geteuid())
        self.assertIn("manifest.json",result["entries"])
        self.assertNotIn("private.key",result["entries"])
        self.assertNotIn("secrets.json",result["entries"])
    def test_missing_path_without_mutation(self):
        p=self.root/"missing"
        self.assertEqual(m.inspect(str(p)),{"path":str(p),"exists":False})
        self.assertFalse(p.exists())
    def test_out_of_scope_and_traversal(self):
        for x in ("/etc/passwd",str(self.root)+"/../etc/passwd",
                  str(self.root)+"/secrets.json",str(self.root)+"/private.key",
                  str(self.root)+"/.ssh/id_rsa","relative","/opt",""):
            with self.subTest(x=x),self.assertRaises(ValueError):
                m.inspect(x)
    def test_symlink_and_unknown_type_refusal(self):
        link=self.root/"linked";link.symlink_to(self.file)
        with self.assertRaises(ValueError):m.inspect(str(link))
        with self.assertRaises(ValueError):m.inspect(str(link/"manifest.json"))
    def test_list_only_directory(self):
        with self.assertRaises(ValueError):m.inspect(str(self.file/"manifest.json"),True)
        with self.assertRaises(ValueError):m.inspect(str(self.file),"yes")
    def test_unbounded_directory_refused(self):
        for n in range(65):
            (self.file/("file%03d.txt"%n)).touch()
        with self.assertRaises(ValueError):m.inspect(str(self.file),True)

if __name__=="__main__":unittest.main()
