"""Root-only Oracle 22.04 permission reproduction. No production paths touched."""
import fcntl
import grp
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from test_reviewed_payloads import module

spec=importlib.util.spec_from_file_location("install_complement","install-complement.py")
installer=importlib.util.module_from_spec(spec);spec.loader.exec_module(installer)

@unittest.skipUnless(os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true",
                     "Only disposable CI root fixture")
class OracleFilesystemAcceptance(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(dir="/run")
        self.addCleanup(self.t.cleanup)
        root=Path(self.t.name)
        self.srv=root/"srv";self.srv.mkdir(mode=0o755)
        self.srv.chmod(0o755)
        self.doc=self.srv/"avc-android-updates";self.doc.mkdir(mode=0o755)
        self.doc.chmod(0o755)
        self.lock=self.srv/".avc-android-publish.lock"
        self.lock.touch()
        os.chown(self.lock,0,grp.getgrnam("avc-android-publish").gr_gid)
        self.lock.chmod(0o660)
        self.run=root/"run";self.run.mkdir(mode=0o755)
        self.run_lock=self.run/"lock";self.run_lock.mkdir(mode=0o1777)
        self.run_lock.chmod(0o1777)
        self.global_lock=self.run_lock/"ai-video-ops.lock"
        self.global_lock.touch();self.global_lock.chmod(0o644)
        self.m=module("publish_android")
        p=patch.object(self.m,"PUBLIC_LOCK",self.lock);p.start();self.addCleanup(p.stop)
        p=patch.object(self.m,"OPS_LOCK",self.global_lock);p.start();self.addCleanup(p.stop)
    def test_exact_oracle_lock_modes_and_concurrency(self):
        before=self.lock.stat()
        self.assertTrue(self.m.lock_mode(before,True))
        self.assertFalse(self.m.lock_mode(before,False))
        self.assertTrue(self.m.lock_mode(self.global_lock.stat(),False))
        with self.m.lock_file(self.global_lock),self.m.lock_file(self.lock):
            with self.assertRaises(BlockingIOError):
                with self.m.lock_file(self.lock):pass
        after=self.lock.stat()
        self.assertEqual((before.st_ino,before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode)),
                         (after.st_ino,after.st_uid,after.st_gid,stat.S_IMODE(after.st_mode)))
    def test_mutated_group_lock_is_refused(self):
        for mode in (0o666,0o670,0o662):
            self.lock.chmod(mode)
            with self.subTest(mode=mode),self.assertRaises(RuntimeError):
                self.m.lock_file(self.lock)
        self.lock.chmod(0o660)
        os.chown(self.lock,0,0)
        with self.assertRaises(RuntimeError):self.m.lock_file(self.lock)
    def test_symlink_and_hardlink_refused(self):
        alias=self.srv/"alias"
        os.link(self.lock,alias)
        with self.assertRaises(RuntimeError):self.m.lock_file(self.lock)
        alias.unlink()
        self.lock.unlink()
        self.lock.symlink_to(self.global_lock)
        with self.assertRaises(OSError):self.m.lock_file(self.lock)
    def test_global_lock_immutable_rules(self):
        self.global_lock.chmod(0o660)
        with self.assertRaises(RuntimeError):self.m.lock_file(self.global_lock)
        self.global_lock.chmod(0o644)
        with self.m.lock_file(self.global_lock):pass
    def test_absent_trust_directory_root_mode(self):
        private=Path(self.t.name)/"etc"/"avc-auth0-mcp"
        private.mkdir(parents=True,mode=0o700)
        private.chmod(0o700)
        trust=private/"reviewed"
        with patch.object(installer,"TRUST",trust):
            installer.optional_trust()
            self.assertFalse(trust.exists())
            installer.ensure_trust()
            self.assertEqual((trust.stat().st_uid,stat.S_IMODE(trust.stat().st_mode)),(0,0o700))
            with self.assertRaises(Exception):
                trust.chmod(0o777)
                installer.ensure_trust()

if __name__=="__main__":unittest.main()
