"""Regression tests for the Foreword operator terminal; no actual VM mutation."""
import pathlib
import subprocess
import unittest
from unittest.mock import patch
import operator_terminal as g

class OperatorTerminalTests(unittest.TestCase):
    def test_safe_diagnostic(self):
        self.assertEqual(g.validate_argv(["/usr/bin/stat","-c","%a","/srv"]),["/usr/bin/stat","-c","%a","/srv"])
    def test_absolute_and_traversal(self):
        for argv in (["sh","-c","id"],["/usr/bin/../../bin/sh"],["/tmp/fake"],
                     ["/usr/bin/stat","bad\ncommand"],[],["/usr/bin/stat"]*25):
            with self.subTest(argv=argv),self.assertRaises(ValueError):g.validate_argv(argv)
    def test_privileged_launchers(self):
        for cmd in ("sudo","su","runuser","pkexec","systemd-run","systemctl","apt-get","dpkg","mount"):
            with self.subTest(cmd=cmd),self.assertRaises(ValueError):g.validate_argv(["/usr/bin/"+cmd])
    def test_sandbox_flags(self):
        args=g.unit_args(["/usr/bin/stat","/srv"],"foreword-diag-0123456789abcdef")
        self.assertIn("DynamicUser=yes",args)
        for prop in ("NoNewPrivileges=yes","PrivateNetwork=yes","ProtectSystem=strict","ProtectHome=yes",
                     "MemoryMax=134217728","TasksMax=16","RuntimeMaxSec=30s","IPAddressDeny=any"):
            self.assertIn(prop,args)
        self.assertEqual(args[-3:],["--","/usr/bin/stat","/srv"])
    def test_invalid_unit(self):
        with self.assertRaises(ValueError):g.unit_args(["/usr/bin/stat"],"other")
    def test_exec_receives_only_sanitized_environ(self):
        def fake(command,**kwargs):
            self.assertEqual(kwargs["cwd"],"/")
            self.assertEqual(kwargs["env"],g.ENV)
            self.assertIn("DynamicUser=yes",command)
            return subprocess.CompletedProcess(command,0,b"file: root:root 755\n")
        res=g.execute(["/usr/bin/stat","/srv"],run=fake)
        self.assertEqual(res["exit_code"],0)
        self.assertFalse(res["privileged"])
        self.assertIn("root:root",res["output"])
    def test_exit_status_and_secret_redaction(self):
        def fake(cmd,**kwargs):
            return subprocess.CompletedProcess(cmd,7,b"token=abc-secret\nAuthorization: Bearer AAAAAAAAAAAAAAAAAAAAA\n")
        res=g.execute(["/usr/bin/stat","/srv"],run=fake)
        self.assertEqual(res["exit_code"],7)
        self.assertNotIn("abc-secret",res["output"])
        self.assertNotIn("AAAAAAAA",res["output"])
    def test_bounded_capture_short_process(self):
        p=g.bounded_capture(["/usr/bin/python3","-c","print('ok')"])
        self.assertEqual(p.returncode,0)
        self.assertEqual(p.stdout,b"ok"+bytes([10]))
    def test_bounded_capture_output_flood(self):
        with self.assertRaisesRegex(RuntimeError,"output exceeded"):
            g.bounded_capture(["/usr/bin/python3","-c","import sys;sys.stdout.write('a'*200000)"])

    def test_size_guard(self):
        def fake(cmd,**kwargs):
            return subprocess.CompletedProcess(cmd,0,b"a"*1048577)
        with self.assertRaises(RuntimeError):g.execute(["/usr/bin/stat","/srv"],run=fake)

if __name__=="__main__":unittest.main()
