"""No real APK, private key, network or privileged host actions in these fixtures."""
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from test_reviewed_payloads import module

class PublicationChecks(unittest.TestCase):
    def setUp(self):
        self.m=module("publish_android")
        folder=tempfile.TemporaryDirectory();self.addCleanup(folder.cleanup)
        self.r=Path(folder.name)
        self.prepared=self.r/"prepared";self.public=self.r/"public";self.root=self.r/"artifacts";self.j=self.r/"journal"
        for p in (self.prepared,self.public,self.root,self.j):
            p.mkdir(mode=0o700 if p!=self.root else 0o750)
        self.root.chmod(0o750) # exercise production permission despite inherited 0077 umask
        for n in ("experimental","stable","apk"):(self.public/n).mkdir()
        sha=hashlib.sha256(b"candidate").hexdigest()
        self.sha=sha;self.source=self.prepared/sha;self.source.mkdir(mode=0o700)
        self.apk=self.source/"ai-video-creator.apk";self.apk.write_bytes(b"candidate");self.apk.chmod(0o400)
        self.cert=self.r/"cert";self.cert.write_bytes(b"fixture-public-certificate")
        self.certsha=hashlib.sha256(self.cert.read_bytes()).hexdigest()
        self.old=self.manifest(b"previous",36);self.new=self.manifest(b"candidate",37)
        self.target=self.public/"experimental/manifest.json";self.target.write_bytes(self.old)
        self.stable=self.public/"stable/manifest.json";self.stable.write_bytes(self.manifest(b"stable",31,"stable"))
        self.previous=self.public/"apk"/(hashlib.sha256(b"previous").hexdigest()+".apk");self.previous.write_bytes(b"previous")
        self.params={"artifact_sha256":sha,"manifest_sha256":hashlib.sha256(self.new).hexdigest(),"before_sha256":hashlib.sha256(self.old).hexdigest(),"stable_sha256":hashlib.sha256(self.stable.read_bytes()).hexdigest(),"version_code":37}
        (self.source/"manifest.json").write_bytes(self.new);(self.source/"manifest.json").chmod(0o400)
        record={k:self.params[v] for k,v in (("apk_sha","artifact_sha256"),("manifest_sha","manifest_sha256"),("old_sha","before_sha256"),("stable_sha","stable_sha256"))}
        record.update(run=1,artifact=2,commit="a"*40)
        (self.source/"prepared.json").write_text(json.dumps(record));(self.source/"prepared.json").chmod(0o400)
        self.ops=[]
        def remote(path,expected,size=None):
            self.ops.append(path)
            local=self.public/path.removeprefix("/android-updates/")
            self.assertEqual(hashlib.sha256(local.read_bytes()).hexdigest(),expected)
            if size is not None:self.assertEqual(local.stat().st_size,size)
        def copy(source,dest,sha,gid,mode):
            self.ops.append("copy:"+dest.name)
            data=source.read_bytes();self.assertEqual(hashlib.sha256(data).hexdigest(),sha)
            if dest.exists():self.assertEqual(dest.read_bytes(),data)
            else:dest.write_bytes(data)
        def commands(user,*args):
            self.ops.append("verify:"+args[0])
            if args[0].endswith("aapt"):return "package: name='com.petherson.avc' versionCode='37'"
            if args[0].endswith("apksigner"):return "Signer #1 certificate SHA-256 digest: "+self.certsha
            return "verified"
        # Host-specific ownership and subprocesses are mocked; file bytes,
        # expected hashes, journal, state transitions and ordering are real.
        def trusted(path,limit,private=False):
            self.assertTrue(path.is_file() and not path.is_symlink())
            st=path.stat();self.assertLessEqual(st.st_size,limit)
            if private:self.assertEqual(st.st_mode&0o077,0)
            return st
        for k,v in {"PREPARED":self.prepared,"ROOT":self.root,"PUBLIC":self.public,"JOURNAL":self.j,
                    "PUBLIC_CERT":self.cert,"CERT":self.certsha,"directory":lambda path:None,"trusted":trusted,
                    "account":lambda:SimpleNamespace(pw_gid=os.getgid()+1),
                    "grp":SimpleNamespace(getgrnam=lambda name:SimpleNamespace(gr_gid=os.getgid())),
                    "verified_manifest":lambda raw,*args:self.m.decode_manifest(raw)[0],
                    "as_user":commands,"remote":remote,"immutable_copy":copy}.items():
            p=patch.object(self.m,k,v);p.start();self.addCleanup(p.stop)
    def manifest(self,content,version,channel="experimental"):
        sha=hashlib.sha256(content).hexdigest()
        meta={"packageName":"com.petherson.avc","certificateSha256":self.certsha,"channel":channel,"versionCode":version,"size":len(content),"sha256":sha,"url":self.m.ORIGIN+"/android-updates/apk/"+sha+".apk","minBackend":"cinema-production-v1","minAndroid":23}
        return json.dumps({"payload":base64.b64encode(json.dumps(meta).encode()).decode(),"signature":base64.b64encode(b"fixture").decode()}).encode()
    def test_shared_lock_mode_is_narrow(self):
        import stat
        self.assertTrue(self.m.lock_mode(SimpleNamespace(st_uid=0,st_gid=os.getgid(),st_nlink=1,st_mode=stat.S_IFREG|0o660),True))
        for mode,uid,gid,links in ((0o660,0,os.getgid()+1,1),(0o662,0,os.getgid(),1),(0o666,0,os.getgid(),1),(0o660,1,os.getgid(),1),(0o660,0,os.getgid(),2)):
            self.assertFalse(self.m.lock_mode(SimpleNamespace(st_uid=uid,st_gid=gid,st_nlink=links,st_mode=stat.S_IFREG|mode),True))
        self.assertFalse(self.m.lock_mode(SimpleNamespace(st_uid=0,st_gid=os.getgid(),st_nlink=1,st_mode=stat.S_IFREG|0o660),False))
        self.assertTrue(self.m.lock_mode(SimpleNamespace(st_uid=0,st_gid=0,st_nlink=1,st_mode=stat.S_IFREG|0o644),False))
    def test_absent_stable_must_stay_absent(self):
        self.stable.unlink()
        self.params["stable_sha256"]=None
        rec=self.source/"prepared.json";record=json.loads(rec.read_bytes());record["stable_sha"]=None;rec.chmod(0o600);rec.write_text(json.dumps(record));rec.chmod(0o400)
        self.assertTrue(self.m.publish(self.params).is_file())
        self.assertFalse(self.stable.exists())
    def test_signed_bytes_and_channel_preserved(self):
        dest=self.m.publish(self.params)
        self.assertEqual(dest.read_bytes(),self.apk.read_bytes())
        self.assertEqual((self.root/"avc-37.apk").read_bytes(),self.apk.read_bytes())
        self.assertEqual(self.target.read_bytes(),self.new)
        self.assertEqual(self.previous.read_bytes(),b"previous")
        self.assertEqual(hashlib.sha256(self.stable.read_bytes()).hexdigest(),self.params["stable_sha256"])
        self.assertEqual((self.j/self.sha/"COMPLETE").read_bytes(),b"OK\n")
        self.assertTrue(self.ops.index("copy:"+self.sha+".apk")<self.ops.index("/android-updates/experimental/manifest.json"))
    def test_wrong_candidate_hash(self):
        self.apk.chmod(0o600);self.apk.write_bytes(b"changed")
        with self.assertRaises(RuntimeError):self.m.publish(self.params)
        self.assertEqual(self.target.read_bytes(),self.old)
    def test_channel_drift_refused(self):
        self.stable.write_bytes(b"changed")
        with self.assertRaises(RuntimeError):self.m.publish(self.params)
        self.assertEqual(self.target.read_bytes(),self.old)
    def test_prior_experimental_drift_refused(self):
        self.target.write_bytes(b"changed")
        with self.assertRaises(RuntimeError):self.m.publish(self.params)
        self.assertEqual(self.target.read_bytes(),b"changed")
    def test_manifest_drift_refused(self):
        p=self.source/"manifest.json";p.chmod(0o600);p.write_bytes(b"changed")
        with self.assertRaises(RuntimeError):self.m.publish(self.params)
        self.assertEqual(self.target.read_bytes(),self.old)
    def test_public_probe_failure_restores_manifest(self):
        remote=self.m.remote
        def fail(path,*args):
            if path.endswith("/manifest.json"):raise RuntimeError("probe")
            remote(path,*args)
        with patch.object(self.m,"remote",side_effect=fail),self.assertRaises(RuntimeError):self.m.publish(self.params)
        self.assertEqual(self.target.read_bytes(),self.old)
        self.assertFalse((self.j/self.sha/"COMPLETE").exists())
        # Fresh one-use approval can resume the same immutable transaction.
        self.m.publish(self.params);self.assertEqual(self.target.read_bytes(),self.new)
    def test_interrupted_transaction_resume(self):
        self.m.publish(self.params);(self.j/self.sha/"COMPLETE").unlink()
        self.m.publish(self.params)
        self.assertEqual(self.target.read_bytes(),self.new)
        self.assertTrue((self.j/self.sha/"COMPLETE").exists())
    def test_completed_probe_failure_never_reverts_release(self):
        self.m.publish(self.params)
        with patch.object(self.m,"remote",side_effect=RuntimeError("probe")),self.assertRaises(RuntimeError):self.m.publish(self.params)
        self.assertEqual(self.target.read_bytes(),self.new)
    def test_package_version_and_certificate(self):
        self.m.identity("package: name='com.petherson.avc' versionCode='37' versionName='0.1.5-native'",37)
        self.m.certificate("Signer #1 certificate SHA-256 digest: "+self.m.CERT)
        for bad in ("package: name='other' versionCode='37'","package: name='com.petherson.avc' versionCode='36'"):
            with self.assertRaises(RuntimeError):self.m.identity(bad,37)
        with self.assertRaises(RuntimeError):self.m.certificate("Signer #1 certificate SHA-256 digest: "+"a"*64)
    def test_reject_stable_candidate(self):
        raw=self.manifest(b"candidate",37,"stable")
        self.assertEqual(self.m.decode_manifest(raw)[0]["channel"],"stable")
        p=self.source/"manifest.json";p.chmod(0o600);p.write_bytes(raw)
        params={**self.params,"manifest_sha256":hashlib.sha256(raw).hexdigest()}
        r=self.source/"prepared.json";r.chmod(0o600)
        record=json.loads(r.read_bytes());record["manifest_sha"]=params["manifest_sha256"];r.write_text(json.dumps(record))
        with self.assertRaises(RuntimeError):self.m.publish(params)
        self.assertEqual(self.target.read_bytes(),self.old)
if __name__=="__main__":unittest.main()
