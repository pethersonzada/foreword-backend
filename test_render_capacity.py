"""Resource admission/termination fixtures, no production VM or model assets."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from render_capacity import CapacityGuard, CapacityError, CapacitySnapshot, MIB
from render_media import run
from atelier_renderer import AtelierRenderer
from render_worker import Ledger


def storyboard():
    cast = dict(id="joana", name="Joana", profile="operator", suit="#315661",
                skin="#b97758", hair="#282133", hairStyle="bun", voiceId="pf_dora")
    shot = dict(intent="Joana observa a estação", line="Alguém desligou a luz.", light="work",
                speaker="joana", camera=dict(format="close", subject="joana"),
                actors=[dict(id="joana", pose="listen", mood="worry", at=[0,0,1])],
                voiceDirection=dict(delivery="suspense",pauseMs=240))
    quiet = dict(shot, line="", silence=.7, speaker="narrator")
    return dict(version=2, kind="fiction", title="Sinal no farol", genre="suspense",
                duration=45, narratorVoice="pm_santa", cast=[cast],
                scenes=[dict(label="Exterior",stage="relay-yard",shots=[shot]),
                        dict(label="Painel",stage="relay-control",shots=[quiet])])


class CapacityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.proc = self.root / "proc"
        (self.proc / "self").mkdir(parents=True)
        self.mount = self.root / "cg"
        self.parent = self.mount / "system.slice"
        self.group = self.parent / "render.service"
        self.group.mkdir(parents=True)
        (self.proc / "self/cgroup").write_text("0::/system.slice/render.service\n")
        self.write(self.proc / "meminfo", f"MemAvailable: {4096*1024} kB\n")
        self.write(self.parent / "memory.max", "max")
        self.write(self.group / "memory.max", str(3072*MIB))
        self.write(self.group / "memory.current", str(256*MIB))
        self.write(self.group / "memory.swap.max", str(256*MIB))
        self.write(self.group / "memory.swap.current", "0")
        self.guard = CapacityGuard(self.root,proc=self.proc,cgroups=self.mount)
        self.disk = patch("render_capacity.shutil.disk_usage",return_value=Mock(free=4096*MIB))
        self.disk.start()
        self.addCleanup(self.disk.stop)

    @staticmethod
    def write(path, value):
        path.write_text(value)

    def test_candidate_host_is_admissible_only_with_measured_envelope(self):
        self.guard.require()
        self.guard.require(active=True)

    def test_current_oracle_372_mib_host_denied_even_with_large_swap(self):
        self.write(self.proc/"meminfo","MemAvailable: 380928 kB\nSwapFree: 1900000 kB\n")
        self.write(self.group/"memory.max",str(512*MIB))
        with self.assertRaisesRegex(CapacityError,"render_host_memory"):self.guard.require()

    def test_hard_cgroup_cap_forbids_start_despite_host_capacity(self):
        self.write(self.group/"memory.max",str(512*MIB))
        with self.assertRaisesRegex(CapacityError,"render_cgroup_memory"):self.guard.require()

    def test_parent_ceiling_is_enforced(self):
        self.write(self.parent/"memory.max",str(3072*MIB))
        self.write(self.parent/"memory.current",str(2048*MIB))
        with self.assertRaisesRegex(CapacityError,"render_cgroup_memory"):self.guard.require()

    def test_unbounded_or_missing_cgroup_fails_closed(self):
        self.write(self.group/"memory.max","max")
        with self.assertRaisesRegex(CapacityError,"render_capacity_unknown"):self.guard.require()
        (self.group/"memory.max").unlink()
        with self.assertRaisesRegex(CapacityError,"render_capacity_unknown"):self.guard.require()

    def test_unbounded_swap_or_pressure_denies(self):
        self.write(self.group/"memory.swap.current",str(129*MIB))
        with self.assertRaisesRegex(CapacityError,"render_swap_pressure"):self.guard.require(active=True)
        self.write(self.group/"memory.swap.max","max")
        with self.assertRaisesRegex(CapacityError,"render_capacity_unknown"):self.guard.require()

    def test_low_active_headroom_interrupts(self):
        self.write(self.proc/"meminfo","MemAvailable: 131072 kB\n")
        with self.assertRaisesRegex(CapacityError,"render_host_memory"):self.guard.require(active=True)

    def test_disk_floor(self):
        snapshot=CapacitySnapshot(4096*MIB,4096*MIB,256*MIB,0,1024*MIB)
        self.assertEqual(snapshot.reason(),"render_disk_capacity")
        self.assertIsNone(snapshot.reason(active=True))

    def test_no_process_spawn_when_admission_fails(self):
        (self.root/"web/atelier").mkdir(parents=True)
        (self.root/"web/atelier/render-production.mjs").touch()
        (self.root/"assets").mkdir()
        renderer = AtelierRenderer(self.root,self.root/"assets",sys.executable,sys.executable,
                                   capacity=self.guard)
        self.write(self.proc/"meminfo","MemAvailable: 380928 kB\n")
        with patch("atelier_renderer.subprocess.Popen") as spawn:
            with self.assertRaisesRegex(CapacityError,"render_host_memory"):
                renderer.render(storyboard(),"economy-720",self.root/"result.mp4",Mock(),lambda:False)
            spawn.assert_not_called()

    def test_pressure_before_claim_preserves_queue_and_attempt_budget(self):
        ledger=Ledger(self.root/"ledger")
        ident=ledger.submit("alice",storyboard(),"economy-720")["id"]
        adapter=Mock()
        self.write(self.proc/"meminfo","MemAvailable: 380928 kB\n")
        self.assertIsNone(ledger.run_one(adapter,admit=self.guard.require))
        self.assertEqual(ledger.get("alice",ident)["state"],"queued")
        self.assertEqual(ledger.get("alice",ident)["attempts"],0)
        adapter.render.assert_not_called()

    def test_capacity_error_result_is_safe_and_cannot_be_downloaded(self):
        class Adapter:
            def render(self,*args):
                raise CapacityError("render_host_memory")
        ledger=Ledger(self.root/"ledger")
        ident=ledger.submit("alice",storyboard(),"economy-720")["id"]
        self.assertEqual(ledger.run_one(Adapter()),"failed")
        self.assertEqual(ledger.get("alice",ident)["error"],"render_host_memory")
        self.assertFalse(ledger.path(ident,1).exists())
        self.assertEqual(ledger.get("alice",ident)["validatedFrames"],0)

    def test_guard_aborts_active_verifier_subprocess(self):
        counter = 0
        def pressure():
            nonlocal counter
            counter += 1
            if counter>=3:
                raise CapacityError("render_host_memory")
        started=time.monotonic()
        with self.assertRaisesRegex(CapacityError,"render_host_memory"):
            run([sys.executable,"-c","import time; time.sleep(30)"],40,guard=pressure)
        self.assertLess(time.monotonic()-started,3)


if __name__=="__main__":unittest.main()
