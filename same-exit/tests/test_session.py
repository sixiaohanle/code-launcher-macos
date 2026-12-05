import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
import session_policy

class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.file = self.home / ".claude-guard/session-permit.json"
        self.file.parent.mkdir()
        self.state = {"session_control": {"enabled": True, "permit_path": str(self.file)}}
        self.mock = patch.object(session_policy.Path, "home", return_value=self.home)
        self.mock.start()
        self.value = {"version": 1, "active": True, "pid": os.getpid(), "expires": 1012}
    def tearDown(self):
        self.mock.stop()
        self.tmp.cleanup()
    def save(self):
        self.file.write_text(json.dumps(self.value))
        self.file.chmod(0o600)
    def check(self):
        return session_policy.check_session_permission(self.state, now=1000, alive=lambda p: True)
    def test_valid(self):
        self.save(); self.assertIsNone(self.check())
    def test_missing(self):
        self.assertIsNotNone(self.check())
    def test_expired(self):
        self.value["expires"]=1000; self.save(); self.assertIsNotNone(self.check())
    def test_future(self):
        self.value["expires"]=9999; self.save(); self.assertIsNotNone(self.check())
    def test_revoked(self):
        self.value["active"]=False; self.save(); self.assertIsNotNone(self.check())
    def test_dead_process(self):
        self.save(); self.assertIsNotNone(session_policy.check_session_permission(self.state,now=1000,alive=lambda p:False))
    def test_nan(self):
        self.value["expires"]=float("nan");self.save();self.assertIsNotNone(self.check())
    def test_bool_pid(self):
        self.value["pid"]=True;self.save();self.assertIsNotNone(self.check())
    def test_writable_by_others(self):
        self.save();self.file.chmod(0o666);self.assertIsNotNone(self.check())
    def test_symlink(self):
        target=self.home/"elsewhere";target.write_text(json.dumps(self.value));target.chmod(0o600);self.file.symlink_to(target);self.assertIsNotNone(self.check())
    def test_wrong_path(self):
        self.save();self.state["session_control"]["permit_path"]="/tmp/other";self.assertIsNotNone(self.check())
    def test_invalid_config(self):
        self.assertIsNotNone(session_policy.check_session_permission({"session_control":False}))
    def test_unmigrated_unchanged(self):
        self.assertIsNone(session_policy.check_session_permission({}))

class TargetsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec=importlib.util.spec_from_file_location("session_backend_test",SRC/"session_backend.py")
        cls.mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(cls.mod)
    def test_normal_chrome_not_selected(self):
        self.assertIsNone(self.mod.classify([self.mod.CHROME,"--profile-directory=Default"]))
    def test_profile_prefix_not_selected(self):
        self.assertIsNone(self.mod.classify([self.mod.CHROME,"--user-data-dir="+self.mod.PROFILE+"-other"]))
    def test_exact_dedicated_profile_selected(self):
        self.assertEqual(self.mod.classify([self.mod.CHROME,"--user-data-dir",self.mod.PROFILE]),"browser")
    def test_codex_not_selected(self):
        self.assertIsNone(self.mod.classify(["/Applications/Codex.app/Contents/MacOS/Codex"]))
    def test_descendants_only(self):
        rows={1:{"parent":0},2:{"parent":1},3:{"parent":2},4:{"parent":0}}
        self.assertEqual(self.mod.descendants(rows,{1:{}}),{1,2,3})
if __name__=="__main__":unittest.main()
