"""Synthetic olcRTC cabinet checks. No systemd, root, host network, or provider."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1] / "src/Zelyonka.Core/Deploy/members.py"


def load_members():
    spec = importlib.util.spec_from_file_location("members", SOURCE)
    mod = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"fcntl": Mock()}):
        spec.loader.exec_module(mod)
    return mod


class RoomTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        m = self.m = load_members()
        m.root, m.unit, m.kind = Path(folder.name), "zv" + "0" * 13, "rtc"
        self.owner = "a" * 64
        self.original = json.dumps({
            "auth": {"provider": "telemost"}, "mode": "srv", "room": {"id": "test-room"},
            "crypto": {"key": self.owner}, "stats": {"listen": "127.0.0.1:18808"}
        })
        (m.root / "config").write_text(self.original)
        (m.root / "engine").write_bytes(b"test")
        m.engine = m.digest(b"test")
        self.dropin = m.root / "runtime" / "55-zv-members.conf"
        self.dropin.parent.mkdir()
        original_stat = Path.stat

        def stat(path, **kwargs):
            result = original_stat(path, **kwargs)
            # Fake the root-owned runtime directory even on Windows.
            if path == self.dropin.parent:
                return SimpleNamespace(st_uid=0, st_mode=0o40755)
            return result

        for ctx in (patch.object(Path, "stat", stat), patch.object(m.time, "sleep"),
                    patch.object(m.socket, "socket", side_effect=AssertionError("network"))):
            ctx.start()
            self.addCleanup(ctx.stop)
        m.override = lambda: (self.dropin, "fixture")
        m.stats = Mock(return_value={})
        self.starts = 0

        def command(*args, **kwargs):
            self.assertEqual(args[0], "systemctl")
            if args[1] == "show":
                value = str(self.starts)
                if args[3] == "DropInPaths":
                    value = str(self.dropin) if self.dropin.exists() else ""
                return SimpleNamespace(stdout=value.encode())
            if args[1] in ("restart", "try-restart"):
                self.assertEqual(args[2], m.unit + ".service")
                self.starts += 1
            else:
                self.assertIn(args[1], ("daemon-reload", "is-active"))
            return SimpleNamespace(returncode=0)
        m.run = command

    def request(self, key, **options):
        request = dict(id=key[:32], name="Member", key=key, identity=self.m.digest(key.encode()),
                       op="create", room="test-room", limit=0, expires=0, enabled=True, psk="")
        request.update(options)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.m.sync(request)
        self.assertNotIn(self.owner, out.getvalue())
        self.assertNotIn(key, out.getvalue())
        return json.loads(out.getvalue())

    def test_one_process_distinct_keys_meter_and_revocation(self):
        a, b = "b" * 64, "c" * 64
        first = self.request(a, limit=100)
        self.assertTrue(first[0]["applied"])
        self.assertEqual(self.starts, 1)
        self.m.stats.return_value = {self.m.digest(bytes.fromhex(a))[:16]: {"up": 25, "down": 30}}
        second = self.request(b)
        self.assertEqual(second[0]["used"], 55)
        self.assertEqual(self.starts, 2)
        config = self.m.root / "room.json"
        self.assertEqual(json.loads(config.read_bytes())["crypto"]["keys"], [self.owner, a, b])
        # Counter was reset by the restart. Charge this invocation only once.
        self.m.stats.return_value = {self.m.digest(bytes.fromhex(a))[:16]: {"up": 4, "down": 6}}
        self.m.sync(None)
        self.m.sync(None)
        self.assertEqual(self.starts, 2)
        self.m.stats.return_value = {self.m.digest(bytes.fromhex(a))[:16]: {"up": 22, "down": 23}}
        self.m.sync(None)
        users = json.loads((self.m.root / "members.json").read_bytes())
        self.assertFalse(users[0]["applied"])
        self.assertEqual(users[0]["used"], 100)
        self.assertEqual(users[1]["used"], 0)
        self.assertEqual(json.loads(config.read_bytes())["crypto"]["keys"], [self.owner, b])
        self.m.stats.return_value = {}
        self.request(b, enabled=False, op="update")
        self.assertFalse(self.dropin.exists())
        self.assertFalse(config.exists())
        self.assertEqual((self.m.root / "config").read_text(), self.original)

    def test_invalid_key_or_room_never_accepted(self):
        for key, room in [(self.owner, "test-room"), ("0" * 64, "test-room"), ("b" * 64, "other")]:
            with self.assertRaises(SystemExit):
                self.request(key, room=room)
        self.assertEqual(self.starts, 0)
        self.assertFalse((self.m.root / "members.json").exists())

    def test_expired_key_never_loaded(self):
        users = self.request("b" * 64, expires=1)
        self.assertFalse(users[0]["applied"])
        self.assertEqual(self.starts, 0)
        self.assertFalse(self.dropin.exists())

    def test_meter_failure_leaves_only_owner(self):
        self.request("b" * 64)
        self.m.stats.side_effect = OSError()
        with self.assertRaises(OSError):
            self.m.sync(None)
        self.assertFalse(self.dropin.exists())
        self.assertEqual((self.m.root / "config").read_text(), self.original)
        self.assertFalse(json.loads((self.m.root / "members.json").read_bytes())[0]["applied"])
        self.m.sync(None)
        self.assertEqual(self.starts, 2)
        self.m.stats.side_effect = None
        self.assertTrue(self.request("b" * 64, op="update")[0]["applied"])
        self.m.sync(None, reset=True)
        self.assertFalse(self.dropin.exists())


if __name__ == "__main__":
    unittest.main()
