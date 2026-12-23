"""Synthetic olcRTC cabinet checks. No systemd, root, host network, or provider."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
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
                    patch.object(m.os, "chmod"),
                    patch.object(m.socket, "socket", side_effect=AssertionError("network"))):
            ctx.start()
            self.addCleanup(ctx.stop)
        m.override = lambda: (self.dropin, "fixture")
        m.stats = Mock(return_value={})
        m.reload_ring = Mock(return_value=True)
        self.ring = m.root / "room-keys" / "active"
        self.starts = 0
        self.stops = 0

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
            elif args[1] == "stop":
                self.assertEqual(args[2], m.unit + ".service")
                self.stops += 1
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

    def test_stats_reads_only_the_engine_listener_and_closes_connection(self):
        # Exercise the actual reader. Other room tests replace stats entirely.
        m = load_members()
        m.unit = self.m.unit
        m.run = Mock(return_value=SimpleNamespace(stdout=b"4321\n"))
        row = "0: 0100007F:4978 00000000:0000 0A 0:0 00:0 0 0 0 721\n"
        counters = {"1234": {"up": 25, "down": 30}}
        with patch.object(Path, "open", side_effect=lambda: io.StringIO(row)), \
                patch.object(Path, "iterdir", return_value=[Path("fd")]), \
                patch.object(m.os, "readlink", return_value="socket:[999]") as readlink, \
                patch.object(m.http.client, "HTTPConnection") as factory:
            with self.assertRaises(OSError):
                m.stats(18808)
            factory.assert_not_called()
            readlink.return_value = "socket:[721]"
            connection = factory.return_value
            response = connection.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps({"keys": counters}).encode()
            self.assertEqual(m.stats(18808), counters)
            factory.assert_called_once_with("127.0.0.1", 18808, timeout=2)
            connection.request.assert_called_once_with("GET", "/stats")
            connection.close.assert_called_once_with()
            response.status = 503
            with self.assertRaises(SystemExit):
                m.stats(18808)
            self.assertEqual(connection.close.call_count, 2)

    def test_upgrade_only_known_meter_on_a_verified_unit(self):
        m = self.m
        m.owner = "0" * 32
        m.watch_name = "zv-access-" + m.unit + ".service"
        system = m.root / "system"
        system.mkdir()
        target = m.root / "access.py"
        registry = m.root / "members.json"
        registry.write_bytes(b"[]")
        previous = b"previous meter"
        m.BROKEN_RTC_METER = m.digest(previous)
        calls = []

        def command(*args, **kwargs):
            calls.append(args)
            path = system / m.watch_name
            value = str(path).encode() if args[1:4] == ("show", "-p", "FragmentPath") and path.exists() else b""
            return SimpleNamespace(stdout=value, returncode=0)

        m.run = command
        with patch.object(m, "Path", side_effect=lambda p: system if p == "/etc/systemd/system" else Path(p)):
            m.install()
            self.assertEqual(target.read_bytes(), SOURCE.read_bytes())
            calls.clear()
            target.write_bytes(b"unknown build")
            with self.assertRaises(SystemExit) as exc:
                m.install()
            self.assertEqual(exc.exception.code, 41)
            self.assertEqual(target.read_bytes(), b"unknown build")
            target.write_bytes(previous)
            unit = system / m.watch_name
            # The deployed systemd unit is written by Python on Linux.
            original = unit.read_bytes().replace(b"\r\n", b"\n")
            unit.write_bytes(original + b"\n")
            with self.assertRaises(SystemExit):
                m.install()
            self.assertEqual(target.read_bytes(), previous)
            self.assertNotIn(("systemctl", "stop", m.watch_name), calls)
            unit.write_bytes(original)
            m.install()
            m.install()
            self.assertEqual(calls.count(("systemctl", "stop", m.watch_name)), 1)
            self.assertEqual(target.read_bytes(), SOURCE.read_bytes())
            previous = b"previous meter without reset verification"
            m.PRE_PIN_RTC_METER = m.digest(previous)
            target.write_bytes(previous)
            m.install()
            m.install()
            self.assertEqual(calls.count(("systemctl", "stop", m.watch_name)), 2)
            self.assertEqual(target.read_bytes(), SOURCE.read_bytes())
            self.assertEqual(registry.read_bytes(), b"[]")

    def list_request(self, kind="rtc"):
        # Run the actual read-only entry point with a synthetic root-owned
        # directory, a mocked service manager and no host-side exec.
        m = self.m
        root = m.root
        owner = "0" * 32
        (root / "owner").write_text(owner)
        if kind != "rtc":
            (root / "network").touch()
        original_stat = Path.stat

        def stat(path, **kwargs):
            value = original_stat(path, **kwargs)
            if path in (root, root / "access.py"):
                return SimpleNamespace(st_uid=0, st_mode=0o40700 if path == root else 0o100600)
            return value

        def local(*parts):
            return root if parts[0] == "/etc/zelyonka-vpr" else Path(*parts)

        out = io.StringIO()
        source = SimpleNamespace(buffer=io.BytesIO(b'{"op":"list"}'))
        with patch.object(m, "Path", side_effect=local), patch.object(Path, "stat", stat), \
                patch.object(m.os, "umask"), patch.object(m.os, "execv", side_effect=RuntimeError("legacy")), \
                patch.object(sys, "argv", ["fixture", m.unit, owner, kind, m.engine]), \
                patch.object(sys, "stdin", source), contextlib.redirect_stdout(out):
            m.main()
        return json.loads(out.getvalue())

    def test_list_rejects_unknown_or_missing_helper_without_repair(self):
        on_disk = self.m.root / "access.py"
        self.assertEqual(self.list_request(), [])
        on_disk.write_bytes(b"unexpected build")
        for populated in (False, True):
            if populated:
                self.request("b" * 64)
            with self.assertRaises(SystemExit) as exc:
                self.list_request()
            self.assertEqual(exc.exception.code, 41)
            self.assertEqual(on_disk.read_bytes(), b"unexpected build")
        on_disk.unlink()
        with self.assertRaises(SystemExit) as exc:
            self.list_request()
        self.assertEqual(exc.exception.code, 41)
        self.assertFalse(on_disk.exists())

    def test_read_only_refresh_recognises_current_and_previous_meters(self):
        m = self.m
        self.request("b" * 64)
        target = m.root / "access.py"
        m.PRE_PIN_RTC_METER = m.digest(b"previous")
        m.BROKEN_RTC_METER = m.digest(b"before stats")
        for body in (SOURCE.read_bytes(), b"previous", b"before stats"):
            target.write_bytes(body)
            self.assertTrue(self.list_request()[0]["applied"])
            self.assertEqual(target.read_bytes(), body)
        target.write_bytes(b"old shared room")
        m.LEGACY = {m.digest(target.read_bytes())}
        with self.assertRaisesRegex(RuntimeError, "legacy"):
            self.list_request()
        for kind in ("wg", "awg"):
            target.write_bytes(b"previous")
            with self.assertRaisesRegex(RuntimeError, "legacy"):
                self.list_request(kind)
        self.assertEqual(self.starts, 1)
        self.assertEqual(self.stops, 0)

    def test_changed_engine_cannot_restart_during_quota_revocation(self):
        m = self.m
        key = "b" * 64
        self.request(key, limit=1)
        (m.root / "engine").write_bytes(b"unexpected image")
        m.stats.return_value = {m.digest(bytes.fromhex(key))[:16]: {"up": 1, "down": 0}}
        with self.assertRaises(SystemExit) as exc:
            m.sync(None)
        self.assertEqual(exc.exception.code, 22)
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.ring.exists())
        self.assertTrue((m.root / "meter.failed").exists())
        self.assertFalse(json.loads((m.root / "members.json").read_bytes())[0]["applied"])
        self.assertEqual((self.starts, self.stops), (1, 1))

    def test_missing_engine_cannot_try_restart_on_watch_stop(self):
        self.request("b" * 64)
        (self.m.root / "engine").unlink()
        with self.assertRaises(SystemExit) as exc:
            self.m.sync(None, reset=True)
        self.assertEqual(exc.exception.code, 22)
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.ring.exists())
        self.assertFalse(json.loads((self.m.root / "members.json").read_bytes())[0]["applied"])
        self.assertEqual((self.starts, self.stops), (1, 1))

    def test_one_process_distinct_keys_meter_and_revocation(self):
        a, b = "b" * 64, "c" * 64
        first = self.request(a, limit=100)
        self.assertTrue(first[0]["applied"])
        self.assertEqual(self.starts, 1)
        self.m.stats.return_value = {self.m.digest(bytes.fromhex(a))[:16]: {"up": 25, "down": 30}}
        second = self.request(b)
        self.assertEqual(second[0]["used"], 55)
        self.assertEqual(self.starts, 1)
        config = self.m.root / "room.json"
        self.assertEqual(json.loads(config.read_bytes())["crypto"]["keys_file"], f"/run/{self.m.unit}/room-keys/active")
        self.assertNotIn(self.owner, config.read_text())
        self.assertEqual(self.ring.read_text().splitlines(), [self.owner, a, b])
        self.m.reload_ring.assert_called_once_with(self.ring, self.m.unit + ".service")
        # A hot reload keeps counters alive. Repeated polls must not double bill.
        self.m.stats.return_value = {self.m.digest(bytes.fromhex(a))[:16]: {"up": 36, "down": 32}}
        self.m.sync(None)
        self.m.sync(None)
        self.assertEqual(json.loads((self.m.root / "members.json").read_bytes())[0]["used"], 68)
        self.assertEqual(self.starts, 1)
        self.m.stats.return_value = {self.m.digest(bytes.fromhex(a))[:16]: {"up": 42, "down": 58}}
        self.m.sync(None)
        users = json.loads((self.m.root / "members.json").read_bytes())
        self.assertFalse(users[0]["applied"])
        self.assertEqual(users[0]["used"], 100)
        self.assertEqual(users[1]["used"], 0)
        self.assertEqual(self.ring.read_text().splitlines(), [self.owner, b])
        self.m.stats.return_value = {}
        self.request(b, enabled=False, op="update")
        self.assertEqual(self.starts, 1)
        self.assertEqual(self.m.reload_ring.call_count, 3)
        self.assertEqual(self.ring.read_text().splitlines(), [self.owner])
        self.assertEqual((self.m.root / "config").read_text(), self.original)

    def test_reload_without_ack_restarts_and_keeps_quota(self):
        a = "b" * 64
        self.request(a)
        self.m.stats.return_value = {self.m.digest(bytes.fromhex(a))[:16]: {"up": 5, "down": 2}}
        self.m.reload_ring.return_value = False
        self.request("c" * 64)
        self.assertEqual(self.starts, 2)
        self.m.stats.return_value = {self.m.digest(bytes.fromhex(a))[:16]: {"up": 3, "down": 1}}
        self.m.sync(None)
        self.assertEqual(json.loads((self.m.root / "members.json").read_bytes())[0]["used"], 11)

    def test_reload_requires_read_of_the_new_key_file(self):
        m = load_members()
        m.run = Mock()
        api = Mock()
        api.inotify_init1.return_value = 31
        api.inotify_add_watch.return_value = 9
        with patch("ctypes.CDLL", return_value=api), patch.object(os, "O_CLOEXEC", 1, create=True), \
                patch.object(os, "O_NONBLOCK", 2, create=True), patch.object(os, "close") as close, \
                patch.object(os, "read") as read, patch("select.select", return_value=([31], [], [])) as wait:
            read.return_value = struct.pack("=iIII", 9, 0x10, 0, 0)
            self.assertTrue(m.reload_ring(self.ring, "example.service"))
            api.inotify_add_watch.assert_called_once_with(31, os.fsencode(self.ring), 0x10)
            m.run.assert_called_once_with("systemctl", "kill", "--signal=SIGHUP", "example.service")
            read.return_value = struct.pack("=iIII", 9, 0x8000, 0, 0)  # IN_IGNORED
            self.assertFalse(m.reload_ring(self.ring, "example.service"))
            wait.return_value = ([], [], [])
            self.assertFalse(m.reload_ring(self.ring, "example.service"))
            self.assertEqual(close.call_count, 3)

    def test_modified_key_file_restores_original_service(self):
        self.request("b" * 64)
        self.ring.write_text("0" * 64)
        with self.assertRaises(SystemExit):
            self.m.sync(None)
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.ring.exists())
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

    def test_status_uses_runtime_meter_and_never_relays_arbitrary_fields(self):
        self.m.stats.return_value = "connecting"
        self.assertEqual(self.m.room_link(), "connecting")
        self.m.stats.assert_called_once_with(18808, link_only=True)
        self.request("b" * 64)
        self.m.stats.return_value = "up"
        self.assertEqual(self.m.room_link(), "up")
        self.m.stats.return_value = "up\nkey=secret"
        self.assertEqual(self.m.room_link(), "unknown")
        self.m.stats.reset_mock()
        (self.m.root / "room.json").write_text(self.original.replace("127.0.0.1", "192.0.2.1"))
        self.assertEqual(self.m.room_link(), "unknown")
        self.m.stats.assert_not_called()

    def test_temporary_stats_gap_keeps_room_and_counts_usage_once(self):
        key = "b" * 64
        self.request(key)
        bucket = {self.m.digest(bytes.fromhex(key))[:16]: {"up": 20, "down": 12}}
        self.m.stats.side_effect = [OSError(), OSError(), bucket, bucket]
        self.m.sync(None)
        self.m.sync(None)
        self.assertEqual(self.starts, 1)
        self.assertTrue(self.dropin.exists())
        self.assertFalse((self.m.root / "meter.failed").exists())
        member = json.loads((self.m.root / "members.json").read_bytes())[0]
        self.assertTrue(member["applied"])
        self.assertEqual(member["used"], 32)

    def test_malformed_stats_suspend_access_without_retry(self):
        self.request("b" * 64)
        self.m.stats.reset_mock()
        self.m.stats.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.m.sync(None)
        self.assertEqual(self.m.stats.call_count, 1)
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
        self.assertFalse(self.ring.exists())


if __name__ == "__main__":
    unittest.main()
