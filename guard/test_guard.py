"""python -m unittest test_guard   (never changes the firewall)"""
import json
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

import guard_cloud as cloud
import guard_core as core

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "raddr pid")
RU, US, IN = "77.88.8.8", "8.8.8.8", "49.36.1.1"


class GuardTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.store = core.Store(self.dir / "s.json")
        self.store.data["home"] = "IN"

    def judge(self, ip, strict=False, listed=False, signed=True, path=r"C:\Program Files\a.exe"):
        return core.judge(core.Event(ip, 443, "a.exe", path, 1), "IN", strict, listed, signed)

    def test_levels(self):
        self.assertEqual(self.judge(IN, signed=False).level, "ok")
        self.assertEqual(self.judge(RU).level, "notice")
        self.assertFalse(self.judge(RU).ask)
        self.assertFalse(self.judge(RU, signed=None).ask)
        self.assertEqual(self.judge(RU, signed=False).level, "warning")
        self.assertEqual(self.judge(US, strict=True).level, "warning")
        self.assertEqual(self.judge(IN, listed=True).level, "danger")
        self.assertIn("malware often hides", " ".join(self.judge(RU, signed=False, path=r"C:\U\AppData\x.exe").reasons))

    def poll(self, conns, listed=()):
        blocklist = core.BlockList(self.dir / "b.txt")
        blocklist.addresses = set(listed)
        signatures = mock.Mock(signed=mock.Mock(return_value=False))
        monitor = core.Monitor(self.store, blocklist, signatures)
        process = mock.Mock(**{"name.return_value": "x.exe", "exe.return_value": r"C:\Temp\x.exe"})
        with mock.patch.object(core.psutil, "net_connections", return_value=conns), \
                mock.patch.object(core.psutil, "Process", return_value=process):
            return monitor.poll(), monitor.poll()

    def test_poll_skips_local_and_repeats(self):
        first, second = self.poll([Conn(Addr(RU, 443), 5), Conn(Addr("::ffff:" + RU, 80), 5),
                                   Conn(Addr("192.168.1.4", 80), 5), Conn(Addr("127.0.0.1", 80), 5), Conn((), 5)])
        self.assertEqual([(e.ip, e.level) for e in first], [(RU, "warning")])
        self.assertEqual(second, [])

    def test_allowed_program_is_quiet_unless_address_is_listed(self):
        self.store.allow("allowed_programs", r"c:\temp\x.exe")
        self.assertFalse(self.poll([Conn(Addr(RU, 443), 5)])[0][0].ask)
        self.assertEqual(self.poll([Conn(Addr(RU, 443), 5)], listed=[RU])[0][0].level, "danger")

    def test_block_command_only_accepts_public_addresses(self):
        command = core.block_command(RU)
        self.assertEqual(command.count(f"action=block remoteip={RU}"), 2)
        for bad in ('1.1.1.1" & calc', "192.168.1.1", "127.0.0.1", "any", "0.0.0.0/0", ""):
            with self.assertRaises(ValueError):
                core.block_command(bad)

    def test_declined_prompt_is_reported_as_not_blocked(self):
        with mock.patch.object(core, "is_blocked", return_value=False), \
                mock.patch.object(core, "run_as_admin", return_value=False):
            self.assertFalse(core.change_block(RU, True))

    def test_blocklist_parsing(self):
        b = core.BlockList(self.dir / "b.txt")
        b.parse("# c\n5.6.7.8\n45.9.20.0/24\n10.0.0.0/8\n0.0.0.0/0\njunk\n")
        self.assertTrue("5.6.7.8" in b and "45.9.20.77" in b)
        self.assertFalse("10.1.1.1" in b or US in b)

    def test_settings_survive_restart_and_damage(self):
        self.store.allow("allowed_ips", RU)
        self.assertEqual(core.Store(self.store.path).data["allowed_ips"], [RU])
        self.store.path.write_text(json.dumps({"allowed_ips": "oops", "strict": True}))
        again = core.Store(self.store.path)
        self.assertEqual((again.data["allowed_ips"], again.data["strict"]), ([], True))

    # ---------------------------------------------------------------- remote-access programs
    def remote(self, processes, conns=(), versions=(), watch=None):
        watch = watch or core.RemoteWatch(self.store)
        procs = [mock.Mock(pid=pid, info={"pid": pid, "name": name, "exe": exe}) for pid, name, exe in processes]
        with mock.patch.object(core.psutil, "process_iter", return_value=procs), \
                mock.patch.object(core.psutil, "net_connections", return_value=list(conns)), \
                mock.patch.object(core, "file_version_strings", return_value=list(versions)):
            return watch, watch.poll()

    def test_remote_tools_by_name(self):
        for name, tool in (("AnyDesk.exe", "AnyDesk"), ("UltraViewer_Desktop.exe", "UltraViewer"),
                           ("TeamViewer_Service.exe", "TeamViewer"), ("quickassist.exe", "Quick Assist"),
                           ("rustdesk.exe", "RustDesk"), ("tvnserver.exe", "VNC")):
            events = self.remote([(5, name, "C:\\x\\" + name)])[1]
            self.assertEqual([(e.tool, e.level, e.ask) for e in events], [(tool, "warning", True)], name)
        for name in ("chrome.exe", "explorer.exe", "svchost.exe", "msrating.exe", "Code.exe"):
            self.assertEqual(self.remote([(5, name, "C:\\x\\" + name)])[1], [], name)

    def test_renamed_tool_is_danger(self):
        event = self.remote([(5, "invoice.exe", r"C:\x\invoice.exe")], versions=["AnyDesk"])[1][0]
        self.assertEqual((event.tool, event.level), ("AnyDesk", "danger"))

    def test_asked_once_per_run_and_always_allow(self):
        anydesk = [(5, "AnyDesk.exe", r"C:\x\AnyDesk.exe"), (6, "AnyDesk.exe", r"C:\x\AnyDesk.exe")]
        watch, first = self.remote(anydesk)
        self.assertEqual(len(first), 1)
        self.assertEqual(self.remote(anydesk, watch=watch)[1], [])
        self.remote([], watch=watch)
        self.assertEqual(len(self.remote(anydesk, watch=watch)[1]), 1)
        self.store.allow("allowed_programs", r"c:\x\anydesk.exe")
        self.assertFalse(self.remote(anydesk)[1][0].ask)

    def test_incoming_remote_desktop(self):
        def conn(port, status="ESTABLISHED"):
            return mock.Mock(laddr=Addr("192.168.1.2", port), raddr=Addr("192.168.1.9", 50000), pid=9, status=status)
        self.assertEqual([e.kind for e in self.remote([], [conn(3389)])[1]], ["rdp"])
        self.assertEqual(self.remote([], [conn(443), conn(3389, "TIME_WAIT")])[1], [])

    def test_program_path_cannot_inject(self):
        for bad in ('C:\\a" & calc & ".exe', r"C:\%TEMP%\a.exe", "a.exe", r"C:\missing\a.exe"):
            with self.assertRaises(ValueError):
                core.check_program_path(bad)
        with self.assertRaises(ValueError):
            core.unblock_command('program C:\\a" & calc')

    # ---------------------------------------------------------------- website account
    def test_server_address_rules(self):
        self.assertEqual(cloud.clean_server("example.com/login?x=1"), "https://example.com")
        self.assertEqual(cloud.clean_server("127.0.0.1:8000"), "http://127.0.0.1:8000")
        for bad in ("http://example.com", "ftp://example.com", "https://user:pw@example.com", "", "https://a:99999"):
            with self.assertRaises(cloud.CloudError):
                cloud.clean_server(bad)

    def test_token_is_encrypted_on_disk(self):
        c = cloud.Cloud(self.dir / "account.bin")
        with mock.patch.object(c, "_call", return_value=(200, {"username": "alice", "token": "mfd_secret"})):
            self.assertTrue(c.poll({"device_code": "x", "server": "https://example.com"}))
        self.assertNotIn(b"mfd_secret", c.path.read_bytes())
        self.assertEqual(cloud.Cloud(c.path).token, "mfd_secret")
        c.path.write_bytes(b"damaged")
        self.assertFalse(cloud.Cloud(c.path).signed_in)


if __name__ == "__main__":
    unittest.main()
