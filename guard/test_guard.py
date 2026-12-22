"""python -m unittest test_guard   (never changes the firewall)"""
import json
import shutil
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

import guard_cloud as cloud
import guard_core as core
import guard_watch as watch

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


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)

    # ---------------------------------------------------------------- downloads
    def test_only_new_and_finished_downloads(self):
        (self.dir / "old.exe").write_bytes(b"MZ")
        w = watch.DownloadWatch((".exe", ".apk"), str(self.dir))
        self.assertEqual(w.poll(), [])
        new = self.dir / "New.EXE"
        new.write_bytes(b"MZ")
        (self.dir / "photo.jpg").write_bytes(b"x")
        (self.dir / "folder.exe").mkdir()
        self.assertEqual(w.poll(), [])
        new.write_bytes(b"MZ more")  # still downloading
        self.assertEqual(w.poll(), [])
        self.assertEqual(w.poll(), [str(new)])
        self.assertEqual(w.poll(), [])
        new.write_bytes(b"a different file")
        self.assertEqual([w.poll(), w.poll()], [[], [str(new)]])
        w.reset()  # switched off and on: what is there now is not uploaded
        (self.dir / "later.apk").write_bytes(b"PK")
        self.assertEqual([w.poll(), w.poll(), w.poll()], [[], [], []])

    def test_recycle_refuses_a_replaced_file(self):
        path = self.dir / "a.exe"
        path.write_bytes(b"scanned")
        before = watch.stamp(str(path))
        path.write_bytes(b"another file")
        with mock.patch.object(watch.ctypes.windll.shell32, "SHFileOperationW") as remove:
            self.assertFalse(watch.recycle(str(path), before))
            self.assertFalse(watch.recycle("a.exe", before))
            remove.assert_not_called()
        self.assertTrue(path.exists())

    # ---------------------------------------------------------------- startup
    def test_program_in_a_command_line(self):
        folder = self.dir / "My App"
        folder.mkdir()
        exe = folder / "run.exe"
        exe.write_bytes(b"MZ")
        for command in (f'"{exe}" /background', f"{exe} /background", str(exe)[:-4] + " -x", f"\\??\\{exe}"):
            self.assertEqual(watch.program_of(command).lower(), str(exe).lower(), command)
        self.assertTrue(watch.program_of("rundll32.exe a.dll,Start").lower().endswith("system32\\rundll32.exe"))
        self.assertTrue(watch.program_of(r"\SystemRoot\System32\cmd.exe").lower().endswith("windows\\system32\\cmd.exe"))

    def test_startup_judgement(self):
        exe = self.dir / "a.exe"
        exe.write_bytes(b"MZ")

        def level(path, signed, name="x"):
            return watch.assess(watch.StartupItem(name, "Registry", str(path), str(path)), signed, "Someone").level
        self.assertEqual([level(exe, True), level(exe, False), level(exe, None)], ["ok", "warning", "notice"])
        self.assertEqual(level(self.dir / "missing.exe", None), "notice")
        self.assertEqual(level(core.SYSTEM32 / "mshta.exe", True), "warning")
        self.assertEqual(level(exe, True, "AnyDesk"), "warning")

    def test_new_startup_entry_is_reported_once(self):
        exe = self.dir / "a.exe"
        exe.write_bytes(b"MZ")
        signatures = mock.Mock()
        signatures.details.return_value = (False, "")
        entry = watch.StartupItem("Updater", "Registry", str(exe))
        w = watch.StartupWatch(signatures)
        with mock.patch.object(watch, "quick_items", side_effect=[[], [entry], [entry]]):
            self.assertEqual(w.poll(), [])
            events = w.poll()
            self.assertEqual([(e.kind, e.program, e.ask) for e in events], [("startup", "Updater", True)])
            self.assertEqual(w.poll(), [])

    def test_real_startup_list_can_be_read(self):
        self.assertIsInstance(watch.quick_items(), list)

    # ---------------------------------------------------------------- bank page during remote access
    def test_bank_page_during_remote_access(self):
        tool = core.Event("", 0, "AnyDesk.exe", r"C:\x\AnyDesk.exe", 5, kind="remote", tool="AnyDesk")
        w = watch.BankWatch()
        with mock.patch.object(watch, "browser_titles", return_value=["News", "HDFC Bank NetBanking - Chrome"]) as titles:
            self.assertEqual(w.poll([], 0), [])
            titles.assert_not_called()  # titles are not even read without remote access
            self.assertEqual([(e.kind, e.level, e.tool) for e in w.poll([tool], 0)], [("screen", "danger", "AnyDesk")])
            self.assertNotIn("HDFC", repr(w.poll([tool], 700)) + repr(w.__dict__))
            self.assertEqual(w.poll([tool], 1000), [])
            self.assertEqual(len(w.poll([tool], 2000)), 1)
        with mock.patch.object(watch, "browser_titles", return_value=["River bank walks", "Inbox"]):
            self.assertEqual(w.poll([tool], 9000), [])

    def test_both_new_uploads_and_title_reading_are_off_at_first(self):
        data = core.Store(self.dir / "s.json").data
        self.assertEqual((data["downloads"], data["banking"]), (False, False))

    def test_signature_details_of_many_files(self):
        plain = self.dir / "plain & 'quoted' (1).exe"
        plain.write_bytes(b"MZ")
        signed = str(core.SYSTEM32 / "notepad.exe")
        s = core.Signatures()
        s.load_many([str(plain), signed, str(self.dir / "missing.exe")])
        self.assertEqual(len(s._cache), 2)
        self.assertEqual(s.details(signed)[0], True)
        self.assertIn("Microsoft", s.details(signed)[1])
        self.assertIn(s.details(str(plain)), [(False, ""), (None, "")])


if __name__ == "__main__":
    unittest.main()
