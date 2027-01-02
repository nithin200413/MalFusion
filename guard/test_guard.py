"""python -m unittest test_guard   (never changes the firewall)"""
import builtins
import hashlib
import http.client
import io
import json
import shutil
import socket
import socketserver
import subprocess
import symtable
import sys
import tempfile
import threading
import time
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

import guard_cloud as cloud
import guard_address as address
import guard_alerts as alerts
import guard_ask as asking
import guard_core as core
import guard_install as setup
import guard_links as links
import guard_os
import guard_update as update
import guard_watch as watch
from guard_os import winreg

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "raddr pid")
on_windows = unittest.skipUnless(guard_os.WINDOWS, "needs Windows")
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
        store = core.Store(self.dir / "s.json")
        store.data["home"] = "IN"
        signatures = mock.Mock(**{"known.return_value": False})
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
        watch = watch or core.RemoteWatch(self.store, core.SessionLogs({}))
        procs = [mock.Mock(pid=pid, info={"pid": pid, "name": name, "exe": exe}) for pid, name, exe in processes]
        with mock.patch.object(core.psutil, "process_iter", return_value=procs), \
                mock.patch.object(core.psutil, "net_connections", return_value=list(conns)), \
                mock.patch.object(core, "file_version_strings", return_value=list(versions)):
            return watch, watch.poll()

    def test_remote_tools_by_name(self):
        for name, tool in (("AnyDesk.exe", "AnyDesk"), ("UltraViewer_Desktop.exe", "UltraViewer"),
                           ("TeamViewer_Service.exe", "TeamViewer"), ("quickassist.exe", "Quick Assist"),
                           ("tvnserver.exe", "VNC")):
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

    def session_watch(self, tool, name):
        pattern = core.SESSION_LOGS[tool][0]
        log = self.dir / name
        return log, core.RemoteWatch(self.store, core.SessionLogs({tool: (pattern, [str(log)])}))

    @mock.patch.object(core.RemoteWatch, "_started", staticmethod(lambda _pid: time.time() + 60))  # started after the old lines were written
    def test_only_an_incoming_session_asks(self):
        old = "13/11/2026 5.23.31 PM|11111111|OLD|RandomPass|1.2.3.4\r\n"
        for tool, name, exe, before, line, who in (
                ("UltraViewer", "in.txt", "UltraViewer_Desktop.exe", old,
                 "23/12/2026 5.00.00 PM|22222222|RAVI|RandomPass|1.2.3.4", "RAVI (UltraViewer ID 22222222)"),
                ("AnyDesk", "ad.trace", "AnyDesk.exe", "info lsvc anynet.any_socket - Accept request from 111 (via relay).\n",
                 "info lsvc anynet.any_socket - Accept request from 222333444 (via relay).\n", "AnyDesk ID 222333444")):
            log, w = self.session_watch(tool, name)
            log.write_text(before, newline="")
            running = [(5, exe, "C:\\x\\" + exe)]
            self.assertEqual([(e.level, e.ask) for e in self.remote(running, watch=w)[1]], [("notice", False)], tool)
            with log.open("a", newline="") as f:
                f.write("info app.service - Creating an IPC accept socket.\n")
            self.assertEqual(self.remote(running, watch=w)[1], [], tool)
            with log.open("a", newline="") as f:
                f.write(line)
            events = self.remote(running, watch=w)[1]
            self.assertEqual([(e.kind, e.level, e.live, e.path) for e in events],
                             [("remote", "danger", True, "C:\\x\\" + exe)], tool)
            self.assertTrue(events[0].reasons[0].startswith(who), events[0].reasons)
            self.assertEqual(self.remote(running, watch=w)[1], [], tool)
            log.write_text(line, newline="")  # the program started a new, shorter log
            self.assertEqual(len(self.remote(running, watch=w)[1]), 1, tool)
            self.store.allow("allowed_programs", ("C:\\x\\" + exe).lower())
            with log.open("a", newline="") as f:
                f.write("\n" + line)
            self.assertEqual([e.ask for e in self.remote(running, watch=w)[1]], [False], tool)

    def test_rustdesk_asks_when_its_session_process_starts(self):
        w = core.RemoteWatch(self.store, core.SessionLogs({}))
        server, session = (5, "rustdesk.exe", r"C:\x\rustdesk.exe"), (6, "rustdesk.exe", r"C:\x\rustdesk.exe")
        with mock.patch.object(w, "_session_process", lambda tool, pid: pid == 6):
            self.assertEqual([(e.level, e.live) for e in self.remote([server], watch=w)[1]], [("notice", False)])
            events = self.remote([server, session], watch=w)[1]
            self.assertEqual([(e.level, e.live, e.tool) for e in events], [("danger", True, "RustDesk")])
            self.assertEqual(self.remote([server, session], watch=w)[1], [])
            self.remote([server], watch=w)
            self.assertEqual(len(self.remote([server, session], watch=w)[1]), 1)

    def test_session_that_was_open_before_guard_started(self):
        begun = "info 2026-11-17 14:30:44.522 lsvc anynet.any_socket - Accept request from 222333444 (via relay).\n"
        opened, closed = "info lctrl ad_app.control - Session count: (1, 1).\n", "info lctrl ad_app.control - Session count: (0, 0).\n"
        at = core.datetime(2026, 11, 17, 14, 30, 44, tzinfo=core.timezone.utc).timestamp()
        for text, started, found in ((begun + closed + opened, at - 60, 1), (begun + opened + closed, at - 60, 0), (begun + opened, at + 60, 0)):
            log, w = self.session_watch("AnyDesk", "ad.trace")
            log.write_text(text)
            with mock.patch.object(w, "_started", return_value=started):
                live = [e for e in self.remote([(5, "AnyDesk.exe", r"C:\x\AnyDesk.exe")], watch=w)[1] if e.live]
            self.assertEqual(len(live), found, text)
            self.assertTrue(all("already connected" in e.reasons[0] for e in live))
        log, w = self.session_watch("UltraViewer", "in.txt")
        end = self.dir / "end.log"
        log.write_text("23/12/2026 5.00.00 PM|22222222|RAVI|RandomPass|1.2.3.4\n")
        for offset, found in ((-50, "RAVI (UltraViewer ID 22222222)"), (50, "")):
            end.write_text("x")
            stamp = log.stat().st_mtime + offset
            core.os.utime(end, (stamp, stamp))
            with mock.patch.object(core, "ULTRAVIEWER_ENDS", [end]):
                self.assertEqual(w.logs.open_session("UltraViewer", log.stat().st_mtime - 100), found)
                self.assertEqual(w.logs.open_session("UltraViewer", log.stat().st_mtime + 100), "")

    def test_half_written_log_line_is_read_again(self):
        log, w = self.session_watch("AnyDesk", "ad.trace")
        running = [(5, "AnyDesk.exe", r"C:\x\AnyDesk.exe")]
        self.remote(running, watch=w)  # no log file yet
        log.write_text("info - Accept requ")
        self.assertEqual(self.remote(running, watch=w)[1], [])
        log.write_text("info - Accept request from 222333444 (via relay).\n")
        self.assertEqual(len(self.remote(running, watch=w)[1]), 1)

    def test_renamed_tool_is_danger_even_with_a_log(self):
        _, w = self.session_watch("AnyDesk", "ad.trace")
        event = self.remote([(5, "invoice.exe", r"C:\x\invoice.exe")], versions=["AnyDesk"], watch=w)[1][0]
        self.assertEqual(event.level, "danger")

    def test_screen_sharing_website(self):
        w = watch.ShareWatch(self.store)

        def poll(*titles):
            found = [(1, t, "chrome.exe", 7) for t in titles if watch.SHARING.search(t)]
            with mock.patch.object(watch, "browser_windows", return_value=found):
                return w.poll()
        bar = "meet.google.com is sharing your screen."
        self.assertEqual(poll("Meet - abc-defg-hij - Google Chrome"), [])  # only joined
        self.assertEqual(poll("evil is sharing your screen. - Google Chrome"), [])  # a page title
        self.assertEqual([(e.kind, e.tool, e.ask) for e in poll(bar)], [("share", "meet.google.com", True)])
        self.assertEqual(poll(bar), [])
        poll()
        self.assertEqual(len(poll("https://meet.google.com is sharing a window.")), 1)
        poll()
        self.store.allow("allowed_programs", watch.SHARE_MARK + "meet.google.com")
        self.assertFalse(poll(bar)[0].ask)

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

    @on_windows
    def test_token_is_encrypted_on_disk(self):
        c = cloud.Cloud(self.dir / "account.bin")
        with mock.patch.object(c, "_call", return_value=(200, {"username": "alice", "token": "mfd_secret"})):
            self.assertTrue(c.poll({"device_code": "x", "server": "https://example.com"}))
        self.assertNotIn(b"mfd_secret", c.path.read_bytes())
        self.assertEqual(cloud.Cloud(c.path).token, "mfd_secret")
        c.path.write_bytes(b"damaged")
        self.assertFalse(cloud.Cloud(c.path).signed_in)


    def test_sign_in_that_ended_on_the_website(self):
        c = cloud.Cloud(self.dir / "account.bin")
        c.server, c.username, c.token = "https://example.com", "alice", "mfd_secret"
        gone = cloud.urllib.error.HTTPError("u", 401, "", {}, io.BytesIO(b'{"error": "The sign-in ended."}'))
        for problem, reason, signed_in in ((cloud.urllib.error.URLError("offline"), "", True), (gone, "The sign-in ended.", False)):
            with mock.patch.object(c._opener, "open", side_effect=problem):
                self.assertEqual(c.ended(), reason)
            self.assertEqual(c.signed_in, signed_in)

    def test_no_file_hides_a_library(self):
        """Guard and its build search the scanner folder first, so a file there must not have the name of a library that Guard uses."""
        folders = Path(core.__file__).parent, Path(core.remote_tools.__file__).parent
        ours = {file.stem for folder in folders for file in folder.glob("*.py")}
        self.assertEqual(ours & {*sys.stdlib_module_names, "packaging", "customtkinter", "darkdetect", "psutil", "pystray", "PIL", "six"}, set())

    def test_no_undefined_names(self):
        """The window (guard_app.py) is not opened by these tests, so a missing import there would only show in the .exe."""
        def names(table):
            yield from (s.get_name() for s in table.get_symbols() if s.is_global() and s.is_referenced())
            for child in table.get_children():
                yield from names(child)
        for file in Path(core.__file__).parent.glob("guard_*.py"):
            table = symtable.symtable(file.read_text(encoding="utf-8"), file.name, "exec")
            known = {s.get_name() for s in table.get_symbols() if s.is_assigned() or s.is_imported() or s.is_namespace()}
            self.assertEqual(set(names(table)) - known - set(dir(builtins)) - {"__file__", "__name__"}, set(), file.name)

    def test_registry_double_behaves_like_the_real_one(self):
        def run(reg):
            root, path, seen = reg.HKEY_CURRENT_USER, r"Software\MalFusionGuardTest\Double", []
            with reg.CreateKey(root, path) as key:
                reg.SetValueEx(key, "a", 0, reg.REG_SZ, "1")
                reg.SetValueEx(key, "b", 0, reg.REG_DWORD, 2)
            with reg.OpenKey(root, path.upper(), 0, reg.KEY_READ | reg.KEY_SET_VALUE) as key:
                seen += [reg.QueryValueEx(key, "a"), reg.QueryInfoKey(key)[1], [reg.EnumValue(key, i) for i in range(2)]]
                reg.DeleteValue(key, "a")
                for call in (reg.QueryValueEx, reg.DeleteValue):
                    with self.assertRaises(FileNotFoundError):
                        call(key, "a")
            reg.DeleteKey(root, path)
            for call in (reg.OpenKey, reg.DeleteKey):
                with self.assertRaises(FileNotFoundError):
                    call(root, path)
            return seen
        double = run(guard_os.FakeRegistry())
        if guard_os.WINDOWS:
            self.addCleanup(winreg.DeleteKey, winreg.HKEY_CURRENT_USER, r"Software\MalFusionGuardTest")
            self.assertEqual(run(winreg), double)


class AlertTests(unittest.TestCase):
    """When an alert opens and when it does not. Each of these once went wrong or depended on chance."""

    def setUp(self):
        self.time, self.start = 1_000_000.0, 999_000.0  # now, and when the program was started
        self.center = alerts.AlertCenter(lambda name, path: self.start, lambda: self.time)

    @staticmethod
    def event(ip=RU, program="a.exe", level="warning", kind="address", tool="", live=False):
        return core.Event(ip, 443, program, "C:\\x\\" + program, 1, level=level, kind=kind, tool=tool, live=live)

    def test_open_alerts_do_not_wait_for_each_other(self):
        first, visitor = self.event(), self.event("", "AnyDesk.exe", "danger", "remote", "AnyDesk", True)
        link = self.event("", "unl.one", "danger", "link", "unl.one")
        self.assertEqual([self.center.offer(e) for e in (first, link, visitor)], ["", "", ""])
        self.assertEqual(self.center.open, [visitor, link, first])  # all open, the most urgent first

    def test_same_program_joins_its_open_alert(self):
        first = self.event()
        self.center.offer(first)
        self.assertIn("open alert", self.center.offer(self.event(US)))
        self.assertEqual((len(self.center.open), self.center.more[first.event_id]), (1, {US}))
        self.assertEqual(self.center.offer(self.event(US, level="danger")), "")  # a known malicious server always has its own

    def test_allow_this_time_ends(self):
        first = self.event()
        self.center.offer(first)
        self.center.answer(first, "allowed")
        self.assertIn("You allowed it at", self.center.offer(self.event(US)))
        self.time += alerts.ALLOW_SECONDS + 1
        self.assertIn("until the program closes", self.center.offer(self.event(US)))
        self.start = self.time  # closed and started again
        self.assertEqual(self.center.offer(self.event(US)), "")

    def test_blocking_one_address_does_not_silence_the_program(self):
        first = self.event()
        self.center.offer(first)
        self.center.answer(first, "blocked")
        self.assertEqual(self.center.offer(self.event(US)), "")

    def test_later_comes_back_while_it_goes_on(self):
        first, other = self.event(), self.event(US, "b.exe")
        for event in (first, other):
            self.center.offer(event)
            self.center.answer(event, "later")
        self.assertIn("Put aside", self.center.offer(self.event(US)))
        self.assertEqual((self.center.due(lambda e: True), self.center.open), ([], []))
        self.time += alerts.LATER_SECONDS
        self.assertEqual(self.center.due(lambda e: e is first), [other])  # the other one ended by itself
        self.assertEqual(self.center.open, [first])

    def test_every_visitor_and_link_is_a_new_alert(self):
        for make in (lambda: self.event("", "AnyDesk.exe", "danger", "remote", "AnyDesk", True),
                     lambda: self.event("", "chrome.exe", "warning", "share", "meet.google.com"),
                     lambda: self.event("", "bit.ly", "warning", "link", "bit.ly")):
            for choice in ("allowed", "blocked", "later", "allowed"):
                event = make()
                self.assertEqual(self.center.offer(event), "", event.kind)
                self.center.answer(event, choice)

    def test_put_aside_can_be_opened_again(self):
        first = self.event()
        self.center.offer(first)
        self.center.answer(first, "later")
        self.assertTrue(self.center.reopen(first.event_id))
        self.assertEqual((self.center.open, self.center.waiting()), ([first], 1))
        self.assertFalse(self.center.reopen("unknown"))


class SignatureTests(unittest.TestCase):
    def test_answers_of_windows(self):
        out = "Valid|Microsoft\nUnknownError|Self Made\nUnknownError|\nNotSigned|\nHashMismatch|Someone\n"
        with mock.patch.object(core.subprocess, "run", return_value=mock.Mock(stdout=out)):
            self.assertEqual(core.Signatures._check(list("abcde")),
                             [(True, "Microsoft"), (False, ""), (None, ""), (False, ""), (False, "")])


class MonitorTests(unittest.TestCase):
    """The connection check never waits, never forgets a failed signature check, and looks again later."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = core.Store(Path(folder.name) / "s.json")
        self.store.data["home"] = "IN"
        self.program = Path(folder.name) / "x.exe"
        self.program.write_bytes(b"x")
        self.blocklist, self.signatures = core.BlockList(Path(folder.name) / "b.txt"), core.Signatures()
        self.monitor = core.Monitor(self.store, self.blocklist, self.signatures)
        process = mock.Mock(**{"name.return_value": "x.exe", "exe.return_value": str(self.program)})
        for target, name, value in ((core.psutil, "net_connections", lambda kind: [Conn(Addr(RU, 443), 5)]), (core.psutil, "Process", lambda pid: process)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_failed_signature_check_is_repeated(self):
        answers = [(None, ""), (None, ""), (False, "")]
        with mock.patch.object(core.Signatures, "_check", side_effect=lambda paths: [answers.pop(0)]) as check, \
                mock.patch.object(core.Signatures, "UNSURE_SECONDS", 0):
            self.assertEqual(self.monitor.poll(), [])
            check.assert_not_called()  # poll() itself never starts PowerShell
            self.assertEqual([self.monitor.settle(), self.monitor.settle()], [[], []])
            self.assertEqual([e.level for e in self.monitor.settle()], ["warning"])
            self.assertEqual(self.monitor.settle(), [])

    def test_signature_that_cannot_be_read_is_listed_in_the_end(self):
        with mock.patch.object(core.Signatures, "_check", side_effect=lambda paths: [(None, "")]), \
                mock.patch.object(core.Signatures, "UNSURE_SECONDS", 0):
            self.monitor.poll()
            found = [e for _ in range(core.Monitor.TRIES) for e in self.monitor.settle()]
        self.assertEqual([e.level for e in found], ["notice"])
        self.assertIn("could not be checked", found[0].reasons[-1])

    def test_seen_again_after_a_while_and_when_newly_listed(self):
        self.signatures._cache[self.signatures._key(str(self.program))] = (False, "")
        self.assertEqual([len(self.monitor.poll()), len(self.monitor.poll())], [1, 0])
        self.blocklist.parse(RU)
        self.assertEqual([e.level for e in self.monitor.poll()], ["danger"])
        self.assertEqual(self.monitor.poll(), [])
        for seen in self.monitor.seen.values():
            seen.last -= core.Monitor.FORGET_SECONDS
        self.assertEqual(len(self.monitor.poll()), 1)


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
        with mock.patch.object(watch.windll.shell32, "SHFileOperationW") as remove:
            self.assertFalse(watch.recycle(str(path), before))
            self.assertFalse(watch.recycle("a.exe", before))
            remove.assert_not_called()
        self.assertTrue(path.exists())

    # ---------------------------------------------------------------- startup
    @on_windows
    def test_program_in_a_command_line(self):
        folder = self.dir / "My App"
        folder.mkdir()
        exe = folder / "run.exe"
        exe.write_bytes(b"MZ")
        for command in (f'"{exe}" /background', f"{exe} /background", str(exe)[:-4] + " -x", f"\\??\\{exe}"):
            self.assertEqual(watch.program_of(command).lower(), str(exe).lower(), command)
        self.assertTrue(watch.program_of("rundll32.exe a.dll,Start").lower().endswith("system32\\rundll32.exe"))
        self.assertTrue(watch.program_of(r"\SystemRoot\System32\cmd.exe").lower().endswith("windows\\system32\\cmd.exe"))

    @on_windows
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

    # ---------------------------------------------------------------- the refused link in the address bar
    def test_refused_link_from_the_address_bar(self):
        find = address.match
        self.assertEqual(find(["", "Search", "unl.one/2aPZR.gif"], "unl.one"), "https://unl.one/2aPZR.gif")
        self.assertEqual(find(["https://www.grabify.link/A?b=1#c"], "grabify.link"), "https://grabify.link/A?b=1#c")
        self.assertEqual(find(["grabify.link/A"], "www.grabify.link"), "https://www.grabify.link/A")
        self.assertEqual(find(["disc\u00f6rd.com/x"], "xn--discrd-zxa.com"), "https://xn--discrd-zxa.com/x")
        for other in ("mail.example.com/unl.one/x", "unl.one.evil.com/x", "unl.one@evil.com/x", "a unl.one/x", "http://unl.one/x",
                      "xunl.one/x", "unl.one:8443/x", "what is unl.one"):
            self.assertEqual(find([other], "unl.one"), "", other)
        answers = iter([["old.example/"], ["unl.one/x"]])
        self.assertEqual(address.refused_link("unl.one", lambda: next(answers), 0), "https://unl.one/x")
        self.assertEqual(address.refused_link("unl.one", mock.Mock(side_effect=OSError), 0), "")

    def test_settings_of_an_older_version_are_kept(self):
        path = self.dir / "old.json"
        path.write_text(json.dumps({"home": "IN", "server": "https://old.example", "strict": True, "banking": True, "auto_update": False,
                                    "allowed_sites": ["bit.ly"]}), encoding="utf-8")
        store = core.Store(path)
        store.save()
        again = core.Store(path).data
        self.assertEqual([again[k] for k in ("home", "strict", "banking", "auto_update", "allowed_sites")], ["IN", True, True, False, ["bit.ly"]])
        self.assertNotIn("server", again)
        self.assertIs(again["light"], False)  # the dark theme stays until it is switched

    def test_light_theme_is_remembered(self):
        store = core.Store(self.dir / "light.json")
        store.data["light"] = True
        store.save()
        self.assertIs(core.Store(store.path).data["light"], True)

    def test_strict_question_is_not_called_suspicious(self):
        def only_foreign(**kw):
            return core.judge(core.Event(RU, 443, "a.exe", r"C:\a.exe", 1), "IN", **{"strict": True, "listed": False, "signed": True, **kw}).only_foreign
        self.assertTrue(only_foreign())
        for other in ({"signed": False}, {"listed": True}, {"strict": False}):
            self.assertFalse(only_foreign(**other), other)

    def test_one_answer_for_the_whole_site(self):
        self.assertEqual([asking.site(h) for h in ("cdn.grabify.org", "GRABIFY.org.", "a.b.bit.ly", "notgrabify.org", "grabify.org.evil.com")],
                         ["grabify.org", "grabify.org", "bit.ly", "", ""])
        for answer in (True, False):
            asked = []
            a = asking.LinkAsker(lambda q: (asked.append(q.host), a.decide(q, answer)))
            self.assertEqual([a._allowed(h, "") for h in ("grabify.org", "cdn.grabify.org", "www.grabify.org")], [answer] * 3)
            self.assertEqual(asked, ["grabify.org"])
            a._allowed("iplogger.org", "")
            self.assertEqual(asked, ["grabify.org", "iplogger.org"])  # another site is another question

    # ---------------------------------------------------------------- one-click sign-in
    @on_windows
    def test_browser_brings_the_answer(self):
        login = cloud.BrowserLogin("https://example.com")
        port = int(cloud.parse_qs(cloud.urlsplit(login.page).query)["port"][0])
        self.assertNotIn(login.verifier, login.page)

        def visit(path):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", path)
            answer = c.getresponse()
            return answer.status, answer.getheader("Location")
        for path in ("/", "/signed-in?code=x", "/signed-in?code=x&state=wrong"):
            self.assertEqual(visit(path)[0], 404)
        self.assertFalse(login.done.is_set())
        c = cloud.Cloud(self.dir / "account.bin")

        def finish():
            login.done.wait(5)
            with mock.patch.object(c, "_call", return_value=(200, {"username": "a", "token": "mfd_x"})) as call:
                c.finish(login)
            self.sent = call.call_args[0][1]
            login.close(True)
        worker = threading.Thread(target=finish)
        worker.start()
        self.assertEqual(visit(f"/signed-in?code=abc&state={login.state}"), (302, "https://example.com/device/connected?ok=1"))
        worker.join(5)
        self.assertEqual(self.sent, {"device_code": "abc", "verifier": login.verifier})
        self.assertTrue(cloud.Cloud(c.path).signed_in)

    # ---------------------------------------------------------------- names from the website
    def test_names_from_the_website(self):
        saved = self.dir / "sites.json"
        bad = ["google.com", "x'; calc '", "a b.com", "localhost", "1.2.3.4", "UPPER.com", "-a.com", 5, None, "a" * 120 + ".com", "co.in"]
        with mock.patch.dict(links.known, {k: set(v) for k, v in links.known.items()}):
            self.assertTrue(links.add_names({"loggers": ["new-logger.test", *bad], "shorteners": "bit.ly"}, saved))
            self.assertEqual(links.known["loggers"] - set(links.DOMAINS), {"new-logger.test"})
            self.assertEqual(asking.listed("www.new-logger.test"), "logger")
            self.assertFalse(links.add_names({"loggers": ["new-logger.test"]}, saved))
            links.known["loggers"].discard("new-logger.test")
            links.load_names(saved)
            self.assertIn("new-logger.test", links.known["loggers"])
            links.add_names({"loggers": [f"{'x' * 60}{i}.test" for i in range(1500)]}, None)
            self.assertLess(len(links.arguments(True)), 32000)
        for wrong in ({}, {"loggers": 5}, {"loggers": {"a": 1}}):
            self.assertFalse(links.add_names(wrong, None))

    # ---------------------------------------------------------------- updates
    def test_only_a_correct_newer_update_is_accepted(self):
        good = {"version": "99.0.0", "url": update.RELEASES + "download/v/MalFusionGuard.exe", "sha256": "a" * 64, "size": 10}
        self.assertEqual(update.offered(good), good)
        for change in ({"version": setup.VERSION}, {"version": "1.0"}, {"version": "x"}, {"version": 99}, {"url": "https://evil.com/a.exe"},
                       {"url": "http" + update.RELEASES[5:] + "a.exe"}, {"url": update.RELEASES + "../../evil/a.exe"}, {"sha256": "a"},
                       {"sha256": None}, {"size": 0}, {"size": True}, {"size": 10**12}):
            self.assertIsNone(update.offered({**good, **change}), change)
        self.assertIsNone(update.offered({}))
        self.assertGreater(setup.number("2.10.0"), setup.number("2.9.9"))

    def test_download_is_kept_only_with_the_right_content(self):
        data, file = b"MZ new program", self.dir / "u" / "new.exe"
        right = {"url": "x://", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        for sent, wanted, ok in ((data, right, True), (data + b"!", right, False), (data[:-1], right, False), (b"MZ old program", right, False)):
            file.unlink(missing_ok=True)
            opener = mock.Mock()
            opener.open.return_value.__enter__ = lambda _s, d=sent: io.BytesIO(d)
            opener.open.return_value.__exit__ = lambda *_a: False
            steps = []
            self.assertEqual(update.download(wanted, file, opener, steps.append), ok)
            self.assertEqual(not ok or steps[-1] == 100, True)
            self.assertEqual([f.name for f in file.parent.iterdir()], ["new.exe"] if ok else [])

    def test_program_that_does_not_start_is_refused(self):
        self.assertFalse(update.works(self.dir / "missing.exe"))
        with mock.patch.object(update.subprocess, "Popen", return_value=mock.Mock(wait=mock.Mock(return_value=1))):
            self.assertFalse(update.works(self.dir / "a.exe"))

    # ---------------------------------------------------------------- install
    @on_windows
    def test_single_copy(self):
        name = "MalFusionGuardTest" + str(core.os.getpid())
        first, second, heard = setup.SingleCopy(name), setup.SingleCopy(name), []
        self.assertTrue(first.claim())
        self.assertFalse(second.claim())
        first.listen(lambda what: (heard.append(what), what == "quit" and first.release()))
        second.tell("show")
        self.assertTrue(second.replace(5))
        self.assertIn("show", heard)
        self.assertIn("quit", heard)
        second.release()

    def test_start_with_windows(self):
        run, approved = r"Software\MalFusionGuardTest\Run", r"Software\MalFusionGuardTest\Approved"
        with mock.patch.multiple(setup, RUN_KEY=run, APPROVED_KEY=approved):
            self.assertFalse(setup.starts_with_windows())
            setup.start_with_windows(True, Path(r"C:\Program Files\a.exe"))
            self.assertTrue(setup.starts_with_windows())
            self.assertEqual(setup._read(run, setup.NAME), r'"C:\Program Files\a.exe" --tray')
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, approved) as key:
                winreg.SetValueEx(key, setup.NAME, 0, winreg.REG_BINARY, b"\x03" + b"\0" * 11)
            self.assertFalse(setup.starts_with_windows())  # switched off in Task Manager
            setup.start_with_windows(False)
            self.assertFalse(setup.starts_with_windows())
        for key in (run, approved, r"Software\MalFusionGuardTest"):
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)

    # ---------------------------------------------------------------- false alarms
    def test_guard_does_not_warn_about_itself(self):
        store = core.Store(self.dir / "s.json")
        store.data["home"] = "IN"
        signatures = mock.Mock(**{"known.return_value": False})
        for pid, listed, level in ((core.os.getpid(), False, "ok"), (core.os.getpid(), True, "danger"), (4321, False, "warning")):
            process = mock.Mock(exe=mock.Mock(return_value=r"C:\Users\a\Downloads\MalFusionGuard.exe"))
            process.name.return_value = "MalFusionGuard.exe"
            with mock.patch.object(core.psutil, "net_connections", return_value=[Conn(Addr(US, 443), pid)]), \
                    mock.patch.object(core.psutil, "Process", return_value=process):
                blocklist = core.BlockList(self.dir / "b.txt")
                blocklist.addresses = {US} if listed else set()
                events = core.Monitor(store, blocklist, signatures).poll()
            self.assertEqual([e.level for e in events], [level], (pid, listed))

    def test_store_app_is_checked_by_its_package(self):
        package = self.dir / "WindowsApps" / "WhatsApp_1"
        package.mkdir(parents=True)
        (package / "AppxSignature.p7x").write_bytes(b"x")
        with mock.patch.object(core, "STORE_APPS", self.dir / "WindowsApps"):
            self.assertEqual(core.signed_file(str(package / "sub" / "a.exe")), str(package / "AppxSignature.p7x"))
            for path in (str(self.dir / "a.exe"), str(self.dir / "WindowsApps" / "x" / "a.exe"),
                         str(package / ".." / ".." / "a.exe")):
                self.assertEqual(core.signed_file(path), path)

    # ---------------------------------------------------------------- tracking links
    @on_windows
    def test_tracking_links_in_a_copy_of_the_hosts_file(self):
        for number, before in enumerate((b"", b"127.0.0.1 my-site # caf\xe9", b"# a\r\n10.0.0.1 nas\r\n")):
            hosts = self.dir / f"host's{number}"
            hosts.write_bytes(before)

            def run(block):
                subprocess.run([str(links.POWERSHELL), *links.arguments(block, hosts).split()], check=True, timeout=60)
            run(True)
            once = hosts.read_bytes()
            self.assertTrue(links.blocked(hosts))
            self.assertTrue(once.startswith(before))
            self.assertIn(b"\r\n0.0.0.0 www.grabify.link\r\n", once)
            run(True)
            self.assertEqual(hosts.read_bytes(), once)  # not added twice
            run(False)
            self.assertFalse(links.present(hosts))
            self.assertEqual(hosts.read_bytes().rstrip(), before.rstrip())

    def test_tracking_link_names_are_plain_and_not_normal_sites(self):
        for name in links.DOMAINS:
            self.assertRegex(name, r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")
        self.assertEqual(len(set(links.DOMAINS)), len(links.DOMAINS))
        self.assertFalse({"youtu.be", "discord.com", "reddit.com", "bit.ly"} & set(links.DOMAINS))
        self.assertLess(len(links.arguments(True)), 30000)  # Windows' limit for one command

    def test_only_listed_sites_go_through_guard(self):
        for host, kind in (("unl.one", "logger"), ("www.Grabify.link", "logger"), ("bit.ly.", "shortener"), ("notbit.ly", ""),
                           ("bit.ly.evil.com", ""), ("google.com", ""), ("link", "")):
            self.assertEqual(asking.listed(host), kind, host)
        self.assertIn('return "PROXY 127.0.0.1:4711"', asking.pac(4711))

    def asker(self, answer=None, passes=lambda host: False):
        """An asker whose websites are a small server on this PC. answer: True, False or None (nobody answers)."""
        seen, asked = [], []

        class Site(socketserver.BaseRequestHandler):
            def handle(self):
                seen.append(self.request.recv(65536))
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
        site = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=site.serve_forever, daemon=True).start()

        def ask(question):
            asked.append(question)
            if answer is not None:
                a.decide(question, answer)
        key = r"Software\MalFusionGuardTest"
        a = asking.LinkAsker(ask, passes, asking.ProxySetting(key),
                             lambda address, timeout: socket.create_connection(site.server_address, timeout))
        self.assertTrue(a.start())
        for undo in (lambda: winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key), site.server_close, site.shutdown, a.stop):
            self.addCleanup(undo)
        return a, seen, asked

    def send(self, a, data):
        with socket.create_connection(("127.0.0.1", a.port), 5) as s:
            s.sendall(data)
            answer = b""
            while part := s.recv(65536):
                answer += part
            return answer

    PLAIN = b"GET http://unl.one/2aPZR.gif?a=1 HTTP/1.1\r\nHost: unl.one\r\nProxy-Connection: keep-alive\r\n\r\n"

    def test_blocked_link_sends_nothing(self):
        a, seen, asked = self.asker(False)
        self.assertIn(b"Nothing was sent", self.send(a, self.PLAIN))
        self.assertTrue(self.send(a, b"CONNECT unl.one:443 HTTP/1.1\r\n\r\nhello").endswith(bytes([21, 3, 3, 0, 2, 2, 49])))
        self.assertEqual((seen, len(asked)), ([], 1))  # the browser's second try is not a second question
        self.assertEqual((asked[0].url, asked[0].kind), ("http://unl.one/2aPZR.gif?a=1", "logger"))

    def test_blocked_page_uses_the_theme_of_the_window(self):
        a, _, _ = self.asker(False)
        self.assertIn(b"background:#050707", self.send(a, self.PLAIN))
        a.light = lambda: True
        self.assertIn(b"background:#f3f8f7", self.send(a, self.PLAIN))

    def test_allowed_link_passes_unchanged(self):
        a, seen, _ = self.asker(True)
        self.assertTrue(self.send(a, self.PLAIN).endswith(b"hi"))
        self.assertTrue(seen[0].startswith(b"GET /2aPZR.gif?a=1 HTTP/1.1\r\nHost: unl.one\r\nConnection: close\r\n"))
        with socket.create_connection(("127.0.0.1", a.port), 5) as s:
            s.sendall(b"CONNECT bit.ly:443 HTTP/1.1\r\n\r\n")
            self.assertIn(b"200 Connection established", s.recv(1000))
            s.sendall(b"\x16\x03 encrypted")
            self.assertIn(b"hi", s.recv(1000))
        self.assertEqual(seen[1], b"\x16\x03 encrypted")

    def test_waits_for_the_answer_and_no_answer_means_no(self):
        a, seen, asked = self.asker()
        with mock.patch.object(asking, "WAIT_SECONDS", 0.5):
            self.assertIn(b"403", self.send(a, self.PLAIN))
        self.assertEqual(seen, [])
        a.decide(asked[0], True)  # a late Allow counts for the reload
        self.assertIn(b"200 OK", self.send(a, self.PLAIN))
        self.assertEqual(len(asked), 1)

    def test_guard_is_not_an_open_proxy(self):
        a, seen, asked = self.asker(True)
        for request in (b"CONNECT google.com:443", b"CONNECT unl.one:22", b"GET http://127.0.0.1/", b"GET http://192.168.1.1/",
                        b"GET /other", b"nonsense"):
            self.assertNotIn(b" 200 ", self.send(a, request + b" HTTP/1.1\r\n\r\n"), request)
        self.assertEqual((seen, asked), ([], []))

    def test_no_question_when_paused_or_always_allowed(self):
        a, seen, asked = self.asker(False, passes=lambda host: host == "bit.ly")
        self.assertIn(b"200 OK", self.send(a, b"GET http://bit.ly/x HTTP/1.1\r\nHost: bit.ly\r\n\r\n"))
        self.assertEqual((len(seen), asked), (1, []))

    def test_proxy_setting_is_restored_and_other_proxies_are_respected(self):
        a, _, _ = self.asker()
        setting = a.setting
        self.assertTrue(setting.ours())
        self.assertIn(b"FindProxyForURL", self.send(a, b"GET /malfusion-guard.pac HTTP/1.1\r\n\r\n"))
        a.stop()
        self.assertFalse(setting.ours())
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, setting.key, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, "http://proxy.company/x.pac")
        self.assertFalse(a.start())
        a.stop()
        self.assertEqual(setting._read("AutoConfigURL"), "http://proxy.company/x.pac")

    def test_link_questions_come_back_after_another_proxy(self):
        """A VPN or another program may change the setting at any time. Guard must notice, and start again afterwards."""
        a, _, _ = self.asker()
        key = a.setting.key

        def put(name, kind, value):
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as handle:
                winreg.SetValueEx(handle, name, 0, kind, value)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as handle:
            winreg.DeleteValue(handle, "AutoConfigURL")
        self.assertEqual(a.keep(), "on")
        self.assertTrue(a.setting.ours())
        put("ProxyEnable", winreg.REG_DWORD, 1)
        self.assertEqual(a.keep(), "taken")
        self.assertFalse(a.setting.ours())  # the other proxy gets its traffic
        put("ProxyEnable", winreg.REG_DWORD, 0)
        self.assertEqual(a.keep(), "on")
        a.stop()
        self.assertEqual(a.keep(), "")
        self.assertFalse(a.setting.ours())

    def test_nobody_answered_is_reported(self):
        a, _, asked = self.asker()
        missed = []
        a.over = missed.append
        with mock.patch.object(asking, "WAIT_SECONDS", 0.2):
            self.send(a, self.PLAIN)
        self.assertEqual(missed, asked)

    def test_idle_connection_ends_with_the_permission(self):
        """Otherwise the browser would use the old connection for the next click, without a question."""
        a, _, _ = self.asker(True)
        near, far = socket.socketpair()
        self.addCleanup(far.close)
        a.connect = lambda *_args, **_kw: near
        with mock.patch.object(asking, "IDLE_SECONDS", 0), mock.patch.object(asking, "GRANT_SECONDS", 0.3), \
                socket.create_connection(("127.0.0.1", a.port), 20) as s:
            s.sendall(b"CONNECT bit.ly:443 HTTP/1.1\r\n\r\n")
            self.assertIn(b"200", s.recv(1000))
            self.assertEqual(s.recv(1000), b"")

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

    @on_windows
    def test_signature_details_of_many_files(self):
        plain = self.dir / "plain & 'quoted' (1).exe"
        plain.write_bytes(b"MZ")
        signed = str(core.SYSTEM32 / "notepad.exe")
        s = core.Signatures()
        s.load_many([str(plain), signed, str(self.dir / "missing.exe")])
        self.assertEqual(len(s._cache) + len(s._unsure), 2)
        self.assertEqual(s.details(signed)[0], True)
        self.assertIn("Microsoft", s.details(signed)[1])
        self.assertIn(s.details(str(plain)), [(False, ""), (None, "")])


if __name__ == "__main__":
    unittest.main()
