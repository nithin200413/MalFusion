"""MalFusion Guard window: overview, connections, file scans, blocked items and settings."""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
import winsound
from collections import deque
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from urllib.parse import quote

import customtkinter as ctk
import pystray
from PIL import Image

import guard_address as address
import guard_alerts as alerts
import guard_ask as asking
import guard_core as core
import guard_install as setup
import guard_links as links
import guard_update as update
import guard_watch as watch
from guard_cloud import SCAN_TYPES, BrowserLogin, Cloud, CloudError
from guard_look import (ACCENT, ACCENT_HOVER, AMBER, BG, CARD, COLORS, EDGE, FILES, FONT, GREEN,
                        HOVER, KNOB, LABELS, LINE, LIT, MUTED, ON_ACCENT, RED,
                        SELECTED, SIDE, TABLE_HEAD, TEXT, VERDICTS,
                        button, card, heading, label, logo, shade, use_theme)
from guard_os import windll
from guard_popup import AlertWindow, badge

POLL_SECONDS = 2
STUCK_SECONDS = 60  # a check without a result for this long is reported as not working
LOG = core.DATA_DIR / "errors.log"
MAX_SCAN_BYTES = 100 * 1024 * 1024
STARTUP_SECONDS = 20  # how often to look for new startup entries
NEWS_SECONDS = 6 * 3600  # how often to look for a new version and new link sites
CHECK_SECONDS = 300  # how often to ask the website whether this PC is still signed in


class App:
    PAGES = (("overview", "Overview"), ("connections", "Connections"), ("scan", "Scan a file"),
             ("startup", "Startup"), ("blocked", "Blocked"), ("settings", "Settings"))

    def __init__(self, root: ctk.CTk, hidden: bool = False):
        self.root = root
        links.load_names()
        self.tray, self.told_tray, self.look_now = None, False, threading.Event()
        self.looking, self.asking_restart, self.update_ready, self.postponed = False, False, "", ""  # the last two: a version
        self.store, self.blocklist, self.cloud = core.Store(), core.BlockList(), Cloud()
        self.signatures = core.Signatures()
        self.monitor = core.Monitor(self.store, self.blocklist, self.signatures)
        self.remote = core.RemoteWatch(self.store)
        self.new_startup, self.bank = watch.StartupWatch(self.signatures), watch.BankWatch()
        self.sharing = watch.ShareWatch(self.store)
        self.downloads = watch.DownloadWatch(SCAN_TYPES)
        self.startup_items: dict[str, watch.StartupItem] = {}
        self.startup_state = ""  # "" | loading | ready
        self.report_urls: dict[str, str] = {}
        self.stamps: dict[str, watch.Stamp] = {}  # event id -> which version of a download was scanned
        self.results: queue.Queue = queue.Queue()  # worker threads talk to the window only through this
        self.outbox: deque = deque(maxlen=500)     # (event, action) waiting to be sent to the website
        self.center = alerts.AlertCenter()
        self.history: dict[str, core.Event] = {}  # event id -> event, for the overview
        self.health: dict[str, tuple[float, str, float]] = {}  # check -> (last success, what went wrong since, seconds it may take)
        self.toasted = self.link_state = ""
        self.told_blocked: dict[str, float] = {}
        self.next_tick = 0.0
        self.rows: dict[str, core.Event] = {}
        self.tables: list[ttk.Treeview] = []
        self.counts = {"seen": 0, "foreign": 0, "warnings": 0}
        self.login_id = 0
        self.scanning = False
        self.paused = threading.Event()
        self.unlocked = threading.Event()  # set only while signed in: nothing is watched before that
        self.questions: dict[str, asking.Question] = {}  # event id -> the connection that waits for an answer
        self.asker = asking.LinkAsker(lambda q: self.results.put(("question", q)), self._link_passes,
                                       light=lambda: self.store.data["light"], over=lambda q: self.results.put(("unanswered", q)))
        self._build()
        self.popup = AlertWindow(root, self._choices, self._closed, lambda e: len(self.center.more.get(e.event_id, ())))
        self._set_asking(self.store.data["ask_links"])
        self._show("overview")
        self._build_gate()
        self._show_account()
        # Each check has its own thread: a slow or failing one never holds up the others.
        for name, seconds, limit, check in (
                ("remote access", POLL_SECONDS, STUCK_SECONDS, self._check_remote), ("screen sharing", 1, STUCK_SECONDS, self._check_sharing),
                ("connections", 1, STUCK_SECONDS, lambda: self._found("events", self.monitor.poll())),
                ("digital signatures", 0.5, 300, lambda: self._found("events", self.monitor.settle())),
                ("Windows startup", STARTUP_SECONDS, 300, lambda: self._found("notices", self.new_startup.poll())),
                ("tracking links", 5, STUCK_SECONDS, self._check_links)):
            threading.Thread(target=self._keep_checking, args=(name, seconds, limit, check), daemon=True).start()
        threading.Thread(target=self._refresh_list, daemon=True).start()
        threading.Thread(target=self._send_alerts, daemon=True).start()
        threading.Thread(target=self._scan_downloads, daemon=True).start()
        threading.Thread(target=self._news, daemon=True).start()
        root.after(300, self._drain)
        root.report_callback_exception = lambda *error: self._log(error[1])
        root.protocol("WM_DELETE_WINDOW", self._hide)
        root.protocol("WM_SAVE_YOURSELF", self.asker.setting.clear)  # Windows is shutting down
        self._start_tray()
        if hidden and self.tray:
            root.withdraw()
            if not self.cloud.signed_in:
                root.after(3000, lambda: self._notify("Sign in to start protecting this PC."))

    # ================================================================ tray
    def _start_tray(self):
        def item(text, what, **kw):
            return pystray.MenuItem(text, lambda: self.results.put(("tray", what)), **kw)
        try:
            self.tray = pystray.Icon("MalFusionGuard", badge(0), "MalFusion Guard", pystray.Menu(
                item("Open MalFusion Guard", "show", default=True),
                item(lambda _i: f"Show open alerts ({self.center.waiting()})", "alerts", visible=lambda _i: self.center.waiting() > 0),
                item(lambda _i: "Resume protection" if self.paused.is_set() else "Pause protection", "pause"),
                item("Look for updates", "update"), pystray.Menu.SEPARATOR, item("Quit (stops protection)", "quit")))
            self.tray.run_detached()
        except Exception:  # without a tray the window must stay reachable
            self.tray = None

    def _got_tray(self, what):
        if what == "show":
            self.root.deiconify()
            self.root.lift()
            self.root.focus_force()
        elif what == "alerts":
            self.center.reopen_all()
            self._show_alerts()
            self.popup.keyboard()
        elif what == "pause":
            self._toggle_pause()
            self.tray.update_menu()
        elif what == "update":
            self._look_for_updates()
        elif what == "quit":
            self.quit()

    def _hide(self):
        if not self.tray:
            self.quit()
            return
        self.root.withdraw()
        if not self.told_tray:
            self.told_tray = True
            self._notify("Guard keeps running here. Right-click the icon to quit.")

    def _notify(self, text):
        try:
            self.tray.notify(text, "MalFusion Guard")
        except Exception:
            pass

    def quit(self):
        self.asker.stop()  # browsers go back to connecting directly
        if self.tray:
            self.tray.stop()
        self.root.destroy()

    # ================================================================ news: link sites and new versions
    def _look_for_updates(self):
        """The button in Settings and the entry in the tray menu."""
        if self.update_ready:
            self._offer_restart()
        elif not self.looking:
            self.looking = True
            self._got_update_step("Looking for updates...")
            self.look_now.set()

    def _news(self):
        refused = set()  # versions that did not download or start: not tried again until Guard restarts
        while True:
            asked = self.look_now.is_set()
            self.look_now.clear()
            try:
                self._look_once(asked, refused)
            except Exception:
                if asked:
                    self.results.put(("notice", "Something went wrong while looking for updates. Try again later."))
            self.look_now.wait(NEWS_SECONDS)

    def _look_once(self, asked: bool, refused: set):
        info = self.cloud.info(update.SITE)
        if links.add_names(info):
            self.results.put(("new_names", None))
        new = update.offered(info)
        if not new:
            if asked:
                self.results.put(("notice", f"You already have the latest version ({setup.VERSION})." if info else
                                  "The website could not be reached. Try again later."))
            return
        version = new["version"]
        if not setup.is_installed_copy() or not self.store.data["auto_update"] and not asked:
            self.results.put(("notice", f"Version {version} is available. " + (
                "Choose Look for updates to install it." if setup.is_installed_copy() else "Download it from the website.")))
            return
        if version in refused and not asked:
            return
        shown = -1

        def progress(percent):
            nonlocal shown
            if percent > shown:
                shown = percent
                self.results.put(("update_step", f"Version {version} found. Downloading... {percent}%" if percent < 100 else
                                  f"Version {version} downloaded. Checking it..."))
        self.results.put(("update_step", f"Version {version} found."))
        if update.prepare(new, progress):
            self.results.put(("update", version))
        else:
            refused.add(version)
            self.results.put(("notice" if asked else "update_step",
                              f"Version {version} could not be downloaded or did not start, so nothing was changed."))

    def _got_new_names(self, _value):
        self.asker.refresh()
        self._show_links()

    def _got_update_step(self, text):
        self.version_text.configure(text=text)
        self.update_button.configure(text="Restart to update" if self.update_ready else "Look for updates",
                                     state="disabled" if self.looking else "normal")

    def _got_notice(self, text):
        self.looking = False
        self._got_update_step(text)
        if self.root.state() == "withdrawn" or not text.startswith("You already"):
            self._notify(text)

    def _got_update(self, version):
        """The new version is downloaded and checked. Ask before restarting; in the tray, with automatic updates, just do it."""
        asked, self.looking, self.update_ready = self.looking, False, version
        self._got_update_step(f"Version {version} is ready. Restart Guard to update.")
        if not asked and version == self.postponed and self.root.state() != "withdrawn":
            return  # the user chose Later; the button stays
        self._when_quiet(lambda: self._restart() if self.root.state() == "withdrawn" and not asked else self._offer_restart())

    def _when_quiet(self, action):
        """Not while a question is open, a file is scanned or a sign-in code is shown."""
        if self.center.waiting() or self.questions or self.scanning \
                or (not self.unlocked.is_set() and self.login_code.cget("text")):
            self.root.after(5000, lambda: self._when_quiet(action))
        else:
            action()

    def _offer_restart(self):
        if not self.update_ready or self.asking_restart:
            return
        self.asking_restart = True
        self._got_tray("show")
        yes = messagebox.askyesno("Update MalFusion Guard", f"Version {self.update_ready} is ready to install.\n\nRestart Guard now to update? It "
                                  "takes a few seconds. Your settings and your sign-in stay as they are.\n\nNo: update later with Restart to "
                                  "update under Settings.")
        self.asking_restart = False
        if yes:
            self._when_quiet(self._restart)
        else:
            self.postponed = self.update_ready

    def _restart(self):
        if self.update_ready:
            version, self.update_ready = self.update_ready, ""
            self.version_text.configure(text=f"Installing version {version}...")
            self.update_button.configure(state="disabled")
            self._notify(f"Installing version {version}. Guard restarts by itself.")
            update.start(hidden=self.root.state() == "withdrawn")  # the new program asks this one to quit

    def first_questions(self):
        """Once, for the installed program: start with Windows?"""
        if setup.is_installed_copy() and not self.store.data["asked_startup"]:
            self.store.data["asked_startup"] = True
            self.store.save()
            if messagebox.askyesno("MalFusion Guard", "Start Guard together with Windows? It protects this PC only while it runs. "
                                   "You can change this under Settings."):
                setup.start_with_windows(True)
                self.startup_switch.select()

    # ================================================================ layout
    def _build(self):
        self.root.title("MalFusion Guard")
        self.root.wm_iconbitmap(str(FILES / "logo.ico"))  # wm_: tells customtkinter to keep it
        # Fit and centre on the screen: with 150% display scaling a fixed size would run off the bottom.
        scale = ctk.ScalingTracker.get_window_scaling(self.root)
        screen_w, screen_h = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        width, height = min(1020, int((screen_w - 40) / scale)), min(660, int((screen_h - 130) / scale))
        self.root.geometry(f"{width}x{height}+{max(0, int((screen_w - width * scale) / 2))}"
                           f"+{max(0, int((screen_h - 90 - height * scale) / 2))}")
        self.compact = height < 540
        self.root.minsize(min(820, width), min(390, height))
        self.root.configure(fg_color=BG)
        self.root.grid_columnconfigure(1, weight=1)
        self.root.grid_rowconfigure(0, weight=1)
        self._style_tables()

        side = self.side = ctk.CTkFrame(self.root, fg_color=SIDE, corner_radius=0, width=210)
        side.grid(row=0, column=0, sticky="ns")
        side.grid_propagate(False)
        side.grid_rowconfigure(9, weight=1)
        side.grid_columnconfigure(0, weight=1)
        brand = ctk.CTkFrame(side, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="w", padx=20, pady=(8 if self.compact else 22, 0))
        logo(brand, 30).pack(side="left", padx=(0, 9))
        heading(brand, "MalFusion", 17).pack(side="left")
        label(side, "Guard for Windows", 12, MUTED).grid(row=1, column=0, sticky="w", padx=20, pady=(0, 4 if self.compact else 18))
        self.nav = {}
        for i, (key, title) in enumerate(self.PAGES):
            self.nav[key] = ctk.CTkButton(side, text="   " + title, anchor="w", height=32 if self.compact else 40,
                                          corner_radius=0, fg_color="transparent",
                                          hover_color=HOVER, font=(FONT, 14), command=lambda k=key: self._show(k))
            self.nav[key].grid(row=i + 2, column=0, sticky="ew", padx=12, pady=1 if self.compact else 2)
        account = ctk.CTkFrame(side, fg_color="transparent")
        account.grid(row=10, column=0, sticky="ew", padx=12, pady=8 if self.compact else 18)
        self.account_text = label(account, "", 12, MUTED, wraplength=170)
        self.account_text.pack(anchor="w", padx=8, pady=(0, 4 if self.compact else 8))
        self.account_button = button(account, "Sign out", self._account_clicked)
        self.account_button.pack(fill="x")

        body = self.body = ctk.CTkFrame(self.root, fg_color=BG, corner_radius=0)
        body.grid(row=0, column=1, sticky="nsew", padx=26, pady=10 if self.compact else 22)
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(0, weight=1)
        self.pages = {}
        for key, title in self.PAGES:
            page = self.pages[key] = ctk.CTkFrame(body, fg_color=BG, corner_radius=0)
            page.grid(row=0, column=0, sticky="nsew")
            heading(page, title, 17 if self.compact else 22).pack(anchor="w", pady=(0, 6 if self.compact else 14))
            getattr(self, "_page_" + key)(page)

    def _style_tables(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        scale = ctk.ScalingTracker.get_window_scaling(self.root)  # ttk does not follow the display scale itself
        style.configure("Guard.Treeview", background=shade(CARD), fieldbackground=shade(CARD), foreground=shade(TEXT), borderwidth=0,
                        rowheight=int(32 * scale), font=(FONT, -int(13 * scale)))  # negative = pixels
        style.configure("Guard.Treeview.Heading", background=shade(TABLE_HEAD), foreground=shade(MUTED), borderwidth=0, relief="flat",
                        padding=8, font=(FONT, -int(12 * scale), "bold"))
        style.configure("Guard.Treeview.Cell", padding=(5, 0))  # as the headings
        style.map("Guard.Treeview", background=[("selected", shade(SELECTED))], foreground=[("selected", shade(TEXT))])
        style.map("Guard.Treeview.Heading", background=[("active", shade(HOVER))])
        style.layout("Guard.Treeview", [("Guard.Treeview.treearea", {"sticky": "nswe"})])
        for table in self.tables:
            self._color_rows(table)

    @staticmethod
    def _color_rows(table):
        for level, color in COLORS.items():
            table.tag_configure(level, foreground=shade(color))
        table.tag_configure("off", foreground=shade(MUTED))

    def _table(self, parent, columns, **kw):
        frame = card(parent)
        table = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", style="Guard.Treeview",
                             selectmode="browse", **kw)
        for key, title, width in columns:
            table.heading(key, text=title, anchor="w")
            table.column(key, width=int(width * ctk.ScalingTracker.get_window_scaling(self.root)), minwidth=50, anchor="w")
        self._color_rows(table)
        self.tables.append(table)
        bar = ctk.CTkScrollbar(frame, command=table.yview, fg_color=CARD, button_color=LINE, button_hover_color=EDGE)
        table.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y", padx=(0, 4), pady=8)
        table.pack(fill="both", expand=True, padx=(8, 0), pady=8)
        return frame, table

    @staticmethod
    def _row_of_buttons(row, items):
        """Buttons of equal width over the whole row, 8 apart. items: (text, style, command)"""
        last = len(items) - 1
        for i, (text, kind, command) in enumerate(items):
            row.grid_columnconfigure(i, weight=1, uniform="button")
            gap = 8 / len(items)
            button(row, text, command, kind, width=10).grid(row=0, column=i, sticky="ew", padx=(round(i * gap), round((last - i) * gap)))

    def _show(self, key):
        self.pages[key].tkraise()
        for name, item in self.nav.items():
            item.configure(fg_color=LIT if name == key else "transparent", text_color=ACCENT if name == key else TEXT)
        if key == "startup" and not self.startup_state:
            self._load_startup()

    # ---------------------------------------------------------------- pages
    def _page_overview(self, page):
        top = card(page, LIT)
        top.pack(fill="x")
        self.dot = ctk.CTkFrame(top, width=14, height=14, corner_radius=7, fg_color=GREEN)  # a drawn dot sits exactly in the middle
        self.dot.pack(side="left", padx=(20, 14), pady=12 if self.compact else 26)
        texts = ctk.CTkFrame(top, fg_color="transparent")
        texts.pack(side="left", fill="x", expand=True, pady=6 if self.compact else 16)
        self.headline = heading(texts, "Starting...", 17)
        self.headline.pack(anchor="w")
        self.status = label(texts, "Reading the list of malicious servers.", 13, MUTED, wraplength=440)
        self.status.pack(anchor="w")
        self.pause_button = button(top, "Pause", self._toggle_pause, width=96)
        self.pause_button.pack(side="right", padx=20, pady=10)

        row = ctk.CTkFrame(page, fg_color="transparent")
        row.pack(fill="x", pady=8 if self.compact else 16)
        self.tiles = {}
        for i, (key, title) in enumerate((("seen", "Connections seen"), ("foreign", "Foreign"),
                                          ("warnings", "Warnings"), ("blocked", "Blocked"))):
            row.grid_columnconfigure(i, weight=1, uniform="tile")
            tile = card(row, LIT)
            tile.grid(row=0, column=i, sticky="ew", padx=((0, 6), (2, 4), (4, 2), (6, 0))[i])  # equal widths, 8 apart
            self.tiles[key] = heading(tile, "0", 19 if self.compact else 26)
            self.tiles[key].pack(anchor="w", padx=20, pady=(4 if self.compact else 12, 0))
            label(tile, title, 12, MUTED).pack(anchor="w", padx=20, pady=(0, 4 if self.compact else 12))

        line = ctk.CTkFrame(page, fg_color="transparent")
        line.pack(fill="x", pady=(0, 8))
        heading(line, "Recent warnings", 14).pack(side="left")
        label(line, "Double-click one that waits for you to open it again.", 12, MUTED).pack(side="right")
        frame, self.recent = self._table(page, (("time", "Time", 70), ("what", "Warning", 150), ("program", "Program", 220),
                                                ("choice", "Your choice", 130)))
        frame.pack(fill="both", expand=True)
        self.recent.bind("<Double-1>", lambda event: self._reopen(self.recent.identify_row(event.y)))

    def _page_connections(self, page):
        label(page, "New connections, and why Guard did or did not ask. Select one to block it.", 13, MUTED).pack(anchor="w", pady=(0, 10))
        bar = ctk.CTkFrame(page, fg_color="transparent")
        bar.pack(side="bottom", fill="x", pady=(12, 0))
        button(bar, "Block selected...", self._block_selected, "danger", width=170).pack(side="left")
        self.row_text = label(bar, "", 12, MUTED, wraplength=360)
        self.row_text.pack(side="left", padx=(14, 0))
        frame, self.table = self._table(page, (("status", "Status", 92), ("program", "Program", 125), ("ip", "Address", 130),
                                               ("country", "Country", 62), ("time", "Time", 64), ("alert", "Alert", 190)))
        for column in ("status", "country", "time"):
            self.table.column(column, stretch=False)
        self.table.bind("<<TreeviewSelect>>", lambda _e: self._row_selected())
        frame.pack(fill="both", expand=True)

    def _page_scan(self, page):
        box = card(page)
        box.pack(fill="x")
        label(box, "Check a program or Android app before you open it", 16, bold=True).pack(anchor="w", padx=20, pady=(8 if self.compact else 18, 2))
        label(box, "The file is uploaded to your MalFusion account, analysed and deleted there. The report stays in your "
              "History on the website.", 13, MUTED, wraplength=500).pack(anchor="w", padx=20)
        self.scan_button = button(box, "Choose file...", self._scan, "primary", width=170)
        self.scan_button.pack(anchor="w", padx=20, pady=(10, 4) if self.compact else (14, 10))
        self.scan_text = label(box, "APK, EXE, DLL or SYS, up to 100 MB.", 13, MUTED, wraplength=500)
        self.scan_text.pack(anchor="w", padx=20, pady=(0, 10 if self.compact else 18))
        self.scan_bar = ctk.CTkProgressBar(box, progress_color=ACCENT, fg_color=HOVER, height=8)
        label(page, "Scanned in this session (double-click opens the report)", 15, bold=True).pack(anchor="w", pady=(8, 4) if self.compact else (18, 8))
        frame, self.scans = self._table(page, (("time", "Time", 70), ("file", "File", 270), ("verdict", "Verdict", 100),
                                               ("risk", "Risk", 80)))
        frame.pack(fill="both", expand=True)
        self.scan_urls = {}
        self.scans.bind("<Double-1>", lambda _e: self._open_report())

    def _page_startup(self, page):
        self.startup_text = label(page, "Programs that start with Windows.", 13, MUTED, wraplength=560)
        self.startup_text.pack(anchor="w", pady=(0, 10))
        bar = ctk.CTkFrame(page, fg_color="transparent")
        bar.pack(side="bottom", fill="x", pady=(12, 0))
        self._row_of_buttons(bar, [("Scan file", "secondary", self._scan_startup), ("Show in folder", "secondary", self._show_startup),
                                   ("Startup settings", "secondary", lambda: os.startfile("ms-settings:startupapps")),
                                   ("Refresh", "secondary", self._load_startup)])
        self.startup_detail = label(page, "Select an entry to see why it is marked.", 12, MUTED, wraplength=560)
        self.startup_detail.pack(side="bottom", anchor="w", pady=(8, 0))
        frame, self.startup = self._table(page, (("status", "Status", 90), ("name", "Name", 190), ("publisher", "Signed by", 160),
                                                 ("source", "Started by", 140)))
        frame.pack(fill="both", expand=True)
        self.startup.bind("<<TreeviewSelect>>", lambda _e: self._startup_selected())

    def _page_blocked(self, page):
        box = card(page)
        box.pack(fill="x", pady=(0, 12))
        self.links_button = button(box, "Block", self._change_links, width=100)
        self.links_button.pack(side="right", padx=20, pady=12)
        label(box, "Tracking links (Grabify, IPLogger)", 14, bold=True).pack(anchor="w", padx=20, pady=(12, 0))
        self.links_text = label(box, "", 12, MUTED, wraplength=400)
        self.links_text.pack(anchor="w", padx=20)
        self.ask_switch = ctk.CTkSwitch(box, text="Ask me before one is opened, also for short links", font=(FONT, 13), text_color=TEXT,
                                        progress_color=ACCENT, button_color=KNOB, button_hover_color=KNOB, fg_color=EDGE, command=self._toggle_asking)
        self.ask_switch.pack(anchor="w", padx=20, pady=(8, 0))
        self.ask_text = label(box, "", 12, MUTED, wraplength=440)
        self.ask_text.pack(anchor="w", padx=(62, 20), pady=(0, 12))
        self._show_links()
        label(page, "Addresses and programs that Guard blocked in Windows Firewall.", 13, MUTED).pack(anchor="w", pady=(0, 10))
        bar = ctk.CTkFrame(page, fg_color="transparent")
        bar.pack(side="bottom", fill="x", pady=(12, 0))
        button(bar, "Unblock selected", self._unblock_selected, width=170).pack(side="left")
        frame, self.blocked = self._table(page, (("item", "Blocked", 600),))
        frame.pack(fill="both", expand=True)

    def _show_links(self):
        on = links.blocked()
        partly = not on and links.present()
        self.links_button.configure(text="Unblock" if on else "Update" if partly else "Block", state="normal",
                                    **({"fg_color": "transparent", "hover_color": HOVER, "text_color": TEXT} if on else
                                       {"fg_color": ACCENT, "hover_color": ACCENT_HOVER, "text_color": ON_ACCENT}))
        self.links_text.configure(text_color=GREEN if on else AMBER, text=(
            f"Blocked: {len(links.known['loggers'])} known sites cannot be opened on this PC." if on else
            "Blocked, but the list has new sites since then. Click Update to add them." if partly else
            "Not always blocked. Opening such a link gives its sender your IP address, rough location and device details."))

    def _link_passes(self, host: str) -> bool:
        """True: no question. Guard does not act while paused or signed out, and remembers sites that are always allowed."""
        return self.paused.is_set() or not self.unlocked.is_set() \
            or asking.site(host) in {asking.site(name) for name in self.store.data["allowed_sites"]}

    def _set_asking(self, on: bool) -> bool:
        try:
            works = self.asker.start() if on else (self.asker.stop(), False)[1]
        except OSError:
            works = False
        (self.ask_switch.select if on else self.ask_switch.deselect)()
        self._got_link_state("" if not on else "on" if works else "taken")
        return works

    def _got_link_state(self, state):
        self.link_state = state
        self.ask_text.configure(text_color=AMBER if state == "taken" else MUTED, text={
            "on": "Works in browsers that use the Windows proxy settings, such as Chrome and Edge.",
            "taken": "Not working now: another proxy is in use, for example from your company or a VPN. Guard does not change it and "
                     "starts asking by itself once it is gone."}.get(state, "Off: such links open without a question."))

    def _check_links(self):
        state = self.asker.keep()
        if state != self.link_state:
            self.results.put(("link_state", state))

    def _toggle_asking(self):
        on = bool(self.ask_switch.get())
        self._set_asking(on)
        self.store.data["ask_links"] = on
        self.store.save()

    def _got_question(self, question):
        logger = question.kind == "logger"
        event = core.Event("", 0, question.host, "", 0, level="danger" if logger else "warning", kind="link", tool=question.host, reasons=[
            "It is a known tracking service: it records who opens the link." if logger else
            "It is a link shortener: it hides where the link really leads.",
            "It would get your IP address, rough location, device and browser details.",
            "Guard is holding the request. Nothing has been sent yet."])
        if links.present() and logger:  # the user chose to block these always: no question, but never silently
            self.asker.decide(question, False)
            self._list(event, "No: always blocked")
            self._record(event, "blocked")
            if time.monotonic() - self.told_blocked.get(question.site, -60) >= 60:
                self.told_blocked[question.site] = time.monotonic()
                self._notify(f"Blocked a link to {question.host}, as you chose under Blocked. Nothing was sent to it.")
            return
        self.questions[event.event_id] = question
        self._add(event)

    def _got_unanswered(self, question):
        """Nobody answered in time, so the link was blocked."""
        for event in [e for e in self.center.open if self.questions.get(e.event_id) is question]:
            self.questions.pop(event.event_id, None)
            self.center.answer(event, "missed")
            self._record(event, "missed")
            self._show_alerts()

    def _answer_link(self, event: core.Event, allowed: bool, safely: bool = False):
        question = self.questions.pop(event.event_id, None)
        if question is None:
            return
        self.asker.decide(question, allowed)
        if safely:
            if question.url:
                self._got_safe_link((question.host, question.url))
            else:  # HTTPS: only the browser knows the whole link
                self._run("safe_link", lambda: (question.host, address.refused_link(question.host)))

    def _got_safe_link(self, value):
        host, link = value or ("", "")
        if link:
            webbrowser.open(core.SITE + "/safe-view#" + quote(link, safe=""))
        elif messagebox.askyesno("View safely", f"The request to {host or 'the site'} was stopped.\n\nThere is no link to it in your browser's address "
                                 "bar, so it was probably a part of an open page, such as a picture, and there is nothing to view. "
                                 "Close that page if you do not trust it.\n\nDid you click a link yourself? Yes opens a page where you can paste it.",
                                 default="no"):
            webbrowser.open(core.SITE + "/safe-view")

    def _change_links(self):
        block = not links.blocked()
        self.links_button.configure(state="disabled")
        self.links_text.configure(text="Waiting for administrator approval...", text_color=MUTED)
        self._run("links_changed", lambda: (block, links.change(block)))

    def _got_links_changed(self, value):
        self._show_links()
        if not value or not value[1]:
            messagebox.showwarning("MalFusion Guard", "Nothing was confirmed as changed. Windows needs administrator approval, and "
                                   "some antivirus programs protect the hosts file.")

    def _page_settings(self, page):
        scroll = ctk.CTkScrollableFrame(page, fg_color=BG, corner_radius=0, scrollbar_button_color=LINE,
                                        scrollbar_button_hover_color=EDGE)
        scroll.pack(fill="both", expand=True)
        box = card(scroll)
        box.pack(fill="x")

        def switch(on, title, hint, command):
            """Saved at once, so that a restart cannot lose it."""
            item = ctk.CTkSwitch(box, text=title, font=(FONT, 13), text_color=TEXT, progress_color=ACCENT,
                                 button_color=KNOB, button_hover_color=KNOB, fg_color=EDGE, command=command)
            if on:
                item.select()
            item.pack(anchor="w", padx=20, pady=(14, 0))
            if hint:
                label(box, hint, 12, MUTED, wraplength=440).pack(anchor="w", padx=(62, 20))
            return item

        def saved_switch(key, title, hint=""):
            return switch(self.store.data[key], title, hint, lambda: self._switched(key))
        self.strict = saved_switch("strict", "Ask about every foreign address (many questions)")
        self.auto_scan = saved_switch("downloads", "Scan new programs and apps in my Downloads folder",
                                "Each new APK, EXE, DLL or SYS file is uploaded to your MalFusion account, analysed and deleted "
                                "there. Leave this off if you download private programs.")
        self.banking = saved_switch("banking", "Warn if a bank page is open during remote access",
                              "While a remote-access program is connected, Guard reads the titles of your browser windows to "
                              "notice bank pages. Titles stay on this PC and are not saved.")
        self.auto_update = saved_switch("auto_update", "Update Guard automatically",
                                  "New versions come from MalFusion's own website and are checked before they are installed.")
        self.sound = saved_switch("sound", "Play a sound with every new alert")
        self.light = saved_switch("light", "Light theme")
        self.startup_switch = switch(setup.starts_with_windows(), "Start Guard with Windows", "", self._startup_switched)
        ctk.CTkFrame(box, height=1, fg_color=LINE).pack(fill="x", padx=20, pady=(18, 0))
        row = ctk.CTkFrame(box, fg_color="transparent")
        row.pack(anchor="w", padx=20, pady=(16, 0))
        self.update_button = button(row, "Look for updates", self._look_for_updates, width=210)
        self.update_button.pack(side="left", padx=(0, 10))
        button(row, "Forget my Allow choices", self._clear_allowed, width=210).pack(side="left", padx=(0, 10))
        button(row, "Show a test alert", self._test_alert, width=170).pack(side="left")
        self.version_text = label(box, f"Version {setup.VERSION}", 12, MUTED, wraplength=430)
        self.version_text.pack(anchor="w", padx=20, pady=(8, 18))

    # ================================================================ settings
    def _switched(self, key):
        item = {"strict": self.strict, "downloads": self.auto_scan, "banking": self.banking, "auto_update": self.auto_update,
                "light": self.light, "sound": self.sound}[key]
        self.store.data[key] = bool(item.get())
        self.store.save()
        if key == "strict":
            self._look_again()
        elif key == "light":
            use_theme(self.store.data["light"])
            self._style_tables()
            self._show_alerts()

    def _startup_switched(self):
        if setup.is_program():
            setup.start_with_windows(bool(self.startup_switch.get()))

    def _look_again(self):
        self.center.allowed.clear()
        for event in [e for e in self.center.open if e.only_foreign and not self.store.data["strict"]]:
            self.center.answer(event, "ended")
            self._record(event, "ended")
        self._show_alerts()
        self.table.delete(*self.table.get_children())
        self.rows.clear()
        self.counts.update(seen=0, foreign=0)
        self.monitor.reset()
        self.remote.reset()
        self.sharing.reset()
        self.bank.reset()

    def _clear_allowed(self):
        self.store.data.update(allowed_ips=[], allowed_programs=[], allowed_sites=[])
        self.store.save()
        self._look_again()

    def _toggle_pause(self):
        if self.paused.is_set():
            self.paused.clear()
            self.pause_button.configure(text="Pause")
            self._show_health()
        else:
            self.paused.set()
            self.pause_button.configure(text="Resume")
            self._set_status("Protection is paused", "Connections, remote access, downloads and startup are not being watched.", AMBER)

    def _set_status(self, headline, detail, color):
        self.headline.configure(text=headline)
        self.status.configure(text=detail)
        if detail:
            self.status.pack(anchor="w")
        else:
            self.status.pack_forget()  # the headline then stands in the middle of the card
        self.dot.configure(fg_color=color)

    # ================================================================ account
    def _build_gate(self):
        """The sign-in screen. It replaces the whole window until the website approved this PC."""
        self.gate = ctk.CTkFrame(self.root, fg_color=BG, corner_radius=0)
        gap = 4 if self.compact else 12
        box = card(self.gate)
        box.place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkFrame(box, height=gap * 2, fg_color="transparent").pack(side="bottom", padx=30, pady=2)  # as much room below as above
        top = ctk.CTkFrame(box, fg_color="transparent")
        top.pack(padx=30, pady=(gap * 2, 0))
        beside = "left" if self.compact else "top"  # a low window has no room for the logo above the title
        logo(top, 36 if self.compact else 64).pack(side=beside, padx=(0, 10) if self.compact else 0)
        heading(top, "Sign in to start protecting this PC", 16).pack(side=beside, pady=(gap, 0) if not self.compact else 0)
        self.login_hint = ctk.CTkLabel(box, text="", text_color=MUTED, font=(FONT, 13), wraplength=400)
        self.login_hint.pack(padx=30, pady=(2, gap))
        # Shown only while a code is waiting to be typed on the website.
        self.pair = ctk.CTkFrame(box, fg_color=BG, corner_radius=0)
        ctk.CTkLabel(self.pair, text="Type or paste this code in the browser window that just opened:", text_color=MUTED,
                     font=(FONT, 13), width=400).pack(padx=10, pady=(gap, 0))
        row = ctk.CTkFrame(self.pair, fg_color="transparent")
        row.pack(pady=2 if self.compact else 8)
        self.login_code = ctk.CTkLabel(row, text="", text_color=ACCENT, font=("Consolas", 34, "bold"))
        self.login_code.pack(side="left")
        self.login_copy = button(row, "Copy", self._copy_code, width=80)
        self.login_copy.pack(side="left", padx=(14, 0))
        ctk.CTkLabel(self.pair, text="Waiting for you to click Allow\u2026", text_color=MUTED,
                     font=(FONT, 12)).pack(pady=(0, gap))
        self.login_open = button(box, "Sign in", self._sign_in, "primary")
        self.login_open.pack(fill="x", padx=30, pady=gap)
        self.login_other = button(box, "Use a code instead", lambda: self._sign_in(with_code=True))
        self.login_cancel = button(box, "Cancel", self._cancel_login)
        self._reset_gate()

    def _reset_gate(self, message="", color=MUTED):
        self.login_hint.configure(text=message or "Sign in to your MalFusion account to use Guard. "
                                  "Your PC is not being watched until you do.", text_color=color)
        self.pair.pack_forget()
        self.login_code.configure(text="")
        self.login_open.configure(text="Sign in", state="normal", command=self._sign_in)
        self.login_other.pack_forget()
        self.login_cancel.pack_forget()

    def _show_account(self):
        """Show the app or the sign-in screen, whichever matches the account right now."""
        if self.cloud.signed_in:
            self.account_text.configure(text=f"Signed in as {self.cloud.username}")
            if not self.unlocked.is_set():
                self.gate.grid_forget()
                self.side.grid()
                self.body.grid()
                self.unlocked.set()
                self._refresh_blocked()
            return
        if self.unlocked.is_set() or not self.gate.winfo_manager():
            self.unlocked.clear()
            self._lock()

    def _lock(self):
        for question in self.questions.values():
            self.asker.decide(question, False)
        self.questions.clear()
        self.center.clear()
        self.history.clear()
        self.outbox.clear()
        self._show_alerts()
        # The next person to sign in must not see what the last one did.
        for table in (self.recent, self.scans):
            table.delete(*table.get_children())
        self.scan_urls.clear()
        self.report_urls.clear()
        self.stamps.clear()
        self.counts["warnings"] = 0
        self._look_again()
        self.scan_text.configure(text="APK, EXE, DLL or SYS, up to 100 MB.", text_color=MUTED)
        self.scan_bar.pack_forget()
        self.side.grid_remove()
        self.body.grid_remove()
        self._reset_gate()
        self.gate.grid(row=0, column=0, columnspan=2, sticky="nsew")

    def _account_clicked(self):
        if messagebox.askyesno("MalFusion Guard", "Sign this PC out? Guard stops watching until you sign in again. "
                               "Reports already on the website stay there."):
            self._sign_out()

    def _sign_out(self):
        self.outbox.clear()
        self.account_text.configure(text="Signing out...")
        self._run("signed_out", self.cloud.sign_out)

    def _sign_in(self, with_code=False):
        """The website's Allow button signs Guard in. With a code: for a browser that cannot reach Guard or on another device."""
        server = core.SITE
        self.login_id += 1
        attempt = self.login_id
        self.login_hint.configure(text="Opening the sign-in page...", text_color=MUTED)
        self.login_open.configure(state="disabled")
        self.login_cancel.pack(fill="x", padx=30, pady=(0, 6), after=self.login_open)

        def work_browser():
            login = None
            try:
                login = BrowserLogin(server)
                self.results.put(("login_page", (attempt, login.page)))
                deadline = time.monotonic() + 600
                while not login.done.wait(0.5):
                    if attempt != self.login_id:
                        return
                    if time.monotonic() > deadline:
                        raise CloudError("The sign-in was not finished within 10 minutes. Try again.")
                if attempt != self.login_id:
                    return
                self.cloud.finish(login)
                login.close(True)
                self.results.put(("login_done", (attempt, "")))
            except CloudError as exc:
                self.results.put(("login_done", (attempt, str(exc))))
            except Exception as exc:
                self.results.put(("login_done", (attempt, f"Sign-in failed ({type(exc).__name__}).")))
            finally:
                if login and not login.finished.is_set():
                    login.close()

        def work():
            try:
                login = self.cloud.start(server)
                self.results.put(("login_code", (attempt, login)))
                deadline = time.monotonic() + login["expires_in"]
                while time.monotonic() < deadline and attempt == self.login_id:
                    time.sleep(login["interval"])
                    if attempt == self.login_id and self.cloud.poll(login):
                        self.results.put(("login_done", (attempt, "")))
                        return
                self.results.put(("login_done", (attempt, "The sign-in code expired. Try again.")))
            except CloudError as exc:
                self.results.put(("login_done", (attempt, str(exc))))
            except Exception as exc:
                self.results.put(("login_done", (attempt, f"Sign-in failed ({type(exc).__name__}).")))
        threading.Thread(target=work if with_code else work_browser, daemon=True).start()

    def _got_login_page(self, value):
        attempt, page = value
        if attempt != self.login_id:
            return
        self.login_hint.configure(text="Click Allow on the page that opened in your browser. Guard then continues by itself.", text_color=TEXT)
        self.login_open.configure(text="Open the browser again", state="normal", command=lambda: webbrowser.open(page))
        self.login_other.pack(fill="x", padx=30, pady=(0, 6), after=self.login_open)
        webbrowser.open(page)

    def _cancel_login(self):
        self.login_id += 1  # the worker sees the change and stops
        self._reset_gate()

    def _copy_code(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.login_code.cget("text"))
        self.login_copy.configure(text="Copied")
        self.root.after(2000, lambda: self.login_copy.configure(text="Copy"))

    def _got_login_code(self, value):
        attempt, login = value
        if attempt != self.login_id:
            return
        self.login_code.configure(text=login["user_code"])
        self.login_hint.configure(text="Sign in to your MalFusion account in the browser if it asks you to.")
        self.pair.pack(padx=30, pady=4, before=self.login_open)
        self.login_open.configure(text="Open the browser again", state="normal", command=lambda: webbrowser.open(login["page"]))
        webbrowser.open(login["page"])

    def _got_login_done(self, value):
        attempt, error = value
        self._show_account()  # also right when the approval arrived just as Cancel was clicked
        if attempt == self.login_id:
            self._reset_gate(error, RED if error else MUTED)
            self._got_tray("show")  # come back to the front, the user is still looking at the browser

    # ================================================================ scans
    def _scan(self):
        path = filedialog.askopenfilename(title="Choose a file to scan", filetypes=[
            ("Programs and Android apps", " ".join("*" + t for t in SCAN_TYPES))])
        if path:
            self._start_scan(path)

    def _start_scan(self, path):
        if self.scanning:
            return
        self.scanning = True
        self.scan_button.configure(state="disabled")
        self.scan_bar.set(0)
        self.scan_bar.pack(fill="x", padx=20, pady=(0, 12 if self.compact else 20))  # shown only during a scan
        self.scan_text.configure(text=f"Uploading {os.path.basename(path)}...", text_color=MUTED)

        def work():
            try:
                result = self.cloud.scan_file(path, lambda f: self.results.put(("scan_progress", f)))
                self.results.put(("scan_done", (result, "")))
            except CloudError as exc:
                self.results.put(("scan_done", (None, str(exc))))
            except Exception as exc:
                self.results.put(("scan_done", (None, f"The scan failed ({type(exc).__name__}).")))
        threading.Thread(target=work, daemon=True).start()

    def _on_scan_done(self, result, error):
        self.scanning = False
        self.scan_bar.pack_forget()
        self.scan_button.configure(state="normal")
        self._show_account()
        if not self.cloud.signed_in:
            return
        if error:
            self.scan_text.configure(text=error, text_color=RED)
            return
        title, color = VERDICTS.get(result["verdict"], (result["verdict"], TEXT))
        note = " A clean result does not prove the file is safe." if result["verdict"] == "BENIGN" else ""
        self.scan_text.configure(text=f"{result['name']}: {title}, risk {result['risk']} of 100.{note}", text_color=color)
        level = {"MALWARE": "danger", "SUSPICIOUS": "warning"}.get(result["verdict"], "ok")
        self._list_scan(result, title, level)

    def _list_scan(self, result, title, level):
        row = self.scans.insert("", 0, tags=(level,), values=(time.strftime("%H:%M"), result["name"], title, result["risk"]))
        self.scan_urls[row] = result["url"]

    def _open_report(self):
        for row in self.scans.selection():
            webbrowser.open(self.scan_urls[row])

    # ================================================================ startup programs
    def _load_startup(self):
        if self.startup_state == "loading":
            return
        self.startup_state = "loading"
        self.startup_text.configure(text="Checking startup programs and their signatures...")
        self._run("startup", lambda: watch.complete(watch.quick_items(), self.signatures, True))

    def _got_startup(self, items):
        self.startup_state = "ready"
        self.startup.delete(*self.startup.get_children())
        self.startup_items.clear()
        if items is None:
            self.startup_text.configure(text="The startup programs could not be read. Choose Refresh to try again.")
            return
        order = {"warning": 0, "notice": 1, "ok": 2}
        for item in sorted(items, key=lambda i: (not i.enabled, order[i.level], i.name.lower())):
            status = "Off" if not item.enabled else {"warning": "Check this", "notice": "Unclear", "ok": "OK"}[item.level]
            row = self.startup.insert("", "end", tags=(item.level if item.enabled else "off",),
                                      values=(status, item.name, item.publisher or "-", item.source))
            self.startup_items[row] = item
        marked = sum(i.enabled and i.level == "warning" for i in items)
        self.startup_text.configure(text=f"{len(items)} entries, {marked} worth checking. A mark is a reason to look, "
                                    "not proof of malware. Services of Windows itself are not listed.")

    def _startup_selected(self):
        for row in self.startup.selection():
            item = self.startup_items[row]
            self.startup_detail.configure(text=" ".join(item.reasons + [f"Command: {item.command[:200]}"]))

    def _scan_startup(self):
        for row in self.startup.selection():
            path = self.startup_items[row].path
            if not os.path.isfile(path) or not path.lower().endswith(SCAN_TYPES):
                messagebox.showinfo("MalFusion Guard", "This entry has no program file that can be scanned.")
            elif messagebox.askyesno("MalFusion Guard", f"Upload {os.path.basename(path)} to your MalFusion account for a scan?"):
                self._show("scan")
                self._start_scan(path)

    def _show_startup(self):
        for row in self.startup.selection():
            path = self.startup_items[row].path
            if os.path.isfile(path):  # a file name cannot contain quotes, so this stays one argument
                subprocess.Popen(f'"{core.SYSTEM32.parent / "explorer.exe"}" /select,"{path}"')
            else:
                messagebox.showinfo("MalFusion Guard", "The program file does not exist.")

    # ================================================================ worker threads
    def _run(self, kind, function):
        def work():
            try:
                value = function()
            except Exception:
                value = None
            self.results.put((kind, value))
        threading.Thread(target=work, daemon=True).start()

    def _log(self, error: BaseException):
        """Errors stay on this PC, in %LOCALAPPDATA%\\MalFusionGuard\\errors.log."""
        try:
            LOG.parent.mkdir(parents=True, exist_ok=True)
            old = LOG.read_text(encoding="utf-8")[-50000:] if LOG.is_file() else ""
            LOG.write_text(old + time.strftime("%Y-%m-%d %H:%M:%S ") + "".join(traceback.format_exception(error)) + "\n", encoding="utf-8")
        except OSError:
            pass

    def _found(self, kind, events):
        if events:
            self.results.put((kind, events))

    def _keep_checking(self, name, seconds, limit, check):
        """Runs `check` for as long as Guard runs. An error is shown in the overview and the check goes on."""
        while True:
            if self.unlocked.is_set() and not self.paused.is_set():
                now, error, _ = self.health.get(name, (time.monotonic(), "", limit))
                self.health[name] = now, error, limit
                try:
                    check()
                    self.health[name] = time.monotonic(), "", limit
                except Exception as exc:
                    if not error:
                        self._log(exc)
                    self.health[name] = now, f"{type(exc).__name__}: {exc}"[:200], limit
            else:
                self.health.pop(name, None)
            time.sleep(seconds)

    def _check_remote(self):
        self._found("events", self.remote.poll())
        if self.store.data["banking"]:
            self._found("notices", self.bank.poll(self.remote.connected))

    def _check_sharing(self):
        self._found("events", self.sharing.poll())

    def _refresh_list(self):
        self.blocklist.load()
        while True:
            try:
                ok = self.blocklist.refresh()
            except Exception as exc:
                ok = False
                self._log(exc)
            time.sleep(6 * 3600 if ok else 600)

    def _scan_downloads(self):
        """Only while switched on, signed in and not paused. Files that arrive at other times are not uploaded later."""
        waiting: list[tuple[str, int]] = []  # (path, failed attempts)
        user = ""
        while True:
            time.sleep(POLL_SECONDS)
            if not self.store.data["downloads"] or not self.unlocked.is_set() or self.paused.is_set() \
                    or user != self.cloud.username:
                self.downloads.reset()
                waiting.clear()
                user = self.cloud.username
                if not self.store.data["downloads"] or not self.unlocked.is_set() or self.paused.is_set():
                    continue
            try:
                waiting += [(path, 0) for path in self.downloads.poll()]
            except Exception:
                continue
            if not waiting:
                continue
            path, tries = waiting.pop(0)
            version = watch.stamp(path)
            if version is None:
                continue  # deleted or moved in the meantime
            result, error = None, ""
            if version[0] > MAX_SCAN_BYTES:
                error = "larger than 100 MB, so it was not scanned"
            else:
                try:
                    result = self.cloud.scan_file(path)
                except CloudError as exc:
                    if (exc.status in (0, 429) or exc.status >= 500) and tries < 5:
                        waiting.append((path, tries + 1))
                        time.sleep(20)
                        continue
                    error = str(exc)
                except Exception as exc:
                    error = f"the scan failed ({type(exc).__name__})"
            self.results.put(("download", (user, path, version, result, error)))

    def _send_alerts(self):
        next_check = 0.0
        while True:
            time.sleep(1)
            if not self.cloud.signed_in:
                next_check = 0.0
                continue
            if time.monotonic() >= next_check:
                next_check = time.monotonic() + CHECK_SECONDS
                reason = self.cloud.ended()
                if reason:
                    self.results.put(("signed_out", reason))
                    continue
            if not self.outbox:
                continue
            item = self.outbox[0]
            try:
                self.cloud.report(*item)
            except CloudError as exc:
                if exc.status == 401:
                    self.results.put(("signed_out", str(exc)))
                    continue
                if exc.status in (0, 429) or exc.status >= 500:
                    time.sleep(30)  # offline: keep it and try again
                    continue
            except Exception:
                pass
            try:
                self.outbox.remove(item)
            except ValueError:
                pass  # cleared by signing out

    def _refresh_blocked(self):
        self._run("blocked", core.blocked_addresses)

    def _drain(self):
        """Takes what the threads found. It plans its next run first, so that neither an error nor an open question box can stop it."""
        self.root.after(200, self._drain)
        while True:
            try:
                kind, value = self.results.get_nowait()
            except queue.Empty:
                break
            try:
                getattr(self, "_got_" + kind)(value)
            except Exception as exc:
                self._log(exc)
        if time.monotonic() >= self.next_tick:
            self.next_tick = time.monotonic() + 1
            try:
                self._tick()
            except Exception as exc:
                self._log(exc)

    def _tick(self):
        """Once a second."""
        before = len(self.center.open)
        for event in self.center.due(self._still):
            self._record(event, "ended")
        for event in [e for e in self.center.open if e.kind == "share" and not self._still(e)]:
            self.center.answer(event, "ended")
            self._record(event, "ended")
        if len(self.center.open) != before:
            self._show_alerts(sound=len(self.center.open) > before)
        self.popup.keep_in_front()
        if self.popup.covered():
            newest = self.center.open[0].event_id if self.center.open else ""
            if newest != self.toasted:
                self.toasted = newest
                self._notify("Guard has an alert, but another window covers it. Click this icon and choose Show open alerts.")
        if self.unlocked.is_set() and not self.paused.is_set():
            self._show_health()

    def _still(self, event: core.Event) -> bool:
        """Is this still going on?"""
        if event.kind == "share":
            return event.tool in self.sharing.active
        if event.kind == "rdp":
            return "rdp:" + event.ip in self.remote.active
        if event.kind in ("download", "startup"):
            return not event.path or os.path.isfile(event.path)
        return bool(core.matching_pids(event.program, event.path))

    def _show_health(self):
        now, broken = time.monotonic(), []
        for name, (success, error, limit) in list(self.health.items()):
            if now - success > limit:
                broken.append(f"{name} ({error or 'no answer'})")
        if broken:
            self._set_status("Protection is not complete", f"Not checked right now: {', '.join(broken)}. Guard keeps trying.", AMBER)
        elif self.blocklist.version or self.blocklist.addresses:
            self._set_status("Protection is on", "", GREEN)
        else:
            self._set_status("Protection is on", "The list of malicious servers is not loaded yet; the other checks work.", GREEN)

    def _got_events(self, events):
        if self.paused.is_set() or not self.unlocked.is_set():
            return
        for event in events:
            self._add(event)
        for key in ("seen", "foreign", "warnings"):
            self.tiles[key].configure(text=str(self.counts[key]))

    def _got_notices(self, events):
        if not self.paused.is_set() and self.unlocked.is_set():
            for event in events:
                self._warn(event)

    def _warn(self, event: core.Event) -> str:
        """Open an alert. Returns '' or the reason why there is none."""
        reason = self.center.offer(event)
        if not reason:
            self.counts["warnings"] += 1
            self.tiles["warnings"].configure(text=str(self.counts["warnings"]))
            self._record(event, "shown")
        self._show_alerts(sound=not reason or event.live)
        return reason

    def _show_alerts(self, sound=False):
        self.popup.show(self.center.open)
        if sound and self.store.data["sound"]:
            try:
                winsound.PlaySound("SystemExclamation", winsound.SND_ALIAS | winsound.SND_ASYNC)
            except RuntimeError:
                pass  # no sound device
        if self.tray:
            number = self.center.waiting()
            self.tray.icon = badge(number)
            self.tray.title = f"MalFusion Guard: {number} open alert{'s' if number > 1 else ''}" if number else "MalFusion Guard"
            self.tray.update_menu()

    def _reopen(self, event_id: str):
        if event_id and self.center.reopen(event_id):
            self._show_alerts()
            self.popup.select(event_id)
            self.popup.keyboard()

    def _test_alert(self):
        self._tell("", kind="test")

    def _tell(self, text: str, reasons=(), kind="problem"):
        """A message that must be seen, also when Guard's window is closed."""
        self.center.offer(core.Event("", 0, text, "", 0, level="warning", kind=kind, reasons=list(reasons)))
        self._show_alerts(sound=True)

    def _got_download(self, value):
        user, path, version, result, error = value
        if not self.unlocked.is_set() or user != self.cloud.username:
            return  # belongs to an account that has signed out
        name = os.path.basename(path)
        if error:
            self.scans.insert("", 0, tags=("notice",), values=(time.strftime("%H:%M"), f"{name}: {error}", "Not scanned", "-"))
            return
        title, _color = VERDICTS.get(result["verdict"], (result["verdict"], TEXT))
        level = {"MALWARE": "danger", "SUSPICIOUS": "warning"}.get(result["verdict"], "ok")
        self._list_scan(result, title, level)
        if level == "ok":
            return
        event = core.Event("", 0, name[:255], path, 0, level=level, kind="download", reasons=[
            f"MalFusion rates it {title.lower()}, risk {result['risk']} of 100.",
            "A scan can be wrong. Open the report to see the reasons before you decide."])
        self.report_urls[event.event_id], self.stamps[event.event_id] = result["url"], version
        self._warn(event)

    def _got_recycled(self, value):
        event, ok = value
        self._record(event, "removed" if ok else "failed")
        if not ok:
            self._tell(f"{event.program} was NOT removed.", ["It may be open, already moved, or changed since the scan. Do not open it."])

    def _got_blocked(self, items):
        self.blocked.delete(*self.blocked.get_children())
        for item in items or []:
            self.blocked.insert("", "end", values=(item,))
        self.tiles["blocked"].configure(text=str(len(items or [])))

    def _got_changed(self, value):
        target, block, ok, event = value
        self._refresh_blocked()
        if event is not None:
            self._record(event, "blocked" if ok else "failed")
        if not ok:
            self._tell(f"{target} was NOT {'blocked' if block else 'unblocked'}.", ["Windows needs administrator approval for this change."])

    def _got_closed(self, value):
        event, block, closed, blocked = value
        self._refresh_blocked()
        problems = ([] if closed else ["is still running"]) + (["was NOT blocked"] if block and not blocked else [])
        self._record(event, "failed" if problems else "closed_blocked" if block else "closed")
        if problems:
            self._tell(f"{event.tool or event.program} " + " and ".join(problems) + ".",
                       ["If someone is controlling this PC, disconnect it from the internet now."])

    def _got_sharing_stopped(self, value):
        event, stopped = value or (None, False)
        if event:
            self._record(event, "closed" if stopped else "failed")
        if not stopped:
            self._tell("Your screen is still being shared.", ["Click Stop sharing in the browser or close the browser."])

    def _got_signed_out(self, message):
        self._show_account()
        if message and not self.cloud.signed_in:
            self._reset_gate(f"{message} Your PC is not being watched until you do.", AMBER)
            # The window may be closed: without this nobody notices that the protection stopped.
            self._tell("You are signed out and this PC is no longer watched.", ["Open Guard and sign in again."])

    def _got_scan_progress(self, fraction):
        self.scan_bar.set(fraction)
        if fraction >= 1:
            self.scan_text.configure(text="Analysing...")

    def _got_scan_done(self, value):
        self._on_scan_done(*value)

    # ================================================================ events
    def _list(self, event: core.Event, alert: str):
        """A row in the Connections list, with the reason why there is or is not an alert."""
        row = self.table.insert("", 0, tags=(event.level,), values=(
            "Link" if event.kind == "link" else "Screen sharing" if event.kind == "share" else "Remote access" if event.kind != "address" else ("Foreign" if event.only_foreign else LABELS[event.level]),
            f"{event.program} ({event.tool})" if event.kind in ("remote", "share") else event.program,
            (f"[{event.ip}]" if ":" in event.ip else event.ip) + f":{event.port}" if event.ip else "-", event.country or "-", time.strftime("%H:%M:%S"), alert))
        self.rows[row] = event
        if event.kind == "address":
            self.counts["seen"] += 1
            self.counts["foreign"] += event.foreign
        if len(self.rows) > 1000:
            oldest = self.table.get_children()[-1]
            self.table.delete(oldest)
            self.rows.pop(oldest, None)

    def _row_selected(self):
        """The whole text, because the columns are narrow on a small screen."""
        row = next(iter(self.table.selection()), "")
        if row in self.rows:
            event, alert = self.rows[row], self.table.set(row, "alert")
            self.row_text.configure(text=f"{event.program} {event.ip}\nAlert: {alert}")

    def _add(self, event: core.Event):
        if event.ask:
            reason = self._warn(event)
            self._list(event, f"No: {reason[0].lower()}{reason[1:]}" if reason else "Yes")
            return
        self._list(event, "When someone connects" if event.kind == "remote" and event.level == "notice" else
                   "No: you allowed this" if "You allowed this." in event.reasons or event.kind in ("remote", "share") else
                   "No: nothing suspicious" if event.level == "ok" else
                   "No: signature not readable" if not event.path or "could not be checked" in event.reasons[-1] else "No: signed program")

    def _record(self, event: core.Event, action: str):
        """Show a warning and the choice made in the overview, and queue both for the website."""
        names = {"shown": "Waiting for you", "allowed": "Allowed", "always": "Always allowed", "blocked": "Blocked",
                 "closed": "Closed", "closed_blocked": "Closed and blocked",
                 "removed": "In Recycle Bin", "failed": "Action failed", "ended": "Ended by itself", "later": "Waiting for you",
                 "missed": "Blocked, no answer"}
        self.history[event.event_id] = event
        if not self.recent.exists(event.event_id):
            what = {"remote": "Remote access", "share": "Screen shared", "link": "Tracking link" if event.level == "danger" else "Short link", "rdp": "Remote Desktop", "screen": "Bank page open", "download": "Download",
                    "startup": "New startup"}.get(event.kind, ("Foreign" if event.only_foreign else LABELS[event.level]))
            self.recent.insert("", 0, iid=event.event_id, tags=(event.level,), values=(
                time.strftime("%H:%M"), what, event.program, names[action]))
            for old in self.recent.get_children()[100:]:
                self.recent.delete(old)
                self.history.pop(old, None)
        else:
            self.recent.set(event.event_id, "choice", names[action])
        action = {"missed": "blocked"}.get(action, action)
        if self.cloud.signed_in and action not in ("ended", "later"):  # the website knows only real choices
            self.outbox.append((event, action))

    def _closed(self, event: core.Event):
        """The X or Escape: a link is blocked, a message is done, everything else comes back in ten minutes."""
        if event.kind == "link":
            self._finish(event, lambda: self._answer_link(event, False), "blocked")
        elif event.kind in ("problem", "test"):
            self._finish(event, None, None)
        else:
            self._finish(event, None, "later")

    def _finish(self, event: core.Event, action, record):
        self.center.answer(event, record or "")
        self._show_alerts()
        if record:
            self._record(event, record)
        if action:
            action()

    def _choices(self, event: core.Event):
        """[(text, style, function)] for the alert window"""
        def always():
            if event.kind == "address":
                self.store.allow("allowed_ips", event.ip)
            if event.kind == "share":
                self.store.allow("allowed_programs", watch.SHARE_MARK + event.tool.lower())
            elif event.kind == "remote" or event.level != "danger":
                self.store.allow("allowed_programs", event.path.lower())

        # (text, style, action, recorded choice); None is recorded once the result is known
        if event.kind in ("problem", "test"):
            choices = [("OK" if event.kind == "problem" else "It works", "primary", None, None)]
        elif event.kind == "link":
            choices = [("Block", "danger", lambda: self._answer_link(event, False), "blocked"),
                       ("View safely", "primary", lambda: self._answer_link(event, False, True), "blocked"),
                       ("Allow this time", "secondary", lambda: self._answer_link(event, True), "allowed")]
            if event.level != "danger":
                choices.append(("Always allow", "secondary", lambda: (self.store.allow("allowed_sites", event.tool),
                                                                      self._answer_link(event, True)), "always"))
        elif event.kind == "download":
            choices = [("Move to Recycle Bin", "danger", lambda: self._recycle(event), None),
                       ("Open report", "secondary", lambda: webbrowser.open(self.report_urls[event.event_id]), "open"),
                       ("Keep the file", "secondary", None, "allowed")]
        elif event.kind == "startup":
            choices = [("Open startup settings", "primary", lambda: os.startfile("ms-settings:startupapps"), "open"),
                       ("I expected this", "secondary", None, "allowed")]
        elif event.kind == "screen" and event.path:
            choices = [(f"Close {event.tool} now", "danger", lambda: self._close(event, False), None),
                       ("I trust this person", "secondary", None, "allowed")]
        elif event.kind == "share":
            choices = [("Stop sharing", "danger", lambda: self._stop_sharing(event), None),
                       ("Allow this time", "secondary", None, "allowed"),
                       ("Always allow this site", "secondary", always, "always")]
        elif event.kind == "remote":
            choices = [("Close it now", "danger", lambda: self._close(event, False), None),
                       ("Allow this time", "secondary", None, "allowed")]
            if event.path:  # without a path there is nothing exact to block or to remember
                choices.insert(1, ("Close and block", "secondary", lambda: self._close(event, True), None))
                choices.append(("Always allow", "secondary", always, "always"))
        elif event.kind in ("rdp", "screen"):
            choices = [("Open Remote Desktop settings", "danger", lambda: os.startfile("ms-settings:remotedesktop"), "open"),
                       ("I expected this", "secondary", None, "allowed")]
        else:
            choices = [("Block address", "danger", lambda: self._change(event.ip, True, event), None),
                       ("Allow this time", "secondary", None, "allowed"),
                       ("Always allow " + ("address" if event.level == "danger" else "program"), "secondary", always, "always")]
        # "open": the alert stays, because looking something up is not a decision.
        return [(text, style, action if record == "open" else lambda a=action, r=record: self._finish(event, a, r))
                for text, style, action, record in choices]

    # ================================================================ actions
    def _change(self, target: str, block: bool, event: core.Event | None = None):
        def work():
            try:
                ok = core.change_block(target, block)
            except Exception:
                ok = False
            self.results.put(("changed", (target, block, ok, event)))
        threading.Thread(target=work, daemon=True).start()

    def _recycle(self, event: core.Event):
        self._run("recycled", lambda: (event, watch.recycle(event.path, self.stamps[event.event_id])))

    def _stop_sharing(self, event: core.Event):
        self._run("sharing_stopped", lambda: (event, watch.stop_sharing(event.tool)))

    def _close(self, event: core.Event, block: bool):
        def work():
            try:
                closed, blocked = core.close_program(event.program, event.path, block)
            except Exception:
                closed, blocked = False, False
            self.results.put(("closed", (event, block, closed, blocked)))
        threading.Thread(target=work, daemon=True).start()

    def _block_selected(self):
        for row in self.table.selection():
            event = self.rows[row]
            if event.kind in ("remote", "share"):
                self.center.offer(event)
                self._show_alerts()
            elif event.kind == "link":
                messagebox.showinfo("MalFusion Guard", "Use Block next to Tracking links on the Blocked page to block these sites always.")
            elif not core.is_public(event.ip):
                messagebox.showinfo("MalFusion Guard", "This is an address on your own network; Guard cannot block it.")
            elif messagebox.askyesno("Block address", f"Block {event.ip} (used by {event.program}) for every program on "
                                     "this PC?", default="no"):
                self._change(event.ip, True)

    def _unblock_selected(self):
        for row in self.blocked.selection():
            self._change(str(self.blocked.item(row, "values")[0]), False)


def main():
    if sys.platform != "win32":
        sys.exit("MalFusion Guard runs on Windows only.")
    arguments = sys.argv[1:]
    # Gives Guard its own taskbar button and icon, also when it is started with python.exe.
    windll.shell32.SetCurrentProcessExplicitAppUserModelID("MalFusion.Guard")
    use_theme(core.Store().data["light"])
    if "--selfcheck" in arguments:  # used before an update is installed: can this program open its window?
        root = ctk.CTk()
        root.withdraw()
        logo(root, 32)
        core.geoip.country("8.8.8.8", core.GEO_TABLE)
        root.update()
        root.destroy()
        sys.exit(0)
    copy, hidden = setup.SingleCopy(), "--tray" in arguments
    if "--quit" in arguments:
        copy.tell("quit")
        return
    if "--uninstall" in arguments:
        remove(copy)
        return
    if setup.is_program() and not setup.is_installed_copy() and place(copy, "--update" in arguments, hidden):
        return
    if not copy.claim():
        if not hidden:
            copy.tell("show")
        return
    root = ctk.CTk()
    app = App(root, hidden)
    copy.listen(lambda what: app.results.put(("tray", what)))
    root.after(1500, app.first_questions)
    try:
        root.mainloop()
    finally:
        app.asker.stop()  # browsers go back to connecting directly
        copy.release()


def place(copy: setup.SingleCopy, updating: bool, hidden: bool) -> bool:
    """Install this program when it is an update or the user wants it. True when the installed copy was started."""
    installed = setup.installed_version()
    if not updating:
        store = core.Store()
        if installed and setup.number(installed) >= setup.number(setup.VERSION):
            setup.launch(setup.PROGRAM)
            return True
        if store.data["no_install"] and not installed:
            return False
        window = ctk.CTk()
        window.withdraw()
        yes = messagebox.askyesno("MalFusion Guard", f"Update MalFusion Guard from {installed} to {setup.VERSION}?" if installed else
                                  "Install MalFusion Guard for your Windows account? It is copied to your Programs folder, gets a "
                                  "Start menu entry and can update itself. No administrator is needed.\n\nNo: run it from here only.")
        window.destroy()
        if not yes:
            if not installed:
                store.data["no_install"] = True
                store.save()
            return False
    try:
        if not copy.replace():
            raise OSError("the running copy did not close")
        setup.install()
    except OSError:
        copy.release()
        if updating and setup.PROGRAM.is_file():
            setup.launch(setup.PROGRAM, *(["--tray"] if hidden else []))  # keep protecting with the old version
        else:
            messagebox.showerror("MalFusion Guard", "Guard could not be installed. Close any running copy and try again.")
        return True
    copy.release()
    setup.launch(setup.PROGRAM, *(["--tray"] if hidden else []))
    return True


def remove(copy: setup.SingleCopy):
    window = ctk.CTk()
    window.withdraw()
    if not messagebox.askyesno("MalFusion Guard", "Remove MalFusion Guard from this PC? It stops protecting it."):
        return
    forget = messagebox.askyesno("MalFusion Guard", "Also delete your settings and the sign-in on this PC?", default="no")
    if links.present() and messagebox.askyesno("MalFusion Guard", "Tracking links are still blocked in Windows. Unblock them too? "
                                               "Windows asks for administrator approval."):
        links.change(False)
    copy.replace()
    if forget:
        account = Cloud()
        if account.signed_in:
            account.sign_out()  # so the PC does not stay in the list on the website
    setup.uninstall(forget)
    messagebox.showinfo("MalFusion Guard", "MalFusion Guard was removed. Addresses you blocked in Windows Firewall stay blocked.")


if __name__ == "__main__":
    main()
