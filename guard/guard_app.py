"""MalFusion Guard window: overview, connections, file scans, blocked items and settings."""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from urllib.parse import quote

import customtkinter as ctk
import pystray
from PIL import Image

import guard_address as address
import guard_ask as asking
import guard_core as core
import guard_install as setup
import guard_links as links
import guard_update as update
import guard_watch as watch
from guard_cloud import SCAN_TYPES, BrowserLogin, Cloud, CloudError
from guard_os import windll

POLL_SECONDS = 2
MAX_SCAN_BYTES = 100 * 1024 * 1024
STARTUP_SECONDS = 20  # how often to look for new startup entries
NEWS_SECONDS = 6 * 3600  # how often to look for a new version and new link sites
CHECK_SECONDS = 300  # how often to ask the website whether this PC is still signed in
# Same palette as the website, each as (light theme, dark theme)
BG, SIDE, CARD, LINE = ("#f3f8f7", "#050707"), ("#ffffff", "#080d0d"), ("#ffffff", "#0a1111"), ("#c5d6d3", "#1f3230")
TEXT, MUTED = ("#071413", "#f4fcfb"), ("#3f5552", "#a5c0ba")
ACCENT, ACCENT_HOVER, ON_ACCENT = ("#0b6f66", "#2ee6d3"), ("#08564f", "#8ff5ea"), ("#ffffff", "#04201d")
# border of a control, under the mouse, panel in teal light
EDGE, HOVER, LIT = ("#6c8783", "#5b7a76"), ("#e3eeec", "#1a2928"), ("#dff3f0", "#14302e")
RED, AMBER = ("#b91c1c", "#ff7b7b"), ("#854d0e", "#facc15")
BLUE, GREEN = ("#1d4ed8", "#60a5fa"), ("#166534", "#4ade80")
TABLE_HEAD, SELECTED = ("#e7efed", "#121c1b"), ("#b9e3dd", "#1f4f4b")
KNOB = ("#071413", "#ffffff")  # of a switch
COLORS = {"danger": RED, "warning": AMBER, "notice": BLUE, "ok": GREEN}
LABELS = {"danger": "Known malicious", "warning": "Suspicious", "notice": "Foreign", "ok": "OK"}
VERDICTS = {"MALWARE": ("Malware", RED), "SUSPICIOUS": ("Suspicious", AMBER), "BENIGN": ("Clean", GREEN)}
FONT = "Segoe UI"
FILES = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))  # logo.ico, logo.png and orbitron.ttf, also inside the .exe
HEAD = "Orbitron" if ctk.FontManager.load_font(str(FILES / "orbitron.ttf")) else FONT  # headings; only for this program
for widget in ("CTkProgressBar", "CTkScrollbar"):
    ctk.ThemeManager.theme[widget]["corner_radius"] = 0


def shade(color):
    """The half of a color pair that fits the theme in use. Only ttk tables need this; the other controls take the pair."""
    return color[0 if ctk.get_appearance_mode() == "Light" else 1]


def use_theme(light: bool):
    ctk.set_appearance_mode("light" if light else "dark")


def label(parent, text="", size=13, color=TEXT, bold=False, **kw):
    return ctk.CTkLabel(parent, text=text, text_color=color, anchor="w", justify="left",
                        font=(FONT, size, "bold" if bold else "normal"), **kw)


def heading(parent, text="", size=15, color=TEXT, **kw):
    """Our own short titles. Names of programs and files use label(), in a font that has all letters."""
    return ctk.CTkLabel(parent, text=text, text_color=color, anchor="w", justify="left",
                        font=(HEAD, size, "bold" if HEAD == FONT else "normal"), **kw)


def button(parent, text, command, kind="secondary", **kw):
    style = {"primary": dict(fg_color=ACCENT, hover_color=ACCENT_HOVER, text_color=ON_ACCENT),
             "danger": dict(fg_color="#b91c1c", hover_color="#dc2626", text_color="#ffffff"),
             "secondary": dict(fg_color="transparent", hover_color=HOVER, text_color=TEXT, border_width=1,
                               border_color=EDGE)}[kind]
    return ctk.CTkButton(parent, text=text, command=command, height=36, corner_radius=0, font=(FONT, 13, "bold"),
                         **{**style, **kw})


def logo(parent, size):
    picture = ctk.CTkImage(Image.open(FILES / "logo.png"), size=(size, size))
    return ctk.CTkLabel(parent, text="", image=picture)


def card(parent, color=CARD, **kw):
    return ctk.CTkFrame(parent, fg_color=color, border_color=LINE, border_width=1, corner_radius=0, **kw)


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
        self.waiting: list[core.Event] = []
        self.asked: set[str] = set()
        self.rows: dict[str, core.Event] = {}
        self.tables: list[ttk.Treeview] = []
        self.counts = {"seen": 0, "foreign": 0, "warnings": 0}
        self.dialog = None
        self.login_id = 0
        self.scanning = False
        self.paused = threading.Event()
        self.unlocked = threading.Event()  # set only while signed in: nothing is watched before that
        self.questions: dict[str, asking.Question] = {}  # event id -> the connection that waits for an answer
        self.asker = asking.LinkAsker(lambda q: self.results.put(("question", q)), self._link_passes,
                                       light=lambda: self.store.data["light"])
        self._build()
        self._set_asking(self.store.data["ask_links"])
        self._show("overview")
        self._build_gate()
        self._show_account()
        threading.Thread(target=self._watch, daemon=True).start()
        threading.Thread(target=self._send_alerts, daemon=True).start()
        threading.Thread(target=self._scan_downloads, daemon=True).start()
        threading.Thread(target=self._news, daemon=True).start()
        root.after(300, self._drain)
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
            self.tray = pystray.Icon("MalFusionGuard", Image.open(FILES / "logo.png"), "MalFusion Guard", pystray.Menu(
                item("Open MalFusion Guard", "show", default=True),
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
        if self.dialog is not None or self.waiting or self.questions or self.scanning \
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

        heading(page, "Recent warnings", 14).pack(anchor="w", pady=(0, 8))
        frame, self.recent = self._table(page, (("time", "Time", 70), ("what", "Warning", 150), ("program", "Program", 220),
                                                ("choice", "Your choice", 130)))
        frame.pack(fill="both", expand=True)

    def _page_connections(self, page):
        label(page, "New connections since Guard started. Select one to block it.", 13, MUTED).pack(anchor="w", pady=(0, 10))
        bar = ctk.CTkFrame(page, fg_color="transparent")
        bar.pack(side="bottom", fill="x", pady=(12, 0))
        button(bar, "Block selected...", self._block_selected, "danger", width=170).pack(side="left")
        frame, self.table = self._table(page, (("status", "Status", 105), ("program", "Program", 135),
                                               ("ip", "Address", 120), ("port", "Port", 45), ("country", "Country", 62),
                                               ("time", "First seen", 70)))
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
        self.ask_switch.pack(anchor="w", padx=20, pady=(8, 14))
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
        (self.ask_switch.select if works else self.ask_switch.deselect)()
        return works

    def _toggle_asking(self):
        on = bool(self.ask_switch.get())
        works = self._set_asking(on)
        if on and not works:
            messagebox.showwarning("MalFusion Guard", "Windows already uses another proxy, for example from your company or a VPN. "
                                   "Guard does not change it, so it cannot ask about links here.")
            return
        self.store.data["ask_links"] = on
        self.store.save()

    def _got_question(self, question):
        if links.present() and question.kind == "logger":  # the user chose to block these always
            self.asker.decide(question, False)
            return
        logger = question.kind == "logger"
        event = core.Event("", 0, question.host, "", 0, level="danger" if logger else "warning", kind="link", tool=question.host, reasons=[
            "It is a known tracking service: it records who opens the link." if logger else
            "It is a link shortener: it hides where the link really leads.",
            "It would get your IP address, rough location, device and browser details.",
            "Guard is holding the request. Nothing has been sent yet."])
        self.questions[event.event_id] = question
        self._add(event)

    def _answer_link(self, event: core.Event, allowed: bool, safely: bool = False):
        question = self.questions.pop(event.event_id, None)
        if question is None:
            return
        late = question.done.is_set()
        self.asker.decide(question, allowed)
        if allowed and late:
            messagebox.showinfo("MalFusion Guard", "The browser stopped waiting. Reload the page within 2 minutes to open the link.")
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
        self.light = saved_switch("light", "Light theme")
        self.startup_switch = switch(setup.starts_with_windows(), "Start Guard with Windows", "", self._startup_switched)
        ctk.CTkFrame(box, height=1, fg_color=LINE).pack(fill="x", padx=20, pady=(18, 0))
        row = ctk.CTkFrame(box, fg_color="transparent")
        row.pack(anchor="w", padx=20, pady=(16, 0))
        self.update_button = button(row, "Look for updates", self._look_for_updates, width=210)
        self.update_button.pack(side="left", padx=(0, 10))
        button(row, "Forget my Allow choices", self._clear_allowed, width=210).pack(side="left")
        self.version_text = label(box, f"Version {setup.VERSION}", 12, MUTED, wraplength=430)
        self.version_text.pack(anchor="w", padx=20, pady=(8, 18))

    # ================================================================ settings
    def _switched(self, key):
        item = {"strict": self.strict, "downloads": self.auto_scan, "banking": self.banking, "auto_update": self.auto_update,
                "light": self.light}[key]
        self.store.data[key] = bool(item.get())
        self.store.save()
        if key == "strict":
            self._look_again()
        elif key == "light":
            use_theme(self.store.data["light"])
            self._style_tables()

    def _startup_switched(self):
        if setup.is_program():
            setup.start_with_windows(bool(self.startup_switch.get()))

    def _look_again(self):
        self.asked.clear()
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
            self._set_status("Protection is on", "", GREEN)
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
        self.waiting.clear()
        self.outbox.clear()
        if self.dialog is not None:
            self.dialog.destroy()
            self.dialog = None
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

    def _watch(self):
        self.blocklist.load()
        next_refresh = next_startup = 0.0
        while True:
            if time.monotonic() >= next_refresh:
                ok = self.blocklist.refresh()
                next_refresh = time.monotonic() + (6 * 3600 if ok else 600)
            if self.unlocked.is_set() and not self.paused.is_set():
                try:
                    self.results.put(("events", self.remote.poll()))  # first: it is quick and more urgent
                    self.results.put(("events", self.sharing.poll()))
                    if self.store.data["banking"]:
                        self.results.put(("notices", self.bank.poll(self.remote.connected)))
                    self.results.put(("events", self.monitor.poll()))
                    if time.monotonic() >= next_startup:
                        next_startup = time.monotonic() + STARTUP_SECONDS
                        self.results.put(("notices", self.new_startup.poll()))
                except Exception as exc:  # keep watching, but say so
                    self.results.put(("error", f"{type(exc).__name__}: {exc}"))
            time.sleep(POLL_SECONDS)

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
        try:
            while True:
                kind, value = self.results.get_nowait()
                getattr(self, "_got_" + kind)(value)
        except queue.Empty:
            pass
        if self.waiting and self.dialog is None:
            self._ask(self.waiting.pop(0))
        self.root.after(300, self._drain)

    def _got_events(self, events):
        if self.paused.is_set() or not self.unlocked.is_set():
            return
        for event in events:
            self._add(event)
        self._set_status("Protection is on", "" if self.blocklist.addresses or self.blocklist.networks else
                         "The list of malicious servers could not be loaded; other checks still work.", GREEN)
        for key in ("seen", "foreign", "warnings"):
            self.tiles[key].configure(text=str(self.counts[key]))

    def _got_notices(self, events):
        if not self.paused.is_set() and self.unlocked.is_set():
            for event in events:
                self._warn(event)

    def _warn(self, event: core.Event):
        """A warning that is not about a network connection, so it is not in the connections table."""
        self.waiting.insert(0, event) if event.kind == "screen" else self.waiting.append(event)
        self.counts["warnings"] += 1
        self.tiles["warnings"].configure(text=str(self.counts["warnings"]))
        self._record(event, "shown")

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
            messagebox.showwarning("MalFusion Guard", f"{event.program} was NOT removed. It may be open, already moved, or "
                                   "changed since the scan. Do not open it.")

    def _got_error(self, text):
        self._set_status("Could not read connections", f"{text}. Trying again.", RED)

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
            messagebox.showwarning("MalFusion Guard", f"{target} was NOT {'blocked' if block else 'unblocked'}. "
                                   "Windows needs administrator approval for this change.")

    def _got_closed(self, value):
        event, block, closed, blocked = value
        self._refresh_blocked()
        problems = ([] if closed else ["is still running"]) + (["was NOT blocked"] if block and not blocked else [])
        self._record(event, "failed" if problems else "closed_blocked" if block else "closed")
        if problems:
            messagebox.showwarning("MalFusion Guard", f"{event.tool} " + " and ".join(problems) + ". If someone is "
                                   "controlling this PC, disconnect it from the internet now.")

    def _got_sharing_stopped(self, value):
        event, stopped = value or (None, False)
        if event:
            self._record(event, "closed" if stopped else "failed")
        if not stopped:
            messagebox.showwarning("MalFusion Guard", "Your screen is still being shared. Click Stop sharing in the browser "
                                   "or close the browser.")

    def _got_signed_out(self, message):
        self._show_account()
        if message and not self.cloud.signed_in:
            self._reset_gate(f"{message} Your PC is not being watched until you do.", AMBER)
            if self.tray:  # the window may be closed: without this nobody notices that the protection stopped
                self._notify("You are signed out and this PC is no longer watched. Open Guard and sign in again.")

    def _got_scan_progress(self, fraction):
        self.scan_bar.set(fraction)
        if fraction >= 1:
            self.scan_text.configure(text="Analysing...")

    def _got_scan_done(self, value):
        self._on_scan_done(*value)

    # ================================================================ events
    def _add(self, event: core.Event):
        row = self.table.insert("", 0, tags=(event.level,), values=(
            "Link" if event.kind == "link" else "Screen sharing" if event.kind == "share" else "Remote access" if event.kind != "address" else ("Foreign" if event.only_foreign else LABELS[event.level]),
            f"{event.program} ({event.tool})" if event.kind in ("remote", "share") else event.program,
            event.ip or "-", event.port or "-", event.country or "-", time.strftime("%H:%M:%S")))
        self.rows[row] = event
        if event.kind == "address":
            self.counts["seen"] += 1
            self.counts["foreign"] += event.foreign
        if len(self.rows) > 1000:
            oldest = self.table.get_children()[-1]
            self.table.delete(oldest)
            self.rows.pop(oldest, None)
        if not event.ask:
            return
        if event.kind == "address":
            # One question per program, not one for each of its servers. A known malicious server always asks.
            key = event.ip if event.level == "danger" else "program " + (event.path or event.program).lower()
            if key in self.asked:
                return
            self.asked.add(key)
            self.waiting.append(event)
        else:
            self.waiting.insert(0, event)  # RemoteWatch and ShareWatch report each case only once
        self.counts["warnings"] += 1
        self._record(event, "shown")

    def _record(self, event: core.Event, action: str):
        """Show a warning and the choice made in the overview, and queue both for the website."""
        names = {"shown": "Waiting for you", "allowed": "Allowed", "always": "Always allowed", "blocked": "Blocked",
                 "closed": "Closed", "closed_blocked": "Closed and blocked",
                 "removed": "In Recycle Bin", "failed": "Action failed"}
        if not self.recent.exists(event.event_id):
            what = {"remote": "Remote access", "share": "Screen shared", "link": "Tracking link" if event.level == "danger" else "Short link", "rdp": "Remote Desktop", "screen": "Bank page open", "download": "Download",
                    "startup": "New startup"}.get(event.kind, ("Foreign" if event.only_foreign else LABELS[event.level]))
            self.recent.insert("", 0, iid=event.event_id, tags=(event.level,), values=(
                time.strftime("%H:%M"), what, event.program, names[action]))
            for old in self.recent.get_children()[100:]:
                self.recent.delete(old)
        else:
            self.recent.set(event.event_id, "choice", names[action])
        if self.cloud.signed_in:
            self.outbox.append((event, action))

    def _ask(self, event: core.Event):
        """The question. Closing it or pressing Escape allows it this time and changes nothing."""
        remote = event.kind in ("remote", "rdp")
        title = {"remote": "Someone is connecting to this PC" if event.live else "Someone may see or control this screen",
                 "link": "This link collects your data" if event.level == "danger" else "This link may collect your data",
                 "share": "Your screen is being shared", "rdp": "Someone may see or control this screen",
                 "screen": "Stop: do not use your bank now", "startup": "New program in Windows startup",
                 "download": "Dangerous download" if event.level == "danger" else "Suspicious download"}.get(
            event.kind, "Known malicious server" if event.level == "danger" else "Foreign connection" if event.only_foreign else
            "Suspicious foreign connection")
        headline = {"remote": f"Incoming {event.tool} session" if event.live else f"{event.tool} is running",
                    "link": f"A link to {event.tool} is being opened",
                    "share": f"{event.tool} is showing your screen to others",
                    "rdp": f"Remote Desktop connection from {event.ip} ({event.country or 'local or unknown'})",
                    "screen": f"{event.tool} is connected while a bank or payment page is open",
                    "startup": f"{event.program} will now start with Windows", "download": event.program,
                    }.get(event.kind, f"{event.program} is connected to {event.ip} ({event.country or 'unknown country'})")
        advice = {
            "screen": "Close the bank page, then close the remote program. Never read out or type an OTP or PIN while someone "
                      "is connected. If money is missing, call your bank, and in India also 1930.",
            "link": "Block ends the request here. View safely lets the MalFusion website open it for you, so the sender does not see "
                    "you. If you did not click a link, a page or message tried to load it by itself: block it.",
            "share": "If you did not mean to share, or a stranger asked you to, stop it. Stopping does not leave the meeting.",
            "startup": "If you just installed this program, this is probably normal. If not, turn it off in Windows' startup "
                       "settings and scan the file.",
            "download": "Do not open the file unless you are sure where it came from. The Recycle Bin lets you get it back.",
        }.get(event.kind) or (("If a caller, message or website asked you to open this, close it: that is a common scam. "
                  "Banks, Microsoft and the police never ask for it.") if remote else (
            "Blocking stops every program on this PC from reaching this address. You can undo it under Blocked."))

        win = self.dialog = ctk.CTkToplevel(self.root, fg_color=CARD)
        win.title("MalFusion Guard warning")
        # customtkinter sets its own icon after 200 ms, so ours has to come after that.
        win.after(300, lambda: win.winfo_exists() and win.wm_iconbitmap(str(FILES / "logo.ico")))
        win.resizable(False, False)
        win.attributes("-topmost", True)
        strip = ctk.CTkFrame(win, fg_color="#7f1d1d" if event.level == "danger" else "#78350f", corner_radius=0)
        strip.pack(fill="x")
        heading(strip, title, 16, "#ffffff").pack(anchor="w", padx=22, pady=14)
        body = ctk.CTkFrame(win, fg_color="transparent")
        body.pack(fill="both", padx=22, pady=18)
        label(body, headline, 15, bold=True, wraplength=500).pack(anchor="w")
        if event.path:
            label(body, event.path, 12, MUTED, wraplength=500).pack(anchor="w")
        reasons = card(body)
        reasons.pack(fill="x", pady=12)
        reasons.configure(fg_color=BG)
        for i, reason in enumerate(event.reasons):
            label(reasons, "\u2022  " + reason, 13, wraplength=470).pack(
                anchor="w", padx=14, pady=(10 if i == 0 else 2, 10 if i == len(event.reasons) - 1 else 2))
        label(body, advice, 13, MUTED, wraplength=500).pack(anchor="w", pady=(0, 14))

        def close(action=None, record="allowed"):
            if event.kind == "link" and action is None:  # closing the question must not let the request through
                action, record = (lambda: self._answer_link(event, False)), "blocked"
            self.dialog = None
            win.destroy()
            if record:
                self._record(event, record)
            if action:
                action()

        def always():
            if event.kind == "address":
                self.store.allow("allowed_ips", event.ip)
            if event.kind == "share":
                self.store.allow("allowed_programs", watch.SHARE_MARK + event.tool.lower())
            elif event.kind == "remote" or event.level != "danger":
                self.store.allow("allowed_programs", event.path.lower())

        # (text, style, action, recorded choice); None is recorded once the result is known
        if event.kind == "link":
            choices = [("Block", "danger", lambda: self._answer_link(event, False), "blocked"),
                       ("View safely", "primary", lambda: self._answer_link(event, False, True), "blocked"),
                       ("Allow this time", "secondary", lambda: self._answer_link(event, True), "allowed")]
            if event.level != "danger":
                choices.append(("Always allow", "secondary", lambda: (self.store.allow("allowed_sites", event.tool),
                                                                      self._answer_link(event, True)), "always"))
        elif event.kind == "download":
            choices = [("Move to Recycle Bin", "danger", lambda: self._recycle(event), None),
                       ("Open report", "secondary", lambda: self._report_again(event), None),
                       ("Keep the file", "secondary", None, "allowed")]
        elif event.kind == "startup":
            choices = [("Open startup settings", "primary", lambda: os.startfile("ms-settings:startupapps"), "shown"),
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
            choices = [("Open Remote Desktop settings", "danger", lambda: os.startfile("ms-settings:remotedesktop"), "shown"),
                       ("I expected this", "secondary", None, "allowed")]
        else:
            choices = [("Block address", "danger", lambda: self._change(event.ip, True, event), None),
                       ("Allow this time", "secondary", None, "allowed"),
                       ("Always allow " + ("address" if event.level == "danger" else "program"), "secondary", always, "always")]
        row = ctk.CTkFrame(body, fg_color="transparent")
        row.pack(fill="x")
        self._row_of_buttons(row, [(text, kind, lambda a=action, r=record: close(a, r)) for text, kind, action, record in choices])
        win.protocol("WM_DELETE_WINDOW", close)
        win.bind("<Escape>", lambda _e: close())
        win.update_idletasks()
        win.wm_geometry(f"+{max(0, win.winfo_screenwidth() - win.winfo_reqwidth() - 24)}"
                        f"+{max(0, win.winfo_screenheight() - win.winfo_reqheight() - 100)}")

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

    def _report_again(self, event: core.Event):
        """Show the report and keep the question open: reading is not a decision."""
        webbrowser.open(self.report_urls[event.event_id])
        self.root.after(1500, lambda: self.waiting.insert(0, event) if self.unlocked.is_set() else None)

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
                self.waiting.insert(0, event)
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
