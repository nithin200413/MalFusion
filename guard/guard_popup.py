"""The alert window: one window in the corner of the screen that shows every open alert at the same time.

The most urgent alert is shown in full, the others as a bar above it; a click on a bar opens it. Guard does not trust that Windows
shows the window: it is put in front again every second, without taking the keyboard away from the program in use, and
`covered` tells whether something still hides it, such as a game in full screen.
"""

from __future__ import annotations

import ctypes
import tkinter
from ctypes import wintypes

import customtkinter as ctk
from PIL import Image, ImageDraw

from guard_core import Event
from guard_look import BG, CARD, FILES, FONT, MUTED, button, card, heading, label

BARS = 4  # more open alerts than this are counted, not listed
SETTLE_MS = 700  # a new alert ignores clicks that were meant for what was there before
STRONG, SOFT = ("#7f1d1d", "#991b1b"), ("#78350f", "#92400e")  # (color, under the mouse)
SWP_NOSIZE, SWP_NOMOVE, SWP_NOACTIVATE, SWP_SHOWWINDOW = 1, 2, 0x10, 0x40
TOPMOST = wintypes.HWND(-1)


def describe(event: Event) -> tuple[str, str, str]:
    """(title, what happened, advice)"""
    remote = event.kind in ("remote", "rdp")
    title = {"remote": "Someone is connecting to this PC" if event.live else "Someone may see or control this screen",
             "link": "This link collects your data" if event.level == "danger" else "This link may collect your data",
             "share": "Your screen is being shared", "rdp": "Someone may see or control this screen",
             "screen": "Stop: do not use your bank now", "startup": "New program in Windows startup",
             "download": "Dangerous download" if event.level == "danger" else "Suspicious download",
             "problem": "Please read this", "test": "This is a test alert"}.get(
        event.kind, "Known malicious server" if event.level == "danger" else "Foreign connection" if event.only_foreign else
        "Suspicious foreign connection")
    headline = {"remote": f"Incoming {event.tool} session" if event.live else f"{event.tool} is running",
                "link": f"A link to {event.tool} is being opened",
                "share": f"{event.tool} is showing your screen to others",
                "rdp": f"Remote Desktop connection from {event.ip} ({event.country or 'local or unknown'})",
                "screen": f"{event.tool} is connected while a bank or payment page is open",
                "startup": f"{event.program} will now start with Windows", "download": event.program,
                "problem": event.program, "test": "Alerts from Guard appear here",
                }.get(event.kind, f"{event.program} is connected to {event.ip} ({event.country or 'unknown country'})")
    later = " Closing this window asks again in 10 minutes."
    advice = {
        "screen": "Close the bank page, then close the remote program. Never read out or type an OTP or PIN while someone "
                  "is connected. If money is missing, call your bank, and in India also 1930.",
        "link": "Block ends the request here. View safely lets the MalFusion website open it for you, so the sender does not see "
                "you. If you did not click a link, a page or message tried to load it by itself: block it. Closing this window blocks it too.",
        "share": "If you did not mean to share, or a stranger asked you to, stop it. Stopping does not leave the meeting." + later,
        "startup": "If you just installed this program, this is probably normal. If not, turn it off in Windows' startup "
                   "settings and scan the file." + later,
        "download": "Do not open the file unless you are sure where it came from. The Recycle Bin lets you get it back." + later,
        "problem": "", "test": "If you can read this and heard a sound, alerts work on this PC.",
    }.get(event.kind)
    if advice is None:
        advice = ("If a caller, message or website asked you to open this, close it: that is a common scam. Banks, Microsoft and the "
                  "police never ask for it." if remote else "Blocking stops every program on this PC from reaching this address. You can "
                  "undo it under Blocked. Allow this time is quiet until the program closes, at least for an hour.") + later
    return title, headline, advice


def badge(number: int) -> Image.Image:
    """The icon next to the clock, with a red dot while alerts are open."""
    picture = Image.open(FILES / "logo.png").convert("RGBA").resize((64, 64))
    if number:
        ImageDraw.Draw(picture).ellipse((34, 34, 63, 63), fill="#dc2626", outline="#ffffff", width=3)
    return picture


class _Monitor(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("all", wintypes.RECT), ("work", wintypes.RECT), ("flags", wintypes.DWORD)]


def _windows():
    """user32 with its own argument types: window handles do not fit into the default 32 bits."""
    user32 = ctypes.WinDLL("user32")
    for name, result, arguments in (
            ("SetWindowPos", wintypes.BOOL, (wintypes.HWND, wintypes.HWND, *[ctypes.c_int] * 4, wintypes.UINT)),
            ("ShowWindow", wintypes.BOOL, (wintypes.HWND, ctypes.c_int)), ("IsWindowVisible", wintypes.BOOL, (wintypes.HWND,)),
            ("IsIconic", wintypes.BOOL, (wintypes.HWND,)), ("GetWindowLongW", ctypes.c_long, (wintypes.HWND, ctypes.c_int)),
            ("SetWindowLongW", ctypes.c_long, (wintypes.HWND, ctypes.c_int, ctypes.c_long)),
            ("WindowFromPoint", wintypes.HWND, (wintypes.POINT,)), ("GetAncestor", wintypes.HWND, (wintypes.HWND, wintypes.UINT)),
            ("GetWindowRect", wintypes.BOOL, (wintypes.HWND, ctypes.POINTER(wintypes.RECT))),
            ("GetCursorPos", wintypes.BOOL, (ctypes.POINTER(wintypes.POINT),)),
            ("MonitorFromPoint", wintypes.HANDLE, (wintypes.POINT, wintypes.DWORD)),
            ("GetMonitorInfoW", wintypes.BOOL, (wintypes.HANDLE, ctypes.POINTER(_Monitor)))):
        function = getattr(user32, name)
        function.restype, function.argtypes = result, arguments
    return user32


class AlertWindow:
    """`choices(event)` -> [(text, style, function)]; `closed(event)` is called for the X and Escape."""

    def __init__(self, root, choices, closed, more=lambda event: 0):
        self.choices, self.closed, self.more = choices, closed, more
        self.user32 = _windows()
        self.events: list[Event] = []
        self.current = ""  # event id of the one shown in full
        self.corner = None  # bottom right corner of the free area of the screen in use
        self.visible = False
        # Made once and then only shown and hidden: a window made for each alert can lose its place, icon or order.
        self.win = tkinter.Toplevel(root)
        self.win.wm_geometry("+-20000+-20000")
        self.win.title("MalFusion Guard alert")
        self.win.iconbitmap(str(FILES / "logo.ico"))
        self.win.resizable(False, False)
        self.win.protocol("WM_DELETE_WINDOW", self._close)
        self.win.bind("<Escape>", lambda _event: self._close())
        # Everything is drawn inside this one frame: customtkinter changes a plain window for each frame placed in it and never undoes that.
        self.host = ctk.CTkFrame(self.win, fg_color=CARD, corner_radius=0)
        self.host.pack(fill="both", expand=True)
        self.content = None
        self.win.update()
        self.handle = int(self.win.wm_frame(), 16)
        # No minimise button (0x20000): a minimised alert is a lost one.
        self.user32.SetWindowLongW(self.handle, -16, self.user32.GetWindowLongW(self.handle, -16) & ~0x20000)
        self.user32.ShowWindow(self.handle, 0)

    def _close(self):
        event = next((e for e in self.events if e.event_id == self.current), None)
        if event is not None:
            self.closed(event)

    def show(self, events: list[Event]):
        """Show exactly these, the most urgent first. Nothing is redrawn under the mouse while the full one stays the same."""
        self.events = list(events)
        if not self.events:
            self.hide()
            return
        ids = [e.event_id for e in self.events]
        fresh = self.current not in ids
        if fresh:
            self.current = ids[0]
        if not self.visible:
            self._find_corner()
        self._draw(fresh)
        self.visible = True
        self.keep_in_front()

    def hide(self):
        self.current, self.visible = "", False
        self.user32.ShowWindow(self.handle, 0)

    def select(self, event_id: str):
        self.current = event_id
        self._draw(True)

    def _draw(self, fresh: bool):
        dark = ctypes.c_int(ctk.get_appearance_mode() == "Dark")
        ctypes.windll.dwmapi.DwmSetWindowAttribute(wintypes.HWND(self.handle), 20, ctypes.byref(dark), 4)  # title bar; old Windows ignores it
        old = self.content
        box = self.content = ctk.CTkFrame(self.host, fg_color=CARD, corner_radius=0)
        others = [e for e in self.events if e.event_id != self.current]
        for event in others[:BARS]:
            color, hover = STRONG if event.level == "danger" else SOFT
            title, headline, _ = describe(event)
            text = f"{title}:  {headline}"
            ctk.CTkButton(box, text=text if len(text) < 78 else text[:75] + "...", anchor="w", height=36, corner_radius=0, fg_color=color, hover_color=hover,
                          text_color="#ffffff", font=(FONT, 13, "bold"), command=lambda i=event.event_id: self.select(i)).pack(
                fill="x", pady=(0, 2))
        if len(others) > BARS:
            label(box, f"and {len(others) - BARS} more", 12, MUTED).pack(anchor="w", padx=22, pady=4)
        event = next(e for e in self.events if e.event_id == self.current)
        title, headline, advice = describe(event)
        strip = ctk.CTkFrame(box, fg_color=(STRONG if event.level == "danger" else SOFT)[0], corner_radius=0)
        strip.pack(fill="x")
        heading(strip, title, 16, "#ffffff").pack(anchor="w", padx=22, pady=14)
        body = ctk.CTkFrame(box, fg_color="transparent", width=544)
        body.pack(fill="both", padx=22, pady=18)
        label(body, headline, 15, bold=True, wraplength=500).pack(anchor="w")
        if event.path:
            label(body, event.path, 12, MUTED, wraplength=500).pack(anchor="w")
        reasons = list(event.reasons)
        if more := self.more(event):
            reasons.append(f"Since then it also contacted {more} other {'address' if more == 1 else 'addresses'} like this.")
        if reasons:
            points = card(body, BG)
            points.pack(fill="x", pady=12)
            for i, reason in enumerate(reasons):
                label(points, "\u2022  " + reason, 13, wraplength=470).pack(
                    anchor="w", padx=14, pady=(10 if i == 0 else 2, 10 if i == len(reasons) - 1 else 2))
        if advice:
            label(body, advice, 13, MUTED, wraplength=500).pack(anchor="w", pady=(0, 14))
        row = ctk.CTkFrame(body, fg_color="transparent")
        row.pack(fill="x")
        choices, buttons = self.choices(event), []
        for i, (text, style, function) in enumerate(choices):
            row.grid_columnconfigure(i, weight=1, uniform="button")
            gap = 8 / len(choices)
            item = button(row, text, function, style, width=10 if len(choices) > 2 else 200)
            item.grid(row=0, column=i, sticky="ew", padx=(round(i * gap), round((len(choices) - 1 - i) * gap)))
            buttons.append(item)
        if fresh:
            for item in buttons:
                item.configure(state="disabled")
            box.after(SETTLE_MS, lambda: [item.configure(state="normal") for item in buttons if item.winfo_exists()])
        box.pack(fill="both", expand=True)
        if old is not None:
            old.destroy()
        self._place()

    # ---------------------------------------------------------------- place on the screen
    def _find_corner(self):
        """The screen with the mouse is the one the person looks at."""
        point, info = wintypes.POINT(), _Monitor(size=ctypes.sizeof(_Monitor))
        self.user32.GetCursorPos(ctypes.byref(point))
        self.corner = None
        if self.user32.GetMonitorInfoW(self.user32.MonitorFromPoint(point, 1), ctypes.byref(info)):
            self.corner = info.work.right, info.work.bottom, info.work.top

    def _place(self):
        """Bottom right. The full alert is at the bottom, so it stays where it is when a bar is added above."""
        self.win.update_idletasks()
        right, bottom, top = self.corner or (self.win.winfo_screenwidth(), self.win.winfo_screenheight() - 60, 0)
        frame = self.win.winfo_rootx() - self.win.winfo_x()
        caption = self.win.winfo_rooty() - self.win.winfo_y()
        width, height = self.win.winfo_reqwidth() + 2 * frame, self.win.winfo_reqheight() + caption + frame
        self.win.wm_geometry(f"+{right - width - 16}+{max(top, bottom - height - 16)}")
        self.win.update_idletasks()

    def keep_in_front(self):
        """Also shows it again if something hid it. The program in use keeps the keyboard."""
        if self.visible:
            if self.user32.IsIconic(self.handle):
                self.user32.ShowWindow(self.handle, 4)  # restore without taking the keyboard
            self.user32.SetWindowPos(self.handle, TOPMOST, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE | SWP_SHOWWINDOW)

    def covered(self) -> bool:
        """Something else is on the screen where the middle of the alert should be."""
        area = wintypes.RECT()
        if not self.visible or not self.user32.GetWindowRect(self.handle, ctypes.byref(area)):
            return False
        there = self.user32.WindowFromPoint(wintypes.POINT((area.left + area.right) // 2, (area.top + area.bottom) // 2))
        return self.user32.GetAncestor(there, 2) != self.handle  # 2: the window it belongs to

    def keyboard(self):
        """Only after the user asked for the alerts, with a click in the window or the tray."""
        if self.visible:
            self.win.focus_force()

