"""Colors, fonts and the small building blocks of Guard's windows."""

from __future__ import annotations

import sys
from pathlib import Path

import customtkinter as ctk
from PIL import Image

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
