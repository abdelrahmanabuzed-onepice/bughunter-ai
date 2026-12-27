"""
BugHunter AI v2.0 — Defensive Security Auditing Workstation (Simple Interface)
Enter an authorized domain or URL and press START AUDIT.
"""

from __future__ import annotations

import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog
import threading
import webbrowser
import os
import re
import subprocess
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from config import config, save_config
from gui.clipboard_utils import resolve_ctrl_shortcut
from modules.pipeline import HuntPipeline, PHASES
from modules.ai_engine.engine import check_ollama_status

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

C = {
    "bg":       "#080B10",
    "surface":  "#0E1117",
    "card":     "#131920",
    "border":   "#1E2A38",
    "accent":   "#3B82F6",
    "green":    "#10B981",
    "red":      "#EF4444",
    "orange":   "#F97316",
    "yellow":   "#EAB308",
    "purple":   "#8B5CF6",
    "text":     "#F1F5F9",
    "muted":    "#64748B",
    "dim":      "#1E293B",
}

SEV_COLOR = {
    "CRITICAL": "#EF4444",
    "HIGH":     "#F97316",
    "MEDIUM":   "#EAB308",
    "LOW":      "#10B981",
    "INFO":     "#3B82F6",
}

GRADE_COLOR = {
    "A+":          "#10B981",
    "A":           "#10B981",
    "B":           "#3B82F6",
    "C":           "#EAB308",
    "D":           "#F97316",
    "F":           "#EF4444",
    "UNREACHABLE": "#64748B",
    "N/A":         "#64748B",
}

PHASE_STATUS = {
    "pending": ("○", C["muted"]),
    "running": ("◉", C["accent"]),
    "done":    ("✓", C["green"]),
    "error":   ("✗", C["red"]),
}

# XSS Hunter bot phases (modules.scanner.xss_hunter on_phase ids)
XSS_PHASES = [
    {"id": "target",     "name": "Target Setup",          "icon": "🎯"},
    {"id": "subdomains", "name": "Subdomain Discovery",   "icon": "🌐"},
    {"id": "probe",      "name": "Live Host Probe",       "icon": "📡"},
    {"id": "crawl",      "name": "Page Crawl",            "icon": "🕷"},
    {"id": "test",       "name": "Injection Testing",     "icon": "💉"},
    {"id": "save",       "name": "Report & Database",     "icon": "💾"},
]

AI_PROVIDER_CHOICES = ["auto", "ollama", "gemini", "openai", "off"]


def _open_local_path(path: str):
    if not path:
        return
    if hasattr(os, "startfile"):
        os.startfile(path)
    else:
        webbrowser.open(f"file:///{path.replace(os.sep, '/')}")


class BugHunterSimple(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("BugHunter AI v2.0 — Defensive Security Auditing Workstation")
        self.geometry("1320x860")
        self.minsize(1020, 660)
        self.configure(fg_color=C["bg"])

        self._destroyed = False
        self.pipeline = None
        self.audit_thread = None
        self.is_auditing = False
        self.current_report = None
        self.phase_labels = {}
        self.finding_count = 0
        self.output_base = os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "reports"
        )
        self.xss_thread = None
        self.xss_stop = None
        self._report_btns_shown = False

        self._build_ui()
        self._check_ai_status()

    def destroy(self):
        self._destroyed = True
        super().destroy()

    def _safe_after(self, delay_ms: int, func):
        if getattr(self, "_destroyed", False):
            return

        def _run():
            if getattr(self, "_destroyed", False):
                return
            try:
                func()
            except (RuntimeError, tk.TclError):
                pass

        try:
            self.after(delay_ms, _run)
        except (RuntimeError, tk.TclError):
            pass

    # ── UI Construction ────────────────────────────────────────────────────────

    def _build_ui(self):
        # ─ Top Bar ─
        topbar = ctk.CTkFrame(
            self, fg_color=C["surface"], height=70, corner_radius=0,
            border_color=C["border"], border_width=0
        )
        topbar.pack(fill="x")
        topbar.pack_propagate(False)

        accent_line = ctk.CTkFrame(topbar, fg_color=C["accent"], height=3, corner_radius=0)
        accent_line.pack(fill="x", side="top")

        inner_top = ctk.CTkFrame(topbar, fg_color="transparent")
        inner_top.pack(fill="both", expand=True, padx=20)

        ctk.CTkLabel(
            inner_top, text="🛡️  BugHunter AI v2.0",
            font=("Inter", 20, "bold"), text_color=C["text"]
        ).pack(side="left", pady=15)

        self.ai_badge = ctk.CTkLabel(
            inner_top, text="  ● AI: Checking...  ",
            font=("Inter", 11, "bold"), text_color=C["muted"],
            fg_color=C["dim"], corner_radius=20
        )
        self.ai_badge.pack(side="left", padx=20, pady=15)

        ctk.CTkButton(
            inner_top, text="⚙  Settings", font=("Inter", 12),
            fg_color=C["card"], hover_color=C["border"],
            border_color=C["border"], border_width=1,
            command=self._open_settings, width=110
        ).pack(side="right", pady=15)
        ctk.CTkButton(
            inner_top, text="🔍  Recon Workbench", font=("Inter", 12),
            fg_color=C["card"], hover_color=C["border"],
            border_color=C["border"], border_width=1,
            command=self._open_workbench, width=155
        ).pack(side="right", padx=(0, 8), pady=15)

        # ─ Target Input Bar ─
        input_frame = ctk.CTkFrame(
            self, fg_color=C["surface"],
            border_color=C["border"], border_width=1, corner_radius=0
        )
        input_frame.pack(fill="x", padx=0, pady=0)

        input_inner = ctk.CTkFrame(input_frame, fg_color="transparent")
        input_inner.pack(fill="x", padx=25, pady=15)

        # ─ Mode switch: Defensive Audit / XSS Hunter ─
        self.mode_var = ctk.StringVar(value="Audit")
        self.mode_switch = ctk.CTkSegmentedButton(
            input_inner, values=["Audit", "XSS Hunter"],
            variable=self.mode_var, command=self._on_mode_change,
            font=("Inter", 12, "bold"), height=40,
            fg_color=C["card"], selected_color=C["accent"],
            selected_hover_color="#2563EB", unselected_color=C["card"],
            unselected_hover_color=C["border"], text_color=C["text"],
        )
        self.mode_switch.pack(side="left", padx=(0, 14))

        ctk.CTkLabel(
            input_inner, text="TARGET", font=("Inter", 10, "bold"),
            text_color=C["muted"]
        ).pack(side="left", padx=(0, 10))

        self.target_var = ctk.StringVar()
        self.target_entry = ctk.CTkEntry(
            input_inner,
            textvariable=self.target_var,
            placeholder_text="example.com  or  https://app.example.com",
            font=("JetBrains Mono", 14),
            fg_color=C["card"],
            border_color=C["border"],
            text_color=C["text"],
            height=44,
        )
        self.target_entry.pack(side="left", fill="x", expand=True, padx=(0, 12))
        self.target_entry.bind("<Return>", lambda e: self._toggle_audit())

        self.audit_btn = ctk.CTkButton(
            input_inner,
            text="  🛡️  START AUDIT  ",
            font=("Inter", 14, "bold"),
            fg_color=C["accent"],
            hover_color="#2563EB",
            height=44,
            width=185,
            corner_radius=10,
            command=self._toggle_audit,
        )
        self.audit_btn.pack(side="left")

        self.opts_frame = ctk.CTkFrame(input_inner, fg_color="transparent")
        self.opts_frame.pack(side="left", padx=(12, 0))
        self.skip_ai_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            self.opts_frame, text="Skip AI", variable=self.skip_ai_var,
            font=("Inter", 11), text_color=C["text"],
            checkbox_width=16, checkbox_height=16,
        ).pack(anchor="w")
        self.posture_only_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            self.opts_frame, text="Posture Only", variable=self.posture_only_var,
            font=("Inter", 11), text_color=C["text"],
            checkbox_width=16, checkbox_height=16,
        ).pack(anchor="w", pady=(2, 0))
        self.free_apis_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            self.opts_frame, text="Free APIs", variable=self.free_apis_var,
            font=("Inter", 11), text_color=C["accent"],
            checkbox_width=16, checkbox_height=16,
        ).pack(anchor="w", pady=(2, 0))

        # ─ XSS Hunter options (visible only in XSS Hunter mode) ─
        self.xss_opts_frame = ctk.CTkFrame(input_inner, fg_color="transparent")
        xss_row1 = ctk.CTkFrame(self.xss_opts_frame, fg_color="transparent")
        xss_row1.pack(anchor="w")
        xss_row2 = ctk.CTkFrame(self.xss_opts_frame, fg_color="transparent")
        xss_row2.pack(anchor="w", pady=(3, 0))

        def _xss_entry(parent, label, var, width=46):
            ctk.CTkLabel(
                parent, text=label, font=("Inter", 10), text_color=C["muted"]
            ).pack(side="left")
            e = ctk.CTkEntry(
                parent, textvariable=var, width=width,
                font=("JetBrains Mono", 11), fg_color=C["card"],
                border_color=C["border"], text_color=C["text"], height=26
            )
            e.pack(side="left", padx=(3, 8))
            return e

        self.xss_pages_var = ctk.StringVar(value="40")
        self.xss_depth_var = ctk.StringVar(value="3")
        self.xss_delay_var = ctk.StringVar(value="0.2")
        self.xss_autoexp_var = ctk.BooleanVar(value=True)
        # Proof URL the browser proof redirects to (engine key: proof_url)
        self.xss_proof_var = ctk.StringVar(
            value=str(config.get("xss_proof_url", "https://www.google.com") or "https://www.google.com")
        )
        self.xss_pages_entry = _xss_entry(xss_row1, "Pages", self.xss_pages_var)
        self.xss_depth_entry = _xss_entry(xss_row1, "Depth", self.xss_depth_var)
        self.xss_delay_entry = _xss_entry(xss_row2, "Delay", self.xss_delay_var, width=52)
        self.xss_proof_entry = _xss_entry(xss_row2, "Proof URL", self.xss_proof_var, width=170)
        xss_row3 = ctk.CTkFrame(self.xss_opts_frame, fg_color="transparent")
        xss_row3.pack(anchor="w", pady=(3, 0))
        ctk.CTkButton(
            xss_row3, text="📋 Load Targets List", font=("Inter", 11),
            fg_color=C["card"], hover_color=C["border"],
            border_color=C["border"], border_width=1,
            text_color=C["text"], height=26, width=150,
            command=self._load_target_list,
        ).pack(side="left")
        ctk.CTkCheckBox(
            xss_row3, text="Auto Exploit", variable=self.xss_autoexp_var,
            font=("Inter", 11), text_color=C["text"],
            checkbox_width=16, checkbox_height=16,
        ).pack(side="left", padx=(8, 0))
        self.xss_confirm_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            xss_row2, text="Browser Proof", variable=self.xss_confirm_var,
            font=("Inter", 11), text_color=C["text"],
            checkbox_width=16, checkbox_height=16,
        ).pack(side="left", pady=(4, 0))

        initial_provider = str(config.get("ai_provider", "auto") or "auto").lower()
        if initial_provider not in AI_PROVIDER_CHOICES:
            initial_provider = "auto"
        self.ai_provider_var = ctk.StringVar(value=initial_provider)
        self.ai_menu = ctk.CTkOptionMenu(
            input_inner,
            variable=self.ai_provider_var,
            values=AI_PROVIDER_CHOICES,
            width=100,
            height=34,
            font=("Inter", 11),
            fg_color=C["card"],
            button_color=C["border"],
            text_color=C["text"],
        )
        self.ai_menu.pack(side="left", padx=(10, 0))

        # Doctor-Ready Report Export Buttons (shown on completion)
        self.report_btn = ctk.CTkButton(
            input_inner,
            text="🩺 Doctor HTML Report",
            font=("Inter", 12, "bold"),
            fg_color=C["green"], hover_color="#059669",
            height=44, width=165, corner_radius=10,
            command=self._open_report,
        )
        self.json_btn = ctk.CTkButton(
            input_inner,
            text="📋 JSON Report",
            font=("Inter", 12, "bold"),
            fg_color=C["accent"], hover_color="#2563EB",
            height=44, width=125, corner_radius=10,
            command=self._open_json_report,
        )
        self.md_btn = ctk.CTkButton(
            input_inner,
            text="📝 Markdown Report",
            font=("Inter", 12, "bold"),
            fg_color=C["purple"], hover_color="#7C3AED",
            height=44, width=145, corner_radius=10,
            command=self._open_md_report,
        )
        self.brief_btn = ctk.CTkButton(
            input_inner,
            text="📋 Copy Brief",
            font=("Inter", 12, "bold"),
            fg_color=C["orange"], hover_color="#EA580C",
            height=44, width=120, corner_radius=10,
            command=self._copy_doctor_brief,
        )
        self.audit_folder_btn = ctk.CTkButton(
            input_inner,
            text="📁 Audit Folder",
            font=("Inter", 12, "bold"),
            fg_color=C["card"], hover_color=C["border"],
            border_color=C["border"], border_width=1,
            height=44, width=120, corner_radius=10,
            command=self._open_folder,
        )

        # ─ Main Content ─
        content = ctk.CTkFrame(self, fg_color="transparent")
        content.pack(fill="both", expand=True, padx=12, pady=10)
        content.columnconfigure(0, weight=0)
        content.columnconfigure(1, weight=1)
        content.columnconfigure(2, weight=1)
        content.rowconfigure(0, weight=1)

        self._build_phases_panel(content)
        self._build_findings_panel(content)
        self._build_terminal_panel(content)

        self._build_statusbar()
        self._bind_clipboard_support()

    def _build_phases_panel(self, parent):
        frame = ctk.CTkFrame(
            parent, fg_color=C["surface"],
            corner_radius=12, border_color=C["border"],
            border_width=1, width=250
        )
        frame.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        frame.pack_propagate(False)

        self.phases_title = ctk.CTkLabel(
            frame, text="AUDIT PHASES",
            font=("Inter", 10, "bold"), text_color=C["muted"]
        )
        self.phases_title.pack(anchor="w", padx=18, pady=(16, 6))

        self.phases_container = ctk.CTkFrame(frame, fg_color="transparent")
        self.phases_container.pack(fill="x")

        ctk.CTkFrame(frame, fg_color=C["border"], height=1).pack(fill="x", padx=12, pady=12)

        ctk.CTkLabel(
            frame, text="RESULTS & DEFENSIVE GRADE", font=("Inter", 10, "bold"),
            text_color=C["muted"]
        ).pack(anchor="w", padx=18, pady=(0, 6))

        # Defensive Grade Badge Card
        grade_card = ctk.CTkFrame(
            frame, fg_color=C["card"], corner_radius=10,
            border_color=C["border"], border_width=1
        )
        grade_card.pack(fill="x", padx=12, pady=(0, 10))

        grade_inner = ctk.CTkFrame(grade_card, fg_color="transparent")
        grade_inner.pack(fill="x", padx=10, pady=8)

        self.grade_badge = ctk.CTkLabel(
            grade_inner, text="—", font=("Inter", 20, "bold"),
            text_color=C["text"], fg_color=C["dim"],
            corner_radius=8, width=48, height=44
        )
        self.grade_badge.pack(side="left")

        grade_meta = ctk.CTkFrame(grade_inner, fg_color="transparent")
        grade_meta.pack(side="left", fill="x", expand=True, padx=(10, 0))

        self.grade_score_lbl = ctk.CTkLabel(
            grade_meta, text="Score: — / 100",
            font=("Inter", 12, "bold"), text_color=C["text"], anchor="w"
        )
        self.grade_score_lbl.pack(fill="x")

        self.grade_rating_lbl = ctk.CTkLabel(
            grade_meta, text="Awaiting audit",
            font=("Inter", 10), text_color=C["muted"], anchor="w", wraplength=150
        )
        self.grade_rating_lbl.pack(fill="x")

        self.stats_frame = ctk.CTkFrame(frame, fg_color="transparent")
        self.stats_frame.pack(fill="x", padx=12)

        self.stat_labels = {}
        for sev, color in [
            ("CRITICAL", C["red"]),
            ("HIGH", C["orange"]),
            ("MEDIUM", C["yellow"]),
            ("LOW", C["green"]),
            ("INFO", C["accent"]),
        ]:
            row = ctk.CTkFrame(self.stats_frame, fg_color="transparent")
            row.pack(fill="x", pady=1)
            ctk.CTkLabel(
                row, text=sev, font=("Inter", 10, "bold"),
                text_color=color, width=80, anchor="w"
            ).pack(side="left")
            lbl = ctk.CTkLabel(row, text="0", font=("Inter", 13, "bold"), text_color=color)
            lbl.pack(side="right", padx=8)
            self.stat_labels[sev] = lbl

        self.folder_btn = ctk.CTkButton(
            frame, text="📁  Audit Folder",
            font=("Inter", 11),
            fg_color=C["card"], hover_color=C["border"],
            border_color=C["border"], border_width=1,
            command=self._open_folder, state="disabled"
        )
        self.folder_btn.pack(fill="x", padx=12, pady=12)

        self._build_phase_rows(PHASES)

    def _build_phase_rows(self, phases):
        """(Re)build the phase rows inside the phases container."""
        for w in self.phases_container.winfo_children():
            w.destroy()
        self.phase_labels = {}
        for phase in phases:
            row = ctk.CTkFrame(self.phases_container, fg_color="transparent")
            row.pack(fill="x", padx=12, pady=3)

            icon_lbl = ctk.CTkLabel(row, text=phase["icon"], font=("Inter", 16), width=30)
            icon_lbl.pack(side="left")

            text_col = ctk.CTkFrame(row, fg_color="transparent")
            text_col.pack(side="left", fill="x", expand=True, padx=8)

            name_lbl = ctk.CTkLabel(
                text_col, text=phase["name"],
                font=("Inter", 12), text_color=C["text"], anchor="w"
            )
            name_lbl.pack(fill="x")

            status_lbl = ctk.CTkLabel(
                text_col, text="● Pending",
                font=("Inter", 10), text_color=C["muted"], anchor="w"
            )
            status_lbl.pack(fill="x")

            self.phase_labels[phase["id"]] = {
                "status": status_lbl,
                "icon": icon_lbl,
                "row": row,
            }

    def _build_findings_panel(self, parent):
        frame = ctk.CTkFrame(
            parent, fg_color=C["surface"],
            corner_radius=12, border_color=C["border"], border_width=1
        )
        frame.grid(row=0, column=1, sticky="nsew", padx=(0, 8))

        header = ctk.CTkFrame(frame, fg_color="transparent")
        header.pack(fill="x", padx=15, pady=(15, 8))

        ctk.CTkLabel(
            header, text="DEFENSIVE FINDINGS",
            font=("Inter", 10, "bold"), text_color=C["muted"]
        ).pack(side="left")

        self.findings_count_lbl = ctk.CTkLabel(
            header, text="0 findings",
            font=("Inter", 11), text_color=C["muted"]
        )
        self.findings_count_lbl.pack(side="right")

        self.findings_scroll = ctk.CTkScrollableFrame(
            frame, fg_color="transparent", corner_radius=0
        )
        self.findings_scroll.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self.findings_placeholder = ctk.CTkLabel(
            self.findings_scroll,
            text="🛡️\n\nEnter a domain or URL and\npress START AUDIT\n\nDefensive findings will appear here\nas they are verified.",
            font=("Inter", 13),
            text_color=C["muted"],
            justify="center"
        )
        self.findings_placeholder.pack(expand=True, pady=60)

    def _build_terminal_panel(self, parent):
        frame = ctk.CTkFrame(
            parent, fg_color=C["surface"],
            corner_radius=12, border_color=C["border"], border_width=1
        )
        frame.grid(row=0, column=2, sticky="nsew")

        header = ctk.CTkFrame(frame, fg_color="transparent")
        header.pack(fill="x", padx=15, pady=(15, 8))

        ctk.CTkLabel(
            header, text="LIVE AUDIT LOG",
            font=("Inter", 10, "bold"), text_color=C["muted"]
        ).pack(side="left")
        ctk.CTkButton(
            header, text="Clear", font=("Inter", 10),
            fg_color="transparent", hover_color=C["border"],
            text_color=C["muted"], width=50,
            command=self._clear_terminal
        ).pack(side="right")
        self.copy_log_btn = ctk.CTkButton(
            header, text="📋 Copy", font=("Inter", 10),
            fg_color="transparent", hover_color=C["border"],
            text_color=C["accent"], width=65,
            command=self._copy_terminal
        )
        self.copy_log_btn.pack(side="right", padx=(0, 4))

        self.terminal = ctk.CTkTextbox(
            frame,
            font=("JetBrains Mono", 11),
            fg_color=C["card"],
            text_color=C["text"],
            border_color=C["border"],
            border_width=1,
            wrap="word",
            state="disabled"
        )
        self.terminal.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self.terminal.tag_config("success", foreground=C["green"])
        self.terminal.tag_config("error",   foreground=C["red"])
        self.terminal.tag_config("warning", foreground=C["yellow"])
        self.terminal.tag_config("info",    foreground=C["accent"])
        self.terminal.tag_config("muted",   foreground=C["muted"])

    def _build_statusbar(self):
        bar = ctk.CTkFrame(
            self, fg_color=C["surface"], height=32, corner_radius=0,
            border_color=C["border"], border_width=0
        )
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)

        ctk.CTkFrame(bar, fg_color=C["border"], height=1).pack(fill="x", side="top")

        inner = ctk.CTkFrame(bar, fg_color="transparent")
        inner.pack(fill="x", padx=20)

        self.status_lbl = ctk.CTkLabel(
            inner, text="Ready — Enter a domain or URL to begin defensive audit",
            font=("Inter", 11), text_color=C["muted"]
        )
        self.status_lbl.pack(side="left", pady=6)

        self.elapsed_lbl = ctk.CTkLabel(
            inner, text="", font=("Inter", 11), text_color=C["muted"]
        )
        self.elapsed_lbl.pack(side="right", pady=6)

    # ── Audit Control ──────────────────────────────────────────────────────────

    def _toggle_audit(self):
        if self.is_auditing:
            self._stop_audit()
        elif self.mode_var.get() == "XSS Hunter":
            self._start_xss_hunt()
        else:
            self._start_audit()

    # ── Mode Switch (Audit / XSS Hunter) ─────────────────────────────────

    def _repack_input_widgets(self):
        """Repack mode-dependent input-bar widgets in a stable order."""
        report_btns = (self.report_btn, self.json_btn, self.md_btn,
                       self.brief_btn, self.audit_folder_btn)
        for w in (self.opts_frame, self.xss_opts_frame, *report_btns):
            w.pack_forget()
        if self.mode_var.get() == "XSS Hunter":
            self.xss_opts_frame.pack(side="left", padx=(12, 0))
        else:
            self.opts_frame.pack(side="left", padx=(12, 0))
            self.ai_menu.pack(side="left", padx=(10, 0))
        if self._report_btns_shown:
            self.report_btn.pack(side="left", padx=(10, 0))
            self.json_btn.pack(side="left", padx=(6, 0))
            self.md_btn.pack(side="left", padx=(6, 0))
            if self.mode_var.get() != "XSS Hunter":
                self.brief_btn.pack(side="left", padx=(6, 0))
            self.audit_folder_btn.pack(side="left", padx=(6, 0))

    def _on_mode_change(self, value=None):
        xss = self.mode_var.get() == "XSS Hunter"
        if xss:
            self.target_entry.configure(
                placeholder_text="company.com  ·  a.com, b.com  ·  📋 Load Targets List →"
            )
            self.audit_btn.configure(
                text="  🩸  START XSS HUNT  ",
                fg_color=C["orange"], hover_color="#EA580C"
            )
            self._build_phase_rows(XSS_PHASES)
            self.phases_title.configure(text="XSS HUNT PHASES")
            self.findings_placeholder.configure(
                text="🩸\n\nEnter authorized target(s) and\npress START XSS HUNT\n\nReflected & confirmed XSS findings\nwill appear here as they are verified."
            )
            self._set_status("XSS Hunter ready — enter authorized domain(s)")
        else:
            self.target_entry.configure(
                placeholder_text="example.com  or  https://app.example.com"
            )
            self.audit_btn.configure(
                text="  🛡️  START AUDIT  ",
                fg_color=C["accent"], hover_color="#2563EB"
            )
            self._build_phase_rows(PHASES)
            self.phases_title.configure(text="AUDIT PHASES")
            self.findings_placeholder.configure(
                text="🛡️\n\nEnter a domain or URL and\npress START AUDIT\n\nDefensive findings will appear here\nas they are verified."
            )
            self._set_status("Ready — Enter a domain or URL to begin defensive audit")
        self._repack_input_widgets()

    def _start_audit(self):
        target = self.target_var.get().strip()
        if not target:
            self._flash_entry()
            return

        try:
            pipeline = HuntPipeline(
                target=target,
                output_dir=self.output_base,
                on_phase=self._on_phase,
                on_log=self._on_log,
                on_finding=self._on_finding,
                on_done=self._on_done,
                skip_ai=self.skip_ai_var.get(),
                posture_only=self.posture_only_var.get(),
                use_free_apis=self.free_apis_var.get(),
                ai_provider=self.ai_provider_var.get(),
            )
        except ValueError as exc:
            self._flash_entry()
            self.log(f"Invalid target: {exc}", "warning")
            self._set_status("Invalid target — enter a domain or http(s) URL")
            return

        if set(self.phase_labels.keys()) != {p["id"] for p in PHASES}:
            self._build_phase_rows(PHASES)
        self._reset_ui()
        self.is_auditing = True
        self.mode_switch.configure(state="disabled")
        self.audit_btn.configure(
            text="  ⬛  STOP AUDIT  ", fg_color=C["red"], hover_color="#B91C1C"
        )
        self.finding_count = 0
        self.audit_start = time.time()
        self._start_timer()

        if self.findings_placeholder.winfo_exists():
            self.findings_placeholder.pack_forget()

        self.log(f"Starting defensive audit on: {pipeline.target_url}", "info")

        self.pipeline = pipeline
        self.audit_thread = threading.Thread(target=self.pipeline.start, daemon=True)
        self.audit_thread.start()

    def _stop_audit(self):
        if self.mode_var.get() == "XSS Hunter":
            if self.xss_stop is not None:
                self.xss_stop.set()
            self.is_auditing = False
            self.audit_btn.configure(
                text="  🩸  START XSS HUNT  ",
                fg_color=C["orange"], hover_color="#EA580C"
            )
            self.mode_switch.configure(state="normal")
            self.log("XSS hunt stopped by user.", "warning")
            self._set_status("XSS hunt stopped.")
            return
        if self.pipeline:
            self.pipeline.stop()
        self.is_auditing = False
        self.audit_btn.configure(
            text="  🛡️  START AUDIT  ", fg_color=C["accent"], hover_color="#2563EB"
        )
        self.mode_switch.configure(state="normal")
        self.log("Audit stopped by user.", "warning")
        self._set_status("Audit stopped.")

    def _load_target_list(self):
        """Pick a text file of targets (one per line, # comments allowed) and
        load it into the target entry — the bot accepts comma/newline lists."""
        path = filedialog.askopenfilename(
            title="Load targets list",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        if not path:
            return
        from modules.reporter import read_safe_text_file

        try:
            raw_list = read_safe_text_file(path, max_bytes=2 * 1024 * 1024, encoding="utf-8", label="targets list")
            items = [
                ln.strip()
                for ln in raw_list.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
        except (OSError, ValueError) as exc:
            self.log(f"Could not read targets list: {exc}", "warning")
            return
        if not items:
            self.log("Targets list is empty.", "warning")
            return
        existing = [t for t in re.split(r"[,\s]+", self.target_var.get()) if t]
        merged = list(dict.fromkeys(existing + items))
        self.target_var.set(", ".join(merged))
        self.log(f"Loaded {len(items)} target(s) from {os.path.basename(path)} "
                 f"— total {len(merged)} in scope list", "success")

    def _start_xss_hunt(self):
        raw = self.target_var.get().strip()
        targets = [t.strip() for t in re.split(r"[,\s]+", raw) if t.strip()]
        if not targets:
            self._flash_entry()
            return

        def _int(var, default, lo, hi):
            try:
                return max(lo, min(hi, int(var.get())))
            except (TypeError, ValueError):
                return default

        try:
            delay = max(0.0, min(5.0, float(self.xss_delay_var.get())))
        except (TypeError, ValueError):
            delay = 0.2

        if set(self.phase_labels.keys()) != {p["id"] for p in XSS_PHASES}:
            self._build_phase_rows(XSS_PHASES)
        self._reset_ui()
        self.is_auditing = True
        self.mode_switch.configure(state="disabled")
        self.audit_btn.configure(
            text="  ⬛  STOP HUNT  ", fg_color=C["red"], hover_color="#B91C1C"
        )
        self.finding_count = 0
        self.audit_start = time.time()
        self._start_timer()

        if self.findings_placeholder.winfo_exists():
            self.findings_placeholder.pack_forget()

        confirm = bool(self.xss_confirm_var.get())
        auto_exploit = bool(self.xss_autoexp_var.get())
        pages = _int(self.xss_pages_var, 40, 1, 500)
        depth = _int(self.xss_depth_var, 3, 1, 10)

        def _valid_proof_url(value: str) -> bool:
            return value.startswith("http://") or value.startswith("https://")

        # Browser-proof redirect target: fall back to the configured default
        proof_url = str(self.xss_proof_var.get() or "").strip()
        if not _valid_proof_url(proof_url):
            proof_url = str(config.get("xss_proof_url", "https://www.google.com") or "").strip()
            if not _valid_proof_url(proof_url):
                proof_url = "https://www.google.com"
            self.log("invalid proof URL, using default", "muted")
        self.xss_proof_var.set(proof_url)
        config["xss_proof_url"] = proof_url
        try:
            save_config(config)
        except OSError as exc:
            self.log(f"Could not persist proof URL: {exc}", "warning")

        out_dir = os.path.join(
            self.output_base, datetime.now().strftime("xss_%Y%m%d_%H%M%S")
        )

        self.log(f"XSS Hunter targets ({len(targets)}): {', '.join(targets)}", "info")
        self.log(
            f"Options: pages={pages} depth={depth} delay={delay}s "
            f"proof_url={proof_url} "
            f"browser_proof={'on' if confirm else 'off'} "
            f"auto_exploit={'on' if auto_exploit else 'off'} | Output: {out_dir}",
            "muted",
        )
        self._set_status(f"XSS Hunt started — {len(targets)} target(s)")

        self.xss_stop = threading.Event()

        def work():
            try:
                from modules.scanner.xss_hunter import run_xss_hunt

                agg = run_xss_hunt(
                    targets=targets,
                    output_dir=out_dir,
                    cfg={
                        "delay": delay,
                        "max_pages": pages,
                        "max_depth": depth,
                        "max_params": 60,
                        "confirm": confirm,
                        "auto_exploit": auto_exploit,
                        "proof_url": proof_url,
                        "timeout": 10,
                        "verify_ssl": bool(config.get("verify_ssl", True)),
                    },
                    on_log=lambda m, lvl="info": self._on_log(m, lvl),
                    on_finding=self._on_finding,
                    on_phase=lambda pid, tgt=None: self._on_xss_phase(pid, tgt),
                    stop_flag=self.xss_stop.is_set,
                )
                self._safe_after(0, lambda: self._finish_xss(agg, out_dir))
            except Exception as exc:  # keep the GUI alive on any bot failure
                self._on_log(f"XSS Hunter failed: {exc}", "error")
                self._safe_after(0, lambda: self._finish_xss(None, out_dir))

        self.xss_thread = threading.Thread(target=work, daemon=True)
        self.xss_thread.start()

    def _on_xss_phase(self, phase_id: str, tgt=None):
        def update():
            ids = [p["id"] for p in XSS_PHASES]
            if phase_id == "target":
                # new target begins — reset the cycle
                for widgets in self.phase_labels.values():
                    widgets["status"].configure(text="● Pending", text_color=C["muted"])
            if phase_id not in ids:
                return
            for pid in ids[: ids.index(phase_id)]:
                widgets = self.phase_labels.get(pid)
                if widgets:
                    sym, color = PHASE_STATUS["done"]
                    widgets["status"].configure(text=f"{sym} Complete", text_color=color)
            widgets = self.phase_labels.get(phase_id)
            if not widgets:
                return
            sym, color = PHASE_STATUS["running"]
            name = next((p["name"] for p in XSS_PHASES if p["id"] == phase_id), phase_id)
            widgets["status"].configure(text=f"{sym} Running...", text_color=color)
            if tgt:
                self._set_status(f"XSS — {name}: {tgt}")
            else:
                self._set_status(f"XSS — {name}...")
        self._safe_after(0, update)

    def _finish_xss(self, agg, out_dir):
        def finish():
            self.is_auditing = False
            self.audit_btn.configure(
                text="  🩸  START XSS HUNT  ",
                fg_color=C["orange"], hover_color="#EA580C"
            )
            self.mode_switch.configure(state="normal")
            self.folder_btn.configure(state="normal")
            if agg is None:
                for widgets in self.phase_labels.values():
                    sym, color = PHASE_STATUS["error"]
                    widgets["status"].configure(text=f"{sym} Failed", text_color=color)
                elapsed = int(time.time() - self.audit_start)
                self.elapsed_lbl.configure(text=f"Failed after {elapsed // 60}m {elapsed % 60}s")
                self.grade_rating_lbl.configure(text="XSS Hunt failed — check logs")
                self._set_status("XSS Hunt failed — see live logs for details")
                return
            for widgets in self.phase_labels.values():
                sym, color = PHASE_STATUS["done"]
                widgets["status"].configure(text=f"{sym} Complete", text_color=color)

            results = agg.get("results", []) if isinstance(agg, dict) else []
            all_f = [f for r in results for f in r.get("findings", [])]
            confirmed = sum(1 for f in all_f if f.get("confirmed"))
            browser_conf = sum(
                1 for f in all_f
                if f.get("confirmed") and str(f.get("context", "")).lower() != "redirect"
            )
            paths = agg.get("report_paths", {}) if isinstance(agg, dict) else {}
            self.current_report = {
                "html": paths.get("html"), "md": paths.get("md"),
                "json": paths.get("json"), "dir": out_dir,
            }
            self.report_btn.configure(text="🌐 XSS HTML Report")
            self._report_btns_shown = True
            self._repack_input_widgets()

            elapsed = int(time.time() - self.audit_start)
            self.elapsed_lbl.configure(text=f"Completed in {elapsed // 60}m {elapsed % 60}s")
            self.grade_rating_lbl.configure(
                text=f"XSS Hunt — {confirmed} confirmed / {len(all_f)} findings"
            )
            self._set_status(
                f"XSS Hunt complete — {len(all_f)} findings · {confirmed} confirmed "
                f"(browser: {browser_conf})"
            )
            if agg is not None:
                self.log(
                    f"XSS Hunt complete! Findings: {len(all_f)} · "
                    f"Confirmed: {confirmed} (browser: {browser_conf})",
                    "success",
                )
            html = self.current_report.get("html")
            if html and os.path.isfile(html):
                webbrowser.open(f"file:///{html.replace(os.sep, '/')}")

        self._safe_after(0, finish)

    def _reset_ui(self):
        for widgets in self.phase_labels.values():
            widgets["status"].configure(text="● Pending", text_color=C["muted"])
        for lbl in self.stat_labels.values():
            lbl.configure(text="0")
        for w in self.findings_scroll.winfo_children():
            if w is not self.findings_placeholder:
                w.destroy()
        self.findings_count_lbl.configure(text="0 findings")
        self.elapsed_lbl.configure(text="")
        self.grade_badge.configure(text="—", fg_color=C["dim"], text_color=C["text"])
        self.grade_score_lbl.configure(text="Score: — / 100")
        self.grade_rating_lbl.configure(text="Audit in progress...")
        self.folder_btn.configure(state="disabled")
        self._report_btns_shown = False
        for btn in (self.report_btn, self.json_btn, self.md_btn, self.brief_btn, self.audit_folder_btn):
            btn.pack_forget()
        self.current_report = None

    def _flash_entry(self):
        self.target_entry.configure(border_color=C["red"])
        self._safe_after(1000, lambda: self.target_entry.configure(border_color=C["border"]))

    # ── Pipeline Callbacks ────────────────────────────────────────────────────

    def _on_phase(self, phase_id: str, status: str):
        def update():
            widgets = self.phase_labels.get(phase_id)
            if not widgets:
                return
            sym, color = PHASE_STATUS.get(status, ("●", C["muted"]))
            text = {
                "pending": "Pending",
                "running": "Running...",
                "done": "Complete",
                "error": "Error",
            }.get(status, status)
            widgets["status"].configure(text=f"{sym} {text}", text_color=color)

            phase_name = next((p["name"] for p in PHASES if p["id"] == phase_id), phase_id)
            if status == "running":
                self._set_status(f"{phase_name}...")
            elif status == "done":
                self._set_status(f"{phase_name} — Done")
        self._safe_after(0, update)

    def _on_log(self, message: str, level: str = "info"):
        self._safe_after(0, lambda: self.log(message, level))

    def _on_finding(self, finding: dict):
        self._safe_after(0, lambda: self._add_finding_card(finding))

    def _on_done(self, report_paths: dict):
        def finish():
            self.is_auditing = False
            self.current_report = report_paths
            self.audit_btn.configure(
                text="  🛡️  START AUDIT  ", fg_color=C["accent"], hover_color="#2563EB"
            )
            self.mode_switch.configure(state="normal")
            self.folder_btn.configure(state="normal")
            if report_paths.get("error"):
                elapsed = int(time.time() - self.audit_start)
                self.elapsed_lbl.configure(text=f"Failed after {elapsed // 60}m {elapsed % 60}s")
                self.grade_badge.configure(text="ERR", fg_color=C["red"], text_color="#FFFFFF")
                self.grade_score_lbl.configure(text="Score: — / 100")
                self.grade_rating_lbl.configure(text="Assessment failed — check logs")
                self._set_status(f"Audit failed: {report_paths.get('error')}")
                return
            self.report_btn.configure(text="🩺 Doctor HTML Report")
            self._report_btns_shown = True
            self._repack_input_widgets()

            summary = report_paths.get("summary", {}) or {}
            elapsed = int(time.time() - self.audit_start)
            self.elapsed_lbl.configure(text=f"Completed in {elapsed // 60}m {elapsed % 60}s")

            grade_info = summary.get("defensive_grade") or {}
            grade = grade_info.get("grade") or (summary.get("posture_scorecard") or {}).get("grade", "N/A")
            score = grade_info.get("score")
            if score is None:
                score = (summary.get("posture_scorecard") or {}).get("score", "—")
            rating_label = grade_info.get("rating_label") or (summary.get("posture_scorecard") or {}).get("rating_label", "Assessment Complete")

            g_color = GRADE_COLOR.get(str(grade).upper(), C["accent"])
            self.grade_badge.configure(text=str(grade), fg_color=g_color, text_color="#FFFFFF")
            self.grade_score_lbl.configure(text=f"Score: {score} / 100")
            self.grade_rating_lbl.configure(text=str(rating_label))

            count = summary.get("total_findings", 0)
            unreachable = bool(report_paths.get("unreachable") or summary.get("unreachable"))
            if unreachable:
                self._set_status(f"Target unreachable — Grade {grade} ({score}/100) | Assessment incomplete")
                self.log(
                    f"Target unreachable — Grade {grade} ({score}/100) — Incomplete Report: {report_paths.get('html', '')}",
                    "error",
                )
            else:
                self._set_status(
                    f"Audit complete — Grade {grade} ({score}/100) | {count} findings | "
                    f"{summary.get('critical', 0)} CRITICAL | {summary.get('high', 0)} HIGH"
                )
                self.log(
                    f"Audit complete! Grade {grade} ({score}/100) — Doctor Report: {report_paths.get('html', '')}",
                    "success",
                )
            if report_paths.get("html"):
                webbrowser.open(f"file:///{report_paths['html'].replace(os.sep, '/')}")

        self._safe_after(0, finish)

    # ── UI Updates ─────────────────────────────────────────────────────────────

    def _add_finding_card(self, finding: dict):
        sev = str(finding.get("severity", "INFO")).upper()
        color = SEV_COLOR.get(sev, C["accent"])

        if finding.get("ai_generated"):
            return

        card = ctk.CTkFrame(
            self.findings_scroll, fg_color=C["card"],
            corner_radius=8, border_color=color, border_width=1
        )
        card.pack(fill="x", pady=3, padx=2)

        top = ctk.CTkFrame(card, fg_color="transparent")
        top.pack(fill="x", padx=12, pady=(10, 4))

        ctk.CTkLabel(
            top, text=f" {sev} ",
            font=("Inter", 9, "bold"),
            fg_color=color, text_color="white",
            corner_radius=4
        ).pack(side="left")

        # XSS Hunter: confirmed/reflected badge + injection context
        ctx = str(finding.get("context", "") or "")
        if finding.get("confirmed"):
            badge = "✓ CONFIRMED" + (f" · {ctx}" if ctx and ctx.lower() != "redirect" else "")
            ctk.CTkLabel(
                top, text=f" {badge} ",
                font=("Inter", 9, "bold"),
                fg_color=C["green"], text_color="white",
                corner_radius=4
            ).pack(side="left", padx=(4, 0))
        elif ctx and not finding.get("ai_generated"):
            ctk.CTkLabel(
                top, text=f" {ctx} ",
                font=("Inter", 9),
                fg_color=C["dim"], text_color=C["muted"],
                corner_radius=4
            ).pack(side="left", padx=(4, 0))

        cvss = finding.get("cvss_score", finding.get("cvss", 0))
        if cvss:
            ctk.CTkLabel(
                top, text=f"CVSS {cvss}",
                font=("Inter", 9), text_color=C["muted"]
            ).pack(side="right")

        ctk.CTkLabel(
            card, text=finding.get("title", finding.get("vuln_type", "Finding")),
            font=("Inter", 12, "bold"), text_color=C["text"],
            anchor="w", wraplength=350
        ).pack(fill="x", padx=12, pady=(0, 3))

        url = finding.get("url", "")
        if url:
            ctk.CTkLabel(
                card, text=url[:60] + ("..." if len(url) > 60 else ""),
                font=("JetBrains Mono", 10), text_color=C["muted"],
                anchor="w"
            ).pack(fill="x", padx=12, pady=(0, 3))

        poc = str(finding.get("poc_url", "") or "")
        marked_poc = ""
        exploit = finding.get("exploit") or {}
        if exploit.get("marker"):
            marked_poc = str(exploit.get("poc_url", "") or "")
            state = "verified" if exploit.get("verified") else "fired"
            ctk.CTkLabel(
                card, text=(f"🎯 Exploit marker: {exploit.get('marker')} ({state}) — "
                            f"redirect beacon left on target"),
                font=("Inter", 10, "bold"), text_color=C["green"],
                anchor="w"
            ).pack(fill="x", padx=12, pady=(0, 3))
        if poc and poc != url:
            ctk.CTkLabel(
                card, text="PoC: " + poc[:70] + ("..." if len(poc) > 70 else ""),
                font=("JetBrains Mono", 10), text_color=C["muted"],
                anchor="w"
            ).pack(fill="x", padx=12, pady=(0, 8))
        elif url:
            card.winfo_children()[-1].pack_configure(pady=(0, 8))

        # One-click copy for the exploit artifacts (only when present)
        payload_val = str(finding.get("payload", "") or "")
        if poc or payload_val or marked_poc:
            copy_row = ctk.CTkFrame(card, fg_color="transparent")
            copy_row.pack(fill="x", padx=12, pady=(0, 8))
            if poc:
                self._add_copy_button(copy_row, "📋 PoC", poc)
            if payload_val:
                self._add_copy_button(copy_row, "📋 Payload", payload_val)
            if marked_poc and marked_poc != poc:
                self._add_copy_button(copy_row, "🎯 Marked PoC", marked_poc)

        self.finding_count += 1
        self.findings_count_lbl.configure(
            text=f"{self.finding_count} finding{'s' if self.finding_count != 1 else ''}"
        )

        # Safe severity counter update (never instantiate orphan widgets)
        target_lbl = self.stat_labels.get(sev)
        if target_lbl is not None:
            cur = int(target_lbl.cget("text") or "0")
            target_lbl.configure(text=str(cur + 1))

    def _add_copy_button(self, parent, label: str, text: str):
        """Small copy-to-clipboard button with brief visual feedback."""
        btn = ctk.CTkButton(
            parent, text=label, font=("Inter", 10), width=84, height=22,
            fg_color=C["dim"], hover_color=C["border"], text_color=C["muted"],
            corner_radius=5,
        )

        def copy():
            try:
                self.clipboard_clear()
                self.clipboard_append(text)
                self.update_idletasks()
            except tk.TclError:
                return
            btn.configure(text="✓")
            self._safe_after(1200, lambda: btn.configure(text=label))

        btn.configure(command=copy)
        btn.pack(side="left", padx=(0, 6))
        return btn

    def log(self, message: str, level: str = "info"):
        ts = time.strftime("%H:%M:%S")
        icons = {"info": "ℹ", "success": "✓", "warning": "⚠", "error": "✗", "muted": "·"}
        icon = icons.get(level, "·")
        line = f"[{ts}] {icon}  {message}\n"
        self.terminal.configure(state="normal")
        self.terminal.insert("end", line, level)
        self.terminal.see("end")
        self.terminal.configure(state="disabled")

    def _clear_terminal(self):
        self.terminal.configure(state="normal")
        self.terminal.delete("1.0", "end")
        self.terminal.configure(state="disabled")

    def _copy_terminal(self, selection_only: bool = False):
        textbox = self.terminal._textbox
        text = ""
        if selection_only:
            try:
                text = textbox.get("sel.first", "sel.last")
            except tk.TclError:
                text = ""
        if not text:
            text = textbox.get("1.0", "end-1c")
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.update_idletasks()
            if hasattr(self, "copy_log_btn"):
                self.copy_log_btn.configure(text="✓ Copied")
                self._safe_after(1500, lambda: self.copy_log_btn.configure(text="📋 Copy"))

    def _bind_clipboard_support(self):
        """Enable Ctrl+C/V/X/A (layout-independent) and right-click menus."""
        def _is_masked_entry(w) -> bool:
            if isinstance(w, tk.Entry):
                try:
                    return bool(w.cget("show"))
                except tk.TclError:
                    return False
            return False

        def _copy_from_widget(w):
            if _is_masked_entry(w):
                return
            try:
                if isinstance(w, tk.Text):
                    txt = w.get("sel.first", "sel.last")
                elif isinstance(w, tk.Entry):
                    if not w.selection_present():
                        return
                    txt = w.selection_get()
                else:
                    return
                self.clipboard_clear()
                self.clipboard_append(txt)
                self.update_idletasks()
            except tk.TclError:
                pass

        def _paste_into_entry(w):
            if not isinstance(w, tk.Entry):
                return
            try:
                txt = self.clipboard_get()
            except tk.TclError:
                return
            try:
                if w.selection_present():
                    w.delete("sel.first", "sel.last")
            except tk.TclError:
                pass
            w.insert("insert", txt)

        def _cut_from_entry(w):
            if not isinstance(w, tk.Entry):
                return
            _copy_from_widget(w)
            try:
                if w.selection_present():
                    w.delete("sel.first", "sel.last")
            except tk.TclError:
                pass

        def _select_all(w):
            if isinstance(w, tk.Entry):
                w.select_range(0, "end")
                w.icursor("end")
            elif isinstance(w, tk.Text):
                w.tag_add("sel", "1.0", "end-1c")

        def _on_ctrl_key(event):
            w = event.widget
            action = resolve_ctrl_shortcut(
                keysym=getattr(event, "keysym", "") or "",
                keycode=getattr(event, "keycode", 0),
                state=getattr(event, "state", 0),
                is_text_input=isinstance(w, (tk.Entry, tk.Text)),
            )
            if action == "copy":
                _copy_from_widget(w)
                return "break"
            if action == "paste":
                _paste_into_entry(w)
                return "break"
            if action == "cut":
                _cut_from_entry(w)
                return "break"
            if action == "select_all":
                _select_all(w)
                return "break"

        self._clipboard_actions = {
            "copy": _copy_from_widget,
            "paste": _paste_into_entry,
            "cut": _cut_from_entry,
            "select_all": _select_all,
            "on_ctrl_key": _on_ctrl_key,
        }
        self.bind_all("<Control-KeyPress>", _on_ctrl_key, add="+")

        def _make_entry_menu(w):
            menu = tk.Menu(
                self, tearoff=0, bg=C["surface"], fg=C["text"],
                activebackground=C["accent"], activeforeground="#FFFFFF"
            )
            menu.add_command(label="Cut", command=lambda: _cut_from_entry(w))
            menu.add_command(label="Copy", command=lambda: _copy_from_widget(w))
            menu.add_command(label="Paste", command=lambda: _paste_into_entry(w))
            menu.add_separator()
            menu.add_command(label="Select All", command=lambda: _select_all(w))
            w.bind("<Button-3>", lambda e: menu.tk_popup(e.x_root, e.y_root))
            return menu

        entry_widget = self.target_entry._entry
        self._entry_menus = [_make_entry_menu(entry_widget)]

        # XSS Hunter option entries (Pages/Depth/Delay/Proof URL) get the same
        # right-click menu; Ctrl+C/V/X/A already reach them via the bind_all above.
        for entry_attr in ("xss_pages_entry", "xss_depth_entry",
                           "xss_delay_entry", "xss_proof_entry"):
            option_entry = getattr(self, entry_attr, None)
            if option_entry is not None:
                self._entry_menus.append(_make_entry_menu(option_entry._entry))

        term_widget = self.terminal._textbox
        term_menu = tk.Menu(
            self, tearoff=0, bg=C["surface"], fg=C["text"],
            activebackground=C["accent"], activeforeground="#FFFFFF"
        )
        term_menu.add_command(label="Copy Selected", command=lambda: self._copy_terminal(selection_only=True))
        term_menu.add_command(label="Copy All Log", command=lambda: self._copy_terminal(selection_only=False))
        term_menu.add_separator()
        term_menu.add_command(label="Select All", command=lambda: _select_all(term_widget))
        term_menu.add_command(label="Clear", command=self._clear_terminal)
        term_widget.bind("<Button-3>", lambda e: term_menu.tk_popup(e.x_root, e.y_root))

    def _set_status(self, text: str):
        self.status_lbl.configure(text=text)

    def _start_timer(self):
        def tick():
            if self.is_auditing and hasattr(self, "audit_start"):
                elapsed = int(time.time() - self.audit_start)
                self.elapsed_lbl.configure(text=f"Elapsed: {elapsed // 60}m {elapsed % 60}s")
                self._safe_after(1000, tick)
        self._safe_after(1000, tick)

    def _open_report(self):
        if self.current_report and self.current_report.get("html"):
            webbrowser.open(f"file:///{self.current_report['html'].replace(os.sep, '/')}")

    def _copy_doctor_brief(self):
        """Copy doctor_summary.txt (Arabic + English brief) to clipboard in 1 click."""
        if not self.current_report:
            return
        brief_path = (
            self.current_report.get("doctor_summary")
            or (self.current_report.get("summary") or {}).get("doctor_summary")
        )
        if not brief_path and self.current_report.get("dir"):
            candidate = os.path.join(self.current_report["dir"], "doctor_summary.txt")
            if os.path.isfile(candidate):
                brief_path = candidate
        from modules.reporter import read_safe_text_file

        if brief_path and os.path.isfile(brief_path):
            try:
                text = read_safe_text_file(brief_path, max_bytes=2 * 1024 * 1024, encoding="utf-8", label="doctor brief")
            except (OSError, ValueError) as exc:
                self.log(f"Could not read doctor brief: {exc}", "warning")
                return
            self.clipboard_clear()
            self.clipboard_append(text)
            self.update_idletasks()
            self.brief_btn.configure(text="✓ Brief Copied")
            self._safe_after(1500, lambda: self.brief_btn.configure(text="📋 Copy Brief"))

    def _open_json_report(self):
        if self.current_report and self.current_report.get("json"):
            _open_local_path(self.current_report["json"])

    def _open_md_report(self):
        if self.current_report and self.current_report.get("md"):
            _open_local_path(self.current_report["md"])

    def _open_folder(self):
        if self.current_report and self.current_report.get("dir"):
            _open_local_path(self.current_report["dir"])

    # ── AI Status ──────────────────────────────────────────────────────────────

    def _check_ai_status(self):
        def check():
            status = check_ollama_status()
            if getattr(self, "_destroyed", False):
                return
            if status["running"]:
                model = config.get("ollama_model", "qwen2.5:7b")
                self._safe_after(0, lambda: self.ai_badge.configure(
                    text=f"  ● AI: {model}  ",
                    text_color=C["green"], fg_color="#052E16"
                ))
            elif config.get("gemini_api_key"):
                self._safe_after(0, lambda: self.ai_badge.configure(
                    text="  ● AI: Gemini Ready  ",
                    text_color=C["green"], fg_color="#052E16"
                ))
            else:
                self._safe_after(0, lambda: self.ai_badge.configure(
                    text="  ● AI: Offline  ",
                    text_color=C["yellow"], fg_color="#422006"
                ))
        threading.Thread(target=check, daemon=True).start()

    # ── Settings ───────────────────────────────────────────────────────────────

    def _open_workbench(self):
        main_py = os.path.join(os.path.dirname(os.path.dirname(__file__)), "main.py")
        try:
            subprocess.Popen([sys.executable, main_py, "--workbench"])
            self.log("Launched Multi-Tab Recon Workbench.", "info")
        except Exception as exc:
            self.log(f"Unable to open Recon Workbench: {exc}", "error")

    def _open_settings(self):
        dlg = ctk.CTkToplevel(self)
        dlg.title("Settings — BugHunter AI v2.0")
        dlg.geometry("500x600")
        dlg.configure(fg_color=C["bg"])
        dlg.grab_set()

        scroll = ctk.CTkScrollableFrame(dlg, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=24, pady=24)

        ctk.CTkLabel(
            scroll, text="⚙  Workstation Settings",
            font=("Inter", 16, "bold"), text_color=C["text"]
        ).pack(anchor="w", pady=(0, 16))

        def section(title: str):
            ctk.CTkLabel(
                scroll, text=title, font=("Inter", 11, "bold"),
                text_color=C["accent"]
            ).pack(anchor="w", pady=(12, 4))

        def field(label: str, key: str = "", placeholder: str = "", password: bool = False, initial: str | None = None):
            ctk.CTkLabel(
                scroll, text=label, font=("Inter", 11),
                text_color=C["muted"]
            ).pack(anchor="w")
            e = ctk.CTkEntry(
                scroll, font=("JetBrains Mono", 11),
                show="*" if password else "",
                placeholder_text=placeholder,
                fg_color=C["card"], border_color=C["border"],
                height=38
            )
            e.pack(fill="x", pady=(2, 10))
            val = initial if initial is not None else (config.get(key) if key else "")
            if val:
                e.insert(0, str(val))
            return e

        section("🤖 AI Remediation Engine")
        ctk.CTkLabel(
            scroll, text="Default AI Provider:", font=("Inter", 11),
            text_color=C["muted"]
        ).pack(anchor="w")
        provider_var = ctk.StringVar(value=self.ai_provider_var.get())
        ctk.CTkOptionMenu(
            scroll,
            variable=provider_var,
            values=AI_PROVIDER_CHOICES,
            font=("Inter", 12), fg_color=C["card"], button_color=C["accent"]
        ).pack(fill="x", pady=(2, 10))

        ctk.CTkLabel(
            scroll, text="Ollama Model:", font=("Inter", 11),
            text_color=C["muted"]
        ).pack(anchor="w")
        model_var = ctk.StringVar(value=config.get("ollama_model", "qwen2.5:7b"))
        ctk.CTkOptionMenu(
            scroll,
            variable=model_var,
            values=[
                "qwen2.5:7b", "phi3:mini", "llama3.2", "mistral", "codellama",
                "grok-agent:latest", "tinyllama:latest",
            ],
            font=("Inter", 12), fg_color=C["card"], button_color=C["accent"]
        ).pack(fill="x", pady=(2, 10))

        gemini = field(
            "Gemini API Key (optional free tier — aistudio.google.com):",
            "gemini_api_key", "AIza...", password=True
        )
        openai_key = field(
            "OpenAI API Key (optional):",
            "openai_api_key", "sk-...", password=True
        )

        section("🔑 Optional Free Threat-Intel API Keys (Masked)")
        github = field(
            "GitHub Token (optional — github.com/settings/tokens):",
            "github_token", "ghp_...", password=True
        )
        vt_key = field(
            "VirusTotal API Key (optional — virustotal.com):",
            "virustotal_key", "Enter VirusTotal API key", password=True
        )
        urlscan_key = field(
            "urlscan.io API Key (optional — urlscan.io):",
            "urlscan_key", "Enter urlscan.io API key", password=True
        )
        abuse_key = field(
            "AbuseIPDB API Key (optional — abuseipdb.com):",
            "abuseipdb_key", "Enter AbuseIPDB API key", password=True
        )
        greynoise_key = field(
            "GreyNoise Community API Key (optional — greynoise.io):",
            "greynoise_key", "Enter GreyNoise API key", password=True
        )

        section("⚙ Audit & Header Settings")
        custom_hdrs = config.get("custom_headers") or {}
        audit_header = field(
            "Optional Authorized Audit Header (X-Authorized-Audit):",
            placeholder="e.g. Internal-Security-Team",
            password=False,
            initial=custom_hdrs.get("X-Authorized-Audit", "") if isinstance(custom_hdrs, dict) else "",
        )

        ctk.CTkLabel(
            scroll, text="Request Timeout (seconds):", font=("Inter", 11),
            text_color=C["muted"]
        ).pack(anchor="w")
        timeout_e = ctk.CTkEntry(
            scroll, font=("JetBrains Mono", 11),
            fg_color=C["card"], border_color=C["border"], height=38
        )
        timeout_e.pack(fill="x", pady=(2, 10))
        timeout_e.insert(0, str(config.get("timeout", 10)))

        verify_ssl_var = ctk.BooleanVar(value=bool(config.get("verify_ssl", True)))
        ctk.CTkCheckBox(
            scroll, text="Verify TLS/SSL certificates during HTTP audits (recommended)",
            variable=verify_ssl_var, font=("Inter", 11), text_color=C["text"],
            checkbox_width=16, checkbox_height=16
        ).pack(anchor="w", pady=(2, 10))

        def save():
            config["ollama_model"] = model_var.get()
            chosen_prov = provider_var.get()
            config["ai_provider"] = chosen_prov
            self.ai_provider_var.set(chosen_prov)

            if not isinstance(config.get("custom_headers"), dict):
                config["custom_headers"] = {}
            hdr_val = audit_header.get().strip()
            if hdr_val:
                config["custom_headers"]["X-Authorized-Audit"] = hdr_val
            else:
                config["custom_headers"].pop("X-Authorized-Audit", None)

            config["gemini_api_key"] = gemini.get().strip()
            config["openai_api_key"] = openai_key.get().strip()
            config["github_token"] = github.get().strip()
            config["virustotal_key"] = vt_key.get().strip()
            config["urlscan_key"] = urlscan_key.get().strip()
            config["abuseipdb_key"] = abuse_key.get().strip()
            config["greynoise_key"] = greynoise_key.get().strip()
            config["verify_ssl"] = bool(verify_ssl_var.get())
            try:
                config["timeout"] = max(1, int(timeout_e.get()))
            except ValueError:
                pass
            save_config(config)
            self.log("Settings saved!", "success")
            self._check_ai_status()
            dlg.destroy()

        ctk.CTkButton(
            scroll, text="💾  Save Settings",
            font=("Inter", 13, "bold"), fg_color=C["accent"],
            height=42, command=save
        ).pack(fill="x", pady=16)
