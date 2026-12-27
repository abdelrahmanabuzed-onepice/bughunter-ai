"""
BugHunter AI v2.0 — Main Defensive Security Auditing Workstation (Full Multi-Tab GUI)
Strictly defensive: Posture Audit, Passive Recon, Threat & CVE Intel,
Defensive Audit Checks & Rules Catalog, AI Remediation Chat, and Doctor-Ready Reporting.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import tkinter as tk
import webbrowser

import customtkinter as ctk
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from config import config, save_config
from db.database import new_session, get_sessions, add_finding, get_findings
from gui.clipboard_utils import resolve_ctrl_shortcut
from modules.ai_engine.engine import chat, check_ollama_status, generate_report_text
from modules.defensive_rules import (
    context_suggest,
    get_all_categories,
    get_rules_for_category,
    normalize_audit_vector,
)
from modules.intel.free_apis import run_free_intel_apis
from modules.intel.github_search import (
    search_repos,
    search_secrets_patterns,
    search_security_tools,
)
from modules.intel.nvd_cve import get_kev_catalog, get_recent_cves, lookup_cve, search_cves
from modules.recon.posture_audit import grade_to_rating_label, run_posture_audit
from modules.recon.recon import (
    analyze_dns_records_cloudflare,
    audit_cloudflare_origin_exposure,
    enumerate_subdomains_crtsh,
    enumerate_subdomains_dns,
    fingerprint_headers,
    get_dns_records,
    get_headers,
    get_robots_txt,
    is_cloudflare_ip,
    is_private_or_internal_target,
    wayback_interesting_urls,
    whois_lookup,
)
from modules.reporter import export_report, generate_markdown
from modules.scanner.scanner import (
    audit_error_disclosure,
    audit_exposed_paths,
    audit_http_methods,
    audit_input_reflection,
    audit_redirect_validation,
    audit_security_rules,
)

# ── Theme Setup ───────────────────────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

COLORS = {
    "bg":       "#0D0F14",
    "surface":  "#161B22",
    "surface2": "#1E2530",
    "border":   "#30363D",
    "accent":   "#5B8DEF",
    "green":    "#00C896",
    "red":      "#FF2D55",
    "orange":   "#FF6B35",
    "yellow":   "#FFB800",
    "text":     "#E6EDF3",
    "muted":    "#8B949E",
}

SEVERITY_COLORS = {
    "CRITICAL": COLORS["red"],
    "HIGH":     COLORS["orange"],
    "MEDIUM":   COLORS["yellow"],
    "LOW":      COLORS["green"],
    "INFO":     COLORS["accent"],
}

GRADE_COLORS = {
    "A+": "#10B981",
    "A":  "#10B981",
    "B":  "#3B82F6",
    "C":  "#EAB308",
    "D":  "#F97316",
    "F":  "#EF4444",
}


def _extract_hostname(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    host_port = raw.replace("https://", "").replace("http://", "").split("/")[0]
    if host_port.startswith("[") and "]" in host_port:
        return host_port[1:host_port.index("]")].lower()
    return host_port.split(":")[0].lower()


def _normalize_url(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    if not raw.startswith(("http://", "https://")):
        return f"https://{raw}"
    return raw


class TerminalWidget(ctk.CTkTextbox):
    """Scrollable terminal output widget with color support."""

    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        self.configure(
            font=("JetBrains Mono", 12),
            fg_color=COLORS["bg"],
            text_color=COLORS["text"],
            border_color=COLORS["border"],
            border_width=1,
            state="disabled",
        )
        self.tag_config("info",    foreground=COLORS["accent"])
        self.tag_config("success", foreground=COLORS["green"])
        self.tag_config("warning", foreground=COLORS["yellow"])
        self.tag_config("error",   foreground=COLORS["red"])
        self.tag_config("muted",   foreground=COLORS["muted"])
        self.tag_config("bold",    foreground=COLORS["text"])

    def log(self, message: str, level: str = "info"):
        try:
            self.configure(state="normal")
            ts = time.strftime("%H:%M:%S")
            prefix = {"info": "ℹ", "success": "✓", "warning": "⚠", "error": "✗", "muted": "·"}.get(level, "·")
            line = f"[{ts}] {prefix} {message}\n"
            self.insert("end", line, level)
            self.see("end")
            self.configure(state="disabled")
        except (RuntimeError, tk.TclError):
            pass

    def append(self, text: str, tag: str = ""):
        try:
            self.configure(state="normal")
            self.insert("end", text, tag)
            self.see("end")
            self.configure(state="disabled")
        except (RuntimeError, tk.TclError):
            pass

    def clear(self):
        try:
            self.configure(state="normal")
            self.delete("1.0", "end")
            self.configure(state="disabled")
        except (RuntimeError, tk.TclError):
            pass


class ResultCard(ctk.CTkFrame):
    """A styled card widget for displaying a single result."""

    def __init__(
        self,
        master,
        title: str,
        subtitle: str = "",
        badge: str = "",
        badge_color: str | None = None,
        on_click=None,
        **kwargs,
    ):
        super().__init__(
            master,
            fg_color=COLORS["surface2"],
            corner_radius=8,
            border_color=COLORS["border"],
            border_width=1,
            **kwargs,
        )
        self.configure(cursor="hand2" if on_click else "")

        inner = ctk.CTkFrame(self, fg_color="transparent")
        inner.pack(fill="x", padx=12, pady=10)

        left = ctk.CTkFrame(inner, fg_color="transparent")
        left.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            left, text=title, font=("Inter", 13, "bold"),
            text_color=COLORS["text"], anchor="w",
        ).pack(fill="x")
        if subtitle:
            ctk.CTkLabel(
                left, text=subtitle, font=("Inter", 11),
                text_color=COLORS["muted"], anchor="w",
            ).pack(fill="x")

        if badge:
            ctk.CTkLabel(
                inner, text=badge, font=("Inter", 10, "bold"),
                text_color="white",
                fg_color=badge_color or COLORS["accent"],
                corner_radius=10, width=84,
            ).pack(side="right", padx=4)

        if on_click:
            for widget in [self, inner, left]:
                widget.bind("<Button-1>", lambda e: on_click())


class BugHunterApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("🛡️ BugHunter AI v2.0 — Defensive Security Auditing Workstation")
        self.geometry("1420x900")
        self.minsize(1120, 700)
        self.configure(fg_color=COLORS["bg"])

        self._destroyed = False
        self.current_session_id: int | None = None
        self.current_target = ctk.StringVar(value="")
        self.ai_history: list[dict] = []
        self.last_posture_report: dict | None = None
        self.last_security_headers: dict | None = None

        self._build_header()
        self._build_main()
        self._build_terminal()
        self._bind_clipboard_support()

        self.terminal.log(
            "BugHunter AI v2.0 started. For private internal use & authorized defensive audits only.",
            "success",
        )
        self.terminal.log(
            "Set a target URL and run Posture Audit, Defensive Checks, or Threat/CVE Intel.",
            "muted",
        )
        self._check_ollama_async()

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

    # ── Header ─────────────────────────────────────────────────────────────────

    def _build_header(self):
        hdr = ctk.CTkFrame(self, fg_color=COLORS["surface"], height=65, corner_radius=0)
        hdr.pack(fill="x", side="top")
        hdr.pack_propagate(False)

        logo = ctk.CTkLabel(
            hdr, text="  🛡️ BugHunter AI v2.0",
            font=("Inter", 18, "bold"), text_color=COLORS["text"],
        )
        logo.pack(side="left", padx=20)

        ctk.CTkLabel(
            hdr, text="Target:", font=("Inter", 12),
            text_color=COLORS["muted"],
        ).pack(side="left", padx=(24, 5))
        self.target_entry = ctk.CTkEntry(
            hdr, textvariable=self.current_target,
            placeholder_text="https://app.example.com",
            width=340, font=("JetBrains Mono", 12),
            fg_color=COLORS["surface2"], border_color=COLORS["border"],
            text_color=COLORS["text"],
        )
        self.target_entry.pack(side="left", padx=5)

        ctk.CTkButton(
            hdr, text="▶ New Session", font=("Inter", 12, "bold"),
            fg_color=COLORS["accent"], hover_color="#4070C0",
            command=self._start_session, width=120,
        ).pack(side="left", padx=10)

        self.session_label = ctk.CTkLabel(
            hdr, text="No active session",
            font=("Inter", 11), text_color=COLORS["muted"],
        )
        self.session_label.pack(side="left", padx=10)

        ctk.CTkButton(
            hdr, text="⚙ Settings", font=("Inter", 12),
            fg_color=COLORS["surface2"], hover_color=COLORS["border"],
            command=self._open_settings, width=100,
        ).pack(side="right", padx=5)
        ctk.CTkButton(
            hdr, text="🩺 Doctor Report", font=("Inter", 12, "bold"),
            fg_color=COLORS["green"], hover_color="#00A07A",
            command=self._export_report, width=140,
        ).pack(side="right", padx=5)

        self.ollama_indicator = ctk.CTkLabel(
            hdr, text="● AI: Checking...",
            font=("Inter", 11), text_color=COLORS["muted"],
        )
        self.ollama_indicator.pack(side="right", padx=15)

    # ── Main Content ───────────────────────────────────────────────────────────

    def _build_main(self):
        self.tabview = ctk.CTkTabview(
            self,
            fg_color=COLORS["surface"],
            segmented_button_fg_color=COLORS["surface2"],
            segmented_button_selected_color=COLORS["accent"],
            segmented_button_unselected_color=COLORS["surface2"],
            segmented_button_selected_hover_color="#4070C0",
            text_color=COLORS["text"],
            border_color=COLORS["border"],
            border_width=1,
        )
        self.tabview.pack(fill="both", expand=True, padx=10, pady=(5, 0))

        tabs = [
            "🏠 Dashboard",
            "🛡️ Posture Audit",
            "🔍 Recon",
            "🔎 Threat & CVE Intel",
            "✅ Defensive Checks",
            "🤖 AI Chat",
            "📄 Reports",
        ]
        for tab in tabs:
            self.tabview.add(tab)

        self._build_dashboard()
        self._build_posture_tab()
        self._build_recon_tab()
        self._build_intel_tab()
        self._build_defensive_checks_tab()
        self._build_ai_tab()
        self._build_reports_tab()

    # ── Terminal ───────────────────────────────────────────────────────────────

    def _build_terminal(self):
        term_frame = ctk.CTkFrame(self, fg_color=COLORS["surface"], height=175, corner_radius=0)
        term_frame.pack(fill="x", side="bottom")
        term_frame.pack_propagate(False)

        bar = ctk.CTkFrame(term_frame, fg_color=COLORS["surface2"], height=30)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        ctk.CTkLabel(
            bar, text="  Audit Log Terminal", font=("Inter", 11, "bold"),
            text_color=COLORS["muted"],
        ).pack(side="left", padx=10, pady=5)
        ctk.CTkButton(
            bar, text="Clear", font=("Inter", 10),
            fg_color="transparent", hover_color=COLORS["border"],
            text_color=COLORS["muted"], width=60,
            command=lambda: self.terminal.clear(),
        ).pack(side="right", padx=5)

        self.terminal = TerminalWidget(term_frame, height=145)
        self.terminal.pack(fill="both", expand=True, padx=5, pady=5)

    # ── Clipboard Support ──────────────────────────────────────────────────────

    def _bind_clipboard_support(self):
        """Enable layout-independent Ctrl+C/V/X/A while protecting masked entries."""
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

        def _paste_into_widget(w):
            try:
                txt = self.clipboard_get()
            except tk.TclError:
                return
            if isinstance(w, tk.Entry):
                try:
                    if w.selection_present():
                        w.delete("sel.first", "sel.last")
                except tk.TclError:
                    pass
                w.insert("insert", txt)
            elif isinstance(w, tk.Text) and str(w.cget("state")) != "disabled":
                try:
                    if w.tag_ranges("sel"):
                        w.delete("sel.first", "sel.last")
                except tk.TclError:
                    pass
                w.insert("insert", txt)

        def _cut_from_widget(w):
            if isinstance(w, tk.Entry):
                _copy_from_widget(w)
                try:
                    if w.selection_present():
                        w.delete("sel.first", "sel.last")
                except tk.TclError:
                    pass
            elif isinstance(w, tk.Text) and str(w.cget("state")) != "disabled":
                _copy_from_widget(w)
                try:
                    if w.tag_ranges("sel"):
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
                _paste_into_widget(w)
                return "break"
            if action == "cut":
                _cut_from_widget(w)
                return "break"
            if action == "select_all":
                _select_all(w)
                return "break"

        self._clipboard_actions = {
            "copy": _copy_from_widget,
            "paste": _paste_into_widget,
            "cut": _cut_from_widget,
            "select_all": _select_all,
            "on_ctrl_key": _on_ctrl_key,
        }
        self.bind_all("<Control-KeyPress>", _on_ctrl_key, add="+")

    # ── Dashboard Tab ──────────────────────────────────────────────────────────

    def _build_dashboard(self):
        tab = self.tabview.tab("🏠 Dashboard")
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=10, pady=10)

        stats_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        stats_frame.pack(fill="x", pady=(0, 15))

        self.stat_labels = {}
        for label, val, color in [
            ("Total Sessions", "0", COLORS["accent"]),
            ("Findings", "0", COLORS["yellow"]),
            ("Critical", "0", COLORS["red"]),
            ("High", "0", COLORS["orange"]),
        ]:
            card = ctk.CTkFrame(
                stats_frame, fg_color=COLORS["surface2"],
                corner_radius=12, border_color=COLORS["border"], border_width=1,
            )
            card.pack(side="left", expand=True, fill="x", padx=5)
            lbl = ctk.CTkLabel(card, text=val, font=("Inter", 32, "bold"), text_color=color)
            lbl.pack(pady=(15, 2))
            ctk.CTkLabel(card, text=label, font=("Inter", 11), text_color=COLORS["muted"]).pack(pady=(0, 15))
            self.stat_labels[label] = lbl

        ctk.CTkLabel(
            scroll, text="Recent Audit Sessions", font=("Inter", 14, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", pady=(5, 8))

        self.sessions_frame = ctk.CTkScrollableFrame(
            scroll, fg_color=COLORS["surface2"], height=200, corner_radius=8
        )
        self.sessions_frame.pack(fill="x", pady=(0, 15))

        ctk.CTkLabel(
            scroll, text="Recent NVD / CISA KEV Advisories", font=("Inter", 14, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", pady=(5, 8))
        self.cve_feed_frame = ctk.CTkScrollableFrame(
            scroll, fg_color=COLORS["surface2"], height=200, corner_radius=8
        )
        self.cve_feed_frame.pack(fill="x")

        ctk.CTkLabel(
            self.cve_feed_frame,
            text="Click 'Refresh Dashboard' to load recent NVD advisories (with CISA KEV tagging)",
            text_color=COLORS["muted"],
        ).pack(pady=20)
        ctk.CTkButton(
            scroll, text="🔄 Refresh Dashboard", font=("Inter", 12),
            fg_color=COLORS["accent"], command=self._refresh_dashboard,
        ).pack(pady=10)

        self._update_sessions_list()

    def _refresh_dashboard(self):
        self._update_sessions_list()
        threading.Thread(target=self._load_recent_cves_feed, daemon=True).start()

    def _update_sessions_list(self):
        for w in self.sessions_frame.winfo_children():
            w.destroy()
        sessions = get_sessions()
        self.stat_labels["Total Sessions"].configure(text=str(len(sessions)))
        total_findings = sum(int(s.get("finding_count", 0) or 0) for s in sessions)
        self.stat_labels["Findings"].configure(text=str(total_findings))

        if self.current_session_id:
            sess_findings = get_findings(self.current_session_id)
            crit = sum(1 for f in sess_findings if f.get("severity") == "CRITICAL")
            high = sum(1 for f in sess_findings if f.get("severity") == "HIGH")
            self.stat_labels["Critical"].configure(text=str(crit))
            self.stat_labels["High"].configure(text=str(high))

        for s in sessions[:10]:
            ResultCard(
                self.sessions_frame,
                title=s["target"],
                subtitle=f"Created: {s['created_at'][:16]}  |  Findings: {s['finding_count']}",
                badge=f"{s['finding_count']} findings",
                badge_color=COLORS["accent"] if s["finding_count"] == 0 else COLORS["orange"],
                on_click=lambda sid=s["id"]: self._load_session(sid),
            ).pack(fill="x", pady=3, padx=5)

    def _load_recent_cves_feed(self):
        cves = get_recent_cves(days=7, results=8)
        self._safe_after(0, lambda: self._render_recent_cves_feed(cves))

    def _render_recent_cves_feed(self, cves: list[dict]):
        for w in self.cve_feed_frame.winfo_children():
            w.destroy()
        if not cves:
            ctk.CTkLabel(
                self.cve_feed_frame, text="No recent CVE advisories returned.",
                text_color=COLORS["muted"],
            ).pack(pady=16)
            return
        for c in cves:
            if "error" in c:
                ctk.CTkLabel(
                    self.cve_feed_frame, text=c["error"], text_color=COLORS["red"]
                ).pack(pady=4, padx=8)
                return
            score = c.get("cvss_score", 0)
            kev_tag = " [KEV]" if c.get("in_cisa_kev") else ""
            badge_color = (
                COLORS["red"] if score >= 9 else (COLORS["orange"] if score >= 7 else COLORS["yellow"])
            )
            cve_id = c.get("id", "CVE")
            ResultCard(
                self.cve_feed_frame,
                title=f"{cve_id}{kev_tag}",
                subtitle=(c.get("description", "")[:110] + "...") if c.get("description") else "",
                badge=f"CVSS {score}",
                badge_color=badge_color,
                on_click=lambda cid=cve_id: webbrowser.open(f"https://nvd.nist.gov/vuln/detail/{cid}"),
            ).pack(fill="x", pady=2, padx=5)

    def _load_session(self, session_id: int):
        self.current_session_id = session_id
        self.session_label.configure(text=f"Session #{session_id}", text_color=COLORS["green"])
        self._update_sessions_list()
        self.terminal.log(f"Loaded session #{session_id}", "success")

    # ── Posture Audit Tab ──────────────────────────────────────────────────────

    def _build_posture_tab(self):
        tab = self.tabview.tab("🛡️ Posture Audit")
        main = ctk.CTkFrame(tab, fg_color="transparent")
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=0)
        main.columnconfigure(1, weight=1)
        main.rowconfigure(0, weight=1)

        left = ctk.CTkFrame(main, fg_color=COLORS["surface2"], corner_radius=10, width=310)
        left.grid(row=0, column=0, sticky="nsew", padx=(5, 3), pady=5)
        left.pack_propagate(False)

        ctk.CTkLabel(
            left, text="Defensive Posture Audit (v2.0)",
            font=("Inter", 13, "bold"), text_color=COLORS["text"],
        ).pack(anchor="w", padx=12, pady=(12, 4))
        ctk.CTkLabel(
            left,
            text="Evaluates TLS/SSL, HTTP-to-HTTPS redirect, HSTS, CSP directives, cookie flags, SPF/DMARC/CAA, and HTML asset hygiene.",
            font=("Inter", 11), text_color=COLORS["muted"], wraplength=280, justify="left",
        ).pack(anchor="w", padx=12, pady=(0, 10))

        self.posture_target = ctk.CTkEntry(
            left, placeholder_text="https://app.example.com",
            font=("JetBrains Mono", 12),
            fg_color=COLORS["surface"], border_color=COLORS["border"],
        )
        self.posture_target.pack(fill="x", padx=12, pady=5)

        ctk.CTkButton(
            left, text="🛡️ Run Posture Audit", font=("Inter", 12, "bold"),
            fg_color=COLORS["accent"], command=self._run_posture_audit,
        ).pack(fill="x", padx=12, pady=(6, 12))

        # Grade summary card
        grade_box = ctk.CTkFrame(
            left, fg_color=COLORS["surface"], corner_radius=10,
            border_color=COLORS["border"], border_width=1,
        )
        grade_box.pack(fill="x", padx=12, pady=6)
        self.posture_grade_badge = ctk.CTkLabel(
            grade_box, text="—", font=("Inter", 28, "bold"),
            text_color=COLORS["text"], fg_color=COLORS["surface2"],
            corner_radius=8, width=60, height=54,
        )
        self.posture_grade_badge.pack(pady=(12, 4))
        self.posture_score_lbl = ctk.CTkLabel(
            grade_box, text="Score: — / 100",
            font=("Inter", 13, "bold"), text_color=COLORS["text"],
        )
        self.posture_score_lbl.pack()
        self.posture_rating_lbl = ctk.CTkLabel(
            grade_box, text="Run a posture audit to compute grade",
            font=("Inter", 11), text_color=COLORS["muted"], wraplength=260,
        )
        self.posture_rating_lbl.pack(pady=(2, 12), padx=8)

        right = ctk.CTkFrame(main, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew", padx=(3, 5), pady=5)

        ctk.CTkLabel(
            right, text="Posture Scorecard & Findings",
            font=("Inter", 13, "bold"), text_color=COLORS["text"],
        ).pack(anchor="w", padx=5)

        self.posture_output = ctk.CTkTextbox(
            right, font=("JetBrains Mono", 11),
            fg_color=COLORS["bg"], text_color=COLORS["text"],
            border_color=COLORS["border"], border_width=1,
        )
        self.posture_output.pack(fill="both", expand=True, pady=5)

    def _run_posture_audit(self):
        raw = self.posture_target.get().strip() or self.current_target.get().strip()
        if not raw:
            self.terminal.log("Enter a target URL or domain for Posture Audit!", "error")
            return
        url = _normalize_url(raw)
        self.terminal.log(f"Running Defensive Posture Audit on {url}...", "info")
        threading.Thread(target=self._do_posture_audit, args=(url,), daemon=True).start()

    def _do_posture_audit(self, url: str):
        try:
            report = run_posture_audit(url)
            self.last_posture_report = report
            sc = report.get("scorecard", {})
            grade = sc.get("grade", "N/A")
            score = sc.get("score", 0)
            rating = sc.get("rating_label") or grade_to_rating_label(grade)

            if self.current_session_id:
                for pf in report.get("findings", []):
                    add_finding(
                        self.current_session_id,
                        vuln_type=pf.get("vuln_type", "Security Posture"),
                        severity=pf.get("severity", "INFO"),
                        title=pf.get("title", "Posture Finding"),
                        description=pf.get("description", ""),
                        url=pf.get("url", url),
                        cvss_score=pf.get("cvss_score", 0.0),
                    )

            lines = [
                f"=== Defensive Posture Audit: {url} ===",
                f"Grade: {grade} ({score}/100) — {rating}",
                "",
            ]
            tls = report.get("tls", {})
            if tls:
                lines.append("[TLS / Certificate]")
                lines.append(
                    f"  Protocol: {tls.get('protocol') or 'N/A'} | "
                    f"Cipher: {tls.get('cipher') or 'N/A'} ({tls.get('cipher_bits') or '?'} bits) | "
                    f"Verified: {tls.get('cert_verified')} | Expires: {tls.get('expires_at') or 'N/A'}"
                )
            https_redir = report.get("https_redirect", {})
            if https_redir:
                lines.append(
                    f"  HTTP->HTTPS Redirect: {https_redir.get('redirects_to_https')} "
                    f"(status={https_redir.get('status_code')})"
                )

            http_p = report.get("http_posture", {})
            lines.append("\n[HTTP Security Headers]")
            lines.append(f"  Present ({len(http_p.get('headers_present', {}))}): {', '.join(http_p.get('headers_present', {}).keys()) or 'None'}")
            lines.append(f"  Missing ({len(http_p.get('headers_missing', []))}): {', '.join(http_p.get('headers_missing', [])) or 'None'}")

            email_p = report.get("email_posture", {})
            lines.append("\n[Email & CA DNS Posture]")
            lines.append(f"  SPF:   {email_p.get('spf') or 'Missing'}")
            lines.append(f"  DMARC: {email_p.get('dmarc') or 'Missing'}")
            lines.append(f"  CAA:   {', '.join(email_p.get('caa', [])) or 'Missing'}")

            assets = report.get("html_assets", {})
            lines.append("\n[HTML Asset Hygiene]")
            lines.append(
                f"  Mixed Content: {len(assets.get('mixed_content', []))} | "
                f"Missing SRI: {len(assets.get('missing_sri', []))} | "
                f"Insecure Forms: {len(assets.get('insecure_forms', []))} | "
                f"Outdated Libs: {', '.join(assets.get('outdated_libs', [])) or 'None'}"
            )

            lines.append(f"\n[Posture Findings ({len(report.get('findings', []))})]")
            for pf in report.get("findings", []):
                lines.append(f"  [{pf['severity']}] {pf['title']} — {pf['description']}")

            text = "\n".join(lines)

            def update_ui():
                g_color = GRADE_COLORS.get(str(grade).upper(), COLORS["accent"])
                self.posture_grade_badge.configure(text=str(grade), fg_color=g_color, text_color="#FFFFFF")
                self.posture_score_lbl.configure(text=f"Score: {score} / 100")
                self.posture_rating_lbl.configure(text=rating)
                self.posture_output.configure(state="normal")
                self.posture_output.delete("1.0", "end")
                self.posture_output.insert("end", text)
                self.posture_output.configure(state="disabled")
                self.terminal.log(f"Posture Audit complete: Grade {grade} ({score}/100)", "success")
                if self.current_session_id:
                    self._update_sessions_list()

            self._safe_after(0, update_ui)
        except Exception as exc:
            self._safe_after(0, lambda e=exc: self.terminal.log(f"Posture Audit error: {e}", "error"))

    # ── Recon Tab ──────────────────────────────────────────────────────────────

    def _build_recon_tab(self):
        tab = self.tabview.tab("🔍 Recon")
        main = ctk.CTkFrame(tab, fg_color="transparent")
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        main.columnconfigure(1, weight=2)
        main.rowconfigure(0, weight=1)

        ctrl = ctk.CTkScrollableFrame(
            main, fg_color=COLORS["surface2"], corner_radius=10, width=300
        )
        ctrl.grid(row=0, column=0, sticky="nsew", padx=(5, 3), pady=5)

        ctk.CTkLabel(
            ctrl, text="Passive Recon Controls", font=("Inter", 13, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=10, pady=(10, 5))

        self.recon_target = ctk.CTkEntry(
            ctrl, placeholder_text="example.com or https://...",
            font=("JetBrains Mono", 12),
            fg_color=COLORS["surface"], border_color=COLORS["border"],
        )
        self.recon_target.pack(fill="x", padx=10, pady=5)

        for btn_text, cmd in [
            ("🌐 Subdomains (DNS Lookup)", lambda: self._run_recon("dns")),
            ("📜 Subdomains (crt.sh)", lambda: self._run_recon("crt")),
            ("🕰️ Wayback Machine URLs", lambda: self._run_recon("wayback")),
            ("📋 DNS Records", lambda: self._run_recon("dns_records")),
            ("🛡️ Cloudflare Origin Audit", lambda: self._run_recon("cloudflare")),
            ("🔧 Header Fingerprint", lambda: self._run_recon("headers")),
            ("🔍 WHOIS Lookup", lambda: self._run_recon("whois")),
            ("🤖 robots.txt / sitemap", lambda: self._run_recon("robots")),
        ]:
            ctk.CTkButton(
                ctrl, text=btn_text, font=("Inter", 12),
                fg_color=COLORS["surface"], hover_color=COLORS["border"],
                anchor="w", command=cmd,
            ).pack(fill="x", padx=10, pady=3)

        ctk.CTkButton(
            ctrl, text="🚀 Run Full Passive Recon", font=("Inter", 12, "bold"),
            fg_color=COLORS["accent"], command=lambda: self._run_recon("full"),
        ).pack(fill="x", padx=10, pady=10)

        result_frame = ctk.CTkFrame(main, fg_color="transparent")
        result_frame.grid(row=0, column=1, sticky="nsew", padx=(3, 5), pady=5)

        ctk.CTkLabel(
            result_frame, text="Recon Results", font=("Inter", 13, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=5)

        self.recon_output = ctk.CTkTextbox(
            result_frame, font=("JetBrains Mono", 11),
            fg_color=COLORS["bg"], text_color=COLORS["text"],
            border_color=COLORS["border"], border_width=1,
        )
        self.recon_output.pack(fill="both", expand=True, pady=5)

    def _run_recon(self, mode: str):
        target = self.recon_target.get().strip() or self.current_target.get().strip()
        if not target:
            self.terminal.log("Please enter a target first!", "error")
            return
        domain = _extract_hostname(target)
        url = _normalize_url(target)
        self.terminal.log(f"Starting passive recon [{mode}] on {domain}", "info")
        threading.Thread(target=self._do_recon, args=(mode, domain, url), daemon=True).start()

    def _format_cloudflare_audit(self, cf_audit: dict) -> list[str]:
        lines = [
            f"=== Cloudflare Origin Exposure Audit: {cf_audit.get('domain', '')} ===",
            f"  Status: {cf_audit.get('status', 'UNKNOWN')} | "
            f"Cloudflare Fronting: {'YES' if cf_audit.get('cloudflare_detected') else 'NO'}",
        ]
        if cf_audit.get("skipped_private"):
            lines.append("  ℹ Skipped for private/internal target.")
            lines.append("")
            return lines

        if cf_audit.get("signals"):
            lines.append("  [Cloudflare Detection Signals]")
            for sig in cf_audit["signals"]:
                lines.append(f"    • {sig}")

        if cf_audit.get("apex_cloudflare_ips") or cf_audit.get("apex_direct_ips"):
            cf_str = ", ".join(cf_audit.get("apex_cloudflare_ips") or []) or "None"
            direct_str = ", ".join(cf_audit.get("apex_direct_ips") or []) or "None"
            lines.append(f"  [Apex DNS] Cloudflare Edge: {cf_str} | Direct Non-CF: {direct_str}")

        unproxied = cf_audit.get("unproxied_subdomains") or []
        if unproxied:
            lines.append(f"  [Unproxied Subdomains ({len(unproxied)})]")
            for sub in unproxied[:25]:
                lines.append(
                    f"    ⚠ {sub['subdomain']} ({sub.get('source', 'dns')}) → {', '.join(sub.get('direct_ips', []))}"
                )

        candidates = cf_audit.get("origin_candidates") or []
        if candidates:
            lines.append(f"  [Potential Origin IP Candidates ({len(candidates)})]")
            for cand in candidates:
                hosts = ", ".join(cand.get("hostnames", [])[:5]) or "—"
                srcs = ", ".join(cand.get("sources", []))
                lines.append(f"    [{cand['confidence']}] {cand['ip']}  (sources: {srcs} | hosts: {hosts})")
                for reason in cand.get("reasons", [])[:3]:
                    lines.append(f"      - {reason}")
        elif cf_audit.get("cloudflare_detected"):
            lines.append("  ✓ No unproxied origin IP candidates exposed across audited DNS/MX/SPF/subdomains.")

        if cf_audit.get("remediation"):
            lines.append("  [Defensive Hardening]")
            for step in cf_audit["remediation"]:
                lines.append(f"    • {step}")
        lines.append("")
        return lines

    def _do_recon(self, mode: str, domain: str, url: str):
        def write(text: str):
            self._safe_after(0, lambda t=text: (
                self.recon_output.configure(state="normal"),
                self.recon_output.insert("end", t + "\n"),
                self.recon_output.see("end"),
                self.recon_output.configure(state="disabled"),
            ))

        self._safe_after(0, lambda: (
            self.recon_output.configure(state="normal"),
            self.recon_output.delete("1.0", "end"),
            self.recon_output.configure(state="disabled"),
        ))

        is_private = is_private_or_internal_target(domain)
        if is_private:
            write("ℹ Private/internal target detected — external OSINT lookups (crt.sh, Wayback, WHOIS) are skipped.")

        dns_sub_results: list[dict] = []
        crt_results: list[dict] = []
        dns_records_data: dict | None = None
        header_data: dict | None = None

        if mode in ("dns", "full"):
            write(f"=== DNS Subdomain Enumeration: {domain} ===")

            def _on_sub_hit(r: dict):
                ips = r.get("ips") or []
                if r.get("cloudflare_proxied"):
                    tag = " [CF Proxied]"
                elif r.get("direct_ips"):
                    tag = " [DIRECT / Unproxied]"
                else:
                    tag = ""
                write(f"  ✓ {r['subdomain']} → {', '.join(ips)}{tag}")

            dns_sub_results = enumerate_subdomains_dns(domain, callback=_on_sub_hit)
            write(f"Found {len(dns_sub_results)} subdomains via DNS\n")
            self.terminal.log(f"DNS lookup: {len(dns_sub_results)} subdomains found", "success")

            if mode == "dns" and not is_private:
                cf_audit = audit_cloudflare_origin_exposure(
                    domain,
                    subdomains=dns_sub_results,
                    include_crtsh=False,
                    include_dns_subs=False,
                    include_headers=True,
                )
                for line in self._format_cloudflare_audit(cf_audit):
                    write(line)
                self.terminal.log(
                    f"Cloudflare audit (DNS): {cf_audit.get('status')} ({len(cf_audit.get('origin_candidates', []))} candidate(s))",
                    "warning" if cf_audit.get("origin_candidates") else "info",
                )

        if mode in ("crt", "full") and not is_private:
            write(f"=== crt.sh Certificate Transparency: {domain} ===")
            crt_results = enumerate_subdomains_crtsh(domain)
            for r in crt_results:
                if "error" not in r:
                    write(f"  ✓ {r['subdomain']} (logged: {r.get('logged_at', '')})")
            write(f"Found {len(crt_results)} entries via crt.sh\n")
            self.terminal.log(f"crt.sh: {len(crt_results)} entries found", "success")

            if mode == "crt":
                cf_audit = audit_cloudflare_origin_exposure(
                    domain,
                    crtsh_subdomains=crt_results,
                    include_crtsh=False,
                    include_dns_subs=False,
                    include_headers=True,
                )
                for line in self._format_cloudflare_audit(cf_audit):
                    write(line)
                self.terminal.log(
                    f"Cloudflare audit (crt.sh): {cf_audit.get('status')} ({len(cf_audit.get('origin_candidates', []))} candidate(s))",
                    "warning" if cf_audit.get("origin_candidates") else "info",
                )

        if mode in ("wayback", "full") and not is_private:
            write(f"=== Wayback Machine URL Mining: {domain} ===")
            cats = wayback_interesting_urls(domain)
            for cat, urls in cats.items():
                if urls:
                    write(f"\n[{cat.upper()}] ({len(urls)} URLs)")
                    for u in urls[:15]:
                        write(f"  {u}")
            self.terminal.log("Wayback Machine mining complete", "success")

        if mode in ("dns_records", "full"):
            write(f"=== DNS Records: {domain} ===")
            dns_records_data = get_dns_records(domain)
            for rtype, values in dns_records_data.items():
                if values:
                    if rtype in ("A", "AAAA"):
                        tagged = [
                            f"{v} [CF]" if is_cloudflare_ip(v) else f"{v} [DIRECT]"
                            for v in values
                        ]
                        write(f"  {rtype}: {', '.join(tagged)}")
                    else:
                        write(f"  {rtype}: {', '.join(values)}")
            write("")

            if not is_private:
                rec_cf = analyze_dns_records_cloudflare(
                    domain, records=dns_records_data, resolve_hosts=True
                )
                write(
                    f"  [Cloudflare Record Audit] Fronting: "
                    f"{'YES' if rec_cf.get('cloudflare_detected') else 'NO'}"
                )
                for sig in rec_cf.get("signals", []):
                    write(f"    • {sig}")
                for mx in rec_cf.get("mx_records", []):
                    if mx.get("third_party_mail"):
                        write(f"    MX {mx.get('priority', '')} {mx['host']} → [3rd-Party Mail SaaS]")
                    else:
                        mx_ips = ", ".join(mx.get("ips", [])) or "unresolved"
                        tag = "[CF Proxied]" if mx.get("cloudflare_proxied") else "[DIRECT NON-CF]"
                        write(f"    MX {mx.get('priority', '')} {mx['host']} → {mx_ips} {tag}")
                exposed = rec_cf.get("exposed_records") or []
                if exposed:
                    write(f"  [Exposed Origin Clues in Records ({len(exposed)})]")
                    for hit in exposed:
                        write(
                            f"    ⚠ [{hit['record']}] {', '.join(hit.get('ips', []))} — {hit.get('note', '')}"
                        )
                elif rec_cf.get("cloudflare_detected"):
                    write("  ✓ No non-Cloudflare origin leaks found inside apex/MX/SPF records.")
                write("")

        if mode in ("headers", "full"):
            write(f"=== HTTP Header Fingerprint: {url} ===")
            data = fingerprint_headers(url)
            if "error" not in data:
                header_data = data.get("headers") or {}
                self.last_security_headers = data.get("security_headers")
                write(f"  Status: {data['status_code']}")
                write(f"  Server: {data['server']}")
                write(f"  Tech Stack: {', '.join(data['tech_stack']) or 'Unknown'}")
                write(f"  Missing Security Headers: {', '.join(data['security_headers']['missing'])}")
                write(f"  Cookies: {len(data['cookies'])} cookies found")
                for c in data["cookies"]:
                    flags = []
                    if not c["secure"]:
                        flags.append("NO Secure")
                    if not c["httponly"]:
                        flags.append("NO HttpOnly")
                    write(f"    ⚠ {c['name']}: {', '.join(flags) or 'OK'}")
            else:
                write(f"  Error: {data['error']}")
            write("")
            self.terminal.log("Header fingerprinting complete", "success")

        if mode in ("cloudflare", "full") and not is_private:
            cf_audit = audit_cloudflare_origin_exposure(
                domain,
                dns_records=dns_records_data,
                subdomains=dns_sub_results if mode == "full" else None,
                crtsh_subdomains=crt_results if mode == "full" else None,
                http_headers=header_data,
                include_crtsh=(mode == "cloudflare"),
                include_dns_subs=(mode == "cloudflare"),
                include_headers=(header_data is None),
            )
            for line in self._format_cloudflare_audit(cf_audit):
                write(line)
            self.terminal.log(
                f"Cloudflare origin audit: {cf_audit.get('status')} ({len(cf_audit.get('origin_candidates', []))} candidate(s))",
                "warning" if cf_audit.get("origin_candidates") else "success",
            )

        if mode in ("whois", "full") and not is_private:
            write(f"=== WHOIS: {domain} ===")
            data = whois_lookup(domain)
            for k, v in data.items():
                if v and "error" not in k:
                    write(f"  {k}: {v}")
            write("")

        if mode in ("robots", "full"):
            write(f"=== robots.txt: {url} ===")
            data = get_robots_txt(url)
            if data.get("disallowed"):
                write(f"  Disallowed paths ({len(data['disallowed'])}):")
                for p in data["disallowed"][:20]:
                    write(f"    {p}")
            if data.get("sitemaps"):
                write(f"  Sitemaps: {', '.join(data['sitemaps'])}")
            write("")

        self.terminal.log(f"Recon [{mode}] complete for {domain}", "success")

    # ── Threat & CVE Intel Tab ─────────────────────────────────────────────────

    def _build_intel_tab(self):
        tab = self.tabview.tab("🔎 Threat & CVE Intel")
        main = ctk.CTkFrame(tab, fg_color="transparent")
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        main.columnconfigure(1, weight=2)
        main.rowconfigure(0, weight=1)

        left = ctk.CTkScrollableFrame(
            main, fg_color=COLORS["surface2"], corner_radius=10, width=320
        )
        left.grid(row=0, column=0, sticky="nsew", padx=(5, 3), pady=5)

        ctk.CTkLabel(
            left, text="Defensive Threat & CVE Intel", font=("Inter", 13, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=10, pady=(10, 5))

        self.intel_query = ctk.CTkEntry(
            left, placeholder_text="CVE ID, product, or domain...",
            font=("Inter", 12),
            fg_color=COLORS["surface"], border_color=COLORS["border"],
        )
        self.intel_query.pack(fill="x", padx=10, pady=5)
        self.intel_query.bind("<Return>", lambda e: self._search_intel())

        ctk.CTkLabel(left, text="Source:", font=("Inter", 11), text_color=COLORS["muted"]).pack(anchor="w", padx=10)
        self.intel_source = ctk.CTkSegmentedButton(
            left, values=["NVD/CVE", "CISA KEV", "Free APIs", "GitHub"],
            font=("Inter", 11),
            fg_color=COLORS["surface"], selected_color=COLORS["accent"],
            unselected_color=COLORS["surface"], text_color=COLORS["text"],
        )
        self.intel_source.set("NVD/CVE")
        self.intel_source.pack(fill="x", padx=10, pady=5)

        ctk.CTkButton(
            left, text="🔍 Lookup Intel", font=("Inter", 12, "bold"),
            fg_color=COLORS["accent"], command=self._search_intel,
        ).pack(fill="x", padx=10, pady=5)

        ctk.CTkLabel(
            left, text="Defensive GitHub & Posture Tools", font=("Inter", 12, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=10, pady=(15, 5))

        for btn_text, cmd in [
            ("🔐 Check Domain Secret Exposure", self._search_secrets),
            ("🛡️ Defensive Tools (Posture)", lambda: self._search_gh_tools("posture")),
            ("🌐 Defensive Tools (Recon)", lambda: self._search_gh_tools("recon")),
            ("🔎 Defensive Tools (SAST)", lambda: self._search_gh_tools("sast")),
            ("📦 Defensive Tools (SCA)", lambda: self._search_gh_tools("sca")),
        ]:
            ctk.CTkButton(
                left, text=btn_text, font=("Inter", 11),
                fg_color=COLORS["surface"], hover_color=COLORS["border"],
                command=cmd, anchor="w",
            ).pack(fill="x", padx=10, pady=2)

        right = ctk.CTkFrame(main, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew", padx=(3, 5), pady=5)

        self.intel_results = ctk.CTkScrollableFrame(right, fg_color=COLORS["bg"], corner_radius=8)
        self.intel_results.pack(fill="both", expand=True, pady=(0, 5))

        self.intel_detail = ctk.CTkTextbox(
            right, height=200, font=("JetBrains Mono", 11),
            fg_color=COLORS["bg"], text_color=COLORS["text"],
            border_color=COLORS["border"], border_width=1,
        )
        self.intel_detail.pack(fill="x")

    def _search_intel(self):
        source = self.intel_source.get()
        query = self.intel_query.get().strip()
        if not query and source == "Free APIs":
            query = _extract_hostname(self.current_target.get())
        if not query and source != "CISA KEV":
            self.terminal.log("Enter a CVE ID, keyword, or domain first.", "warning")
            return
        self.terminal.log(f"Querying {source} for: {query or 'latest entries'}", "info")
        threading.Thread(target=self._do_intel_search, args=(query, source), daemon=True).start()

    def _do_intel_search(self, query: str, source: str):
        if source == "NVD/CVE":
            if query.upper().startswith("CVE-"):
                results = [lookup_cve(query)]
            else:
                results = search_cves(query)
        elif source == "CISA KEV":
            kev_map = get_kev_catalog()
            q = query.lower()
            matched = []
            for cid, meta in kev_map.items():
                hay = f"{cid} {meta.get('vendor', '')} {meta.get('product', '')}".lower()
                if not q or q in hay:
                    matched.append({"id": cid, **meta})
                if len(matched) >= 25:
                    break
            results = matched
        elif source == "Free APIs":
            host = _extract_hostname(query)
            if is_private_or_internal_target(host):
                results = [{"error": "Private/internal target detected — external threat-intel APIs skipped for privacy."}]
            else:
                results = [run_free_intel_apis(host, config)]
        elif source == "GitHub":
            results = search_repos(query)
        else:
            results = []

        self._safe_after(0, lambda: self._render_intel_results(results, source))

    def _render_intel_results(self, results: list, source: str):
        for w in self.intel_results.winfo_children():
            w.destroy()

        if not results:
            ctk.CTkLabel(
                self.intel_results, text="No results found", text_color=COLORS["muted"]
            ).pack(pady=20)
            return

        if source == "Free APIs":
            data = results[0]
            if "error" in data:
                ctk.CTkLabel(
                    self.intel_results, text=data["error"], text_color=COLORS["yellow"]
                ).pack(padx=10, pady=10)
                return
            for api_name in ("urlscan", "virustotal", "abuseipdb", "greynoise"):
                info = data.get(api_name, {})
                enabled = info.get("enabled", True)
                subtitle = (
                    info.get("reason")
                    or info.get("error")
                    or json.dumps({k: v for k, v in info.items() if k != "enabled"})[:110]
                )
                badge = "OK" if enabled and not info.get("error") else ("DISABLED" if not enabled else "WARN")
                badge_col = COLORS["green"] if badge == "OK" else (COLORS["muted"] if badge == "DISABLED" else COLORS["yellow"])
                ResultCard(
                    self.intel_results,
                    title=api_name.upper(),
                    subtitle=subtitle,
                    badge=badge,
                    badge_color=badge_col,
                    on_click=lambda d=info, n=api_name: self._show_intel_json(n.upper(), d),
                ).pack(fill="x", pady=2, padx=5)
            self._show_intel_json("Free Threat-Intel Summary", data)
            return

        self.terminal.log(f"Found {len(results)} results in {source}", "success")

        for r in results:
            if "error" in r:
                ctk.CTkLabel(
                    self.intel_results, text=r["error"], text_color=COLORS["red"]
                ).pack(padx=10, pady=5)
                continue

            if source == "NVD/CVE":
                score = r.get("cvss_score", 0)
                kev_tag = " [CISA KEV]" if r.get("in_cisa_kev") else ""
                badge_color = (
                    COLORS["red"] if score >= 9 else (COLORS["orange"] if score >= 7 else COLORS["yellow"])
                )
                ResultCard(
                    self.intel_results,
                    title=f"{r.get('id', 'Unknown')}{kev_tag}",
                    subtitle=(r.get("description", "")[:100] + "...") if r.get("description") else "",
                    badge=f"CVSS {score}",
                    badge_color=badge_color,
                    on_click=lambda rv=r: self._show_cve_detail(rv),
                ).pack(fill="x", pady=2, padx=5)
            elif source == "CISA KEV":
                ResultCard(
                    self.intel_results,
                    title=f"{r.get('id', 'CVE')} — {r.get('vendor', '')} {r.get('product', '')}".strip(),
                    subtitle=f"Added: {r.get('date_added', '')} | Due: {r.get('due_date', '')} | Ransomware: {r.get('ransomware', '')}",
                    badge="KEV",
                    badge_color=COLORS["red"],
                    on_click=lambda rv=r: self._show_intel_json(rv.get("id", "KEV"), rv),
                ).pack(fill="x", pady=2, padx=5)
            else:
                stars = r.get("stars", 0)
                ResultCard(
                    self.intel_results,
                    title=r.get("name", r.get("repo", "Unknown")),
                    subtitle=(r.get("description", "") or r.get("file", ""))[:100],
                    badge=f"⭐ {stars}" if "stars" in r else "CODE",
                    badge_color=COLORS["yellow"],
                    on_click=lambda rv=r: webbrowser.open(rv.get("url", "")) if rv.get("url") else None,
                ).pack(fill="x", pady=2, padx=5)

    def _show_intel_json(self, heading: str, payload: dict):
        self.intel_detail.configure(state="normal")
        self.intel_detail.delete("1.0", "end")
        self.intel_detail.insert("end", f"=== {heading} ===\n")
        self.intel_detail.insert("end", json.dumps(payload, indent=2, default=str))
        self.intel_detail.configure(state="disabled")

    def _show_cve_detail(self, cve: dict):
        self.intel_detail.configure(state="normal")
        self.intel_detail.delete("1.0", "end")
        for k, v in cve.items():
            if isinstance(v, list):
                v = "\n  ".join(v[:5])
            self.intel_detail.insert("end", f"{k.upper()}: {v}\n\n")
        self.intel_detail.configure(state="disabled")

    def _search_secrets(self):
        domain = _extract_hostname(self.current_target.get())
        if not domain:
            self.terminal.log("Set a target first!", "error")
            return
        if is_private_or_internal_target(domain):
            self.terminal.log("Private/internal target detected — skipping GitHub lookup.", "info")
            return
        if not config.get("github_token"):
            self.terminal.log("Add a GitHub token in Settings to enable code secret-leak checks.", "warning")
            return
        self.terminal.log(f"Checking GitHub for domain secret exposure: {domain}", "info")
        threading.Thread(
            target=lambda: self._safe_after(
                0, lambda: self._render_intel_results(search_secrets_patterns(domain), "GitHub")
            ),
            daemon=True,
        ).start()

    def _search_gh_tools(self, category: str):
        self.terminal.log(f"Searching GitHub for defensive {category} tools...", "info")
        threading.Thread(
            target=lambda: self._safe_after(
                0, lambda: self._render_intel_results(search_security_tools(category), "GitHub")
            ),
            daemon=True,
        ).start()

    # ── Defensive Checks & Rules Tab ───────────────────────────────────────────

    def _build_defensive_checks_tab(self):
        tab = self.tabview.tab("✅ Defensive Checks")
        main = ctk.CTkFrame(tab, fg_color="transparent")
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=0)
        main.columnconfigure(1, weight=1)
        main.rowconfigure(0, weight=1)

        left = ctk.CTkScrollableFrame(
            main, fg_color=COLORS["surface2"], corner_radius=10, width=330
        )
        left.grid(row=0, column=0, sticky="nsew", padx=(5, 3), pady=5)

        ctk.CTkLabel(
            left, text="Non-Destructive Defensive Checks", font=("Inter", 13, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=10, pady=(10, 5))

        ctk.CTkLabel(left, text="Target URL:", font=("Inter", 11), text_color=COLORS["muted"]).pack(anchor="w", padx=10)
        self.scan_url = ctk.CTkEntry(
            left, placeholder_text="https://app.example.com/page?id=1",
            font=("JetBrains Mono", 11),
            fg_color=COLORS["surface"], border_color=COLORS["border"],
        )
        self.scan_url.pack(fill="x", padx=10, pady=5)

        ctk.CTkLabel(
            left, text="Parameters (JSON):", font=("Inter", 11), text_color=COLORS["muted"]
        ).pack(anchor="w", padx=10)
        self.scan_params = ctk.CTkEntry(
            left, placeholder_text='{"id":"1","next":"/home"}',
            font=("JetBrains Mono", 11),
            fg_color=COLORS["surface"], border_color=COLORS["border"],
        )
        self.scan_params.pack(fill="x", padx=10, pady=5)

        ctk.CTkLabel(
            left, text="Select Defensive Checks:", font=("Inter", 11, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=10, pady=(8, 4))

        self.scan_checks: dict[str, ctk.BooleanVar] = {}
        for check_name in [
            "Exposed Misconfiguration Paths",
            "Insecure HTTP Methods (TRACE)",
            "Baseline Security Rules",
            "Error / Stack Trace Disclosure",
            "Unencoded Input Reflection",
            "Unvalidated Redirect (example.invalid)",
        ]:
            var = ctk.BooleanVar(value=True)
            ctk.CTkCheckBox(
                left, text=check_name, variable=var,
                font=("Inter", 11), text_color=COLORS["text"],
                checkmark_color=COLORS["accent"], fg_color=COLORS["accent"],
            ).pack(anchor="w", padx=10, pady=2)
            self.scan_checks[check_name] = var

        ctk.CTkButton(
            left, text="🛡️ Run Defensive Checks", font=("Inter", 12, "bold"),
            fg_color=COLORS["accent"], hover_color="#2563EB",
            command=self._run_defensive_checks,
        ).pack(fill="x", padx=10, pady=10)

        # Defensive Rules Catalog & Safe Normalizer
        ctk.CTkLabel(
            left, text="Defensive Rules Catalog", font=("Inter", 12, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=10, pady=(8, 4))

        cats = get_all_categories()
        self.rule_cat_var = ctk.StringVar(value=cats[0] if cats else "tls_hardening")
        ctk.CTkOptionMenu(
            left, variable=self.rule_cat_var, values=cats,
            font=("Inter", 11), fg_color=COLORS["surface"], button_color=COLORS["accent"],
            command=self._show_defensive_rules,
        ).pack(fill="x", padx=10, pady=4)

        ctk.CTkButton(
            left, text="📖 View Category Rules", font=("Inter", 11),
            fg_color=COLORS["surface"], hover_color=COLORS["border"],
            command=lambda: self._show_defensive_rules(self.rule_cat_var.get()),
        ).pack(fill="x", padx=10, pady=3)

        self.tech_suggest_entry = ctk.CTkEntry(
            left, placeholder_text="Stack e.g. Nginx, PHP, Django",
            font=("JetBrains Mono", 11),
            fg_color=COLORS["surface"], border_color=COLORS["border"],
        )
        self.tech_suggest_entry.pack(fill="x", padx=10, pady=(8, 4))
        ctk.CTkButton(
            left, text="🧭 Recommend Audit Categories", font=("Inter", 11),
            fg_color=COLORS["surface"], hover_color=COLORS["border"],
            command=self._suggest_rules_for_stack,
        ).pack(fill="x", padx=10, pady=3)

        self.norm_input = ctk.CTkEntry(
            left, placeholder_text="String to normalize/escape...",
            font=("JetBrains Mono", 11),
            fg_color=COLORS["surface"], border_color=COLORS["border"],
        )
        self.norm_input.pack(fill="x", padx=10, pady=(8, 4))
        self.norm_mode = ctk.CTkOptionMenu(
            left, values=["url_decode", "url_encode", "html_escape", "base64_encode"],
            font=("Inter", 11), fg_color=COLORS["surface"], button_color=COLORS["accent"],
        )
        self.norm_mode.pack(fill="x", padx=10, pady=3)
        ctk.CTkButton(
            left, text="🔤 Normalize / Escape String", font=("Inter", 11),
            fg_color=COLORS["surface"], hover_color=COLORS["border"],
            command=self._normalize_vector,
        ).pack(fill="x", padx=10, pady=(3, 12))

        right = ctk.CTkFrame(main, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew", padx=(3, 5), pady=5)

        ctk.CTkLabel(
            right, text="Audit Findings & Defensive Rules",
            font=("Inter", 13, "bold"), text_color=COLORS["text"],
        ).pack(anchor="w", padx=5)

        self.scan_findings_frame = ctk.CTkScrollableFrame(
            right, fg_color=COLORS["bg"], corner_radius=8
        )
        self.scan_findings_frame.pack(fill="both", expand=True, pady=(5, 4))

        self.rules_output = ctk.CTkTextbox(
            right, height=170, font=("JetBrains Mono", 11),
            fg_color=COLORS["bg"], text_color=COLORS["text"],
            border_color=COLORS["border"], border_width=1,
        )
        self.rules_output.pack(fill="x")
        self._show_defensive_rules(self.rule_cat_var.get())

    def _show_defensive_rules(self, category: str):
        rules = get_rules_for_category(category)
        self.rules_output.configure(state="normal")
        self.rules_output.delete("1.0", "end")
        self.rules_output.insert("end", f"=== Defensive Rules: {category} ===\n\n")
        for r in rules:
            self.rules_output.insert(
                "end",
                f"[{r['id']}] ({r['severity']}) {r['title']}\n"
                f"  OWASP/CWE:   {r['owasp_cwe']}\n"
                f"  Check:       {r['check']}\n"
                f"  Remediation: {r['remediation']}\n\n",
            )
        self.rules_output.configure(state="disabled")

    def _suggest_rules_for_stack(self):
        raw = self.tech_suggest_entry.get().strip()
        stack = [s.strip() for s in raw.split(",") if s.strip()]
        cats = context_suggest(stack)
        self.rules_output.configure(state="normal")
        self.rules_output.delete("1.0", "end")
        self.rules_output.insert(
            "end",
            f"Recommended defensive audit categories for {stack or ['default']}:\n"
            + "\n".join(f"  - {c}" for c in cats)
            + "\n",
        )
        self.rules_output.configure(state="disabled")

    def _normalize_vector(self):
        txt = self.norm_input.get()
        mode = self.norm_mode.get()
        out = normalize_audit_vector(txt, mode=mode)
        self.rules_output.configure(state="normal")
        self.rules_output.delete("1.0", "end")
        self.rules_output.insert("end", f"[{mode}]\n{out}\n")
        self.rules_output.configure(state="disabled")

    def _run_defensive_checks(self):
        raw = self.scan_url.get().strip() or self.current_target.get().strip()
        if not raw:
            self.terminal.log("Enter a target URL to audit", "error")
            return
        url = _normalize_url(raw)
        try:
            params_str = self.scan_params.get().strip()
            params = json.loads(params_str) if params_str else {}
        except json.JSONDecodeError:
            self.terminal.log('Invalid JSON params. Example: {"id":"1"}', "error")
            return

        for w in self.scan_findings_frame.winfo_children():
            w.destroy()
        self.terminal.log(f"Starting non-destructive defensive checks on: {url}", "info")
        threading.Thread(target=self._do_defensive_checks, args=(url, params), daemon=True).start()

    def _do_defensive_checks(self, url: str, params: dict):
        checks = self.scan_checks
        total_findings: list[dict] = []

        def on_finding(f: dict):
            total_findings.append(f)
            self._safe_after(0, lambda fv=f: self._render_scan_finding(fv))
            self.terminal.log(f"[{f['severity']}] {f['type']} at {f['url']}", "warning")
            if self.current_session_id:
                add_finding(
                    self.current_session_id,
                    vuln_type=f["type"],
                    severity=f["severity"],
                    title=f["type"],
                    description=f.get("evidence", ""),
                    url=f["url"],
                    parameter=f.get("parameter", ""),
                    payload=f.get("payload", ""),
                    evidence=f.get("evidence", ""),
                    cvss_score=f.get("cvss", 0.0),
                )

        if checks["Exposed Misconfiguration Paths"].get():
            self.terminal.log("Auditing exposed misconfiguration paths...", "info")
            audit_exposed_paths(url, callback=on_finding)

        if checks["Insecure HTTP Methods (TRACE)"].get():
            self.terminal.log("Auditing HTTP methods (OPTIONS / TRACE)...", "info")
            audit_http_methods(url, callback=on_finding)

        if checks["Baseline Security Rules"].get():
            self.terminal.log("Evaluating baseline HTTP security rules...", "info")
            try:
                resp = requests.get(
                    url,
                    headers=get_headers(),
                    timeout=float(config.get("timeout", 10)),
                    verify=bool(config.get("verify_ssl", True)),
                )
                audit_security_rules(url, dict(resp.headers), resp.text or "", callback=on_finding)
            except Exception as exc:
                self.terminal.log(f"Baseline fetch skipped: {exc}", "muted")

        if params:
            if checks["Error / Stack Trace Disclosure"].get():
                self.terminal.log("Checking verbose error / stack trace disclosure...", "info")
                audit_error_disclosure(url, params, callback=on_finding)

            if checks["Unencoded Input Reflection"].get():
                self.terminal.log("Checking unencoded input reflection (benign marker)...", "info")
                audit_input_reflection(url, params, callback=on_finding)

            if checks["Unvalidated Redirect (example.invalid)"].get():
                self.terminal.log("Checking redirect validation (example.invalid)...", "info")
                audit_redirect_validation(url, params, callback=on_finding)

        count = len(total_findings)
        self.terminal.log(
            f"Defensive checks complete. {count} finding{'s' if count != 1 else ''} recorded.",
            "success" if count == 0 else "warning",
        )
        if self.current_session_id:
            self._safe_after(0, self._update_sessions_list)

    def _render_scan_finding(self, f: dict):
        sev = f.get("severity", "INFO")
        color = SEVERITY_COLORS.get(sev, COLORS["accent"])
        ResultCard(
            self.scan_findings_frame,
            title=f.get("type", "Finding"),
            subtitle=f"Param: {f.get('parameter', 'N/A') or 'N/A'} | Detail: {f.get('evidence', '')[:70]}",
            badge=sev,
            badge_color=color,
            on_click=lambda fv=f: self._ai_explain_finding(fv),
        ).pack(fill="x", pady=2, padx=5)

    def _ai_explain_finding(self, finding: dict):
        self.tabview.set("🤖 AI Chat")
        prompt = (
            f"Provide a defensive root-cause and remediation plan for this {finding['type']} finding:\n\n"
            f"URL: {finding['url']}\n"
            f"Parameter: {finding.get('parameter', 'N/A')}\n"
            f"Verification Vector: {finding.get('payload', 'N/A')}\n"
            f"Evidence: {finding.get('evidence', 'N/A')}"
        )
        self.ai_input.delete("1.0", "end")
        self.ai_input.insert("end", prompt)

    # ── AI Chat Tab ───────────────────────────────────────────────────────────

    def _build_ai_tab(self):
        tab = self.tabview.tab("🤖 AI Chat")
        main = ctk.CTkFrame(tab, fg_color="transparent")
        main.pack(fill="both", expand=True)

        self.ai_chat_display = ctk.CTkTextbox(
            main, font=("Inter", 12),
            fg_color=COLORS["bg"], text_color=COLORS["text"],
            border_color=COLORS["border"], border_width=1,
            wrap="word",
        )
        self.ai_chat_display.pack(fill="both", expand=True, padx=5, pady=5)

        qa_frame = ctk.CTkFrame(main, fg_color=COLORS["surface2"], corner_radius=8)
        qa_frame.pack(fill="x", padx=5, pady=(0, 5))

        ctk.CTkLabel(qa_frame, text="Quick:", font=("Inter", 11), text_color=COLORS["muted"]).pack(
            side="left", padx=10, pady=8
        )

        for label, prompt in [
            ("🛡️ Harden HTTP", "Review this HTTP response configuration for missing security headers, cookie hardening, and caching issues:\n\nHTTP/1.1 200 OK\nServer: nginx\n"),
            ("🔍 OWASP Top 10", "Summarize defensive engineering controls for the OWASP Top 10 (2021) categories."),
            ("📋 Posture Strategy", f"Outline a strictly defensive security posture audit checklist for {self.current_target.get() or 'an internal web application'}."),
            ("🩺 Doctor Summary", "Draft a concise, plain-English executive summary template explaining TLS, CSP, and SPF/DMARC posture improvements for leadership."),
        ]:
            ctk.CTkButton(
                qa_frame, text=label, font=("Inter", 11),
                fg_color=COLORS["surface"], hover_color=COLORS["border"],
                command=lambda p=prompt: self._quick_ai(p),
            ).pack(side="left", padx=3, pady=5)

        input_frame = ctk.CTkFrame(main, fg_color="transparent")
        input_frame.pack(fill="x", padx=5, pady=(0, 5))

        self.ai_input = ctk.CTkTextbox(
            input_frame, height=80, font=("Inter", 12),
            fg_color=COLORS["surface"], text_color=COLORS["text"],
            border_color=COLORS["border"], border_width=1,
        )
        self.ai_input.pack(side="left", fill="both", expand=True, padx=(0, 5))

        btn_frame = ctk.CTkFrame(input_frame, fg_color="transparent")
        btn_frame.pack(side="right")

        ctk.CTkButton(
            btn_frame, text="Send", font=("Inter", 12, "bold"),
            fg_color=COLORS["accent"], width=80, command=self._send_ai_message,
        ).pack(pady=2)
        ctk.CTkButton(
            btn_frame, text="Clear", font=("Inter", 11),
            fg_color=COLORS["surface2"], width=80, command=self._clear_ai_chat,
        ).pack(pady=2)

        prov = config.get("ai_provider", "ollama")
        self.ai_provider_lbl = ctk.CTkLabel(
            main, text=f"AI Provider: {str(prov).upper()} — Change in Settings",
            font=("Inter", 10), text_color=COLORS["muted"],
        )
        self.ai_provider_lbl.pack(pady=2)

        self._ai_chat_append(
            "🤖 **BugHunter AI v2.0** — Ask for defensive hardening advice, paste HTTP configurations for review, or request remediation plans.\n\n"
        )

    def _quick_ai(self, prompt: str):
        self.ai_input.delete("1.0", "end")
        self.ai_input.insert("end", prompt)
        self._send_ai_message()

    def _send_ai_message(self):
        message = self.ai_input.get("1.0", "end").strip()
        if not message:
            return
        self.ai_input.delete("1.0", "end")
        self._ai_chat_append(f"\n👤 **You:** {message}\n\n")
        self._ai_chat_append("🤖 **AI:** ")
        prior_history = list(self.ai_history)
        self.ai_history.append({"role": "user", "content": message})
        threading.Thread(target=self._do_ai_chat, args=(message, prior_history), daemon=True).start()

    def _do_ai_chat(self, message: str, history: list[dict] | None = None):
        streamed = False

        def stream_token(token: str):
            nonlocal streamed
            streamed = True
            self._safe_after(0, lambda t=token: self._ai_chat_append(t))

        prior = list(history) if history is not None else list(self.ai_history[:-1])
        response = chat(message, prior, stream_callback=stream_token)
        self.ai_history.append({"role": "assistant", "content": response})

        if not streamed and response:
            self._safe_after(0, lambda r=response: self._ai_chat_append(r))

        self._safe_after(0, lambda: self._ai_chat_append("\n\n"))

    def _ai_chat_append(self, text: str):
        self.ai_chat_display.configure(state="normal")
        self.ai_chat_display.insert("end", text)
        self.ai_chat_display.see("end")
        self.ai_chat_display.configure(state="disabled")

    def _clear_ai_chat(self):
        self.ai_chat_display.configure(state="normal")
        self.ai_chat_display.delete("1.0", "end")
        self.ai_chat_display.configure(state="disabled")
        self.ai_history = []
        self._ai_chat_append("🤖 **BugHunter AI v2.0** — Chat cleared. Ready for defensive guidance.\n\n")

    # ── Reports Tab ───────────────────────────────────────────────────────────

    def _build_reports_tab(self):
        tab = self.tabview.tab("📄 Reports")
        main = ctk.CTkFrame(tab, fg_color="transparent")
        main.pack(fill="both", expand=True)

        top = ctk.CTkFrame(main, fg_color=COLORS["surface2"], corner_radius=8, height=60)
        top.pack(fill="x", padx=5, pady=5)
        top.pack_propagate(False)

        ctk.CTkLabel(
            top, text="Doctor-Ready Report Builder", font=("Inter", 13, "bold"),
            text_color=COLORS["text"],
        ).pack(side="left", padx=15, pady=15)

        ctk.CTkButton(
            top, text="🩺 Export Doctor Report (HTML/JSON/MD)", font=("Inter", 12, "bold"),
            fg_color=COLORS["accent"], command=self._generate_report,
        ).pack(side="right", padx=10, pady=10)

        ctk.CTkButton(
            top, text="🤖 AI Polish Summary", font=("Inter", 12),
            fg_color=COLORS["surface"], hover_color=COLORS["border"],
            command=self._ai_polish_report,
        ).pack(side="right", padx=5, pady=10)

        self.report_preview = ctk.CTkTextbox(
            main, font=("JetBrains Mono", 11),
            fg_color=COLORS["bg"], text_color=COLORS["text"],
            border_color=COLORS["border"], border_width=1,
        )
        self.report_preview.pack(fill="both", expand=True, padx=5, pady=5)

    def _generate_report(self):
        if not self.current_session_id:
            self.report_preview.configure(state="normal")
            self.report_preview.delete("1.0", "end")
            self.report_preview.insert("end", "⚠️ No active session. Start a session and run audits first.")
            self.report_preview.configure(state="disabled")
            return

        findings = get_findings(self.current_session_id)
        target = self.current_target.get() or "Unknown Target"

        md = generate_markdown(
            findings,
            target,
            security_headers=self.last_security_headers,
            posture_report=self.last_posture_report,
        )

        self.report_preview.configure(state="normal")
        self.report_preview.delete("1.0", "end")
        self.report_preview.insert("end", md)
        self.report_preview.configure(state="disabled")

        output_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")
        paths = export_report(
            findings,
            target,
            output_dir,
            security_headers=self.last_security_headers,
            posture_report=self.last_posture_report,
        )
        self.terminal.log(f"Doctor-ready report exported: {paths['html']}", "success")
        webbrowser.open(f"file:///{paths['html'].replace(os.sep, '/')}")

    def _ai_polish_report(self):
        if not self.current_session_id:
            return
        findings = get_findings(self.current_session_id)
        target = self.current_target.get() or "Unknown Target"
        self.terminal.log("Generating AI defensive summary...", "info")
        threading.Thread(target=lambda: self._do_ai_report(findings, target), daemon=True).start()

    def _do_ai_report(self, findings: list[dict], target: str):
        result = generate_report_text(findings, target)
        self._safe_after(0, lambda: (
            self.report_preview.configure(state="normal"),
            self.report_preview.delete("1.0", "end"),
            self.report_preview.insert("end", result),
            self.report_preview.configure(state="disabled"),
        ))

    # ── Settings Dialog ────────────────────────────────────────────────────────

    def _open_settings(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title("⚙ Settings — BugHunter AI v2.0")
        dialog.geometry("520x660")
        dialog.configure(fg_color=COLORS["bg"])
        dialog.grab_set()

        scroll = ctk.CTkScrollableFrame(dialog, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=20)

        ctk.CTkLabel(
            scroll, text="⚙ BugHunter AI v2.0 Settings", font=("Inter", 15, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", pady=(0, 15))

        def add_section(title: str):
            ctk.CTkLabel(
                scroll, text=title, font=("Inter", 12, "bold"),
                text_color=COLORS["accent"],
            ).pack(anchor="w", pady=(10, 3))

        def add_field(
            label: str,
            key: str = "",
            placeholder: str = "",
            is_password: bool = False,
            initial: str | None = None,
        ):
            ctk.CTkLabel(scroll, text=label, font=("Inter", 11), text_color=COLORS["muted"]).pack(anchor="w")
            entry = ctk.CTkEntry(
                scroll, font=("JetBrains Mono", 11),
                show="*" if is_password else "",
                placeholder_text=placeholder,
                fg_color=COLORS["surface"], border_color=COLORS["border"],
            )
            entry.pack(fill="x", pady=(2, 8))
            val = initial if initial is not None else (config.get(key) if key else "")
            if val:
                entry.insert(0, str(val))
            return entry

        add_section("🤖 AI Remediation Provider")
        provider_choices = ["ollama", "gemini", "openai", "auto", "off"]
        cur_prov = str(config.get("ai_provider", "ollama") or "ollama").lower()
        if cur_prov not in provider_choices:
            cur_prov = "ollama"
        ai_provider = ctk.CTkOptionMenu(
            scroll, values=provider_choices,
            font=("Inter", 12), fg_color=COLORS["surface"], button_color=COLORS["accent"],
        )
        ai_provider.set(cur_prov)
        ai_provider.pack(fill="x", pady=5)

        ctk.CTkLabel(scroll, text="Ollama Model:", font=("Inter", 11), text_color=COLORS["muted"]).pack(anchor="w")
        ollama_model = ctk.CTkEntry(
            scroll, font=("JetBrains Mono", 11),
            placeholder_text="qwen2.5:7b | llama3.2 | mistral",
            fg_color=COLORS["surface"], border_color=COLORS["border"],
        )
        ollama_model.insert(0, config.get("ollama_model", "qwen2.5:7b"))
        ollama_model.pack(fill="x", pady=(2, 8))

        gemini_key = add_field(
            "Gemini API Key (optional free tier — aistudio.google.com):",
            "gemini_api_key", "AIza...", is_password=True,
        )
        openai_key = add_field(
            "OpenAI API Key (optional):",
            "openai_api_key", "sk-...", is_password=True,
        )

        add_section("🔑 Free Threat-Intel API Keys (Optional & Masked)")
        github_token = add_field(
            "GitHub Token (optional — 5000 req/hr):",
            "github_token", "ghp_...", is_password=True,
        )
        vt_key = add_field(
            "VirusTotal API Key (optional free tier):",
            "virustotal_key", "Enter VirusTotal API key", is_password=True,
        )
        urlscan_key = add_field(
            "urlscan.io API Key (optional):",
            "urlscan_key", "Enter urlscan.io API key", is_password=True,
        )
        abuseipdb_key = add_field(
            "AbuseIPDB API Key (optional free tier):",
            "abuseipdb_key", "Enter AbuseIPDB API key", is_password=True,
        )
        greynoise_key = add_field(
            "GreyNoise Community API Key (optional free tier):",
            "greynoise_key", "Enter GreyNoise API key", is_password=True,
        )

        add_section("⚙ Audit & Header Settings")
        custom_hdrs = config.get("custom_headers") or {}
        audit_header = add_field(
            "Optional Authorized Audit Header (X-Authorized-Audit):",
            placeholder="e.g. Internal-Security-Team",
            is_password=False,
            initial=custom_hdrs.get("X-Authorized-Audit", "") if isinstance(custom_hdrs, dict) else "",
        )

        ctk.CTkLabel(
            scroll, text="Request Timeout (seconds):", font=("Inter", 11), text_color=COLORS["muted"]
        ).pack(anchor="w")
        timeout_entry = ctk.CTkEntry(
            scroll, font=("JetBrains Mono", 11),
            fg_color=COLORS["surface"], border_color=COLORS["border"],
        )
        timeout_entry.insert(0, str(config.get("timeout", 10)))
        timeout_entry.pack(fill="x", pady=(2, 8))

        verify_ssl_var = ctk.BooleanVar(value=bool(config.get("verify_ssl", True)))
        ctk.CTkCheckBox(
            scroll, text="Verify TLS/SSL certificates during HTTP audits (recommended)",
            variable=verify_ssl_var, font=("Inter", 11), text_color=COLORS["text"],
        ).pack(anchor="w", pady=(2, 8))

        def save_settings():
            config["ai_provider"] = ai_provider.get()
            config["ollama_model"] = ollama_model.get().strip() or "qwen2.5:7b"
            config["gemini_api_key"] = gemini_key.get().strip()
            config["openai_api_key"] = openai_key.get().strip()
            config["github_token"] = github_token.get().strip()
            config["virustotal_key"] = vt_key.get().strip()
            config["urlscan_key"] = urlscan_key.get().strip()
            config["abuseipdb_key"] = abuseipdb_key.get().strip()
            config["greynoise_key"] = greynoise_key.get().strip()
            config["verify_ssl"] = bool(verify_ssl_var.get())

            if not isinstance(config.get("custom_headers"), dict):
                config["custom_headers"] = {}
            hdr_val = audit_header.get().strip()
            if hdr_val:
                config["custom_headers"]["X-Authorized-Audit"] = hdr_val
            else:
                config["custom_headers"].pop("X-Authorized-Audit", None)

            try:
                config["timeout"] = max(1, int(timeout_entry.get()))
            except ValueError:
                pass
            save_config(config)
            if hasattr(self, "ai_provider_lbl"):
                self.ai_provider_lbl.configure(
                    text=f"AI Provider: {str(config['ai_provider']).upper()} — Change in Settings"
                )
            self._check_ollama_async()
            self.terminal.log("Settings saved!", "success")
            dialog.destroy()

        ctk.CTkButton(
            scroll, text="💾 Save Settings", font=("Inter", 12, "bold"),
            fg_color=COLORS["accent"], command=save_settings,
        ).pack(fill="x", pady=15)

    # ── Core Actions ──────────────────────────────────────────────────────────

    def _start_session(self):
        target = self.current_target.get().strip()
        if not target:
            self.terminal.log("Enter a target URL to start an audit session", "error")
            return
        session_id = new_session(target)
        self.current_session_id = session_id
        self.session_label.configure(
            text=f"Session #{session_id}: {target[:30]}",
            text_color=COLORS["green"],
        )
        self.terminal.log(f"New audit session #{session_id} started for: {target}", "success")
        self._update_sessions_list()

    def _export_report(self):
        self.tabview.set("📄 Reports")
        self._generate_report()

    def _check_ollama_async(self):
        threading.Thread(target=self._check_ollama, daemon=True).start()

    def _check_ollama(self):
        status = check_ollama_status()
        if getattr(self, "_destroyed", False):
            return
        if status["running"]:
            models = ", ".join(status["models"][:3]) or "none"
            self._safe_after(0, lambda: (
                self.ollama_indicator.configure(
                    text=f"● AI: Ollama ✓ ({models})", text_color=COLORS["green"]
                ),
                self.terminal.log(f"Ollama running — models: {models}", "success"),
            ))
        else:
            prov = config.get("ai_provider", "ollama")
            if prov == "gemini" and config.get("gemini_api_key"):
                self._safe_after(0, lambda: self.ollama_indicator.configure(
                    text="● AI: Gemini ✓", text_color=COLORS["green"]
                ))
            elif prov == "openai" and config.get("openai_api_key"):
                self._safe_after(0, lambda: self.ollama_indicator.configure(
                    text="● AI: OpenAI ✓", text_color=COLORS["green"]
                ))
            else:
                self._safe_after(0, lambda: (
                    self.ollama_indicator.configure(
                        text="● AI: Offline ⚠", text_color=COLORS["yellow"]
                    ),
                    self.terminal.log(
                        "Ollama not detected. Install from ollama.ai or set a Gemini/OpenAI key in Settings.",
                        "warning",
                    ),
                ))


if __name__ == "__main__":
    from db.database import init_db
    init_db()
    app = BugHunterApp()
    app.mainloop()
