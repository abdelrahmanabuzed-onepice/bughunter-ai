"""
BugHunter AI -- Main Entry Point
Defensive Security Auditing Workstation supporting Desktop GUI (default),
7-tab Workbench (--workbench), headless CLI mode (--target), and XSS Hunter (--xss).
"""

import argparse
import io
import os
import re
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(__file__))

__version__ = "2.1.0"


def _configure_windows_stdio():
    """Wrap Windows console streams as UTF-8 inside main() without breaking pytest capture."""
    if sys.platform == "win32":
        if hasattr(sys.stdout, "buffer"):
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "buffer"):
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")


def _configure_cli_db(out_dir: str) -> None:
    """Place bughunter.db inside the explicit output directory so the repo root stays clean."""
    from db import database

    database.set_db_path(os.path.join(os.path.abspath(out_dir), "bughunter.db"))


def _print_done(res: dict):
    if not isinstance(res, dict):
        return
    if res.get("error"):
        print(f"\n[ERROR] Assessment failed: {res.get('error')}")
        return
    summary = res.get("summary", {}) or {}
    grade_info = summary.get("defensive_grade") or {}
    grade = grade_info.get("grade") or (summary.get("posture_scorecard") or {}).get("grade", "N/A")
    score = grade_info.get("score")
    if score is None:
        score = (summary.get("posture_scorecard") or {}).get("score", "N/A")
    rating_label = grade_info.get("rating_label", "")
    grade_line = f"  Defensive Grade: {grade} ({score}/100)"
    if rating_label:
        grade_line += f" — {rating_label}"
    unreachable = bool(res.get("unreachable") or summary.get("unreachable") or str(grade).upper() == "UNREACHABLE")
    banner = "[FAILED / UNREACHABLE]" if unreachable else "[DONE]"

    print(
        f"\n{banner} Assessment reports saved in: {res.get('dir')}\n"
        f"{grade_line}\n"
        f"  HTML: {res.get('html')}\n"
        f"  MD:   {res.get('md')}\n"
        f"  JSON: {res.get('json')}\n"
        f"  SARIF:{res.get('sarif')}"
    )


def run_xss_cli(args):
    """Headless XSS Hunter bot: subdomains -> crawl -> test -> report."""
    from modules.reporter import read_safe_text_file
    from modules.scanner.xss_hunter import run_xss_hunt
    from config import config as app_config

    proof_url = args.xss_proof_url or str(
        app_config.get("xss_proof_url") or "https://www.google.com"
    )

    targets = [t.strip() for t in re.split(r"[,\s]+", args.xss or "") if t.strip()]
    if args.xss_file:
        try:
            raw_list = read_safe_text_file(
                args.xss_file,
                max_bytes=2 * 1024 * 1024,
                encoding="utf-8-sig",
                label="XSS targets file",
            )
            for line in raw_list.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
        except (OSError, ValueError) as e:
            print(f"[!] Cannot read targets file: {e}")
            sys.exit(1)
    if not targets:
        print("[!] No XSS targets given (--xss or --xss-file)")
        sys.exit(1)

    out_dir = args.out or os.path.join(os.path.dirname(__file__), "reports")
    _configure_cli_db(out_dir)
    run_id = datetime.now().strftime("xss_%Y%m%d_%H%M%S")
    bot_dir = os.path.join(out_dir, run_id)

    print(f"[XSS Hunter] Targets ({len(targets)}): {', '.join(targets)}")
    print(f"[XSS Hunter] Output: {bot_dir}")
    print(f"[XSS Hunter] Proof URL: {proof_url}")

    def _log(msg, lvl="info"):
        print(f"  [{lvl.upper()}] {msg}")

    def _finding(f):
        mark = "CONFIRMED" if f.get("confirmed") else "reflected"
        print(f"  [XSS] [{f.get('severity')}] {f.get('title')} -> {mark}")
        if f.get("poc_url"):
            print(f"        PoC: {f['poc_url'][:140]}")
        exp = f.get("exploit") or {}
        if exp.get("marker"):
            state = "verified" if exp.get("verified") else "fired"
            print(f"        Exploit marker: {exp['marker']} ({state}) -> {exp.get('marked_proof_url', '')[:120]}")

    agg = run_xss_hunt(
        targets=targets,
        output_dir=bot_dir,
        cfg={
            "delay": args.xss_delay,
            "max_pages": args.xss_max_pages,
            "max_depth": args.xss_max_depth,
            "max_params": args.xss_max_params,
            "confirm": not args.xss_no_confirm,
            "auto_exploit": not args.xss_no_exploit,
            "proof_url": proof_url,
            "timeout": 10,
            "verify_ssl": bool(app_config.get("verify_ssl", True)),
        },
        on_log=_log,
        on_finding=_finding,
        on_phase=lambda pid, tgt=None: print(f"  [PHASE] {pid}" + (f": {tgt}" if tgt else "")),
    )

    results = agg.get("results", []) if isinstance(agg, dict) else []
    all_f = [f for r in results for f in r.get("findings", [])]
    confirmed = sum(1 for f in all_f if f.get("confirmed"))
    browser_conf = sum(
        1 for f in all_f
        if f.get("confirmed") and str(f.get("context", "")).lower() != "redirect"
    )
    paths = agg.get("report_paths", {}) if isinstance(agg, dict) else {}
    print("\n[XSS Hunter DONE]")
    print(f"  Targets: {len(results)} · Findings: {len(all_f)} · "
          f"Confirmed: {confirmed} (browser: {browser_conf})")
    for k, v in paths.items():
        print(f"  {k.upper()}: {v}")


def run_cli(args):
    from modules.pipeline import HuntPipeline

    out_dir = args.out or os.path.join(os.path.dirname(__file__), "reports")
    _configure_cli_db(out_dir)
    print(f"[BugHunter AI v2.0 CLI] Target: {args.target}")
    pipeline = HuntPipeline(
        target=args.target,
        output_dir=out_dir,
        on_phase=lambda pid, st: print(f"  [PHASE] {pid}: {st}"),
        on_log=lambda msg, lvl="info": print(f"  [{lvl.upper()}] {msg}"),
        on_finding=lambda f: print(f"  [FINDING] [{f.get('severity')}] {f.get('title')}"),
        on_done=_print_done,
        skip_ai=args.no_ai,
        posture_only=args.posture_only,
        use_free_apis=args.free_apis,
        ai_provider=args.ai_provider,
    )
    pipeline.start()
    sc = (pipeline.posture_report or {}).get("scorecard") or {}
    if getattr(pipeline, "fatal_error", None) or sc.get("unreachable"):
        sys.exit(2)


def main():
    _configure_windows_stdio()
    parser = argparse.ArgumentParser(
        description="BugHunter AI v2.0 — Defensive Security Auditing Workstation"
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"BugHunter AI v{__version__}",
    )
    parser.add_argument(
        "--workbench",
        action="store_true",
        help="Launch the multi-tab BugHunterApp desktop workbench instead of the single-window UI",
    )
    parser.add_argument(
        "--target",
        help="Run headless defensive audit against an authorized domain or URL",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Skip AI remediation analysis (Fast Mode)",
    )
    parser.add_argument(
        "--posture-only",
        action="store_true",
        help="Run defensive posture audit only (TLS, Headers/CSP, HTML assets, SPF/DMARC/CAA)",
    )
    parser.add_argument(
        "--free-apis",
        action="store_true",
        help="Enable optional free threat-intel APIs (urlscan.io, VirusTotal, AbuseIPDB, GreyNoise)",
    )
    parser.add_argument(
        "--ai-provider",
        default="auto",
        choices=["auto", "ollama", "gemini", "openai", "off"],
        help="Choose AI remediation provider (default: auto)",
    )
    parser.add_argument(
        "--out",
        help="Custom output directory for assessment reports and session database",
    )

    # ── XSS Hunter bot mode ──
    parser.add_argument(
        "--xss",
        metavar="TARGETS",
        help="XSS Hunter bot: comma/space-separated company domains or URLs "
             "(e.g. --xss 'company.com, api.company.com')",
    )
    parser.add_argument(
        "--xss-file",
        metavar="FILE",
        help="File with one target per line for the XSS Hunter bot",
    )
    parser.add_argument("--xss-max-pages", type=int, default=40,
                        help="Max pages crawled per live host (default: 40)")
    parser.add_argument("--xss-max-depth", type=int, default=3,
                        help="Max crawl depth (default: 3)")
    parser.add_argument("--xss-max-params", type=int, default=60,
                        help="Max parameterized URLs tested per host (default: 60)")
    parser.add_argument("--xss-delay", type=float, default=0.2,
                        help="Politeness delay in seconds between requests (default: 0.2)")
    parser.add_argument(
        "--xss-proof-url",
        default=None,
        metavar="URL",
        help="Execution-proof URL the benign JS redirects to "
             "(default: config xss_proof_url / https://www.google.com)",
    )
    parser.add_argument("--xss-no-confirm", action="store_true",
                        help="Disable headless-browser execution proof (JS redirect to the proof URL)")
    parser.add_argument("--xss-no-exploit", action="store_true",
                        help="Disable the automatic exploit marker (unique redirect "
                             "beacon fired + verified on CRITICAL findings)")
    args = parser.parse_args()

    if args.xss or args.xss_file:
        run_xss_cli(args)
        return

    if args.target:
        run_cli(args)
        return

    print("BugHunter AI v2.0 -- Starting Defensive Auditing Workstation...")
    try:
        if args.workbench:
            from gui.app import BugHunterApp
            app = BugHunterApp()
        else:
            from gui.simple_app import BugHunterSimple
            app = BugHunterSimple()
        app.mainloop()
    except ImportError as e:
        print(f"Missing dependencies: {e}")
        print("Run: pip install -r requirements.txt")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
