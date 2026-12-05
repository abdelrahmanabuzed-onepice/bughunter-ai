"""
BugHunter AI v2.0 -- Main Entry Point
Defensive Security Auditing Workstation supporting Desktop GUI (default)
and headless CLI mode (--target).
"""

import argparse
import io
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))


def _configure_windows_stdio():
    """Wrap Windows console streams as UTF-8 inside main() without breaking pytest capture."""
    if sys.platform == "win32":
        if hasattr(sys.stdout, "buffer"):
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "buffer"):
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")


def _print_done(res: dict):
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

    print(
        f"\n[DONE] Assessment reports saved in: {res.get('dir')}\n"
        f"{grade_line}\n"
        f"  HTML: {res.get('html')}\n"
        f"  MD:   {res.get('md')}\n"
        f"  JSON: {res.get('json')}"
    )


def run_cli(args):
    from modules.pipeline import HuntPipeline

    out_dir = args.out or os.path.join(os.path.dirname(__file__), "reports")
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


def main():
    _configure_windows_stdio()
    parser = argparse.ArgumentParser(
        description="BugHunter AI v2.0 — Defensive Security Auditing Workstation"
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
        help="Custom output directory for assessment reports",
    )
    args = parser.parse_args()

    if args.target:
        run_cli(args)
        return

    print("BugHunter AI v2.0 -- Starting Defensive Auditing Workstation...")
    try:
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
