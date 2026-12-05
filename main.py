"""
BugHunter AI -- Main Entry Point (v2.0)
Supports both Desktop GUI (default) and headless CLI mode (--target).
"""

import argparse
import io
import os
import sys

# Fix Windows console encoding
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(__file__))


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
        on_done=lambda res: print(f"\n[DONE] Reports saved in: {res.get('dir')}\n  HTML: {res.get('html')}\n  MD:   {res.get('md')}\n  JSON: {res.get('json')}"),
        skip_ai=args.no_ai,
        posture_only=args.posture_only,
        use_free_apis=args.free_apis,
        ai_provider=args.ai_provider,
    )
    pipeline.start()


def main():
    parser = argparse.ArgumentParser(description="BugHunter AI v2.0 — Security Posture & Audit Workstation")
    parser.add_argument("--target", help="Run headless CLI scan against an authorized domain or URL")
    parser.add_argument("--no-ai", action="store_true", help="Skip AI analysis (Fast Mode)")
    parser.add_argument("--posture-only", action="store_true", help="Run defensive posture audit only (TLS, Headers, SPF/DMARC)")
    parser.add_argument("--free-apis", action="store_true", help="Enable optional free threat-intel APIs (urlscan.io, VirusTotal, AbuseIPDB)")
    parser.add_argument("--ai-provider", default="auto", choices=["auto", "ollama", "gemini", "off"], help="Choose AI provider (default: auto)")
    parser.add_argument("--out", help="Custom output directory for reports")
    args = parser.parse_args()

    if args.target:
        run_cli(args)
        return

    print("BugHunter AI v2.0 -- Starting GUI...")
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
