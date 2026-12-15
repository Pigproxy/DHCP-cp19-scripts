"""Command-line interface for CYBERPATRIOT-HQ."""

from __future__ import annotations

import argparse
import importlib
import sys

from . import __version__


SCANNERS = ("users", "services", "firewall", "software", "network", "permissions", "configuration")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberpatriot-hq",
        description="CYBERPATRIOT-HQ read-only defensive auditing toolkit",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--list-scanners", action="store_true", help="list available scanners")
    parser.add_argument("--scan", nargs="+", choices=SCANNERS + ("all",),
                        metavar="SCANNER", help="one or more scanners; use all for full audit")
    parser.add_argument("--output", default="10-REPORTS", help="report output directory")
    parser.add_argument("--format", choices=("json", "csv", "html"), default="json",
                        help="output report format")
    parser.add_argument("--requirements", help="parse a TXT or Markdown requirements document")
    parser.add_argument("--base-name", default="audit", help="report base filename")
    parser.add_argument("--menu", action="store_true", help="launch the interactive terminal menu")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_scanners:
        print("Available scanners:")
        for name in SCANNERS:
            print(f"  {name}")
        return 0
    if args.requirements:
        from .requirements_parser import extract_requirements, export_checklist
        items = extract_requirements(args.requirements)
        paths = export_checklist(items, args.output)
        print(f"Extracted {len(items)} candidate requirements")
        for path in paths:
            print(path)
        return 0
    if args.scan:
        from .platform_detect import detect_platform, is_admin
        from .config import Config
        from .logging_config import configure_logging
        from .reporting import generate_report
        from . import scanners

        platform = detect_platform()
        config = Config.load()
        logger = configure_logging(args.output)
        names = list(SCANNERS) if "all" in args.scan else args.scan
        print(f"CYBERPATRIOT-HQ {__version__}")
        print(f"Platform: {platform.display_name}")
        print(f"Privilege level: {'administrator/root' if is_admin() else 'standard user'}")
        logger.info("Scan start scanners=%s hostname=%s", ",".join(names), platform.display_name)
        results = []
        for name in names:
            if name not in config.allowed_scanners:
                print(f"[ERROR] Scanner is not allowed: {name}", file=sys.stderr)
                continue
            print(f"[SCAN] {name}...", flush=True)
            module = importlib.import_module(f"cyberpatriot.scanners.{name}")
            try:
                result = module.scan(platform)
                results.append(result)
                logger.info("Scanner completed scanner=%s findings=%d errors=%d",
                            name, len(result.findings), len(result.errors))
            except Exception as exc:
                print(f"[ERROR] {name}: {exc}", file=sys.stderr)
                logger.error("Scanner error scanner=%s error=%s", name, exc)
        if results:
            path = generate_report(results, args.output, args.base_name, args.format)
            print(f"[OK] Report written: {path}")
            logger.info("Output file path=%s", path)
            for result in results:
                print(f"{result.scanner_name}: {len(result.findings)} findings, {len(result.errors)} errors")
        else:
            print("[ERROR] No scanner results were produced.", file=sys.stderr)
            return 1
        logger.info("Scan completion")
        return 0
    if args.menu:
        return interactive_menu()
    build_parser().print_help()
    return 0


def interactive_menu() -> int:
    while True:
        print("\nCYBERPATRIOT-HQ")
        print("1. Full read-only audit")
        print("2. Scan users")
        print("3. Scan services")
        print("4. Scan firewall")
        print("5. Scan software")
        print("6. Scan network")
        print("7. Scan permissions")
        print("8. Scan configuration")
        print("9. Parse requirements")
        print("0. Exit")
        choice = input("Select: ").strip()
        if choice == "0":
            return 0
        names = {
            "1": ["all"], "2": ["users"], "3": ["services"], "4": ["firewall"],
            "5": ["software"], "6": ["network"], "7": ["permissions"], "8": ["configuration"],
        }
        if choice == "9":
            path = input("Requirements TXT/Markdown path: ").strip()
            if path:
                return main(["--requirements", path])
            continue
        if choice in names:
            return main(["--scan", *names[choice], "--format", "html"])
        print("[ERROR] Invalid selection.")
