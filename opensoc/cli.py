"""Command-line interface for OpenSOC."""
import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .fim import snapshot, compare
from .ioc import enrich
from .logs import analyze
from .report import render
from .scanner import scan
from .io import read_json, read_jsonl, write_json


def parser():
    cli = argparse.ArgumentParser(prog="opensoc", description="Offline defensive SOC utilities")
    cli.add_argument("--version", action="version", version=__version__)
    commands = cli.add_subparsers(dest="command", required=True)
    baseline = commands.add_parser("baseline", help="Create a SHA-256 directory snapshot")
    baseline.add_argument("directory")
    baseline.add_argument("--out", required=True)
    check = commands.add_parser("check", help="Compare a directory against a saved snapshot")
    check.add_argument("directory")
    check.add_argument("--baseline", required=True)
    check.add_argument("--out")
    ioc = commands.add_parser("ioc", help="Look up an indicator in a local JSON dataset")
    ioc.add_argument("indicator")
    ioc.add_argument("--dataset", required=True)
    logs = commands.add_parser("logs", help="Analyze normalized JSONL authentication/firewall events")
    logs.add_argument("input")
    logs.add_argument("--threshold", type=int, default=5)
    logs.add_argument("--minutes", type=int, default=10)
    logs.add_argument("--out")
    report = commands.add_parser("report", help="Generate a local HTML investigation report")
    report.add_argument("input")
    report.add_argument("--out", required=True)
    yara = commands.add_parser("yara", help="Scan a file with local YARA rules (optional dependency)")
    yara.add_argument("file")
    yara.add_argument("--rules", required=True)
    return cli


def _outside(root, path):
    if Path(path).resolve().is_relative_to(Path(root).resolve()):
        raise ValueError("Keep baselines and output outside the monitored directory")


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "baseline":
            _outside(args.directory, args.out)
            write_json(args.out, snapshot(args.directory))
            return 0
        if args.command == "check":
            _outside(args.directory, args.baseline)
            if args.out:
                _outside(args.directory, args.out)
            result = compare(read_json(args.baseline), snapshot(args.directory))
        elif args.command == "ioc":
            result = enrich(args.indicator, read_json(args.dataset))
        elif args.command == "logs":
            result = analyze(read_jsonl(args.input), args.threshold, args.minutes)
        elif args.command == "report":
            html = render(read_json(args.input))
            with Path(args.out).open("x", encoding="utf-8") as handle:
                handle.write(html)
            return 0
        else:
            result = scan(args.file, args.rules)
        if getattr(args, "out", None):
            write_json(args.out, result)
        else:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    except (OSError, ValueError) as exc:
        print(f"opensoc: {exc}", file=sys.stderr)
        return 2
