#!/usr/bin/env python3
"""Secret Scanner CLI

Scans files and directories for common hardcoded secret patterns and
outputs a report (JSON/CSV/plain text) with filename, line number, and match.

Usage: python scan_secrets.py -p /path/to/dir
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from dataclasses import dataclass, asdict
from typing import List, Pattern, Dict, Any


@dataclass
class PatternDef:
    name: str
    regex: Pattern
    severity: str = "medium"


PATTERNS: List[PatternDef] = [
    # AWS Access Key ID
    PatternDef("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}"), "high"),
    # Google API key
    PatternDef("Google API Key (AIza)", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "high"),
    # Generic API key assignments like api_key = 'abcd'
    PatternDef("Generic API Key Assignment", re.compile(r"(?i)api[_-]?(?:key|token)\s*[:=]\s*['\"]?([A-Za-z0-9\-_.]{16,128})['\"]?"), "medium"),
    # JWTs (three-part base64)
    PatternDef("JSON Web Token (JWT)", re.compile(r"eyJ[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+"), "high"),
    # Private key header
    PatternDef("Private Key Header", re.compile(r"-----BEGIN (?:RSA )?PRIVATE KEY-----"), "critical"),
    # Password assignment
    PatternDef("Password Assignment", re.compile(r"(?i)password\s*[:=]\s*['\"]?(.{1,200})['\"]?"), "high"),
    # Slack tokens
    PatternDef("Slack Token", re.compile(r"xox[baprs]-[A-Za-z0-9-]+"), "high"),
    # AWS Secret Access Key (very generic 40 chars base64-like)
    PatternDef("AWS Secret Access Key", re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"), "high"),
]


def is_binary_string(bytes_data: bytes) -> bool:
    # Heuristic: if there are NULL bytes, treat as binary
    if b"\x00" in bytes_data:
        return True
    # Otherwise, try decoding as utf-8
    try:
        bytes_data.decode("utf-8")
        return False
    except Exception:
        return True


def scan_file(path: str, patterns: List[PatternDef]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        with open(path, "rb") as f:
            raw = f.read(8192)
            if is_binary_string(raw):
                logging.debug("Skipping binary file: %s", path)
                return findings
        # open as text with replacement for errors
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for ln, line in enumerate(f, start=1):
                for p in patterns:
                    for m in p.regex.finditer(line):
                        matched = m.group(0)
                        findings.append({
                            "file": path,
                            "line": ln,
                            "pattern": p.name,
                            "severity": p.severity,
                            "match": matched,
                        })
    except (OSError, UnicodeError) as e:
        logging.debug("Could not read file %s: %s", path, e)
    return findings


def scan_path(path: str, patterns: List[PatternDef], recursive: bool = True, max_file_size: int = 5 * 1024 * 1024) -> List[Dict[str, Any]]:
    all_findings: List[Dict[str, Any]] = []
    if os.path.isfile(path):
        size = os.path.getsize(path)
        if size > max_file_size:
            logging.debug("Skipping large file %s (%d bytes)", path, size)
            return all_findings
        return scan_file(path, patterns)

    for root, dirs, files in os.walk(path):
        for fname in files:
            fpath = os.path.join(root, fname)
            try:
                if os.path.getsize(fpath) > max_file_size:
                    logging.debug("Skipping large file %s", fpath)
                    continue
            except OSError:
                continue
            findings = scan_file(fpath, patterns)
            all_findings.extend(findings)
        if not recursive:
            break
    return all_findings


def format_report(findings: List[Dict[str, Any]], out_format: str = "text") -> str:
    if out_format == "json":
        return json.dumps(findings, indent=2)
    elif out_format == "csv":
        lines = ["file,line,pattern,severity,match"]
        for f in findings:
            # escape quotes
            match = f["match"].replace('"', '""')
            lines.append(f'{f["file"]},{f["line"]},{f["pattern"]},{f["severity"]},"{match}"')
        return "\n".join(lines)
    else:
        out_lines = []
        for f in findings:
            out_lines.append(f'{f["file"]}:{f["line"]} [{f["severity"].upper()}] {f["pattern"]} -> {f["match"]}')
        return "\n".join(out_lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scan files and directories for hardcoded secrets")
    parser.add_argument("-p", "--path", required=True, help="File or directory path to scan")
    parser.add_argument("-o", "--output", help="Save report to this file (optional)")
    parser.add_argument("-f", "--format", choices=["text", "json", "csv"], default="text", help="Output format")
    parser.add_argument("-r", "--no-recursive", action="store_true", help="Do not recurse into subdirectories")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
    parser.add_argument("--max-file-size", type=int, default=5 * 1024 * 1024, help="Max file size in bytes to scan (default 5MB)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s: %(message)s")

    path = args.path
    if not os.path.exists(path):
        logging.error("Path does not exist: %s", path)
        sys.exit(2)

    logging.info("Scanning %s ...", path)
    findings = scan_path(path, PATTERNS, recursive=not args.no_recursive, max_file_size=args.max_file_size)

    report = format_report(findings, out_format=args.format)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as outf:
                outf.write(report)
            logging.info("Wrote report to %s", args.output)
        except OSError as e:
            logging.error("Failed to write output file: %s", e)

    if report:
        print(report)
    else:
        print("No potential secrets found.")


if __name__ == "__main__":
    main()
