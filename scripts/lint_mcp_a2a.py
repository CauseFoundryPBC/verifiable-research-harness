#!/usr/bin/env python3
"""Linter 8: MCP 2026-07-28 stateless core and A2A hygiene.

* Bans stateful/legacy transport and auth terms in scanned paths (default:
  ``src/ contracts/ canonical/ .github/``).
* Any Python module that imports ``mcp`` or ``a2a`` must validate OAuth 2.1
  ``iss``/``aud``/``exp`` claims (and never disable those checks) and must
  bind handles with a ``(user_id, scope_fingerprint, handle)`` tuple.
* ``pyproject.toml`` must pin ``mcp==2.3.0``, ``a2a-sdk==1.4.1``, and
  ``proofbundle==6.6.1``.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import Report, rel, root_from  # noqa: E402

NAME = "lint_mcp_a2a"
BANNED = re.compile(r"(?i)\b(Mcp-Session-Id|HTTP\+SSE|dynamic_client_registration|token_passthrough)\b")
DISABLED_CHECK = re.compile(r"""(?i)["']?verify_(iss|aud|exp)["']?\s*[:=]\s*False""")
DEFAULT_PATHS = ("src", "contracts", "canonical", ".github")
TEXT_SUFFIXES = {".py", ".md", ".json", ".yaml", ".yml", ".toml", ".txt", ".cfg", ".ini", ""}
REQUIRED_PINS = {
    "mcp": "mcp==2.3.0",
    "a2a-sdk": "a2a-sdk==1.4.1",
    "proofbundle": "proofbundle==6.6.1",
}
BINDING = ["user_id", "scope_fingerprint", "handle"]


def _ident(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return str(node.slice.value)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def check_server_module(path: Path, text: str, where: str, report: Report) -> None:
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        report.fail(f"{where}: cannot parse ({exc.msg})")
        return
    imports_protocol = False
    strings: set[str] = set()
    has_binding = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports_protocol |= any(a.name.split(".")[0] in ("mcp", "a2a") for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports_protocol |= node.module.split(".")[0] in ("mcp", "a2a")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            strings.add(node.value)
        elif isinstance(node, ast.Tuple) and [_ident(e) for e in node.elts] == BINDING:
            has_binding = True
    if not imports_protocol:
        return
    missing = [c for c in ("iss", "aud", "exp") if c not in strings]
    if missing:
        report.fail(f"{where}: OAuth 2.1 token validation does not check claims {missing}")
    for match in DISABLED_CHECK.finditer(text):
        report.fail(f"{where}: OAuth claim check disabled ({match.group(0)})")
    if not has_binding:
        report.fail(f"{where}: no (user_id, scope_fingerprint, handle) binding tuple")


def check_pins(root: Path, report: Report) -> None:
    try:
        deps = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    except (OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        report.fail(f"cannot read pyproject dependencies: {exc!r}")
        return
    normalized = {d.replace(" ", "") for d in deps}
    for pkg, pin in REQUIRED_PINS.items():
        if pin not in normalized:
            report.fail(f"pyproject.toml must pin {pin}")


def lint(root: Path, paths: list[str], report: Report) -> None:
    check_pins(root, report)
    scanned = 0
    for name in paths:
        base = root / name
        files = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file()) if base.is_dir() else []
        for f in files:
            if f.suffix.lower() not in TEXT_SUFFIXES:
                continue
            try:
                text = f.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            scanned += 1
            where = rel(f, root)
            for lineno, line in enumerate(text.splitlines(), start=1):
                for hit in BANNED.finditer(line):
                    report.fail(f"{where}:{lineno}: banned term {hit.group(0)!r}")
            if f.suffix == ".py":
                check_server_module(f, text, where, report)
    report.note(f"scanned {scanned} file(s) under {list(paths)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    parser.add_argument("paths", nargs="*", default=list(DEFAULT_PATHS))
    args = parser.parse_args(argv)
    report = Report(NAME)
    lint(root_from(args.root), args.paths, report)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
