"""abandon CLI — `abandon recon <domain>`."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .base import Enumerator
from .registry import default_modules
from .report import to_json, to_text
from .runner import Runner


def cmd_recon(a: argparse.Namespace) -> int:
    runner = Runner(default_modules(), authorize=a.authorize, verbose=a.verbose)
    report = runner.recon(a.domain)
    print(to_json(report) if a.json else to_text(report, color=not a.no_color))
    return 0


def cmd_modules(a: argparse.Namespace) -> int:
    rows = []
    for m in default_modules():
        kind = "enum" if isinstance(m, Enumerator) else "analyzer"
        gate = "passive" if m.passive else "ACTIVE (--authorize)"
        rows.append(f"  {'✓' if m.available() else '·'} {m.name:16} {m.lens:13} "
                    f"{kind:9} {gate}")
    print("abandon modules (✓ = backend available):")
    print("\n".join(rows))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="abandon",
        description="Defender's-perspective attack-surface framework — "
                    "find what you abandoned.")
    p.add_argument("--version", action="version", version=f"abandon {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("recon", help="assess a domain's attack surface")
    r.add_argument("domain")
    r.add_argument("--authorize", metavar="SCOPE",
                   help="permit ACTIVE modules against this domain/scope (live probing)")
    r.add_argument("--json", action="store_true", help="emit JSON")
    r.add_argument("--no-color", action="store_true")
    r.add_argument("--verbose", action="store_true")
    r.set_defaults(func=cmd_recon)

    m = sub.add_parser("modules", help="list modules and backend availability")
    m.set_defaults(func=cmd_modules)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
