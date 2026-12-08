"""abandon CLI — `abandon recon <domain>`."""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from . import __version__, util
from .base import Enumerator
from .registry import default_modules
from .report import to_html, to_json, to_markdown, to_text
from .runner import Runner


def _store_key(service: str, env_var: str) -> int:
    """Store an API key 0600, read from $env_var or a hidden prompt — never from argv."""
    key = (os.environ.get(env_var) or getpass.getpass(f"{service.title()} API key: ")).strip()
    if not key:
        print("[-] no key provided", file=sys.stderr)
        return 2
    path = os.path.expanduser(f"~/.config/abandon/{service}.key")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key + "\n")
    print(f"[+] {service} key stored at {path} (mode 0600) — never on a command line.")
    return 0


def cmd_config(a: argparse.Namespace) -> int:
    if a.set_shodan_key:
        return _store_key("shodan", "SHODAN_API_KEY")
    if a.set_vulners_key:
        return _store_key("vulners", "VULNERS_API_KEY")
    print("nothing to do; try --set-shodan-key / --set-vulners-key", file=sys.stderr)
    return 2


def cmd_recon(a: argparse.Namespace) -> int:
    util.configure(rps=a.rps, jitter=a.jitter, proxy=a.proxy, user_agent=a.user_agent)
    runner = Runner(default_modules(), authorize=a.authorize, verbose=a.verbose)
    report = runner.recon(a.domain)
    fmt = "json" if a.json else a.format
    if fmt == "json":
        text = to_json(report)
    elif fmt == "md":
        text = to_markdown(report)
    elif fmt == "html":
        text = to_html(report)
    else:
        text = to_text(report, color=(not a.no_color and not a.out))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"[+] report written to {a.out}", file=sys.stderr)
    else:
        print(text)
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
    r.add_argument("--format", choices=["text", "json", "md", "html"], default="text",
                   help="report format (text|json|md|html; default text)")
    r.add_argument("--out", help="write the report to a file instead of stdout")
    r.add_argument("--json", action="store_true", help="shorthand for --format json")
    r.add_argument("--no-color", action="store_true")
    r.add_argument("--rps", type=float, default=0.0,
                   help="max requests/sec for active probing (0 = unlimited)")
    r.add_argument("--jitter", type=float, default=0.0,
                   help="add a random 0..N seconds between requests")
    r.add_argument("--proxy", help="route HTTP(S) through a proxy, e.g. http://127.0.0.1:8080")
    r.add_argument("--user-agent", dest="user_agent", help="override the User-Agent")
    r.add_argument("--verbose", action="store_true")
    r.set_defaults(func=cmd_recon)

    m = sub.add_parser("modules", help="list modules and backend availability")
    m.set_defaults(func=cmd_modules)

    c = sub.add_parser("config", help="store API keys (Shodan/Vulners) securely")
    c.add_argument("--set-shodan-key", action="store_true",
                   help="read from $SHODAN_API_KEY or a hidden prompt; store 0600")
    c.add_argument("--set-vulners-key", action="store_true",
                   help="read from $VULNERS_API_KEY or a hidden prompt; store 0600")
    c.set_defaults(func=cmd_config)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
