"""Render a Runner report: ranked text, markdown, or JSON."""
from __future__ import annotations

import json
import re

from .models import sev_rank

_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean(s) -> str:
    """Strip C0/C1 control bytes so server-controlled strings can't inject terminal
    escape sequences into the operator's console."""
    return _CTRL.sub("?", str(s))


def _ranked(findings):
    return sorted(findings, key=lambda f: (sev_rank(f.severity), f.lens == "correlation"),
                  reverse=True)


def to_json(report) -> str:
    return json.dumps({
        "domain": report.domain,
        "assets": [a.key for a in report.assets],
        "findings": [f.to_dict() for f in _ranked(report.findings)],
    }, indent=2)


def to_text(report, color: bool = True) -> str:
    lines = [f"# abandon — attack surface: {report.domain}",
             f"  {len(report.assets)} assets · {len(report.findings)} findings", ""]
    ranked = _ranked(report.findings)
    if not ranked:
        lines.append("  (no findings — nothing surfaced)")
    for f in ranked:
        icon = _ICON.get(f.severity, "⚪") if color else f"[{f.severity.upper()}]"
        lines.append(f"{icon} {f.severity.upper():8} {f.lens:13} {_clean(f.asset)}")
        lines.append(f"    {_clean(f.title)}")
        if f.attacker_value:
            lines.append(f"    ↳ {_clean(f.attacker_value)}")
    return "\n".join(lines)


def highest_severity(report) -> str:
    if not report.findings:
        return "info"
    return max((f.severity for f in report.findings), key=sev_rank)
