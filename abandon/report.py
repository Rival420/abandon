"""Render a Runner report: ranked text, markdown, or JSON."""
from __future__ import annotations

import json

from .models import sev_rank

_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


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
        lines.append(f"{icon} {f.severity.upper():8} {f.lens:13} {f.asset}")
        lines.append(f"    {f.title}")
        if f.attacker_value:
            lines.append(f"    ↳ {f.attacker_value}")
    return "\n".join(lines)


def highest_severity(report) -> str:
    if not report.findings:
        return "info"
    return max((f.severity for f in report.findings), key=sev_rank)
