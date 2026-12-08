"""cve lens — map fingerprinted software (product+version) to CVEs via Vulners.

Consumes the `software` tag written by the fingerprint/exposure lenses. Surfaces the
defender-ROI CVEs — CISA-KEV (actively exploited) and high/critical CVSS — rather than
dumping every low-severity match. Needs VULNERS_API_KEY; no-ops without one.
"""
from __future__ import annotations

import json
import os
import urllib.request

from ..base import Analyzer
from ..models import Asset, Finding

_MAX_PER_SW = 6       # cap emitted CVEs per software item (ranked: KEV, then EPSS, then CVSS)
_MAX_SOFTWARE = 10    # cap software items queried per asset (attacker-controlled banners)


def load_vulners_key() -> str:
    """Resolve the Vulners key securely, never from a command line:
      1. $VULNERS_API_KEY
      2. $ABANDON_VULNERS_KEY_FILE, else ~/.config/abandon/vulners.key (mode 0600)
    """
    k = os.environ.get("VULNERS_API_KEY")
    if k:
        return k.strip()
    path = os.environ.get("ABANDON_VULNERS_KEY_FILE") or \
        os.path.expanduser("~/.config/abandon/vulners.key")
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def _severity(cvss: float, kev: bool) -> str:
    if kev or cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


def _parse_vulns(res) -> list:
    """Normalise one Vulners result entry's vulnerabilities list."""
    fixed = res.get("fixed_version")
    vulns = []
    for v in res.get("vulnerabilities", []):
        cve = (v.get("cvelist") or [v.get("id", "")])[0]
        cvss = (((v.get("cvss3") or {}).get("cvssV31") or {}).get("baseScore")) or 0.0
        epss_list = v.get("epss") or []
        epss = epss_list[0].get("epss", 0.0) if epss_list else 0.0
        kev = bool((v.get("exploitation") or {}).get("wildExploited"))
        vulns.append({"cve": cve, "title": v.get("title", ""), "cvss": float(cvss),
                      "epss": float(epss), "kev": kev, "fixed": fixed})
    return vulns


class VulnersCve(Analyzer):
    name = "cve"
    lens = "cve"
    scope = "asset"
    passive = True                 # queries Vulners only — never contacts the target
    requires = ("software",)

    def available(self) -> bool:
        return bool(load_vulners_key())

    def _audit_batch(self, software: list, key: str) -> list:
        """ONE request for all of an asset's software (API accepts a list) -> result[]."""
        body = json.dumps({
            "software": [{"product": s["product"], "version": s["version"],
                          "vendor": s["vendor"]} for s in software],
            "match": "partial",
            "fields": ["title", "cvelist", "cvss3", "epss", "exploitation"],
        }).encode()
        req = urllib.request.Request(
            "https://vulners.com/api/v4/audit/software",
            data=body, headers={"Content-Type": "application/json", "X-Api-Key": key})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
                return (json.load(resp) or {}).get("result", [])
        except Exception:  # noqa: BLE001
            return []

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        key = load_vulners_key()
        software = asset.tags.get("software", [])[:_MAX_SOFTWARE]   # cap request fan-in
        if not key or not software:
            return []
        out: list[Finding] = []
        for res in self._audit_batch(software, key):               # single outbound request
            sw = res.get("input", {})
            prod, ver = sw.get("product", "?"), sw.get("version", "?")
            ranked = sorted(_parse_vulns(res),
                            key=lambda v: (v["kev"], v["epss"], v["cvss"]), reverse=True)
            keep = [v for v in ranked if v["kev"] or v["cvss"] >= 7.0][:_MAX_PER_SW]
            for v in keep:
                out.append(Finding(
                    asset=asset.host, lens="cve", severity=_severity(v["cvss"], v["kev"]),
                    title=f"{prod} {ver}: {v['cve']}" + (f" — {v['title']}" if v["title"] else ""),
                    attacker_value=(("Actively exploited (CISA KEV). " if v["kev"] else "")
                                    + f"CVSS {v['cvss']}, EPSS {v['epss']:.2f}"
                                    + (f"; fixed in {v['fixed']}." if v["fixed"] else ".")),
                    module="vulners", passive=True,
                    evidence={"cve": v["cve"], "cvss": v["cvss"], "epss": round(v["epss"], 4),
                              "kev": v["kev"], "product": prod, "version": ver}))
            extra = len(ranked) - len(keep)
            if extra > 0:
                out.append(Finding(
                    asset=asset.host, lens="cve", severity="info",
                    title=f"{prod} {ver}: +{extra} more lower-priority CVEs",
                    module="vulners", passive=True, evidence={"count": extra}))
        return out
