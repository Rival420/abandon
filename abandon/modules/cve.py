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

_MAX_PER_SW = 6   # cap emitted CVEs per software item (ranked: KEV, then EPSS, then CVSS)


def _severity(cvss: float, kev: bool) -> str:
    if kev or cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


def _parse(data) -> list:
    vulns = []
    for res in (data or {}).get("result", []):
        fixed = res.get("fixed_version")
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
        return bool(os.environ.get("VULNERS_API_KEY"))

    def _audit(self, sw: dict, key: str) -> list:
        body = json.dumps({
            "software": [{"product": sw["product"], "version": sw["version"],
                          "vendor": sw["vendor"]}],
            "match": "partial",
            "fields": ["title", "cvelist", "cvss3", "epss", "exploitation"],
        }).encode()
        req = urllib.request.Request(
            "https://vulners.com/api/v4/audit/software",
            data=body, headers={"Content-Type": "application/json", "X-Api-Key": key})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
                return _parse(json.load(resp))
        except Exception:  # noqa: BLE001
            return []

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        key = os.environ.get("VULNERS_API_KEY")
        if not key:
            return []
        out: list[Finding] = []
        for sw in asset.tags.get("software", []):
            ranked = sorted(self._audit(sw, key),
                            key=lambda v: (v["kev"], v["epss"], v["cvss"]), reverse=True)
            keep = [v for v in ranked if v["kev"] or v["cvss"] >= 7.0][:_MAX_PER_SW]
            for v in keep:
                out.append(Finding(
                    asset=asset.host, lens="cve", severity=_severity(v["cvss"], v["kev"]),
                    title=f"{sw['product']} {sw['version']}: {v['cve']}"
                          + (f" — {v['title']}" if v["title"] else ""),
                    attacker_value=(("Actively exploited (CISA KEV). " if v["kev"] else "")
                                    + f"CVSS {v['cvss']}, EPSS {v['epss']:.2f}"
                                    + (f"; fixed in {v['fixed']}." if v["fixed"] else ".")),
                    module="vulners", passive=True,
                    evidence={"cve": v["cve"], "cvss": v["cvss"], "epss": round(v["epss"], 4),
                              "kev": v["kev"], "product": sw["product"], "version": sw["version"]}))
            extra = len(ranked) - len(keep)
            if extra > 0:
                out.append(Finding(
                    asset=asset.host, lens="cve", severity="info",
                    title=f"{sw['product']} {sw['version']}: +{extra} more lower-priority CVEs",
                    module="vulners", passive=True, evidence={"count": extra}))
        return out
