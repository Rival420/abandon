"""cve lens — map a fingerprinted product+version to CVEs via Vulners.

Inert until a stack version is available (version detection is a later baseline module)
and VULNERS_API_KEY is set. Wired now so the pipeline + report already account for it.
"""
from __future__ import annotations

import json
import os
import urllib.request

from ..base import Analyzer
from ..models import Asset, Finding


class VulnersCve(Analyzer):
    name = "cve"
    lens = "cve"
    scope = "asset"
    passive = True
    requires = ("product", "version", "vendor")   # set once a version-detect module exists

    def available(self) -> bool:
        return bool(os.environ.get("VULNERS_API_KEY"))

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        key = os.environ.get("VULNERS_API_KEY")
        if not key:
            return []
        body = json.dumps({
            "software": [{"product": asset.tags["product"], "version": asset.tags["version"],
                          "vendor": asset.tags["vendor"]}],
            "match": "partial",
            "fields": ["title", "cvelist", "cvss3", "epss", "exploitation"],
        }).encode()
        req = urllib.request.Request(
            "https://vulners.com/api/v4/audit/software",
            data=body, headers={"Content-Type": "application/json", "X-Api-Key": key})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
                data = json.load(resp)
        except Exception:  # noqa: BLE001
            return []
        out = []
        for item in (data.get("result") or data.get("data", {}).get("result") or []):
            for cve in item.get("cvelist", [])[:10]:
                out.append(Finding(
                    asset=asset.host, lens="cve", severity="medium",
                    title=f"{asset.tags['product']} {asset.tags['version']}: {cve}",
                    module="vulners", passive=True, evidence={"cve": cve}))
        return out
