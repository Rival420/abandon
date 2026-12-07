"""The pipeline: enumerate -> passive analysis -> correlate -> gated active analysis."""
from __future__ import annotations

from .base import Analyzer, Enumerator
from .correlate import correlate
from .models import Asset, Finding


class Report:
    def __init__(self, domain: str, assets: list[Asset], findings: list[Finding]):
        self.domain = domain
        self.assets = assets
        self.findings = findings


def _dedupe_assets(assets: list[Asset]) -> list[Asset]:
    seen, out = set(), []
    for a in assets:
        if a.key not in seen:
            seen.add(a.key)
            out.append(a)
    return out


class Runner:
    def __init__(self, modules: list, authorize: str | None = None, verbose: bool = False):
        self.modules = [m for m in modules if m.available()]
        self.authorize = authorize            # scope string; active modules gated on it
        self.verbose = verbose

    def _in_scope(self, asset: Asset) -> bool:
        """Active modules may only touch assets inside the authorised scope."""
        if not self.authorize:
            return False
        scope = self.authorize.lower().lstrip("*.")
        return asset.host.lower() == scope or asset.host.lower().endswith("." + scope) \
            or asset.domain.lower() == scope

    def recon(self, domain: str) -> Report:
        assets = [Asset(domain=domain)]
        ctx: dict = {"findings": [], "store": {}, "authorize": self.authorize}

        # 1) enumerate (passive only — discovery never needs authorization)
        for m in self.modules:
            if isinstance(m, Enumerator) and m.passive:
                assets.extend(m.enumerate(domain))
        assets = _dedupe_assets(assets)

        # 2) passive analysis
        findings: list[Finding] = ctx["findings"]
        for m in self.modules:
            if not isinstance(m, Analyzer) or not m.passive:
                continue
            targets = [Asset(domain=domain)] if m.scope == "domain" else assets
            for a in (targets if m.scope == "asset" else targets[:1]):
                if m.requirements_met(a):
                    findings.extend(m.run(a, ctx))

        # 3) correlate (the differentiator)
        findings.extend(correlate(findings, assets))

        # 4) active analysis — only inside the authorised scope
        if self.authorize:
            for m in self.modules:
                if not isinstance(m, Analyzer) or m.passive:
                    continue
                for a in assets:
                    if self._in_scope(a) and m.requirements_met(a):
                        findings.extend(m.run(a, ctx))
            findings.extend(correlate(findings, assets))

        return Report(domain, assets, findings)
