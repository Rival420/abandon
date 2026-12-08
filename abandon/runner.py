"""The pipeline: enumerate -> passive analysis -> correlate -> gated active analysis."""
from __future__ import annotations

import re
import urllib.parse

from .base import Analyzer, Enumerator
from .correlate import correlate
from .models import Asset, Finding
from .util import pace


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


_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def _connect_host(asset: Asset) -> str:
    """The hostname an active module actually connects to — parsed from asset.url so the
    scope gate checks the same value the probe uses — lowercased and validated as a DNS
    name. Returns '' if it is not a clean bare hostname (parser-differential guard)."""
    h = (urllib.parse.urlsplit(asset.url).hostname or "").strip().lower().rstrip(".")
    return h if _HOST_RE.match(h) else ""


def _under_domain(asset: Asset, domain: str) -> bool:
    """True if the asset's real connect-host is the domain itself or a subdomain of it."""
    h = _connect_host(asset)
    d = domain.strip().lower().rstrip(".")
    return bool(h and d) and (h == d or h.endswith("." + d))


def _safe_url(host: str, port) -> str:
    """Rebuild a clean connect URL from a validated host, so modules can never connect
    to anything but the exact hostname the scope gate approved (no userinfo/path/etc.)."""
    p = port if isinstance(port, int) and 1 <= port <= 65535 else 443
    return f"https://{host}" if p == 443 else f"https://{host}:{p}"


class Runner:
    def __init__(self, modules: list, authorize: str | None = None, verbose: bool = False):
        self.modules = [m for m in modules if m.available()]
        self.authorize = authorize            # scope string; active modules gated on it
        self.verbose = verbose

    def _in_scope(self, asset: Asset) -> bool:
        """Active modules may only touch a host equal to, or a subdomain of, the scope.

        Scope is matched on the asset's actual host — never on the recon domain, which
        is shared by every asset and would authorise the whole set at once.
        """
        if not self.authorize:
            return False
        scope = self.authorize.strip().lower().lstrip("*.").rstrip(".")
        if not _HOST_RE.match(scope):
            return False
        host = _connect_host(asset)   # the real connect target, not the raw host string
        return bool(host) and (host == scope or host.endswith("." + scope))

    def recon(self, domain: str) -> Report:
        assets = [Asset(domain=domain)]
        ctx: dict = {"findings": [], "store": {}, "authorize": self.authorize}

        # 1) enumerate (passive only — discovery never needs authorization).
        # Keep only assets genuinely under the recon domain: an enumerator (e.g. a
        # Shodan vhost search) must never inject off-domain hosts into scope.
        for m in self.modules:
            if isinstance(m, Enumerator) and m.passive:
                assets.extend(m.enumerate(domain))
        kept = []
        for a in _dedupe_assets(assets):
            if _under_domain(a, domain):
                a.url = _safe_url(_connect_host(a), a.port)  # modules connect to the validated host only
                kept.append(a)
        assets = kept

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
                        pace()                      # rate-limit active probing
                        findings.extend(m.run(a, ctx))
            # recompute correlation over the full set (don't duplicate the passive pass)
            findings[:] = [f for f in findings if f.lens != "correlation"]
            findings.extend(correlate(findings, assets))

        return Report(domain, assets, findings)
