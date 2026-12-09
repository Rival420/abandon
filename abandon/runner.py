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


_MAX_ROUNDS = 4       # analysis fixpoint iterations; convergence is usually 1-2
_MAX_ASSETS = 500     # hard ceiling on the asset set — redirect targets are attacker-
#                       controlled, so discovery must never drive unbounded work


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

    def _enumerate(self, domain: str) -> list[Asset]:
        """Passive discovery (never needs authorization), canonicalised + scope-filtered.
        An enumerator (e.g. a Shodan vhost search) must never inject off-domain hosts."""
        assets = [Asset(domain=domain)]
        for m in self.modules:
            if isinstance(m, Enumerator) and m.passive:
                assets.extend(m.enumerate(domain))
        return self._canonicalize(_dedupe_assets(assets), domain)

    def _canonicalize(self, assets: list[Asset], domain: str) -> list[Asset]:
        kept = []
        for a in assets:
            if _under_domain(a, domain):
                a.url = _safe_url(_connect_host(a), a.port)   # connect only to the validated host
                kept.append(a)
        return kept

    def _absorb(self, ctx: dict, assets: list[Asset], domain: str) -> list[Asset]:
        """Fold hostnames an analyzer discovered (e.g. a redirect Location) into new assets
        for the next fixpoint round. Scope-filtered to the recon domain and globally capped,
        so attacker-controlled redirects can neither escape scope nor inflate the asset set."""
        queue = ctx.get("discovered") or []
        ctx["discovered"] = []
        have = {a.key for a in assets}
        new: list[Asset] = []
        for host in queue:
            if len(assets) + len(new) >= _MAX_ASSETS:
                break
            cand = Asset(domain=domain, host=str(host))
            if not _under_domain(cand, domain):
                continue                                      # off-domain redirect target -> drop
            cand.url = _safe_url(_connect_host(cand), cand.port)
            if cand.key in have:
                continue
            have.add(cand.key)
            new.append(cand)
        return new

    def recon(self, domain: str) -> Report:
        ctx: dict = {"findings": [], "store": {}, "authorize": self.authorize,
                     "discovered": []}
        assets = self._enumerate(domain)
        findings: list[Finding] = ctx["findings"]

        analyzers = [m for m in self.modules if isinstance(m, Analyzer)]
        domain_an = [m for m in analyzers if m.scope == "domain"]
        asset_an = [m for m in analyzers if m.scope != "domain"]

        # Domain-scope analyzers run ONCE — they assess the tenant/domain, not a host, so
        # per-host discovery doesn't change their answer (e.g. federation posture).
        dom_asset = Asset(domain=domain)
        for m in domain_an:
            active = not m.passive
            if active and (not self.authorize or not self._in_scope(dom_asset)):
                continue
            if m.requirements_met(dom_asset):
                if active:
                    pace()
                findings.extend(m.run(dom_asset, ctx))

        # Asset-scope analyzers iterate to a FIXPOINT: an asset discovered during analysis
        # (a redirect to a new in-domain host) re-enters and gets analysed too. Module-major
        # within a round preserves tag ordering (cve reads the `software` lbdetect set).
        analyzed: set = set()
        for _ in range(_MAX_ROUNDS):
            batch = [a for a in assets if a.key not in analyzed]
            if not batch:
                break
            analyzed.update(a.key for a in batch)
            for m in asset_an:
                active = not m.passive
                if active and not self.authorize:
                    continue
                for a in batch:
                    if active and not self._in_scope(a):
                        continue
                    if m.requirements_met(a):
                        if active:
                            pace()                            # rate-limit active probing
                        findings.extend(m.run(a, ctx))
            assets.extend(self._absorb(ctx, assets, domain))

        findings.extend(correlate(findings, assets))
        return Report(domain, assets, findings)
