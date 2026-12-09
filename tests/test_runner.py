import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from abandon.base import Analyzer, Enumerator  # noqa: E402
from abandon.models import Asset, Finding  # noqa: E402
from abandon.report import to_json, to_text  # noqa: E402
from abandon.runner import Runner  # noqa: E402


class FakeExposure(Enumerator):
    name = "fake-exposure"
    passive = True

    def enumerate(self, domain):
        a = Asset(domain=domain, host=f"vpn.{domain}")
        a.tags.update(server="F5 BIG-IP", set_cookie="BIGipServerp=1677787402.20480.0000")
        return [a]


class FakeStack(Analyzer):
    name = "fake-stack"
    lens = "stack"
    scope = "asset"
    passive = True
    requires = ("server",)

    def run(self, asset, ctx):
        return [Finding(asset=asset.host, lens="stack", severity="info",
                        title=f"Stack: {asset.tags['server']}",
                        evidence={"product": asset.tags["server"]}, module="fake-stack")]


class FakeTopology(Analyzer):
    name = "fake-topology"
    lens = "topology-leak"
    scope = "asset"
    passive = True
    requires = ("set_cookie",)

    def run(self, asset, ctx):
        return [Finding(asset=asset.host, lens="topology-leak", severity="medium",
                        title="leak", evidence={"backend": "10.1.1.100:80"},
                        module="decrumb")]


class FakeActiveProbe(Analyzer):
    name = "fake-probe"
    lens = "topology-leak"
    scope = "asset"
    passive = False

    def run(self, asset, ctx):
        return [Finding(asset=asset.host, lens="topology-leak", severity="low",
                        title="active probe leak", module="decrumb", passive=False)]


def _modules():
    return [FakeExposure(), FakeStack(), FakeTopology(), FakeActiveProbe()]


def test_passive_run_and_correlation():
    rep = Runner(_modules()).recon("example.com")
    lenses = {f.lens for f in rep.findings}
    assert "stack" in lenses and "topology-leak" in lenses
    assert any(f.lens == "correlation" and f.severity == "high" for f in rep.findings)
    # active module must NOT run without --authorize
    assert not any(f.title == "active probe leak" for f in rep.findings)


def test_active_gated_by_authorize():
    rep = Runner(_modules(), authorize="example.com").recon("example.com")
    assert any(f.title == "active probe leak" for f in rep.findings)


def test_correlation_not_duplicated_after_active():
    rep = Runner(_modules(), authorize="example.com").recon("example.com")
    titles = [f.title for f in rep.findings if f.lens == "correlation"]
    assert len(titles) == len(set(titles))   # correlation recomputed once, not duplicated


def test_active_scope_mismatch_blocks():
    rep = Runner(_modules(), authorize="other.com").recon("example.com")
    assert not any(f.title == "active probe leak" for f in rep.findings)


def test_report_renderers():
    rep = Runner(_modules()).recon("example.com")
    assert "attack surface: example.com" in to_text(rep, color=False)
    import json
    assert json.loads(to_json(rep))["domain"] == "example.com"


class OffDomainExposure(Enumerator):
    name = "offdomain"
    passive = True

    def enumerate(self, domain):
        good = Asset(domain=domain, host=f"vpn.{domain}")
        evil = Asset(domain=domain, host="attacker-unrelated.com")  # off-domain
        return [good, evil]


def test_offdomain_assets_filtered():
    rep = Runner([OffDomainExposure()]).recon("example.com")
    hosts = {a.host for a in rep.assets}
    assert "vpn.example.com" in hosts
    assert "attacker-unrelated.com" not in hosts     # enumerator must not inject off-domain


def test_scope_is_host_based_not_domain():
    r = Runner([], authorize="example.com")
    assert r._in_scope(Asset(domain="example.com", host="vpn.example.com"))
    assert r._in_scope(Asset(domain="example.com", host="example.com"))
    # same recon domain but host NOT under the scope -> must be OUT of scope (the bypass)
    assert not r._in_scope(Asset(domain="example.com", host="attacker.com"))


def test_scope_rejects_host_parser_confusion():
    r = Runner([], authorize="example.com")
    # crafted so a naive suffix check on the raw host passes, but the real connect
    # target (urlsplit of the URL) is evil.com -> must be OUT of scope.
    assert not r._in_scope(Asset(domain="example.com", host="evil.com/x.example.com"))
    assert not r._in_scope(Asset(domain="example.com", host="evil.com#.example.com"))
    assert not r._in_scope(Asset(domain="example.com", host="evil.com:443/.example.com"))
    assert r._in_scope(Asset(domain="example.com", host="vpn.example.com"))


class _MessyEnum(Enumerator):
    name = "messy"
    passive = True

    def __init__(self, hosts):
        self._hosts = hosts

    def enumerate(self, domain):
        return [Asset(domain=domain, host=h, port=p) for h, p in self._hosts]


def test_active_url_canonicalized_to_validated_host():
    rep = Runner([_MessyEnum([("vpn.example.com", 8443)])]).recon("example.com")
    vpn = next(a for a in rep.assets if a.host == "vpn.example.com")
    assert vpn.url == "https://vpn.example.com:8443"   # rebuilt from validated host


def test_userinfo_host_is_filtered_and_never_connectable():
    rep = Runner([_MessyEnum([("example.com@evil.com", 443)])]).recon("example.com")
    # real host is evil.com -> dropped; no surviving asset can connect to evil.com
    assert all("evil.com" not in a.url for a in rep.assets)


class DiscoveringProbe(Analyzer):
    """An analyzer that, like the real probe, pushes hostnames it 'discovers' (e.g. from a
    redirect) into ctx['discovered'] for the runner to re-ingest."""
    name = "disco"
    lens = "stack"
    scope = "asset"
    passive = True

    def run(self, asset, ctx):
        if asset.host == "example.com":                 # seed reveals more hosts, once
            ctx.setdefault("discovered", []).extend(
                ["app.example.com", "evil.com", "app.example.com"])  # in-domain, off-domain, dup
        return [Finding(asset=asset.host, lens="stack", severity="info",
                        title=f"seen {asset.host}", module="disco")]


def test_fixpoint_absorbs_discovered_in_domain_host():
    rep = Runner([DiscoveringProbe()]).recon("example.com")
    hosts = {a.host for a in rep.assets}
    assert "app.example.com" in hosts               # discovered during analysis, re-ingested
    assert "evil.com" not in hosts                  # off-domain discovery dropped
    assert "seen app.example.com" in {f.title for f in rep.findings}   # and actually analysed
    assert sum(1 for a in rep.assets if a.host == "app.example.com") == 1   # deduped


class FloodProbe(Analyzer):
    name = "flood"
    lens = "stack"
    scope = "asset"
    passive = True

    def run(self, asset, ctx):
        if asset.host == "example.com":
            ctx.setdefault("discovered", []).extend(f"h{i}.example.com" for i in range(600))
        return []


def test_fixpoint_asset_cap_bounds_runaway_discovery():
    from abandon.runner import _MAX_ASSETS
    rep = Runner([FloodProbe()]).recon("example.com")
    assert len(rep.assets) <= _MAX_ASSETS           # attacker-driven redirects can't inflate work


def test_report_sanitizes_control_chars():
    from abandon.runner import Report
    f = Finding(asset="h", lens="stack", severity="info",
                title="Stack: \x1b[31mEVIL", attacker_value="pivot\x9bhere")
    txt = to_text(Report("example.com", [], [f]), color=False)
    assert "\x1b" not in txt and "\x9b" not in txt
