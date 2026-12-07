"""topology-leak lens — load-balancer persistence-cookie internal-backend leak via decrumb.

TopologyDecode (passive): decodes a Set-Cookie already captured (e.g. from a Shodan banner).
TopologyProbe (active):   runs `decrumb --auto` against the live host — gated behind --authorize.
"""
from __future__ import annotations

from ..base import Analyzer
from ..models import Asset, Finding
from ..util import resolve_tool, run_json


def _findings(data, asset: Asset, passive: bool) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(data, list):
        return out
    for e in data:
        if not isinstance(e, dict) or e.get("error"):
            continue
        ip, port, label = e.get("ip"), e.get("port"), e.get("label")
        if ip and port is not None:
            backend = f"{ip}:{port}"
        else:
            backend = ip or label
        if not backend:
            continue
        rfc = bool(e.get("rfc1918"))
        out.append(Finding(
            asset=asset.host, lens="topology-leak",
            severity="medium" if rfc else "low",
            title=f"{e.get('vendor', 'LB')} persistence cookie leaks internal backend {backend}",
            attacker_value=(f"Internal backend {backend} disclosed via {e.get('cookie')}; "
                            "maps internal addressing for lateral movement / pivoting."),
            module="decrumb", passive=passive,
            evidence={"backend": backend, "cookie": e.get("cookie"),
                      "vendor": e.get("vendor"), "format": e.get("format"), "rfc1918": rfc}))
    return out


class TopologyDecode(Analyzer):
    name = "topology-decode"
    lens = "topology-leak"
    scope = "asset"
    passive = True
    requires = ("set_cookie",)

    def available(self) -> bool:
        return resolve_tool("decrumb") is not None

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        cmd = resolve_tool("decrumb")
        ck = asset.tags.get("set_cookie")
        if not cmd or not ck:
            return []
        return _findings(run_json(cmd + ["--cookie", ck, "--json"], timeout=20), asset, True)


class TopologyProbe(Analyzer):
    name = "topology-probe"
    lens = "topology-leak"
    scope = "asset"
    passive = False                     # active: only runs under --authorize
    requires = ("lb",)                  # only probe hosts fingerprinted as a load balancer

    def available(self) -> bool:
        return resolve_tool("decrumb") is not None

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        cmd = resolve_tool("decrumb")
        if not cmd:
            return []
        return _findings(run_json(cmd + ["--auto", "-k", asset.url, "--json"], timeout=90),
                         asset, False)
