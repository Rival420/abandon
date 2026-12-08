"""stack/edge lens — light single-request load-balancer fingerprint.

One GET per host identifies a NetScaler / F5 / A10 edge and the Server header, then
TAGS the asset (`lb=<vendor>`) so the active topology lens knows exactly which hosts
are worth a decrumb probe. This is the autonomous bridge: detect the LB, then let
decrumb go after the internal-backend leak only where it can pay off.
"""
from __future__ import annotations

import re

from ..base import Analyzer
from ..models import Asset, Finding
from ..util import http_probe


def detect_lb(server: str, via: str, location: str, set_cookie: str) -> str | None:
    """Classify the fronting load balancer from response signals. None if not an LB."""
    s = (server or "").lower()
    v = (via or "").upper()
    loc = (location or "").lower()
    ck = set_cookie or ""
    if ("NS-CACHE" in v or "netscaler" in s or "/logon/logonpoint" in loc
            or "/vpn/" in loc or re.search(r"\bNSC_", ck)):
        return "netscaler"
    if "bigip" in s or "big-ip" in s or re.search(r"\bBIGipServer", ck):
        return "f5"
    if re.search(r"\bsto-id", ck):
        return "a10"
    return None


# name -> (vulners product, vendor) for better CVE matching
_SW_MAP = {
    "nginx": ("nginx", "nginx"),
    "apache": ("http_server", "apache"),
    "microsoft-iis": ("internet_information_services", "microsoft"),
    "iis": ("internet_information_services", "microsoft"),
    "openresty": ("openresty", "openresty"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "php": ("php", "php"),
    "openssl": ("openssl", "openssl"),
}
_VER_RE = re.compile(r"([A-Za-z][A-Za-z0-9_+.-]*)/(\d+(?:\.\d+)+)")
_MAX_SOFTWARE = 10          # cap attacker-controlled banner -> software fan-out


def parse_software(*banners) -> list:
    """Extract {product, version, vendor} tuples from Server / X-Powered-By style banners.
    Capped (count + token length) since banners are attacker-controlled."""
    out, seen = [], set()
    for b in banners:
        for name, ver in _VER_RE.findall(b or ""):
            if len(name) > 40 or len(ver) > 20:
                continue
            prod, vend = _SW_MAP.get(name.lower(), (name.lower(), name.lower()))
            tup = (prod, ver, vend)
            if tup not in seen:
                seen.add(tup)
                out.append({"product": prod, "version": ver, "vendor": vend})
            if len(out) >= _MAX_SOFTWARE:
                return out
    return out


class LbFingerprint(Analyzer):
    name = "lbdetect"
    lens = "stack"
    scope = "asset"
    passive = False   # makes a live GET to the host -> active tier: gated by --authorize + in-scope

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        status, cookies, headers = http_probe(asset.url)
        if status is None:
            return []
        server = headers.get("Server") or ""
        powered = headers.get("X-Powered-By") or ""
        if server:
            asset.tags.setdefault("server", server)

        out: list[Finding] = []
        # version fingerprint -> software tag (feeds the CVE lens) + a stack finding each
        software = parse_software(server, powered)
        if software:
            asset.tags.setdefault("software", software)
            for sw in software:
                out.append(Finding(
                    asset=asset.host, lens="stack", severity="info",
                    title=f"Stack: {sw['product']} {sw['version']}",
                    module="lbdetect", passive=False,
                    evidence={"product": sw["product"], "version": sw["version"],
                              "vendor": sw["vendor"]}))

        vendor = detect_lb(server, headers.get("Via") or "",
                           headers.get("Location") or "", " ".join(cookies))
        if vendor:
            asset.tags["lb"] = vendor      # the signal the active topology lens keys on
            out.append(Finding(
                asset=asset.host, lens="stack", severity="info",
                title=f"Load balancer / edge: {vendor}",
                attacker_value=f"{vendor} edge — candidate for an internal-backend "
                               "cookie leak (decrumb will probe it).",
                module="lbdetect", passive=False,
                evidence={"product": vendor, "server": server}))
        return out
