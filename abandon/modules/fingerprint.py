"""stack/edge + auth-surface probe — per-host active HTTP reconnaissance.

The root GET does triple duty: (1) fingerprint a NetScaler / F5 / A10 edge and TAG the
asset (`lb=<vendor>`) so the active topology lens knows which hosts a decrumb probe can
pay off on, (2) capture the Server/version banner (feeds the CVE lens), and (3) detect an
interactive login / federation surface. In completeness mode it additionally probes a
small set of well-known auth endpoints (OIDC/OAuth discovery, ADFS) so a credential-spray
landing is never missed. All active — gated by --authorize + in-scope.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..base import Analyzer
from ..models import Asset, Finding
from ..util import http_body, http_probe


def _discover(ctx: dict, location: str) -> None:
    """Queue a redirect target's hostname for the runner's fixpoint round. The runner
    scope-filters and caps it, so pushing an off-domain/garbage Location here is harmless."""
    host = urlsplit(location).hostname if location else None
    if host:
        ctx.setdefault("discovered", []).append(host)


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


# Login / federation signatures, split by trust context.
#   _IDP_HOSTS  — foreign IdP hostnames. A redirect to one is a strong signal ANYWHERE,
#                 because the *server* chose to send us off to that IdP.
#   _IDP_PATHS  — path/param markers. Trustworthy only in a response to a path WE did not
#                 choose (the root '/'): the server volunteering its auth path. On a probed
#                 auth path they usually just echo our own request URL (self-redirect) -> FP.
_IDP_HOSTS = (
    ("login.microsoftonline.com", "entra"), ("login.microsoft.com", "entra"),
    ("sts.windows.net", "entra"), ("login.live.com", "microsoft-account"),
    ("okta.com", "okta"), ("okta-emea.com", "okta"), ("onelogin.com", "onelogin"),
    ("pingidentity.com", "pingfederate"), ("auth0.com", "auth0"),
)
_IDP_PATHS = (
    ("/adfs/ls", "adfs"), ("/adfs/", "adfs"), ("wtrealm", "ws-federation"),
    ("wsfed", "ws-federation"), ("/oauth2/authorize", "oauth2"),
    ("/oauth2/v2.0/authorize", "oauth2"), ("/simplesaml", "saml"), ("/saml", "saml"),
    ("/openid", "openid"), ("responsemode=form_post", "oidc"),
)

# Completeness mode: a small, high-signal set probed per live host. OIDC/OAuth discovery
# disclose the issuer; ADFS/OAuth authorize are classic credential-spray landings.
_AUTH_PATHS = (
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/adfs/ls/?wa=wsignin1.0",
    "/oauth2/authorize",
)
_ISSUER_RE = re.compile(r'"issuer"\s*:\s*"([^"]{1,200})"')

# High-precision body markers — strings emitted BY a genuine federation/login endpoint that
# don't reflect our request URL (so a reflected path can't trigger them) and don't appear on
# a benign catch-all 200.
_BODY_MARKERS = (
    ("msisauth", "adfs"), ("samlrequest", "saml"), ("authorization_endpoint", "oidc"),
)


def _match(hay: str, table) -> str:
    hay = (hay or "").lower()
    for sign, label in table:
        if sign in hay:
            return label
    return ""


def detect_login(*blobs: str) -> str:
    """IdP/login label from host OR path signatures — for the root response, where any
    signature is the server volunteering its auth surface. '' if none."""
    hay = " ".join(b for b in blobs if b)
    return _match(hay, _IDP_HOSTS) or _match(hay, _IDP_PATHS)


def _login_from_probe(location: str, body: str) -> str:
    """Confirm a login surface on a path WE probed, using only non-reflective signals: a
    redirect to a foreign IdP host, or a body marker the endpoint itself emits. Path-sig
    echoes of our own request URL are deliberately ignored (they'd fire on any self-redirect)."""
    return _match(location, _IDP_HOSTS) or _match(body, _BODY_MARKERS)


class LbFingerprint(Analyzer):
    name = "lbdetect"
    lens = "stack"
    scope = "asset"
    passive = False   # makes a live GET to the host -> active tier: gated by --authorize + in-scope

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        status, cookies, headers = http_probe(asset.url)
        if status is None:
            return []
        asset.tags.setdefault("live", "true")
        _discover(ctx, headers.get("Location") or "")   # a redirect may reveal a new host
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

        out += self._login_surface(asset, headers, ctx)
        return out

    def _login_surface(self, asset: Asset, headers, ctx: dict) -> list[Finding]:
        """Detect an interactive login / federation surface — from the root response, then
        (completeness) by probing well-known auth endpoints. One finding per distinct IdP."""
        found: dict[str, dict] = {}   # endpoint-url -> {idp, source, issuer}

        root = detect_login(headers.get("Location") or "", headers.get("WWW-Authenticate") or "")
        if root:
            found[asset.url] = {"idp": root, "source": "root", "issuer": ""}

        for path in _AUTH_PATHS:
            url = asset.url + path
            s, h, body = http_body(url)
            if s is None:
                continue
            _discover(ctx, h.get("Location") or "")   # auth-path redirect may reveal a new host
            issuer, hit = "", ""
            if (path.startswith("/.well-known/") and s == 200
                    and '"issuer"' in body and '"authorization_endpoint"' in body):
                # a genuine OIDC/OAuth metadata document — not a catch-all 200
                m = _ISSUER_RE.search(body)
                issuer = m.group(1) if m else ""
                hit = detect_login(issuer) or "oidc"
            else:
                hit = _login_from_probe(h.get("Location") or "", body)
            if hit:
                found[url] = {"idp": hit, "source": path, "issuer": issuer}

        if not found:
            return []
        by_label: dict[str, list] = {}
        for endpoint, ev in found.items():
            by_label.setdefault(ev["idp"], []).append((endpoint, ev))
        asset.tags["login"] = ",".join(sorted(by_label))

        out: list[Finding] = []
        for label, items in sorted(by_label.items()):
            endpoints = [e for e, _ in items]
            issuer = next((ev["issuer"] for _, ev in items if ev.get("issuer")), None)
            out.append(Finding(
                asset=asset.host, lens="auth-posture", severity="low",
                title=f"Authentication surface exposed: {label}",
                attacker_value=("Interactive login / federation endpoint — a credential-spray "
                                "and phishing landing; weaponised if the tenant's federation "
                                "posture allows an MFA bypass (see correlation)."),
                module="lbdetect", passive=False,
                evidence={"login_surface": True, "idp": label, "endpoints": endpoints,
                          "issuer": issuer}))
        return out
