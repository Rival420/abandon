import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from abandon.models import Asset  # noqa: E402
from abandon.modules.crtsh import _names_from_rows  # noqa: E402
from abandon.modules.exposure import (  # noqa: E402
    ShodanExposure, _cert_hostnames, _lb_vendor, load_shodan_key)
from abandon.modules.cve import VulnersCve, _parse_vulns, _severity  # noqa: E402
from abandon.modules import fingerprint as fp  # noqa: E402
from abandon.modules.fingerprint import (  # noqa: E402
    LbFingerprint, detect_lb, detect_login, parse_software)
from abandon.modules.topology import TopologyProbe  # noqa: E402


def test_detect_lb_vendors():
    assert detect_lb("", "NS-CACHE-10.0: 152", "", "") == "netscaler"
    assert detect_lb("", "", "/logon/LogonPoint/tmindex.html", "") == "netscaler"
    assert detect_lb("", "", "", "NSC_abc=deadbeef") == "netscaler"
    assert detect_lb("BigIP", "", "", "") == "f5"
    assert detect_lb("", "", "", "BIGipServerp=1.1.0000") == "f5"
    assert detect_lb("", "", "", "sto-id=ABMIGEAK") == "a10"
    assert detect_lb("nginx", "", "", "sessionid=x") is None


def test_exposure_banner_vendor():
    assert _lb_vendor("HTTP/1.1 200\nVia: NS-CACHE-10.0: 1\n") == "netscaler"
    assert _lb_vendor("Set-Cookie: BIGipServerpool=1.1.0000") == "f5"
    assert _lb_vendor("Server: nginx") == ""


def test_topology_probe_only_targets_lb_hosts():
    tp = TopologyProbe()
    assert tp.requires == ("lb",)
    assert not tp.requirements_met(Asset(domain="x.com"))        # no lb tag -> skipped
    a = Asset(domain="x.com", host="vpn.x.com")
    a.tags["lb"] = "netscaler"
    assert tp.requirements_met(a)                                # tagged -> eligible


def test_lbfingerprint_is_active():
    # a live GET must be gated by --authorize, not run in the default passive pass
    assert LbFingerprint().passive is False


def test_detect_login_signatures():
    assert detect_login("https://login.microsoftonline.com/common/oauth2") == "entra"
    assert detect_login("", "Negotiate, Basic") == ""          # auth challenge, no IdP sig
    assert detect_login("https://x/adfs/ls/?wa=wsignin1.0") == "adfs"
    assert detect_login("nothing here") == ""


def test_login_surface_probes_and_tags():
    # root GET redirects to Entra; a well-known endpoint discloses an OIDC issuer.
    lb = LbFingerprint()

    class H(dict):
        def get_all(self, k): return []
    root_headers = H({"Location": "https://login.microsoftonline.com/t/oauth2/authorize"})

    def fake_body(url, timeout=8):
        if url.endswith("/.well-known/openid-configuration"):
            return 200, H(), ('{"issuer":"https://login.microsoftonline.com/TENANT/v2.0",'
                              '"authorization_endpoint":"https://login.microsoftonline.com/..."}')
        return None, H(), ""

    orig_probe, orig_body = fp.http_probe, fp.http_body
    fp.http_probe = lambda url, timeout=8: (302, [], root_headers)
    fp.http_body = fake_body
    try:
        a = Asset(domain="example.com", host="portal.example.com")
        fs = lb.run(a, {})
    finally:
        fp.http_probe, fp.http_body = orig_probe, orig_body
    assert a.tags.get("live") == "true"
    assert "entra" in a.tags.get("login", "")
    surf = [f for f in fs if f.evidence.get("login_surface")]
    assert surf and any(f.evidence.get("idp") == "entra" for f in surf)


def test_login_surface_no_false_positive_on_catchall():
    # a SPA/catch-all that returns 200 with a benign body for EVERY path (incl. the auth
    # paths we probe) must NOT be flagged — the signal keys off the response, not our URL.
    lb = LbFingerprint()

    class H(dict):
        def get_all(self, k): return []

    orig_probe, orig_body = fp.http_probe, fp.http_body
    fp.http_probe = lambda url, timeout=8: (200, [], H({"Server": "nginx"}))
    fp.http_body = lambda url, timeout=8: (200, H(), "<!doctype html><title>App</title>")
    try:
        a = Asset(domain="example.com", host="spa.example.com")
        fs = lb.run(a, {})
    finally:
        fp.http_probe, fp.http_body = orig_probe, orig_body
    assert "login" not in a.tags
    assert not [f for f in fs if f.evidence.get("login_surface")]


def test_login_surface_ignores_self_redirect_echo():
    # probing /oauth2/authorize -> server 301s to normalise the SAME-host path; the
    # Location echoes "/oauth2/authorize" but points to no foreign IdP -> must NOT flag.
    lb = LbFingerprint()

    class H(dict):
        def get_all(self, k): return []

    def body(url, timeout=8):
        loc = url.rstrip("?wa=wsignin1.0") + "/"          # self-redirect, same host
        return 301, H({"Location": loc}), ""

    orig_probe, orig_body = fp.http_probe, fp.http_body
    fp.http_probe = lambda url, timeout=8: (200, [], H({"Server": "nginx"}))
    fp.http_body = body
    try:
        a = Asset(domain="example.com", host="app.example.com")
        fs = lb.run(a, {})
    finally:
        fp.http_probe, fp.http_body = orig_probe, orig_body
    assert "login" not in a.tags
    assert not [f for f in fs if f.evidence.get("login_surface")]


def test_parse_software():
    sw = parse_software("Microsoft-IIS/10.0", "ASP.NET")
    assert {"product": "internet_information_services", "version": "10.0",
            "vendor": "microsoft"} in sw
    assert parse_software("nginx/1.18.0")[0]["product"] == "nginx"
    assert parse_software("cloudflare") == []          # no version -> nothing


def test_cve_parse_and_severity():
    res = {"fixed_version": "1.30.7", "vulnerabilities": [
        {"cvelist": ["CVE-2023-44487"], "title": "Rapid Reset",
         "cvss3": {"cvssV31": {"baseScore": 7.5}}, "epss": [{"epss": 0.99999}],
         "exploitation": {"wildExploited": True}}]}
    v = _parse_vulns(res)[0]
    assert v["cve"] == "CVE-2023-44487" and v["kev"] is True and v["cvss"] == 7.5
    assert _severity(7.5, True) == "critical"          # KEV always critical
    assert _severity(7.5, False) == "high" and _severity(4.0, False) == "medium"


def _mk(cve, score, epss, kev):
    return {"cvelist": [cve], "title": cve, "cvss3": {"cvssV31": {"baseScore": score}},
            "epss": [{"epss": epss}], "exploitation": {"wildExploited": kev}}


def test_cve_prioritizes_and_summarizes():
    c = VulnersCve()
    os.environ["VULNERS_API_KEY"] = "x"
    # one batched result with input echoed back, vulners-shaped vulns
    c._audit_batch = lambda software, key: [{
        "input": {"product": "nginx", "version": "1.18.0", "vendor": "nginx"},
        "fixed_version": "9",
        "vulnerabilities": [_mk("CVE-A", 5.0, 0.9, True), _mk("CVE-B", 8.0, 0.1, False),
                            _mk("CVE-C", 3.0, 0.0, False)]}]
    a = Asset(domain="x.com")
    a.tags["software"] = [{"product": "nginx", "version": "1.18.0", "vendor": "nginx"}]
    try:
        fs = c.run(a, {})
    finally:
        del os.environ["VULNERS_API_KEY"]
    sev = {f.evidence.get("cve"): f.severity for f in fs if f.evidence.get("cve")}
    assert sev["CVE-A"] == "critical" and sev["CVE-B"] == "high" and "CVE-C" not in sev
    assert any("+1 more lower-priority" in f.title for f in fs)


def test_parse_software_fanout_capped():
    banner = " ".join(f"prod{i}/1.{i}" for i in range(30))
    assert len(parse_software(banner)) <= 10          # attacker can't drive unbounded queries


def test_crtsh_names_dewildcard_and_filter():
    rows = [{"common_name": "*.example.com", "name_value": "a.example.com\nb.example.com"},
            {"common_name": "c.example.com", "name_value": "admin@example.com"}]
    names = _names_from_rows(rows)
    assert names == {"example.com", "a.example.com", "b.example.com", "c.example.com"}
    assert not any("@" in n for n in names)          # email rows dropped


def test_cert_hostnames_mines_cn_and_san_in_domain():
    m = {"ssl": {"cert": {
        "subject": {"CN": "vpn.example.com"},
        "extensions": [{"name": "subjectAltName",
                        "data": "DNS:vpn.example.com, DNS:old.example.com, DNS:evil.com"}]}}}
    hosts = _cert_hostnames(m, "example.com")
    assert "vpn.example.com" in hosts and "old.example.com" in hosts
    assert "evil.com" not in hosts                   # off-domain SAN excluded


def test_shodan_emits_cert_hosts_and_dedupes():
    s = ShodanExposure()
    os.environ["SHODAN_API_KEY"] = "x"
    # one match, two queries -> same hosts; must dedupe by host:port. The match's banner
    # carries an LB persistence cookie for the IP it was scanned on.
    match = {"ip_str": "1.2.3.4", "port": 443, "hostnames": ["a.example.com"],
             "data": "Set-Cookie: NSC_wxyz=0a0b0c0d",
             "ssl": {"cert": {"subject": {"CN": "b.example.com"}}}}
    s._search = lambda key, q: [match]
    try:
        by_host = {a.host: a for a in s.enumerate("example.com")}
    finally:
        del os.environ["SHODAN_API_KEY"]
    assert set(by_host) == {"a.example.com", "b.example.com"}   # PTR host + cert-CN host, no dup
    # evidence-spoofing guard: the scanned IP's cookie/LB tags attach ONLY to the resolved
    # host, never to the cert-mined host (which merely appeared in a SAN/CN).
    assert "set_cookie" in by_host["a.example.com"].tags
    assert by_host["a.example.com"].tags.get("lb") == "netscaler"
    assert "set_cookie" not in by_host["b.example.com"].tags
    assert "lb" not in by_host["b.example.com"].tags
    assert by_host["b.example.com"].tags.get("provenance") == "shodan-cert"


def test_shodan_key_from_env():
    os.environ["SHODAN_API_KEY"] = "ZZZ123"
    try:
        assert load_shodan_key() == "ZZZ123"
    finally:
        del os.environ["SHODAN_API_KEY"]


def test_vulners_key_from_env():
    from abandon.modules.cve import load_vulners_key
    os.environ["VULNERS_API_KEY"] = "VK123"
    try:
        assert load_vulners_key() == "VK123"
    finally:
        del os.environ["VULNERS_API_KEY"]
