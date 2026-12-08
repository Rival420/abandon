import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from abandon.correlate import correlate  # noqa: E402
from abandon.models import Asset, Finding  # noqa: E402


def test_topology_plus_stack_correlates():
    asset = "vpn.example.com"
    findings = [
        Finding(asset=asset, lens="topology-leak", severity="medium",
                title="leak", module="decrumb",
                evidence={"backend": "10.1.1.5:443"}),
        Finding(asset=asset, lens="stack", severity="info", title="F5",
                module="stack", evidence={"product": "F5 BIG-IP"}),
    ]
    corr = correlate(findings, [Asset(domain="example.com", host=asset)])
    assert any(c.lens == "correlation" and c.severity == "high" for c in corr)
    assert "10.1.1.5:443" in corr[0].attacker_value


def test_auth_bypass_correlates_critical():
    findings = [
        Finding(asset="example.com", lens="auth-posture", severity="high",
                title="bypass", module="silentsaml",
                evidence={"vulnerable": True, "idp": "ADFS",
                          "active_endpoint": "https://sts/adfs/...usernamemixed"}),
        Finding(asset="owa.example.com", lens="exposure", severity="info", title="exposed"),
    ]
    corr = correlate(findings, [])
    crit = [c for c in corr if c.severity == "critical"]
    assert crit and "WS-Trust" in crit[0].title


def test_login_surface_plus_bypass_correlates():
    findings = [
        Finding(asset="example.com", lens="auth-posture", severity="high", title="bypass",
                module="silentsaml", evidence={"vulnerable": True, "idp": "Okta",
                                               "active_endpoint": "https://sts/.../wsfed"}),
        Finding(asset="portal.example.com", lens="auth-posture", severity="low",
                title="auth surface", module="lbdetect",
                evidence={"login_surface": True, "idp": "adfs",
                          "endpoints": ["https://portal.example.com/adfs/ls/"]}),
    ]
    corr = correlate(findings, [])
    landing = [c for c in corr if c.lens == "correlation" and c.asset == "portal.example.com"]
    assert landing and landing[0].severity == "high"
    assert "spray" in landing[0].title.lower() or "landing" in landing[0].title.lower()


def test_login_surface_without_bypass_is_quiet():
    # a login surface alone must NOT produce a spray-landing correlation
    findings = [Finding(asset="portal.example.com", lens="auth-posture", severity="low",
                        title="auth surface", module="lbdetect",
                        evidence={"login_surface": True, "idp": "adfs"})]
    assert not [c for c in correlate(findings, []) if "spray" in c.title.lower()]


def test_no_spurious_correlation():
    findings = [Finding(asset="a", lens="stack", severity="info", title="x")]
    assert correlate(findings, []) == []
