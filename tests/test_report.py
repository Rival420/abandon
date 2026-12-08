import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from abandon import util  # noqa: E402
from abandon.models import Asset, Finding  # noqa: E402
from abandon.report import to_markdown  # noqa: E402
from abandon.runner import Report  # noqa: E402


def _rep():
    a = Asset(domain="example.com", host="vpn.example.com")
    a.tags["server"] = "NetScaler"
    findings = [
        Finding(asset="vpn.example.com", lens="topology-leak", severity="medium",
                title="netscaler cookie leaks 10.1.1.5:443", attacker_value="pivot target",
                evidence={"backend": "10.1.1.5:443"}, module="decrumb"),
        Finding(asset="example.com", lens="auth-posture", severity="high",
                title="MFA bypass", module="silentsaml"),
    ]
    return Report("example.com", [Asset(domain="example.com"), a], findings)


def test_markdown_report():
    md = to_markdown(_rep())
    assert "# abandon — Attack Surface Report: example.com" in md
    assert "| HIGH | 1 |" in md and "| MEDIUM | 1 |" in md
    assert "netscaler cookie leaks 10.1.1.5:443" in md
    assert "`backend`=10.1.1.5:443" in md
    assert "## Assets (appendix)" in md


def test_markdown_sanitizes_control_bytes():
    r = Report("x.com", [], [Finding(asset="h", lens="stack", severity="info",
               title="Stack: \x1b[31mEVIL", module="m")])
    assert "\x1b" not in to_markdown(r)


def test_markdown_escapes_injection():
    f = Finding(asset="h<x>", lens="stack", severity="info",
                title="Server: <script>alert(1)</script> [x](javascript:1) `code`",
                evidence={"server": "a`b|c*d"}, module="m")
    md = to_markdown(Report("ex.com", [], [f]))
    assert "<script>" not in md and "&lt;script&gt;" in md   # HTML neutralized
    assert "](javascript:" not in md                         # link injection broken
    assert "`code`" not in md                                # stray code span escaped


def test_configure_proxy_and_ua():
    util.configure(rps=5, jitter=0.0, proxy="http://127.0.0.1:8080", user_agent="ab/1")
    assert util.proxy_env()["HTTPS_PROXY"] == "http://127.0.0.1:8080"
    assert util._UA == "ab/1"
    util.pace()                         # must not raise
    util.configure()                    # reset run-wide state
    assert util.proxy_env() == {}


def test_pacer_interval():
    assert abs(util._Pacer(2.0, 0.0).interval - 0.5) < 1e-9
    assert util._Pacer(0, 0).interval == 0.0
