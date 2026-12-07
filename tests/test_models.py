import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from abandon.models import Asset, Finding, sev_rank  # noqa: E402


def test_asset_defaults():
    a = Asset(domain="example.com")
    assert a.host == "example.com"
    assert a.url == "https://example.com"
    assert a.key == "example.com:443"


def test_asset_explicit_host():
    a = Asset(domain="example.com", host="vpn.example.com", port=8443)
    assert a.url == "https://vpn.example.com"
    assert a.key == "vpn.example.com:8443"


def test_finding_roundtrip():
    f = Finding(asset="h", lens="topology-leak", severity="medium", title="t")
    d = f.to_dict()
    assert d["lens"] == "topology-leak" and d["passive"] is True


def test_sev_rank_order():
    assert sev_rank("critical") > sev_rank("high") > sev_rank("info")
