import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from abandon.models import Asset  # noqa: E402
from abandon.modules.exposure import _lb_vendor, load_shodan_key  # noqa: E402
from abandon.modules.fingerprint import LbFingerprint, detect_lb  # noqa: E402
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


def test_shodan_key_from_env():
    os.environ["SHODAN_API_KEY"] = "ZZZ123"
    try:
        assert load_shodan_key() == "ZZZ123"
    finally:
        del os.environ["SHODAN_API_KEY"]
