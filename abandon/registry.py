"""Default module set. Order is informational; the runner sequences by kind."""
from __future__ import annotations


def default_modules() -> list:
    from .modules.authposture import AuthPosture
    from .modules.crtsh import CrtShSubdomains
    from .modules.cve import VulnersCve
    from .modules.exposure import ShodanExposure
    from .modules.fingerprint import LbFingerprint
    from .modules.stack import Stack
    from .modules.subdomains import Subfinder
    from .modules.topology import TopologyDecode, TopologyProbe

    return [
        Subfinder(), CrtShSubdomains(), ShodanExposure(),   # enumerators (passive)
        LbFingerprint(), Stack(), VulnersCve(),  # baseline analyzers (passive)
        AuthPosture(),                         # USP — auth posture (passive)
        TopologyDecode(),                      # USP — topology leak (passive)
        TopologyProbe(),                       # USP — topology leak (ACTIVE, gated to LB hosts)
    ]
