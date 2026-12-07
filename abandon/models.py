"""Core data model: assets, findings, severity, lenses."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

# Defender lenses — what an attacker actually cares about, not a scanner's categories.
LENSES = ("exposure", "stack", "cve", "topology-leak", "auth-posture", "correlation")

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def sev_rank(sev: str) -> int:
    return _SEV_RANK.get(sev, 0)


@dataclass
class Asset:
    """A thing we can analyse: a host/subdomain of the target domain."""
    domain: str                       # the root domain under assessment
    host: str = ""                    # specific hostname (defaults to domain)
    ip: str = ""
    port: int = 443
    url: str = ""
    tags: dict = field(default_factory=dict)  # stack hints, captured cookies, etc.

    def __post_init__(self):
        if not self.host:
            self.host = self.domain
        if not self.url:
            self.url = f"https://{self.host}"

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class Finding:
    """One defender-relevant observation."""
    asset: str                        # host / domain / ip it concerns
    lens: str                         # one of LENSES
    severity: str                     # info|low|medium|high|critical (defender-ranked)
    title: str
    attacker_value: str = ""          # WHY it matters — the one-sentence defender read
    evidence: dict = field(default_factory=dict)
    module: str = ""
    passive: bool = True

    def to_dict(self) -> dict:
        return asdict(self)
