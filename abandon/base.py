"""Module contracts: Enumerator (expands assets) and Analyzer (produces findings)."""
from __future__ import annotations

from abc import ABC, abstractmethod

from .models import Asset, Finding


class Module(ABC):
    name: str = "module"
    lens: str = "exposure"
    passive: bool = True              # active modules only run under --authorize

    def available(self) -> bool:
        """Whether this module's backend (tool/key) is present. No-ops if False."""
        return True


class Enumerator(Module):
    """Expands the asset set for a domain (subdomains, exposed hosts)."""

    @abstractmethod
    def enumerate(self, domain: str) -> list[Asset]:
        ...


class Analyzer(Module):
    """Analyses an asset (or the whole domain) and yields findings."""
    scope: str = "asset"              # "asset" (per host) | "domain" (once per domain)
    requires: tuple = ()              # asset.tags keys that must be present to run

    @abstractmethod
    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        ...

    def requirements_met(self, asset: Asset) -> bool:
        return all(k in asset.tags for k in self.requires)
