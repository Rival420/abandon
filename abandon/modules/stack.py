"""stack lens — server/product fingerprint. Uses the Server header captured by the
exposure module; a live httpx/curl fingerprinter can be slotted in later."""
from __future__ import annotations

from ..base import Analyzer
from ..models import Asset, Finding


class Stack(Analyzer):
    name = "stack"
    lens = "stack"
    scope = "asset"
    passive = True
    requires = ("server",)

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        server = asset.tags.get("server")
        if not server:
            return []
        return [Finding(asset=asset.host, lens="stack", severity="info",
                        title=f"Stack: {server}", module="stack", passive=True,
                        evidence={"product": server})]
