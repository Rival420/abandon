"""auth-posture lens — federation / WS-Trust MFA-bypass susceptibility via silentsaml.

Passive: silentsaml `discover` only reads Microsoft getuserrealm/OIDC + public IdP
metadata. No credentials, no auth attempt.
"""
from __future__ import annotations

from ..base import Analyzer
from ..models import Asset, Finding
from ..util import resolve_tool, run_json


class AuthPosture(Analyzer):
    name = "authposture"
    lens = "auth-posture"
    scope = "domain"
    passive = True

    def available(self) -> bool:
        return resolve_tool("silentsaml") is not None

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        cmd = resolve_tool("silentsaml")
        if not cmd:
            return []
        data = run_json(cmd + ["discover", "-u", f"probe@{asset.domain}"], timeout=45)
        if not isinstance(data, dict):
            return []
        ns = data.get("namespace_type", "Unknown")
        vuln = bool(data.get("vulnerable"))
        ev = {"namespace_type": ns, "idp": data.get("idp"),
              "tenant_id": data.get("tenant_id"),
              "active_endpoint": data.get("active_endpoint"), "vulnerable": vuln}
        if vuln:
            sev = "high"
            title = f"Federation MFA-bypass path open ({data.get('idp', 'federated IdP')})"
            av = ("Active WS-Trust endpoint present — one credential mints Entra tokens with no "
                  "MFA (amr=pwd); FOCI-swap then reaches Graph/Exchange/SharePoint/ARM.")
        elif ns.lower() == "managed":
            sev = "info"
            title = "Entra tenant is Managed (no WS-Trust bypass)"
            av = ("Cloud-native auth; the active WS-Trust MFA-bypass path is absent. "
                  "Legacy ROPC may still warrant a separate (authorized) check.")
        else:
            sev = "info"
            title = f"Federation posture: {ns}"
            av = "No active WS-Trust endpoint resolved for this domain."
        return [Finding(asset=asset.domain, lens="auth-posture", severity=sev, title=title,
                        attacker_value=av, module="silentsaml", passive=True, evidence=ev)]
