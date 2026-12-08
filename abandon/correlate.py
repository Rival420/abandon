"""Correlation layer — chain single-lens findings into attack-path narratives.

This is abandon's differentiator: a scanner lists; abandon reasons across lenses on the
same asset (and across the domain) to say what an attacker would actually do next.
Rules are intentionally small and composable — add more as modules grow.
"""
from __future__ import annotations

from .models import Finding, sev_rank


def _by_asset(findings: list[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for f in findings:
        out.setdefault(f.asset, []).append(f)
    return out


def correlate(findings: list[Finding], assets) -> list[Finding]:
    out: list[Finding] = []
    per = _by_asset(findings)

    # Rule 1: internal-topology leak behind an identified LB/edge  -> pivot target
    for asset, fs in per.items():
        leak = next((f for f in fs if f.lens == "topology-leak" and not f.severity == "info"), None)
        stack = next((f for f in fs if f.lens == "stack"), None)
        if leak and stack:
            backend = leak.evidence.get("backend") or leak.evidence.get("ip")
            out.append(Finding(
                asset=asset, lens="correlation", severity="high",
                title=f"Internal backend exposed behind {stack.evidence.get('product', 'load balancer')}",
                attacker_value=(f"{stack.evidence.get('product', 'The edge')} on {asset} leaks its "
                                f"internal backend {backend}; map the internal segment and pivot."),
                evidence={"backend": backend, "edge": stack.evidence.get("product"),
                          "from": [leak.module, stack.module]},
                module="correlate", passive=leak.passive and stack.passive))

    # Rule 2: federation MFA-bypass path open + any internet-exposed asset -> account takeover path
    auth = next((f for f in findings
                 if f.lens == "auth-posture" and f.evidence.get("vulnerable")), None)
    if auth:
        exposed = sorted({f.asset for f in findings if f.lens in ("exposure", "stack")})
        out.append(Finding(
            asset=auth.asset, lens="correlation", severity="critical",
            title="Credential -> cloud-token path open (WS-Trust MFA bypass + live exposure)",
            attacker_value=("Federation exposes an active WS-Trust endpoint (MFA bypass); a single "
                            "phished/sprayed credential mints Entra tokens for "
                            + (", ".join(exposed[:3]) + ("…" if len(exposed) > 3 else "") or "the tenant")
                            + "."),
            evidence={"idp": auth.evidence.get("idp"), "endpoint": auth.evidence.get("active_endpoint"),
                      "exposed_assets": exposed},
            module="correlate", passive=True))

    # Rule 3: an interactive login surface on a specific host + a vulnerable federation
    # posture -> that host is a concrete credential-spray/phishing landing that bypasses
    # MFA. Rule 2 states the tenant-wide path; this names the exact doorway to spray.
    if auth:
        logins = [f for f in findings
                  if f.lens == "auth-posture" and f.evidence.get("login_surface")]
        for lf in logins:
            idp = lf.evidence.get("idp", "login")
            out.append(Finding(
                asset=lf.asset, lens="correlation", severity="high",
                title=f"Credential-spray landing into MFA-bypassable tenant ({idp})",
                attacker_value=(f"{lf.asset} exposes an interactive {idp} surface; the tenant's "
                                "active WS-Trust endpoint means a single sprayed/phished "
                                "credential here mints Entra tokens with no MFA."),
                evidence={"idp": idp, "endpoints": lf.evidence.get("endpoints"),
                          "ws_trust_endpoint": auth.evidence.get("active_endpoint"),
                          "from": [lf.module, auth.module]},
                module="correlate", passive=lf.passive))

    out.sort(key=lambda f: sev_rank(f.severity), reverse=True)
    return out
