"""abandon — a defender's-perspective attack-surface framework.

Give it a domain; it runs real-finding lenses (exposure, stack, CVE, internal-topology
leak, auth-posture) — passive by default, active steps gated behind --authorize — and
correlates them into a prioritised, attacker-ROI-ranked report.

The commodity lenses are thin adapters over existing tools; the differentiator is the
special modules (decrumb, silentsaml) plus the correlation layer.
"""
__version__ = "0.1.0"
