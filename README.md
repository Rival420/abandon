<p align="center">
  <img src="static/abandon-banner.png" alt="abandon — find what you abandoned" width="100%">
</p>

<p align="center">
  <em>Find what you abandoned — the attack surface you forgot you had.<br>
  Give it a domain; get back what an attacker would actually go for, not scanner noise.</em>
</p>

<p align="center">
  <a href="https://github.com/Rival420/abandon/actions/workflows/ci.yml"><img src="https://github.com/Rival420/abandon/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-blue" alt="python 3.9+">
  <img src="https://img.shields.io/badge/core-zero--dependency-brightgreen" alt="zero dependencies">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT">
</p>

> [!WARNING]
> **Authorized use only.** `abandon` is reconnaissance tooling. Passive modules query public
> datasets (Shodan, Microsoft realm metadata) and don't touch the target. **Active modules
> (live probing) only run under `--authorize` and against a scope you own or are contracted to
> test.** You are responsible for staying in scope and in the law.

---

## Why

Scanners give you a flat list of ports and CVEs. A defender cares about a different question:
**what's the path an attacker actually takes?** `abandon` runs real-finding *lenses* and —
critically — **correlates them** into attacker‑ROI‑ranked narratives.

The commodity lenses (subdomains, stack, CVE) are thin adapters over existing tools. The moat is
two things:

1. **Special modules built from real findings** — [`decrumb`](https://github.com/Rival420/decrumb)
   (load‑balancer persistence cookie → internal backend IP leak) and
   [`silentsaml`](https://github.com/Rival420/silentsaml) (WS‑Trust → Entra **MFA‑bypass**
   susceptibility).
2. **The correlation layer** — a scanner lists; `abandon` *reasons* across lenses on the same
   asset: *"F5 on `vpn.corp` leaks internal `10.1.1.5:443` + the tenant is federated with an active
   WS‑Trust endpoint → one credential + one pivot target."* It also names the exact doorway:
   *"`portal.corp` exposes an ADFS login surface **and** the tenant has an active WS‑Trust
   endpoint → spray here, bypass MFA."*

## Install

```bash
git clone https://github.com/Rival420/abandon.git
cd abandon && pip install -e .
# optional external tools unlock more lenses:
pipx install decrumb silentsaml           # the USP modules
#   subfinder on PATH                       # subdomain enum
abandon config --set-shodan-key           # store the Shodan key 0600 (no key on a CLI)
#   export VULNERS_API_KEY=...              # CVE lens
```
Core is **zero‑dependency** (stdlib only). Every module **no‑ops gracefully** when its backend/key
is absent — run `abandon modules` to see what's live.

## Quickstart

```bash
abandon recon example.com                  # passive only (safe, OSINT)
abandon recon example.com --json           # machine-readable
abandon modules                            # which lenses are available here
abandon recon example.com --authorize example.com   # enable ACTIVE probing (in-scope)
```

Example (passive):
```
# abandon — attack surface: example.com
🟠 HIGH     correlation   vpn.example.com
    Internal backend exposed behind F5 BIG-IP
    ↳ F5 BIG-IP on vpn.example.com leaks its internal backend 10.1.1.5:443; map the segment and pivot.
⚪ INFO     auth-posture  example.com
    Entra tenant is Managed (no WS-Trust bypass)
```

## Modules

| Lens | Module | Kind | Backend |
|---|---|---|---|
| exposure | `shodan` | enumerator (passive) | key via `config`/env/file — `hostname:` **+ `ssl.cert.subject.cn:` + cert CN/SAN mining** |
| exposure | `crtsh` | enumerator (passive) | Certificate Transparency (crt.sh) — **no key**, finds forgotten hosts DNS brute-force misses |
| exposure | `subfinder` | enumerator (passive) | `subfinder` on PATH |
| stack / auth | `lbdetect` | analyzer (**active**) | 1 GET → LB vendor + product/version **+ interactive login/federation surface** (probes OIDC/OAuth/ADFS discovery in completeness mode) |
| stack | `stack` | analyzer (passive) | raw Server header from exposure |
| cve | `cve` | analyzer (passive) | Vulners: version → **KEV/critical CVEs** (needs key) |
| **topology-leak** | `topology-decode` | analyzer (passive) | **decrumb** (decode captured cookie) |
| **topology-leak** | `topology-probe` | analyzer (**active**) | **decrumb** `--auto` (gated) |
| **auth-posture** | `authposture` | analyzer (passive) | **silentsaml** `discover` |

## Autonomous LB → internal-IP leak

`lbdetect` fingerprints each host (one GET) and tags NetScaler/F5/A10 edges; the active
`topology-probe` then runs **decrumb only on those tagged hosts** — so `abandon recon <domain>
--authorize <domain>` autonomously finds load-balancer internal-backend leaks with no manual
targeting. (decrumb is gated to LB hosts, so it never hammers unrelated subdomains.)

## Secure API keys (Shodan, Vulners)

Never put a key on a command line. `abandon config --set-shodan-key` / `--set-vulners-key` read
from the matching env var or a hidden prompt and write `~/.config/abandon/<svc>.key` (mode `0600`);
the lenses load from there, or `$SHODAN_API_KEY` / `$VULNERS_API_KEY`, or
`$ABANDON_SHODAN_KEY_FILE` / `$ABANDON_VULNERS_KEY_FILE`.

**In a container**, pass keys through *by name* (value stays out of the command / shell history):
```bash
read -rs SHODAN_API_KEY; read -rs VULNERS_API_KEY; export SHODAN_API_KEY VULNERS_API_KEY
docker exec -e SHODAN_API_KEY -e VULNERS_API_KEY -w /opt/abandon ctr \
  python3 -m abandon.cli recon example.com --authorize example.com
# or persist them 0600 inside the container, once:
docker exec -i -e VULNERS_API_KEY ctr python3 -m abandon.cli config --set-vulners-key
```

## Reports & politeness

```bash
abandon recon example.com --authorize example.com --format md   --out report.md    # client deliverable (Markdown)
abandon recon example.com --authorize example.com --format html --out report.html  # styled, self-contained HTML
abandon recon example.com --authorize example.com --rps 2 --jitter 0.5          # polite pacing
abandon recon example.com --authorize example.com --proxy http://127.0.0.1:8080 # via Caido/Burp
abandon recon example.com --user-agent "acme-pentest/1.0"
```
- **`--format text|json|md|html`** + **`--out <file>`** — Markdown and HTML are ranked,
  client-ready reports (severity summary, per-finding evidence + "why it matters", asset
  appendix); HTML is a self-contained, dark-themed single file you open in a browser or attach.
- **`--rps` / `--jitter`** rate-limit active probing so you don't hammer client infra.
- **`--proxy`** routes abandon's own requests **and** the subprocess tools (decrumb/silentsaml,
  via proxy env vars) — log the whole run through an intercept proxy.

## Authorization model

Baked into the runner, not left to each module:
- `recon <domain>` runs **passive modules only** by default.
- Active modules declare `passive = False` and **only execute** when `--authorize <scope>` is
  passed **and** the asset is inside that scope. A scanner you can safely point at OSINT‑only.

## Architecture

```
domain
  → enumerate   (subdomains, crt.sh, shodan)            passive, once — widest net
  → analyze ↻   (stack → cve, topology, auth, probe)    fixpoint: a host a probe discovers
       ▲____________ absorb discovered hosts ___________│ (redirect → new in-domain host)
                                                          re-enters; bounded by max rounds
                                                          + a hard asset cap (attacker-safe)
  → correlate   (chain lenses → attack-path findings)   ← the moat
  → report      (ranked by attacker ROI + full inventory)
```
Enumerate-before-analyze is the right ordering (you can't analyse an unknown asset), but it
runs the *analysis* to a **fixpoint**: an asset discovered mid-analysis (e.g. a redirect to a
new in-domain host) is folded back in and analysed too. Enumerators are **not** re-run per host
(they already expand from the root domain); only analysis iterates. Active modules still run
only under `--authorize` and in-scope, and absorbed hosts are scope-filtered + globally capped,
so attacker-controlled redirects can neither escape scope nor inflate the work.
Add a lens by subclassing `Enumerator` or `Analyzer` (`abandon/base.py`) and registering it in
`abandon/registry.py`. Integration with external tools is **subprocess + JSON**, so each tool stays
independently versioned and publishable.

## Roadmap

- live stack/version fingerprint (httpx/nuclei) to light up the CVE lens
- more correlation rules (exposed GlobalProtect/NetScaler + known‑CVE → prioritized edge)
- per‑run diffing ("what newly surfaced")

## Development

```bash
pip install -e ".[dev]"
ruff check . && pytest -q
```

## License

MIT — see [LICENSE](LICENSE). Built as the orchestration layer over `decrumb` + `silentsaml`.
