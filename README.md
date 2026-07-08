# saasmap

Third-party SaaS / tenant enumeration from a single domain.

Give `saasmap` a domain (e.g. `acme.com`) and it discovers which third-party
services the organization uses — Slack, GitHub, Google Workspace, Microsoft 365 /
Entra ID, Atlassian, Zendesk, Okta, Zoom, Salesforce, … — by inferring the
existence of tenants/subdomains and querying public discovery endpoints.

Written in Go (fast, single static binary). Providers are **data, not code**:
each detector is described in a YAML file, so adding a new SaaS means writing a
YAML — no recompilation of logic.

> ⚠️ **Scope / ethics.** saasmap only queries **public, intentional discovery
> endpoints** (Certificate Transparency logs, DNS records, unauthenticated
> tenant/realm-discovery APIs). It never attempts authentication, credential
> guessing, authentication bypass, or exploitation of any kind. It is meant for
> asset inventory, attack-surface mapping, and authorized security assessments.

---

## Install

Requires Go 1.22+.

```bash
# from the repo root
go build -o saasmap .
# or install into $GOBIN
go install github.com/caioluders/saasmap@latest
```

The provider YAMLs are embedded into the binary, so it runs stand-alone.

## Usage

```bash
# passive (default): CT logs + DNS + public discovery endpoints only
saasmap scan acme.com

# active: also brute-forces tenant subdomains and runs active HTTP probes
saasmap scan acme.com --active

# restrict to specific providers
saasmap scan acme.com --active --providers slack,github,atlassian

# machine-readable output
saasmap scan acme.com --active --json out.json --csv out.csv

# list everything the binary knows how to detect
saasmap providers

# silent: print only the found URLs, one per line (pipe-friendly)
saasmap scan acme.com --active --silent
```

While a scan runs, a live progress line is shown on stderr (`⠹ scanning
acme.com [active] — 12/21 checked, 4 found`) and then cleared. Each detected
service is reported as a single copyable link:

```
saasmap  domain=discord.com  org=-  mode=active  providers=9  detected=6

PROVIDER          STATUS       LINK
atlassian         ● detected   https://discord.atlassian.net
github            ● detected   https://github.com/discord
google_workspace  ● detected   https://www.google.com/a/discord.com
salesforce        ● detected   https://discord.my.salesforce.com
slack             ● detected   https://discord.slack.com
zendesk           ● detected   https://discord.zendesk.com
gitlab            ○ not found
microsoft365      ○ not found
zoom              ○ not found
```

The progress line only appears on a terminal, so piping or redirecting output
stays clean. `--json`/`--csv` capture the same links (JSON additionally keeps the
full evidence map).

### Modes

| Mode                 | What runs                                                                 |
|----------------------|---------------------------------------------------------------------------|
| `--passive` (default)| Certificate Transparency (crt.sh), DNS lookups, and public discovery endpoints that don't require guessing tenant names. No aggressive brute forcing. |
| `--active`           | Everything in passive **plus** subdomain/tenant brute forcing and active HTTP probes. |

The mode used is always printed in the output header.

### Key flags (`scan`)

| Flag | Default | Description |
|------|---------|-------------|
| `--org NAME` | domain label | Org-name hint used to generate tenant candidates. |
| `--wordlist PATH` | – | Extra tenant candidates, one per line. |
| `--concurrency N` | 50 | Max concurrent operations (`asyncio`-style semaphore). |
| `--timeout N` | 10 | Per-request timeout, seconds. |
| `--retries N` | 2 | Retries per request (exponential backoff). |
| `--host-delay MS` | 0 | Minimum gap between requests to the same host. |
| `--resolvers a,b` | 1.1.1.1, 8.8.8.8, 9.9.9.9 | DNS resolvers (`ip[:port]`), tried with fallback. |
| `--user-agent S` | `saasmap/0.1 …` | Custom User-Agent. |
| `--providers-dir DIR` | – | Load extra/override provider YAMLs from a directory at runtime. |
| `--json PATH` / `--csv PATH` | – | Also write results to a file. |
| `--silent` | off | Print only the found URLs, one per line (no table, header, spinner, or messages) — pipe-friendly. |
| `-v` | off | Also print CT-discovered hostnames. |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | At least one provider detected. |
| `1` | Ran successfully, nothing detected. |
| `2` | Usage error (bad arguments). |
| `3` | Fatal error (provider load / output write). |

Useful in pipelines, e.g. `saasmap scan acme.com --active && notify …`.

## Detection techniques

1. **Certificate Transparency** (`ct`) — queries crt.sh for `%.<domain>` and
   collects the org's hostnames. Providers match those hostnames with regexes
   (e.g. an exposed `okta.acme.com` / `sso.acme.com` implies Okta). Passive.
2. **DNS** (`dns`) — inspects records such as MX (e.g. `aspmx.l.google.com`
   ⇒ Google Workspace). Passive.
3. **HTTP probe** (`http_probe`) — hits a public discovery endpoint and matches
   the response. Examples shipped:
   - Microsoft 365 / Entra ID via `login.microsoftonline.com`'s GetUserRealm
     (`account_type` = Managed/Federated) and the OpenID Connect metadata
     (tenant GUID).
   - GitHub org via the public `api.github.com/orgs/{org}` API.
4. **Subdomain / tenant probing** (`subdomain`) — generates tenant candidates
   (domain label + org name + optional wordlist) and confirms them by DNS
   resolution or an HTTP probe. Active.

**Avoiding false positives.** Two classes of false positive are handled
explicitly:

- **Wildcard DNS.** Several SaaS domains (`*.slack.com`, `*.zendesk.com`,
  `*.atlassian.net`, `*.okta.com`) resolve *any* name, so a bare DNS answer
  proves nothing. Those providers confirm over HTTP against a tenant-specific
  signal instead. Domains that are *not* wildcard (`*.zoom.us`,
  `*.my.salesforce.com`, `*.service-now.com`) use DNS resolution directly.
- **Deactivated / deleted tenants.** A tenant that once existed but is now gone
  must not count. saasmap keys on the *live* signal: an active Atlassian site
  redirects to login (302) or serves the app (200) while a deactivated one
  returns 503; an active Slack workspace 302-redirects to its
  `*.enterprise.slack.com` URL while a deleted one returns 200 ("Workspace
  Deleted") and a never-existed one returns 404; an active Zendesk redirects to
  `/hc` while a closed one goes to `help-center-closed`.

A remaining, inherent limitation: a *live* tenant whose name collides with the
target's label may belong to a different organization. Treat guessed
tenant hits (name from the domain label / `--org`) as leads, not proof.

## Shipped providers

`saasmap providers` lists them. The 21 examples cover all four techniques and
these categories: productivity, identity, development, support, ITSM,
communication, video, CRM, status.

| Provider | Category | Technique | Mode |
|----------|----------|-----------|------|
| google_workspace | productivity | dns | passive |
| microsoft365 | productivity | http_probe | passive |
| microsoft_entra_tenant | identity | http_probe | passive |
| okta | identity | ct | passive |
| okta_tenant | identity | subdomain | active |
| auth0 | identity | subdomain | active |
| github | development | http_probe | passive |
| gitlab | development | http_probe | passive |
| bitbucket | development | http_probe | passive |
| atlassian | development | subdomain | active |
| zendesk | support | subdomain | active |
| freshdesk | support | subdomain | active |
| happyfox | support | subdomain | active |
| kayako | support | subdomain | active |
| intercom | support | http_probe | active |
| servicenow | itsm | subdomain | active |
| freshservice | itsm | subdomain | active |
| slack | communication | subdomain | active |
| zoom | video | subdomain | active |
| salesforce | crm | subdomain | active |
| statuspage | status | subdomain | active |

**Ticketing / help desk / ITSM.** Jira & Jira Service Management (Cloud) are
covered by the `atlassian` provider (same `*.atlassian.net` host); the rest of
the ticketing stack is `zendesk`, `freshdesk`, `freshservice`, `servicenow`,
`happyfox`, `kayako`, and `intercom`.

## Adding a new provider

Drop a YAML file in `internal/provider/defs/` (embedded at build time) **or** in
a directory you pass with `--providers-dir` (loaded at runtime, no rebuild — a
same-named file overrides the embedded one).

Minimal schema:

```yaml
name: acme_saas            # required, unique slug
display_name: Acme SaaS    # optional
category: productivity     # optional, informational
link: "https://{domain}"   # optional canonical link shown in output
description: >             # optional
  What this detects and how.
mode: passive | active     # minimum scan intensity (default passive)
technique: ct | subdomain | http_probe | dns   # required

# --- technique: subdomain ---
subdomain_template: "{tenant}.acme-saas.com"   # must contain {tenant}
tenant_sources: [domain_label, org_name, wordlist]
resolve: dns | http        # confirm by DNS resolution or HTTP probe
probe_path: "/health"      # path used when resolve=http (default "/")

# --- technique: ct ---
ct_match:                  # regexes matched against CT hostnames
  - "\\.acme-saas\\.com$"

# --- technique: http_probe ---
probe:
  method: GET
  url: "https://discover.acme-saas.com/realm/{domain}"
  headers: { Accept: application/json }
  body: null               # for POST bodies; supports templates

# --- technique: dns ---
dns:
  record_type: MX          # A|AAAA|MX|TXT|NS|CNAME
  match: ["\\.acme-saas\\.com$"]

# --- success signals (http_probe & subdomain-http) ---
success_signals:
  match: any | all         # default any (OR); all = every group must pass
  status_codes: [200, 302]
  redirect_patterns: ["acme-saas\\.com/app"]   # regex over Location
  body_regex: ["\"active\"\\s*:\\s*true"]   # body MUST match one of these
  body_absent: ["Workspace Deleted"]         # body must match NONE (negative signal)
  json:                                          # dotted paths ($.a.b[0].c)
    - path: "$.tenantId"
      exists: true
      extract_as: tenant_id     # capture as evidence
    - path: "$.status"
      equals: "active"          # exact (case-insensitive) assertion

evidence_fields: [tenant, host]   # documentation of what evidence to expect
notes: "Public discovery endpoint only."
references: ["https://docs.acme-saas.com/"]
```

Template variables available: `{domain}`, `{label}` (first DNS label),
`{org}`, `{email}` (`admin@{domain}`), and `{tenant}` (subdomain candidates).

## Development

```bash
go test ./...     # all tests are network-free (fake HTTP transport + DNS resolver)
go vet ./...
gofmt -l .
```

Project layout:

```
main.go                       entrypoint
internal/model                schema + result types
internal/provider             YAML loader + validation (defs/ embedded)
internal/httpx                retrying, rate-limited HTTP client
internal/dnsx                 async DNS resolver with fallback
internal/ratelimit            global semaphore + per-host spacing
internal/detect               the four detectors + signal evaluation
internal/engine               concurrent orchestration
internal/output               table / JSON / CSV
internal/cli                  argument parsing and commands
```
