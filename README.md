# Recon ASM

Stateful, scope-first attack-surface monitoring for authorized bug-bounty programs.

I built Recon ASM to replace a pile of periodic recon scripts with a system that
remembers what it has seen. Instead of repeatedly scanning an entire program, it
keeps durable asset state, identifies meaningful changes, and puts the small set
of items that deserve investigation in one operator-focused interface.

> This is personal research infrastructure, not an autonomous vulnerability
> scanner. Only use it against targets you are explicitly authorized to test.

![Recon ASM overview showing prioritized changes, program health, and active recon](docs/images/overview.webp)

## Why I built it

Traditional recon pipelines are good at producing files and poor at answering the
questions I care about during daily bug-bounty work:

- What appeared since my last session?
- Which web surface changed materially?
- What has already been triaged?
- Is the next action definitely inside the current scope?

Recon ASM treats reconnaissance as a long-lived inventory. PostgreSQL stores the
history, the scheduler creates bounded jobs, workers collect observations, and the
console turns those observations into an investigation queue.

## What it does

- Manages multiple programs with explicit allow and deny rules.
- Imports compatible scope CSV files through a preview-and-publish workflow.
- Performs scheduled passive discovery and lightweight DNS/HTTP validation.
- Tracks assets, web surfaces, endpoints, technologies, and observations over time.
- Detects new and changed surfaces before scheduling deeper work.
- Provides controlled crawling, screenshots, and reviewed Nuclei checks.
- Records plans, jobs, budgets, operator actions, findings, notes, and triage state.
- Keeps scanner credentials and the API bearer token out of browser JavaScript.

The repository ships with one fictional `.test` scope. It is disabled, so a fresh
checkout cannot enqueue traffic by accident.

## Workflow

```mermaid
flowchart LR
    S[Program scope] --> P[Passive discovery]
    P --> D[DNS and HTTP observations]
    D --> DB[(PostgreSQL state)]
    DB --> X{New or changed?}
    X -- No --> W[Keep history]
    X -- Yes --> R[Bounded active plan]
    R --> C[Crawl / screenshot / safe checks]
    C --> T[Triage queue]
    T --> O[Operator decision]
```

PostgreSQL is authoritative for state, jobs, leases, retries, budgets, and audit
history. Redis is only a wake-up mechanism; losing it does not lose or complete a
job. FastAPI is the sole HTTP control boundary, while workers communicate directly
with the state layer rather than depending on the dashboard.

## Daily-use console

The console is designed around the investigation loop rather than around scanner
output. It combines program context, recent changes, surface metadata, endpoints,
findings, and operational controls without requiring direct database or container
access.

![Surface investigation view with HTTP metadata, technologies, and endpoints](docs/images/surface-investigation.webp)

Active actions use a two-step flow: first prepare a plan and inspect its scope,
policy, budget, and estimated impact; then explicitly confirm execution. The same
interface can pause a program, retry or cancel work, update triage, maintain notes,
and publish reviewed scope changes.

![Recon preflight showing scope checks, limits, and explicit execution controls](docs/images/recon-preflight.webp)

The README images are reproducible from deterministic local fixtures and never
contact a target or deployed instance. With system Chromium and ImageMagick
installed, regenerate them with:

```bash
npm --prefix console run capture:readme
```

## Safety model

Recon ASM assumes that program rules and production stability matter more than
coverage. Its defaults are intentionally conservative:

- A deny rule always takes precedence over an allow rule.
- Scope is checked during planning and again before active work.
- The sample program is disabled by default.
- Per-host rate limits, concurrency limits, URL caps, cooldowns, and daily request
  budgets are part of each program definition.
- Nuclei runs only template IDs in the reviewed allowlist; an empty allowlist means
  no Nuclei execution.
- OAST, fuzzing, brute force, credential testing, and automated port scanning are
  disabled by default.
- Scanner subprocesses run with timeouts, cancellation, resource limits, and a
  dedicated unprivileged identity.
- PostgreSQL, Redis, the API, and the console are not intended to be exposed to the
  public Internet. The supplied deployment binds operator access to loopback.
- Every mutation is authenticated and audited; active actions are also policy checked.

These controls reduce risk; they do not replace reading and following each
program's rules.

## Architecture

| Component | Responsibility |
| --- | --- |
| React + TypeScript console | Inventory, investigation, triage, scope, and operations |
| FastAPI and private gateway | Authenticated control API; browser session and CSRF handling |
| Scheduler and importer | Configuration revisions, bounded jobs, and atomic scope updates |
| Worker | Leased execution through the configured scanner stages |
| PostgreSQL | Durable state, history, leases, budgets, and audit records |
| Redis | Bounded worker notifications; never the source of truth |

The worker image contains BBOT, Subfinder, dnsx, httpx, Katana, Gowitness, Naabu,
Nuclei, and Chromium. Their versions and scanner templates are pinned in the
container build for reproducibility.

## Development setup

### Requirements

- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- Node.js 24 and npm
- Docker Engine with Compose v2
- Git

Install the locked dependencies and configure the repository hooks:

```bash
./scripts/bootstrap.sh
./scripts/check.sh fast
```

Run the complete pre-release gate before publishing a change:

```bash
./scripts/check.sh full
```

The full gate also checks OpenAPI drift, the console build, Compose, program
configuration, shell scripts, and PostgreSQL migrations.

## Adding a program

Copy `config/programs/northstar-labs.yaml`, choose a stable slug, and transcribe the
program's published rules exactly. Keep it disabled while reviewing wildcard
boundaries, exclusions, headers, budgets, and feature flags.

Scope can also be imported from the console. The importer validates the file,
shows an add/remove preview, and requires a separate publish action. Existing
program limits, exclusions, headers, features, and schedules are retained when
only the scope is updated.

Do not enable a program until you have confirmed authorization and reviewed its
configuration. Identification headers should only be added when the program rules
permit or require them.

## Deployment

The included Compose and `ops/` layer target a dedicated Linux host. The baseline
uses immutable application images, file-backed secrets, internal Docker networks,
loopback-only operator ports, checksum-verified migrations, deployment receipts,
and automated rollback. It is intentionally more involved than a one-command demo.

Before operating a real deployment, read [the security and recovery runbook](ops/SECURITY.md)
and adapt the host, firewall, backup destination, and access model to your own
environment. Never copy a development `.env`, runtime state, evidence, scope
exports, or secret files into Git.

## Engineering notes

A few implementation choices that mattered most to me:

- **State before scanning.** Decisions are based on previous observations instead
  of treating every run as a blank slate.
- **Scope as policy.** Scope is versioned, validated, and attached to jobs rather
  than passed around as an unstructured target list.
- **PostgreSQL leases.** Job ownership and completion are transactional, which
  makes retries and worker failure explicit.
- **Generated contracts.** The console consumes types generated from the FastAPI
  OpenAPI document, reducing API/UI drift.
- **Safe failure modes.** Empty allowlists disable checks, Redis loss falls back to
  polling, and active work requires policy and budget approval.

## Current limitations

- The deployment model assumes a single trusted operator and an SSH/VPN access
  boundary; it is not a multi-tenant SaaS.
- The supplied console is optimized for desktop use.
- Automated port scanning remains disabled until a program has explicit CIDR and
  policy support.
- Nuclei coverage is deliberately limited to templates reviewed by the operator.
- Passive-source coverage depends on the API credentials configured for BBOT.

## Security and responsible use

Please report software vulnerabilities privately as described in
[SECURITY.md](SECURITY.md). A security issue in this repository is not permission
to test any third-party target, program, or infrastructure.

## License

Released under the [MIT License](LICENSE).
