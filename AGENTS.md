# Repository engineering guide

Recon ASM is a stateful, scope-first monitoring platform for authorized bug-bounty
programs. Code, schemas, identifiers, and project documentation are written in
English.

## Architecture map

- `app/api/`: the only HTTP control boundary; applies authentication, scope,
  policy, idempotency, and audit requirements.
- `app/console/` and `console/`: a private gateway and SPA that consume the API.
- `app/workers/` and `src/recon_asm/`: scheduler, workers, and scanner core. They
  do not depend on the API or console.
- `migrations/`: durable PostgreSQL state for jobs, leases, budgets, and audit.
- `ops/`: deployment, verification, backup, roles, and host controls.

When working in a subtree, also apply the closest `AGENTS.md` guidance.

## Invariants

- The API is the only HTTP entry point. The console contains neither secrets nor
  business policy.
- Workers coordinate through PostgreSQL and Redis, never through the API or UI.
- A scope deny always takes precedence over an allow.
- Jobs, leases, budgets, retries, and audit history remain durable in PostgreSQL.
- Published migrations are append-only, idempotent, and compatible with the
  previous image during rollback.
- `pyproject.toml` is the version source of truth. `ASM_IMAGE` identifies an
  immutable image by commit SHA.
- Do not add `TODO`, `FIXME`, `XXX`, or `HACK` markers without a traceable issue
  URL or reference.
- Never commit secrets, runtime state, evidence, backups, scope exports, or console
  build bundles.

## Change workflow

1. Inspect the working tree and identify the affected contracts, invariants, and
   tests before editing.
2. Complete the change across API, UI, migrations, tests, and documentation where
   applicable.
3. Use `scripts/check.sh fast` while iterating and `scripts/check.sh full` before
   release.
4. For UI changes, build the console and verify desktop and laptop layouts,
   including loading, empty, and error states.
5. Review the final diff and keep unrelated work intact.
6. Deploy only when an operator explicitly provides or approves a destination.
   Use the documented `ops/` workflow for that environment; do not improvise
   remote Docker or database sequences.

## Completion criteria

The relevant tests pass, the complete gate passes before release, OpenAPI
generation has no drift, and the build does not modify tracked artifacts. If a
runtime deployment was explicitly requested, verify the expected version, commit
SHA, health, jobs, and logs. Report any skipped validation or operational
limitation directly.
