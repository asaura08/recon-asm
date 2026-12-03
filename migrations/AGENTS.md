# Migration guidelines

- Published migrations are immutable and append-only. Use the next three-digit
  prefix without gaps.
- Every migration runs inside the transaction and lock managed by
  `ops/apply-migrations.sh`; it must remain safe when the runner is repeated.
- Preserve compatibility with the immediately previous image: add or expand first,
  deploy compatible code, and remove only in a later explicit release.
- Do not add secrets or environment-specific data. Validate first and second
  application with `scripts/test-postgres.sh`.
