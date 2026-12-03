# Operations guidelines

- Keep service names, environment variables, fields, runbooks, and deployment
  receipts in English.
- Prefer read-only diagnosis and the supplied verification scripts. Use the
  documented deployment workflow for the operator-approved environment; do not
  improvise SSH, Docker, database, or migration sequences.
- Never print or copy `.env`, `secrets/`, runtime state, scope exports, evidence, or
  backups into logs or the repository.
- A deployment requires a clean source revision, the complete validation gate, an
  immutable image identifier, and an environment-specific lock.
- Do not replace application services while jobs are active unless the operator has
  explicitly approved that interruption for the current deployment.
- After a failed release, restore the previous immutable image and retain a
  secret-free receipt describing the outcome.
