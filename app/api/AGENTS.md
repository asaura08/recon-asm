# API guidelines

- FastAPI is the only HTTP control boundary. Every mutation validates
  authentication, scope, policy, reason, idempotency, and audit requirements before
  work is queued.
- Endpoints coordinate repositories; they do not execute scanners or contain
  scanner implementation logic.
- Define requests and responses with strict Pydantic models. After changing a
  contract, run `scripts/generate-openapi.sh write` and update the console against
  the generated type.
- Keep `/api/v1/health/live` dependency-free. Readiness depends on PostgreSQL, and
  authenticated system status exposes the version and `build_sha`.
- Add authorization, error, and serialization tests for every new or changed route.
