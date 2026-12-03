# Core and scanner guidelines

- The core is independent of the API and console. It uses PostgreSQL, Redis,
  controlled filesystems, and scanner subprocesses only.
- Evaluate exclusions before inclusions; every scope deny wins over an allow.
- Reserve budget before traffic. Keep leases, attempts, results, and audit records
  durable in PostgreSQL.
- Scanner subprocesses require explicit limits, timeouts, and cancellation. Never
  interpolate input into a shell command.
- Type Psycopg connections with `dict_row`, optional results, and JSON payloads. Do
  not introduce global `ty` baselines or suppressions.
- Tests must not send real traffic. Prefer structural fakes backed by protocols when
  PostgreSQL behavior is not under test.
