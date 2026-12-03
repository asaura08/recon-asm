const PROGRAM_ID = "10000000-0000-4000-8000-000000000001";
const WEB_API_ID = "20000000-0000-4000-8000-000000000001";
const WEB_AUTH_ID = "20000000-0000-4000-8000-000000000002";
const WEB_DOCS_ID = "20000000-0000-4000-8000-000000000003";
const WEB_STATUS_ID = "20000000-0000-4000-8000-000000000004";
const FINDING_ID = "40000000-0000-4000-8000-000000000001";

const time = {
  now: "2026-12-03T11:30:00Z",
  recent: "2026-12-03T10:52:00Z",
  yesterday: "2026-12-02T16:20:00Z",
  week: "2026-11-28T09:10:00Z",
};

const page = (items) => ({ items, page: 1, page_size: 200, total: items.length });

export const demo = {
  overview: {
    programs_total: 1,
    programs_enabled: 1,
    assets_active: 38,
    web_assets_active: 12,
    findings_open: 3,
    findings_verified_high: 1,
    jobs_pending: 2,
    runs_last_24h: 16,
    events_last_24h: 9,
    events_high_value_24h: 3,
    budget_used_today: 1840,
    budget_limit_today: 12000,
    generated_at: time.now,
  },
  programs: page([{
    id: PROGRAM_ID,
    slug: "northstar-labs",
    name: "Northstar Labs Public VDP",
    enabled: true,
    paused_reason: null,
    revision: 7,
    config_sha256: "9f7d8a4c10e22f8b9247bc6dc6c48942c9418ae706a37583165cc0ab5edfe917",
    published_at: "2026-11-25T13:00:00Z",
    last_job_at: time.recent,
    asset_count: 38,
    open_finding_count: 3,
  }]),
  assets: page([
    ["30000000-0000-4000-8000-000000000001", "api.dev.northstar.test", time.yesterday],
    ["30000000-0000-4000-8000-000000000002", "auth.northstar.test", time.week],
    ["30000000-0000-4000-8000-000000000003", "docs.northstar.test", "2026-11-30T08:40:00Z"],
    ["30000000-0000-4000-8000-000000000004", "status.northstar.test", "2026-09-10T12:00:00Z"],
  ].map(([id, hostname, first_seen]) => ({
    id,
    program_id: PROGRAM_ID,
    program: "northstar-labs",
    kind: "hostname",
    canonical_key: hostname,
    hostname,
    ip_address: null,
    first_seen,
    last_seen: time.recent,
    last_checked: time.recent,
    active: true,
    missing_count: 0,
    wildcard: false,
    metadata: {},
  }))),
  webAssets: page([
    {
      id: WEB_API_ID,
      hostname: "api.dev.northstar.test",
      canonical_origin: "https://api.dev.northstar.test",
      title: "Northstar Developer API",
      technologies: ["GraphQL", "OpenAPI", "Node.js"],
      endpoint_count: 48,
      status_code: 200,
      response_ms: 184,
      first_seen: time.yesterday,
    },
    {
      id: WEB_AUTH_ID,
      hostname: "auth.northstar.test",
      canonical_origin: "https://auth.northstar.test",
      title: "Northstar Identity",
      technologies: ["Keycloak", "OAuth 2.0", "HSTS"],
      endpoint_count: 14,
      status_code: 200,
      response_ms: 126,
      first_seen: time.week,
    },
    {
      id: WEB_DOCS_ID,
      hostname: "docs.northstar.test",
      canonical_origin: "https://docs.northstar.test",
      title: "Northstar API Documentation",
      technologies: ["OpenAPI", "Next.js", "HSTS"],
      endpoint_count: 132,
      status_code: 200,
      response_ms: 219,
      first_seen: "2026-11-30T08:40:00Z",
    },
    {
      id: WEB_STATUS_ID,
      hostname: "status.northstar.test",
      canonical_origin: "https://status.northstar.test",
      title: "Northstar Service Status",
      technologies: ["Cloudflare", "HSTS"],
      endpoint_count: 3,
      status_code: 200,
      response_ms: 98,
      first_seen: "2026-09-10T12:00:00Z",
    },
  ].map((asset) => ({
    ...asset,
    program_id: PROGRAM_ID,
    program: "northstar-labs",
    scheme: "https",
    port: 443,
    last_seen: time.recent,
    last_checked: time.recent,
    active: true,
  }))),
};

demo.endpoints = page([
  ["50000000-0000-4000-8000-000000000001", "/graphql", "POST", ["query", "operationName"], "application/json"],
  ["50000000-0000-4000-8000-000000000002", "/openapi.json", "GET", [], "application/json"],
  ["50000000-0000-4000-8000-000000000003", "/api/v2/organizations/{orgId}", "GET", ["orgId", "include"], "application/json"],
  ["50000000-0000-4000-8000-000000000004", "/api/v2/invitations", "POST", ["email", "role"], "application/json"],
  ["50000000-0000-4000-8000-000000000005", "/oauth/callback", "GET", ["code", "state"], "text/html"],
].map(([id, path, method, parameter_names, content_type]) => ({
  id,
  program_id: PROGRAM_ID,
  program: "northstar-labs",
  web_asset_id: WEB_API_ID,
  canonical_origin: "https://api.dev.northstar.test",
  canonical_key: `${method} https://api.dev.northstar.test${path}`,
  path,
  method,
  parameter_names,
  content_type,
  first_seen: time.yesterday,
  last_seen: time.recent,
  active: true,
  metadata: {},
})));

demo.events = page([
  {
    id: "60000000-0000-4000-8000-000000000001",
    program_id: PROGRAM_ID,
    program: "northstar-labs",
    subject_type: "web_asset",
    subject_id: WEB_API_ID,
    kind: "material_http_change",
    previous: { status_code: 404, title: "Not Found", technologies: ["nginx"] },
    current: { status_code: 200, title: "Northstar Developer API", technologies: ["GraphQL", "OpenAPI", "Node.js"] },
    observed_at: time.recent,
    score: 88,
    score_components: { new_technology: 25, api_surface: 20, non_production: 20, endpoint_growth: 23 },
    state: "alerted",
    suppressed_reason: null,
  },
  {
    id: "60000000-0000-4000-8000-000000000002",
    program_id: PROGRAM_ID,
    program: "northstar-labs",
    subject_type: "web_asset",
    subject_id: WEB_API_ID,
    kind: "interesting_endpoints",
    previous: { endpoint_count: 9 },
    current: { endpoint_count: 48, highlights: ["/graphql", "/openapi.json"] },
    observed_at: "2026-12-03T10:43:00Z",
    score: 76,
    score_components: { graphql: 30, openapi: 25, endpoint_growth: 21 },
    state: "alert_pending",
    suppressed_reason: null,
  },
  {
    id: "60000000-0000-4000-8000-000000000003",
    program_id: PROGRAM_ID,
    program: "northstar-labs",
    subject_type: "web_asset",
    subject_id: WEB_AUTH_ID,
    kind: "new_web_asset",
    previous: null,
    current: { origin: "https://auth.northstar.test", title: "Northstar Identity" },
    observed_at: "2026-12-02T16:28:00Z",
    score: 68,
    score_components: { new_asset: 20, auth_surface: 28, keycloak: 20 },
    state: "scored",
    suppressed_reason: null,
  },
  {
    id: "60000000-0000-4000-8000-000000000004",
    program_id: PROGRAM_ID,
    program: "northstar-labs",
    subject_type: "asset",
    subject_id: "30000000-0000-4000-8000-000000000003",
    kind: "new_hostname",
    previous: null,
    current: { hostname: "docs.northstar.test" },
    observed_at: "2026-11-30T08:40:00Z",
    score: 42,
    score_components: { new_hostname: 20, documentation: 22 },
    state: "scored",
    suppressed_reason: null,
  },
]);

demo.findings = page([
  {
    id: FINDING_ID,
    program_id: PROGRAM_ID,
    program: "northstar-labs",
    subject_type: "web_asset",
    subject_id: WEB_API_ID,
    detector: "reviewed-nuclei",
    rule_id: "exposed-graphql-playground",
    severity: "high",
    confidence: 0.96,
    status: "verified",
    first_seen: "2026-12-03T09:14:00Z",
    last_seen: "2026-12-03T10:48:00Z",
    title: "GraphQL playground exposed on a development API",
    metadata: { endpoint: "https://api.dev.northstar.test/graphql", method: "GET", reproducible: true },
  },
  {
    id: "40000000-0000-4000-8000-000000000002",
    program_id: PROGRAM_ID,
    program: "northstar-labs",
    subject_type: "web_asset",
    subject_id: WEB_AUTH_ID,
    detector: "http-observer",
    rule_id: "oauth-configuration-change",
    severity: "medium",
    confidence: 0.82,
    status: "validating",
    first_seen: "2026-12-02T17:02:00Z",
    last_seen: time.recent,
    title: "OAuth discovery document changed",
    metadata: { endpoint: "https://auth.northstar.test/.well-known/openid-configuration" },
  },
  {
    id: "40000000-0000-4000-8000-000000000003",
    program_id: PROGRAM_ID,
    program: "northstar-labs",
    subject_type: "web_asset",
    subject_id: WEB_DOCS_ID,
    detector: "js-audit",
    rule_id: "client-side-endpoint-reference",
    severity: "low",
    confidence: 0.71,
    status: "candidate",
    first_seen: "2026-12-01T14:05:00Z",
    last_seen: time.yesterday,
    title: "Undocumented API route referenced by a JavaScript bundle",
    metadata: { route: "/api/v2/invitations" },
  },
]);

demo.runs = page([{
  id: "70000000-0000-4000-8000-000000000001",
  program_id: PROGRAM_ID,
  program: "northstar-labs",
  kind: "http_probe",
  status: "succeeded",
  tool_name: "httpx",
  tool_version: "demo",
  started_at: "2026-12-03T10:49:00Z",
  finished_at: time.recent,
  stats: { targets: 12, changed: 2 },
  error_summary: null,
  created_at: "2026-12-03T10:49:00Z",
}]);

const job = (overrides) => ({
  id: "80000000-0000-4000-8000-000000000001",
  program_id: PROGRAM_ID,
  program: "northstar-labs",
  stage: "crawl",
  subject_type: "web_asset",
  subject_id: WEB_API_ID,
  reason: "Investigate a material HTTP change",
  priority: 80,
  state: "running",
  not_before: "2026-12-03T11:20:00Z",
  attempts: 1,
  max_attempts: 3,
  lease_owner: "worker-demo-1",
  lease_expires_at: "2026-12-03T11:40:00Z",
  last_error: null,
  attempt_metrics: { requests: 37 },
  finished_at: null,
  cancel_reason: null,
  cancel_requested_at: null,
  created_at: "2026-12-03T11:20:00Z",
  updated_at: "2026-12-03T11:29:00Z",
  ...overrides,
});

demo.jobs = page([
  job({}),
  job({
    id: "80000000-0000-4000-8000-000000000002",
    stage: "screenshot",
    subject_id: WEB_AUTH_ID,
    reason: "Capture the newly discovered authentication surface",
    priority: 65,
    state: "queued",
    attempts: 0,
    lease_owner: null,
    lease_expires_at: null,
    attempt_metrics: {},
    created_at: "2026-12-03T11:28:00Z",
    updated_at: "2026-12-03T11:28:00Z",
  }),
]);

demo.annotations = page([{
  id: "90000000-0000-4000-8000-000000000001",
  subject_type: "finding",
  subject_id: FINDING_ID,
  triage_state: "investigating",
  note: "Confirm whether introspection is expected and compare role boundaries before drafting a report.",
  tags: ["graphql", "development", "priority"],
  version: 2,
  created_at: "2026-12-03T09:20:00Z",
  updated_at: "2026-12-03T10:50:00Z",
}]);

demo.audit = page([{
  id: "a0000000-0000-4000-8000-000000000001",
  actor: "portfolio-demo",
  action: "scan_plan.created",
  subject_type: "web_asset",
  subject_id: WEB_API_ID,
  reason: "Investigate a material HTTP change",
  outcome: "succeeded",
  details: { stage: "crawl", estimated_units: 120 },
  created_at: "2026-12-03T11:20:00Z",
}]);

demo.system = {
  version: "console v1.2",
  build_sha: "portfolio-demo-build",
  webhook_configured: true,
  nuclei_allowlist_templates: 24,
  docs_enabled: false,
  ai_configured: false,
  program_config_editing: true,
};

demo.scanPlan = {
  id: "b0000000-0000-4000-8000-000000000001",
  program: "northstar-labs",
  revision_id: "c0000000-0000-4000-8000-000000000007",
  stage: "passive_discovery",
  subject_type: "program",
  subject_id: PROGRAM_ID,
  estimated_units: 420,
  reason: "manual Passive recon run",
  requested_by: "portfolio-demo",
  policy_summary: {
    revision_id: "c0000000-0000-4000-8000-000000000007",
    requests_per_second_per_host: 2,
    daily_budget_remaining: 10160,
    scope_roots: ["*.northstar.test"],
  },
  state: "ready",
  expires_at: "2026-12-03T12:00:00Z",
  executed_job_id: null,
  created_at: time.now,
  executed_at: null,
};

export function responseFor(url, method = "GET") {
  const { pathname } = new URL(url);
  if (pathname === "/console/session") return { csrf_token: "portfolio-demo-csrf", actor: "portfolio-demo" };
  if (pathname === "/api/v1/overview") return demo.overview;
  if (pathname === "/api/v1/programs") return demo.programs;
  if (pathname === "/api/v1/assets") return demo.assets;
  if (pathname === "/api/v1/web-assets") return demo.webAssets;
  if (pathname === "/api/v1/endpoints") return demo.endpoints;
  if (pathname === "/api/v1/events") return demo.events;
  if (pathname === "/api/v1/findings") return demo.findings;
  if (pathname === "/api/v1/runs") return demo.runs;
  if (pathname === "/api/v1/jobs") return demo.jobs;
  if (pathname === "/api/v1/annotations") return demo.annotations;
  if (pathname === "/api/v1/audit-actions") return demo.audit;
  if (pathname === "/api/v1/system/status") return demo.system;
  if (pathname === "/api/v1/scan-plans" && method === "POST") return demo.scanPlan;
  throw new Error(`No synthetic fixture for ${method} ${pathname}`);
}

export const demoIds = { PROGRAM_ID, WEB_API_ID };
