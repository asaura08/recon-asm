import { FormEvent, ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Archive,
  ArrowRight,
  Bell,
  Bot,
  Bug,
  CheckCircle2,
  ChevronRight,
  CirclePause,
  Clock3,
  Copy,
  Database,
  ExternalLink,
  FileDiff,
  FileText,
  Gauge,
  Globe2,
  History,
  Import,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  Network,
  Play,
  Radar,
  RefreshCw,
  RotateCcw,
  Search,
  Save,
  ServerCog,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  TerminalSquare,
  Upload,
  X,
  Zap,
} from "lucide-react";
import { NavLink, Route, Routes, useLocation } from "react-router-dom";
import { api, Page, patch, post, put, query, startSession } from "./api";
import type { components } from "./generated/api";
import { isApiSurface, isNewSurface, matchesSurfaceFilter, sortSurfaceAssets, surfacePriority, SurfaceFilter, SurfaceSort } from "./surface";

type RequiredSchema<Name extends keyof components["schemas"]> = Required<components["schemas"][Name]>;
type Overview = RequiredSchema<"Overview">;
type Program = RequiredSchema<"Program">;
type Asset = RequiredSchema<"Asset">;
type WebAsset = RequiredSchema<"WebAsset">;
type Endpoint = RequiredSchema<"Endpoint">;
type Change = RequiredSchema<"Event">;
type Finding = RequiredSchema<"Finding">;
type Run = RequiredSchema<"Run">;
type Job = RequiredSchema<"Job">;
type Annotation = RequiredSchema<"Annotation">;
type AuditAction = RequiredSchema<"AuditAction">;
type ScanPlan = RequiredSchema<"ScanPlan">;
type ScopePreview = RequiredSchema<"ScopePreview">;
type ProgramConfig = Omit<RequiredSchema<"ProgramConfig">, "features" | "headers" | "limits" | "schedule" | "scope"> & {
  features: RequiredSchema<"FeatureConfig">;
  headers: Record<string, string>;
  limits: RequiredSchema<"LimitsConfig">;
  schedule: RequiredSchema<"ScheduleConfig">;
  scope: RequiredSchema<"ScopeConfig">;
};
type ProgramConfigResponse = Omit<RequiredSchema<"ProgramConfigResponse">, "config"> & { config: ProgramConfig };
type ProgramConfigPreview = Omit<RequiredSchema<"ProgramConfigPreview">, "proposed_config"> & { proposed_config: ProgramConfig };
type SystemStatus = RequiredSchema<"SystemStatus">;

const stateLabels: Record<string, string> = {
  queued: "Queued", leased: "Leased", running: "Running", retry_wait: "Waiting to retry",
  succeeded: "Completed", noop: "Skipped", failed: "Failed", dead: "Exhausted",
  cancelled: "Cancelled", blocked_scope: "Blocked by scope",
  blocked_policy: "Blocked by policy", candidate: "Candidate",
  validating: "Validating", verified: "Verified", rejected: "Rejected",
  stale: "Stale", resolved: "Resolved", new: "New", scored: "Scored",
  suppressed: "Suppressed", alert_pending: "Alert pending", alerted: "Alerted",
  watching: "Watching", investigating: "Investigating", ready_to_report: "Ready to report",
  reported: "Reported", dismissed: "Dismissed", unreviewed: "Unreviewed",
};
const stageLabels: Record<string, string> = {
  passive_discovery: "Passive recon", crawl: "Controlled crawl", screenshot: "Screenshot",
  nuclei_scan: "Safe Nuclei", validate_finding: "Revalidate finding",
  dns_probe: "DNS", http_probe: "HTTP", score_change: "Scoring",
  deliver_alert: "Alert", maintenance: "Maintenance",
};
const changeLabels: Record<string, string> = {
  new_hostname: "New hostname", new_web_asset: "New web surface",
  material_http_change: "Material HTTP change", interesting_endpoints: "Interesting endpoints",
  verified_finding: "Verified finding",
};

function formatDate(value?: string | null): string {
  if (!value) return "—";
  return new Intl.DateTimeFormat("en-GB", { dateStyle: "short", timeStyle: "short", timeZone: "UTC" }).format(new Date(value));
}
function cls(...values: Array<string | false | null | undefined>): string { return values.filter(Boolean).join(" "); }
function label(value: string): string { return stateLabels[value] ?? stageLabels[value] ?? value.replaceAll("_", " "); }
function severityClass(value: string): string { return `severity severity-${value}`; }

function Badge({ children, tone = "neutral" }: { children: ReactNode; tone?: string }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}
function StatusBadge({ value }: { value: string }) {
  const tone = ["succeeded", "verified", "alerted", "reported"].includes(value) ? "success"
    : ["failed", "dead", "critical", "rejected"].includes(value) ? "danger"
    : ["running", "validating", "investigating", "alert_pending"].includes(value) ? "warning"
    : "neutral";
  return <Badge tone={tone}>{label(value)}</Badge>;
}
function Empty({ title, text }: { title: string; text: string }) {
  return <div className="empty"><Archive size={30}/><strong>{title}</strong><span>{text}</span></div>;
}
function Metric({ icon, label: metricLabel, value, detail, tone }: { icon: ReactNode; label: string; value: string | number; detail?: string; tone?: string }) {
  return <div className={cls("metric", tone && `metric-${tone}`)}><div className="metric-icon">{icon}</div><div><span>{metricLabel}</span><strong>{value}</strong>{detail && <small>{detail}</small>}</div></div>;
}
function Card({ title, icon, action, children, className }: { title?: string; icon?: ReactNode; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={cls("card", className)}>{title && <header className="card-header"><div>{icon}<h2>{title}</h2></div>{action}</header>}{children}</section>;
}
function PageHeader({ eyebrow, title, description, actions }: { eyebrow: string; title: string; description: string; actions?: ReactNode }) {
  return <div className="page-header"><div><span className="eyebrow">{eyebrow}</span><h1>{title}</h1><p>{description}</p></div>{actions && <div className="page-actions">{actions}</div>}</div>;
}
function Button({ children, icon, kind = "secondary", ...props }: React.ButtonHTMLAttributes<HTMLButtonElement> & { icon?: ReactNode; kind?: "primary" | "secondary" | "danger" | "ghost" }) {
  return <button {...props} className={cls("button", `button-${kind}`, props.className)}>{icon}{children}</button>;
}
function Modal({ title, onClose, children, wide = false }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  return <div className="modal-backdrop" role="presentation" onMouseDown={onClose}><div className={cls("modal", wide && "modal-wide")} role="dialog" aria-modal="true" onMouseDown={(event) => event.stopPropagation()}><header><h2>{title}</h2><button className="icon-button" onClick={onClose} aria-label="Close"><X/></button></header>{children}</div></div>;
}

function usePaged<T extends { id: string; program: string }>(endpoint: string, program: string, enabled: boolean, extra: Record<string, string | number | undefined> = {}) {
  return useQuery({ queryKey: [endpoint, program, extra], enabled, queryFn: () => api<Page<T>>(query(`/api/v1/${endpoint}`, { page: 1, page_size: 200, program: program || undefined, ...extra })) });
}

function useWorkspaceData(program: string, enabled: boolean) {
  const overview = useQuery({ queryKey: ["overview", program], enabled, queryFn: () => api<Overview>(query("/api/v1/overview", { program: program || undefined })) });
  const programs = useQuery({ queryKey: ["programs"], enabled, queryFn: () => api<Page<Program>>("/api/v1/programs?page_size=200") });
  const assets = usePaged<Asset>("assets", program, enabled);
  const webAssets = usePaged<WebAsset>("web-assets", program, enabled);
  const changes = usePaged<Change>("events", program, enabled);
  const findings = usePaged<Finding>("findings", program, enabled);
  const runs = usePaged<Run>("runs", program, enabled);
  const jobs = usePaged<Job>("jobs", program, enabled);
  const annotations = useQuery({ queryKey: ["annotations"], enabled, queryFn: () => api<Page<Annotation>>("/api/v1/annotations?page_size=200") });
  const audit = useQuery({ queryKey: ["audit"], enabled, queryFn: () => api<Page<AuditAction>>("/api/v1/audit-actions?page_size=100") });
  const system = useQuery({ queryKey: ["system-status"], enabled, queryFn: () => api<SystemStatus>("/api/v1/system/status") });
  return { overview, programs, assets, webAssets, changes, findings, runs, jobs, annotations, audit, system };
}

type WorkspaceData = ReturnType<typeof useWorkspaceData>;

function AttentionList({ data }: { data: WorkspaceData }) {
  const items = useMemo(() => {
    const rows: Array<{ priority: number; type: string; title: string; detail: string; when: string }> = [];
    for (const finding of data.findings.data?.items ?? []) {
      if (["rejected", "resolved", "stale"].includes(finding.status)) continue;
      rows.push({ priority: finding.severity === "critical" ? 100 : finding.severity === "high" ? 85 : 55, type: "Finding", title: finding.title ?? finding.rule_id, detail: `${finding.program} · ${finding.severity} · ${Math.round(finding.confidence * 100)}%`, when: finding.last_seen });
    }
    for (const change of data.changes.data?.items ?? []) {
      if ((change.score ?? 0) < 50) continue;
      rows.push({ priority: change.score ?? 0, type: "Change", title: changeLabels[change.kind] ?? change.kind, detail: `${change.program} · score ${change.score}`, when: change.observed_at });
    }
    for (const job of data.jobs.data?.items ?? []) {
      if (!["failed", "dead", "blocked_scope", "blocked_policy"].includes(job.state)) continue;
      rows.push({ priority: job.state === "dead" ? 90 : 70, type: "Pipeline", title: stageLabels[job.stage] ?? job.stage, detail: job.last_error ?? job.state, when: job.updated_at });
    }
    return rows.sort((a, b) => b.priority - a.priority).slice(0, 12);
  }, [data.findings.data, data.changes.data, data.jobs.data]);
  if (!items.length) return <Empty title="Everything is under control" text="No priority signals or pipeline failures need your attention."/>;
  return <div className="attention-list">{items.map((item, index) => <div className="attention-item" key={`${item.type}-${index}`}><span className={cls("priority-dot", item.priority >= 80 && "priority-critical")}>{item.priority}</span><div><strong>{item.title}</strong><span>{item.type} · {item.detail}</span></div><time>{formatDate(item.when)}</time><ChevronRight size={18}/></div>)}</div>;
}

function TodayPage({ data }: { data: WorkspaceData }) {
  const overview = data.overview.data;
  const recentChanges = data.changes.data?.items.slice(0, 8) ?? [];
  if (!overview) return <Empty title="Loading snapshot" text="Checking the ASM operational state."/>;
  const budgetPercent = overview.budget_limit_today ? Math.round(overview.budget_used_today / overview.budget_limit_today * 100) : 0;
  return <>
    <PageHeader eyebrow="Daily briefing" title="What deserves your attention" description="Explainable priorities, newly discovered surface, and operational health in one view."/>
    <div className="metrics-grid">
      <Metric icon={<AlertTriangle/>} label="High priority" value={overview.events_high_value_24h + overview.findings_verified_high} detail="in the last 24 hours" tone="danger"/>
      <Metric icon={<Network/>} label="Assets" value={overview.assets_active} detail={`${overview.web_assets_active} web surfaces`}/>
      <Metric icon={<Bug/>} label="Open findings" value={overview.findings_open} detail={`${overview.findings_verified_high} verified high/critical`} tone="warning"/>
      <Metric icon={<Activity/>} label="Pipeline" value={overview.jobs_pending} detail={`${overview.runs_last_24h} runs in 24 h`} tone={overview.jobs_pending ? "warning" : "success"}/>
    </div>
    <div className="dashboard-grid">
      <Card title="Needs review" icon={<ListChecks/>} className="span-2"><AttentionList data={data}/></Card>
      <Card title="Daily budget" icon={<Gauge/>}>
        <div className="budget"><div className="budget-ring" style={{ "--progress": `${Math.min(100, budgetPercent)}%` } as React.CSSProperties}><strong>{budgetPercent}%</strong><span>used</span></div><dl><div><dt>Used</dt><dd>{overview.budget_used_today.toLocaleString("en-GB")}</dd></div><div><dt>Limit</dt><dd>{overview.budget_limit_today.toLocaleString("en-GB")}</dd></div></dl></div>
      </Card>
      <Card title="Recent changes" icon={<Zap/>} className="span-3">
        {recentChanges.length ? <div className="compact-table">{recentChanges.map((change) => <div className="compact-row" key={change.id}><span className={cls("score", (change.score ?? 0) >= 70 && "score-high")}>{change.score ?? 0}</span><div><strong>{changeLabels[change.kind] ?? change.kind}</strong><span>{change.program} · {Object.entries(change.score_components).map(([key, value]) => `${key.replaceAll("_", " ")} +${value}`).join(" · ") || "no breakdown"}</span></div><StatusBadge value={change.state}/><time>{formatDate(change.observed_at)}</time></div>)}</div> : <Empty title="No changes" text="No changes have been recorded for the current selection."/>}
      </Card>
    </div>
  </>;
}

function ScopeImport({ onClose }: { onClose: () => void }) {
  const client = useQueryClient();
  const [file, setFile] = useState<File | null>(null);
  const [program, setProgram] = useState("");
  const [reason, setReason] = useState("scope update from the command center");
  const [payload, setPayload] = useState<{ filename: string; content_base64: string; program?: string } | null>(null);
  const [preview, setPreview] = useState<ScopePreview | null>(null);
  const toBase64 = async (selected: File) => {
    const bytes = new Uint8Array(await selected.arrayBuffer());
    let binary = "";
    for (let index = 0; index < bytes.length; index += 0x8000) binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
    return btoa(binary);
  };
  const previewMutation = useMutation({ mutationFn: async () => {
    if (!file) throw new Error("Select a CSV file");
    const request = { filename: file.name, content_base64: await toBase64(file), ...(program ? { program } : {}) };
    setPayload(request);
    const result = await post<ScopePreview>("/api/v1/scope-imports/preview", request);
    setPreview(result); return result;
  }});
  const publishMutation = useMutation({ mutationFn: async () => {
    if (!payload || !preview) throw new Error("Generate a preview first");
    return post<{ program: string; filename: string }>("/api/v1/scope-imports/publish", { ...payload, expected_current_sha256: preview.current_sha256, reason });
  }, onSuccess: async () => { await client.invalidateQueries(); onClose(); }});
  return <Modal title="Import program or scope" onClose={onClose} wide><div className="modal-body">
    {!preview ? <form onSubmit={(event) => { event.preventDefault(); previewMutation.mutate(); }} className="form-stack">
      <label className="dropzone"><Upload/><strong>{file?.name ?? "Select a HackerOne CSV export"}</strong><span>Maximum 5 MiB · submission-eligible rows only</span><input type="file" accept=".csv,text/csv" onChange={(event) => setFile(event.target.files?.[0] ?? null)}/></label>
      <label>Program slug <span className="optional">optional for new programs; recommended for updates</span><input value={program} onChange={(event) => setProgram(event.target.value.toLowerCase())} placeholder="northstar-labs" pattern="[a-z0-9][a-z0-9-]{1,62}"/></label>
      {previewMutation.error && <div className="callout callout-danger">{previewMutation.error.message}</div>}
      <div className="modal-actions"><Button type="button" onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" icon={<FileDiff/>} disabled={!file || previewMutation.isPending}>{previewMutation.isPending ? "Validating…" : "Validate and compare"}</Button></div>
    </form> : <div className="form-stack">
      <div className="preview-heading"><div><Badge tone={preview.status === "unchanged" ? "neutral" : "success"}>{preview.status}</Badge><h3>{preview.program_name}</h3><code>{preview.program}</code></div><div className="preview-counts"><span><strong>{preview.domains.length}</strong> domains</span><span><strong>{preview.references}</strong> references</span><span><strong>{preview.cidrs.length}</strong> CIDRs</span></div></div>
      <div className="diff-grid"><div><h4>Added</h4>{preview.added_domains.length ? preview.added_domains.map((item) => <code className="diff-add" key={item}>+ {item}</code>) : <span className="muted">No additions</span>}</div><div><h4>Removed</h4>{preview.removed_domains.length ? preview.removed_domains.map((item) => <code className="diff-remove" key={item}>− {item}</code>) : <span className="muted">No removals</span>}</div></div>
      {preview.warnings.map((warning) => <div className="callout callout-warning" key={warning}><AlertTriangle/>{warning}</div>)}
      <label>Publication reason<textarea value={reason} onChange={(event) => setReason(event.target.value)} rows={2}/></label>
      {publishMutation.error && <div className="callout callout-danger">{publishMutation.error.message}</div>}
      <div className="modal-actions"><Button onClick={() => setPreview(null)}>Back</Button><Button kind="primary" icon={<ShieldCheck/>} disabled={publishMutation.isPending || reason.length < 3} onClick={() => publishMutation.mutate()}>{publishMutation.isPending ? "Publishing…" : "Publish revision"}</Button></div>
    </div>}
  </div></Modal>;
}

function ProgramsPage({ data }: { data: WorkspaceData }) {
  const client = useQueryClient();
  const [importOpen, setImportOpen] = useState(false);
  const [selected, setSelected] = useState<Program | null>(null);
  const action = useMutation({ mutationFn: ({ path, body }: { path: string; body?: unknown }) => post(path, body ?? {}), onSuccess: () => client.invalidateQueries() });
  const programs = data.programs.data?.items ?? [];
  return <>
    <PageHeader eyebrow="Program control" title="Programs and scopes" description="Publish reviewed scope diffs, pause automation, and launch recon from a known revision." actions={<Button kind="primary" icon={<Import/>} onClick={() => setImportOpen(true)}>Import CSV</Button>}/>
    <div className="metrics-grid metrics-3"><Metric icon={<Radar/>} label="Programs" value={programs.length}/><Metric icon={<CheckCircle2/>} label="Active" value={programs.filter((item) => item.enabled).length}/><Metric icon={<Bug/>} label="Open findings" value={programs.reduce((total, item) => total + item.open_finding_count, 0)}/></div>
    <Card><div className="data-table"><div className="table-head programs-row"><span>Program</span><span>Status</span><span>Revision</span><span>Assets</span><span>Findings</span><span>Last job</span><span></span></div>{programs.map((item) => <button className="table-row programs-row" key={item.id} onClick={() => setSelected(item)}><span><strong>{item.name}</strong><small>{item.slug}</small></span><span><StatusBadge value={item.enabled ? "succeeded" : "cancelled"}/></span><span>r{item.revision ?? "—"}</span><span>{item.asset_count}</span><span>{item.open_finding_count}</span><span>{formatDate(item.last_job_at)}</span><ChevronRight/></button>)}</div></Card>
    {selected && <Modal title={selected.name} onClose={() => setSelected(null)}><div className="modal-body form-stack"><div className="detail-grid"><dl><dt>Slug</dt><dd><code>{selected.slug}</code></dd><dt>Published revision</dt><dd>r{selected.revision ?? "—"}</dd><dt>Hash</dt><dd><code className="hash">{selected.config_sha256 ?? "—"}</code></dd><dt>Status</dt><dd>{selected.enabled ? "Automation active" : selected.paused_reason ?? "Paused"}</dd></dl></div>{action.error && <div className="callout callout-danger">{action.error.message}</div>}<div className="modal-actions split"><div>{selected.enabled ? <Button kind="danger" icon={<CirclePause/>} onClick={() => action.mutate({ path: `/api/v1/programs/${selected.slug}/pause`, body: { reason: "paused from the command center" } })}>Pause program</Button> : <Button icon={<Play/>} onClick={() => action.mutate({ path: `/api/v1/programs/${selected.slug}/resume` })}>Resume</Button>}</div>{selected.enabled && <Button kind="primary" icon={<Radar/>} onClick={() => action.mutate({ path: `/api/v1/programs/${selected.slug}/scan`, body: { reason: "passive recon from the command center" } })}>Passive recon</Button>}</div></div></Modal>}
    {importOpen && <ScopeImport onClose={() => setImportOpen(false)}/>}
  </>;
}

function ScanDialog({ program, subjectType, subjectId, stage, onClose }: { program: string; subjectType: string; subjectId: string; stage: string; onClose: () => void }) {
  const client = useQueryClient();
  const [reason, setReason] = useState(`manual ${stageLabels[stage] ?? stage} run`);
  const [plan, setPlan] = useState<ScanPlan | null>(null);
  const preview = useMutation({ mutationFn: () => post<ScanPlan>("/api/v1/scan-plans", { program, stage, subject_type: subjectType, subject_id: subjectId, reason }), onSuccess: setPlan });
  const execute = useMutation({ mutationFn: () => post(`/api/v1/scan-plans/${plan!.id}/execute`, {}), onSuccess: async () => { await client.invalidateQueries(); onClose(); } });
  return <Modal title="Plan a controlled action" onClose={onClose}><div className="modal-body form-stack"><div className="action-summary"><Radar/><div><strong>{stageLabels[stage] ?? stage}</strong><span>{program} · {subjectType} · <code>{subjectId.slice(0, 12)}…</code></span></div></div>{!plan ? <><label>Operational reason<textarea value={reason} onChange={(event) => setReason(event.target.value)} rows={2}/></label>{preview.error && <div className="callout callout-danger">{preview.error.message}</div>}<div className="modal-actions"><Button onClick={onClose}>Cancel</Button><Button kind="primary" icon={<ShieldCheck/>} disabled={reason.length < 3 || preview.isPending} onClick={() => preview.mutate()}>{preview.isPending ? "Checking…" : "Run preflight"}</Button></div></> : <><div className="preflight-ok"><CheckCircle2/><div><strong>Scope and policy validated</strong><span>Plan valid until {formatDate(plan.expires_at)}</span></div></div><dl className="summary-list"><div><dt>Stage</dt><dd>{stageLabels[plan.stage] ?? plan.stage}</dd></div><div><dt>Maximum estimated cost</dt><dd>{plan.estimated_units.toLocaleString("en-GB")} units</dd></div><div><dt>Pinned revision</dt><dd><code>{String(plan.policy_summary.revision_id).slice(0, 12)}…</code></dd></div></dl>{execute.error && <div className="callout callout-danger">{execute.error.message}</div>}<div className="modal-actions"><Button onClick={() => setPlan(null)}>Back</Button><Button kind="primary" icon={<Play/>} disabled={execute.isPending} onClick={() => execute.mutate()}>{execute.isPending ? "Queueing…" : "Confirm and queue"}</Button></div></>}</div></Modal>;
}

function SurfacePage({ data, globalSearch }: { data: WorkspaceData; globalSearch: string }) {
  const [tab, setTab] = useState<"web" | "assets">("web");
  const [selected, setSelected] = useState<WebAsset | null>(null);
  const [scanStage, setScanStage] = useState<string | null>(null);
  const [localSearch, setLocalSearch] = useState("");
  const [surfaceFilter, setSurfaceFilter] = useState<SurfaceFilter>(() => {
    const stored = localStorage.getItem("asm-default-queue");
    return ["all", "priority", "new", "api", "endpoints", "errors"].includes(stored ?? "")
      ? stored as SurfaceFilter
      : "priority";
  });
  const [surfaceSort, setSurfaceSort] = useState<SurfaceSort>("priority");
  const [statusFilter, setStatusFilter] = useState("all");
  const [endpointSearch, setEndpointSearch] = useState("");
  const [endpointPage, setEndpointPage] = useState(1);
  const [endpointMode, setEndpointMode] = useState<"interesting" | "all">("interesting");
  const [copied, setCopied] = useState(false);
  const client = useQueryClient();
  const term = (localSearch || globalSearch).toLowerCase();
  const allWebAssets = data.webAssets.data?.items ?? [];
  const webAssets = sortSurfaceAssets(allWebAssets.filter((item) => {
    const matchesSearch = !term || `${item.canonical_origin} ${item.title} ${item.technologies.join(" ")}`.toLowerCase().includes(term);
    const matchesStatus = statusFilter === "all"
      || (statusFilter === "live" && item.status_code !== null && item.status_code < 300)
      || (statusFilter === "redirect" && item.status_code !== null && item.status_code >= 300 && item.status_code < 400)
      || (statusFilter === "error" && (item.status_code === null || item.status_code >= 400));
    return matchesSearch && matchesStatus && matchesSurfaceFilter(item, surfaceFilter);
  }), surfaceSort);
  const assets = (data.assets.data?.items ?? []).filter((item) => !term || `${item.canonical_key} ${item.hostname} ${item.ip_address}`.toLowerCase().includes(term));
  const priorityCount = allWebAssets.filter((item) => matchesSurfaceFilter(item, "priority")).length;
  const newCount = allWebAssets.filter((item) => isNewSurface(item)).length;
  const apiCount = allWebAssets.filter(isApiSurface).length;
  const endpointCount = allWebAssets.reduce((total, item) => total + item.endpoint_count, 0);
  const selectedPriority = selected ? surfacePriority(selected) : null;
  const relatedChanges = selected
    ? (data.changes.data?.items ?? []).filter((item) => item.subject_id === selected.id).slice(0, 5)
    : [];
  const endpoints = useQuery({
    queryKey: ["endpoints", selected?.id, endpointPage, endpointSearch, endpointMode],
    enabled: Boolean(selected),
    queryFn: () => api<Page<Endpoint>>(query("/api/v1/endpoints", {
      page: endpointPage,
      page_size: 50,
      web_asset_id: selected?.id,
      active: "true",
      interesting: endpointMode === "interesting" ? "true" : undefined,
      q: endpointSearch || undefined,
    })),
  });
  useEffect(() => { setEndpointPage(1); }, [selected?.id, endpointSearch, endpointMode]);
  useEffect(() => {
    if (selected && !allWebAssets.some((item) => item.id === selected.id)) setSelected(null);
  }, [allWebAssets, selected]);

  async function copyOrigin(): Promise<void> {
    if (!selected) return;
    await navigator.clipboard.writeText(selected.canonical_origin);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  }

  return <><PageHeader eyebrow="Live inventory" title="Attack surface" description="Explore assets, technologies, and endpoints; act on a target without leaving scope."/>
    <div className="metrics-grid"><Metric icon={<AlertTriangle/>} label="High priority" value={priorityCount} detail="score ≥ 35" tone={priorityCount ? "danger" : undefined}/><Metric icon={<Zap/>} label="New this week" value={newCount}/><Metric icon={<Globe2/>} label="API and authentication" value={apiCount}/><Metric icon={<TerminalSquare/>} label="Known endpoints" value={endpointCount}/></div>
    <Card className="surface-control-card"><div className="surface-toolbar"><div className="segmented"><button className={tab === "web" ? "active" : ""} onClick={() => setTab("web")}>HTTP queue</button><button className={tab === "assets" ? "active" : ""} onClick={() => setTab("assets")}>Base inventory</button></div><label className="search-field surface-search"><Search/><input value={localSearch} onChange={(event) => setLocalSearch(event.target.value)} placeholder="Hostname, technology, title, or IP"/></label></div>
      {tab === "web" && <div className="surface-filters"><div className="filter-chips" aria-label="Surface filters">{([
        ["priority", `Priority (${priorityCount})`], ["all", `All (${allWebAssets.length})`], ["new", `New (${newCount})`], ["api", `API/Auth (${apiCount})`], ["endpoints", "With endpoints"], ["errors", "Errors"],
      ] as Array<[SurfaceFilter, string]>).map(([value, text]) => <button key={value} className={surfaceFilter === value ? "active" : ""} onClick={() => setSurfaceFilter(value)}>{text}</button>)}</div><div className="select-filters"><label><SlidersHorizontal/>Status<select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}><option value="all">Any HTTP</option><option value="live">2xx</option><option value="redirect">3xx</option><option value="error">4xx / 5xx</option></select></label><label>Sort<select value={surfaceSort} onChange={(event) => setSurfaceSort(event.target.value as SurfaceSort)}><option value="priority">Highest priority</option><option value="newest">Newest first</option><option value="endpoints">Most endpoints</option><option value="latency">Highest latency</option></select></label></div></div>}
    </Card>
    {tab === "web" ? <div className="surface-workbench"><Card className="surface-results"><div className="results-heading"><div><strong>{webAssets.length} surfaces</strong><span>Select one to investigate without losing your place in the queue.</span></div>{(surfaceFilter !== "all" || statusFilter !== "all" || localSearch) && <Button kind="ghost" onClick={() => { setSurfaceFilter("all"); setStatusFilter("all"); setLocalSearch(""); }}>Clear filters</Button>}</div>{webAssets.length ? <div className="surface-list"><div className="surface-list-head"><span>Priority</span><span>Target and signals</span><span>HTTP</span><span>Endpoints</span><span>Seen</span></div>{webAssets.map((item) => { const priority = surfacePriority(item); return <button className={cls("surface-item", selected?.id === item.id && "selected")} key={item.id} onClick={() => setSelected(item)}><span className={cls("score", priority.score >= 60 && "score-high")}>{priority.score}</span><span className="surface-identity"><strong>{item.hostname}</strong><small>{item.title || item.canonical_origin}</small><span className="signal-line">{priority.reasons.slice(0, 2).join(" · ") || "Stable surface"}</span><span className="tag-list">{item.technologies.slice(0, 3).map((tech) => <em key={tech}>{tech}</em>)}</span></span><span><Badge tone={item.status_code !== null && item.status_code < 400 ? "success" : "warning"}>{item.status_code ?? "—"}</Badge></span><span className="endpoint-total"><strong>{item.endpoint_count}</strong><small>routes</small></span><time>{formatDate(item.last_seen)}</time><ChevronRight/></button>; })}</div> : <Empty title="No surfaces match these filters" text="Broaden the queue or clear the filters to return to the full inventory."/>}</Card>
      <aside className="surface-inspector">{selected && selectedPriority ? <><header className="inspector-header"><div><span className="eyebrow">Selected target</span><h2>{selected.hostname}</h2><span>{selected.program}</span></div><button className="icon-button" onClick={() => setSelected(null)} aria-label="Close details"><X/></button></header><div className="inspector-scroll"><div className="priority-panel"><span className={cls("score score-large", selectedPriority.score >= 60 && "score-high")}>{selectedPriority.score}</span><div><strong>Investigation priority</strong><span>{selectedPriority.reasons.join(" · ") || "No special signals"}</span></div></div><div className="origin-actions"><a className="origin-link" href={selected.canonical_origin} target="_blank" rel="noreferrer"><Globe2/>{selected.canonical_origin}<ExternalLink/></a><button className="icon-button" onClick={copyOrigin} aria-label="Copy origin"><Copy/></button></div>{copied && <span className="copy-confirmation">Origin copied</span>}<dl className="summary-list compact"><div><dt>HTTP</dt><dd>{selected.status_code ?? "No response"}</dd></div><div><dt>Title</dt><dd>{selected.title ?? "—"}</dd></div><div><dt>Latency</dt><dd>{selected.response_ms !== null ? `${selected.response_ms} ms` : "—"}</dd></div><div><dt>Discovered</dt><dd>{formatDate(selected.first_seen)}</dd></div><div><dt>Last check</dt><dd>{formatDate(selected.last_checked ?? selected.last_seen)}</dd></div></dl><div className="tag-list large">{selected.technologies.map((tech) => <em key={tech}>{tech}</em>)}</div><section className="inspector-section"><header><div><h3>Endpoints</h3><span>{endpointMode === "interesting" ? `${endpoints.data?.total ?? 0} relevant · ` : ""}{selected.endpoint_count} known routes</span></div><label className="mini-search"><Search/><input value={endpointSearch} onChange={(event) => setEndpointSearch(event.target.value)} placeholder="Filter routes or parameters"/></label></header><div className="endpoint-mode"><button className={endpointMode === "interesting" ? "active" : ""} onClick={() => setEndpointMode("interesting")}>Relevant</button><button className={endpointMode === "all" ? "active" : ""} onClick={() => setEndpointMode("all")}>All</button></div>{endpoints.isLoading ? <div className="inline-loading"><RefreshCw className="spin"/>Loading endpoints…</div> : endpoints.error ? <div className="callout callout-danger">{endpoints.error.message}</div> : endpoints.data?.items.length ? <><div className="endpoint-list">{endpoints.data.items.map((endpoint) => <div key={endpoint.id}><Badge tone={endpoint.method === "GET" ? "success" : "neutral"}>{endpoint.method}</Badge><div><code>{endpoint.path}</code>{endpoint.parameter_names.length > 0 && <span>params: {endpoint.parameter_names.join(", ")}</span>}</div><time>{formatDate(endpoint.last_seen)}</time></div>)}</div>{endpoints.data.total > endpoints.data.page_size && <div className="pagination"><Button kind="ghost" disabled={endpointPage === 1} onClick={() => setEndpointPage((page) => page - 1)}>Previous</Button><span>{endpointPage} / {Math.ceil(endpoints.data.total / endpoints.data.page_size)}</span><Button kind="ghost" disabled={endpointPage * endpoints.data.page_size >= endpoints.data.total} onClick={() => setEndpointPage((page) => page + 1)}>Next</Button></div>}</> : <Empty title="No relevant endpoints" text={endpointMode === "interesting" ? "Switch to All to inspect static assets and lower-signal routes too." : "Run a controlled crawl to discover routes."}/>}</section>{relatedChanges.length > 0 && <section className="inspector-section"><header><div><h3>Recent changes</h3><span>History related to this target</span></div></header><div className="related-changes">{relatedChanges.map((change) => <div key={change.id}><span className={cls("score", (change.score ?? 0) >= 70 && "score-high")}>{change.score ?? 0}</span><div><strong>{changeLabels[change.kind] ?? change.kind}</strong><span>{formatDate(change.observed_at)}</span></div><StatusBadge value={change.state}/></div>)}</div></section>}<section className="inspector-section"><header><div><h3>Controlled actions</h3><span>The API validates scope, policy, and budget.</span></div></header><div className="action-grid"><Button icon={<Network/>} onClick={() => setScanStage("crawl")}>Crawl</Button><Button icon={<Globe2/>} onClick={() => setScanStage("screenshot")}>Screenshot</Button><Button icon={<ShieldCheck/>} onClick={() => setScanStage("nuclei_scan")}>Safe Nuclei</Button></div></section><section className="inspector-section"><header><div><h3>Triage and notebook</h3><span>Preserve hypotheses and status across sessions.</span></div></header><AnnotationEditor subjectType="web_asset" subjectId={selected.id} annotations={data.annotations.data?.items ?? []} onSaved={async () => { await client.invalidateQueries({ queryKey: ["annotations"] }); }}/></section></div></> : <div className="inspector-empty"><Radar/><strong>Select a target</strong><span>Endpoints, changes, notes, and actions stay in the same context.</span><div><kbd>1</kbd> Prioritize by score</div><div><kbd>2</kbd> Review signals</div><div><kbd>3</kbd> Document and act</div></div>}</aside></div> : <Card><div className="data-table"><div className="table-head asset-row"><span>Asset</span><span>Type</span><span>Status</span><span>Wildcard</span><span>First seen</span><span>Last seen</span></div>{assets.map((item) => <div className="table-row asset-row" key={item.id}><span><strong>{item.canonical_key}</strong></span><span>{item.kind}</span><span><StatusBadge value={item.active ? "succeeded" : "stale"}/></span><span>{item.wildcard ? "Yes" : "No"}</span><span>{formatDate(item.first_seen)}</span><span>{formatDate(item.last_seen)}</span></div>)}</div></Card>}
    {selected && scanStage && <ScanDialog program={selected.program!} subjectType="web_asset" subjectId={selected.id} stage={scanStage} onClose={() => setScanStage(null)}/>}
  </>;
}

function AnnotationEditor({ subjectType, subjectId, annotations, onSaved }: { subjectType: string; subjectId: string; annotations: Annotation[]; onSaved: () => void }) {
  const existing = annotations.find((item) => item.subject_type === subjectType && item.subject_id === subjectId);
  const [triageState, setTriageState] = useState<string>(existing?.triage_state ?? "unreviewed");
  const [note, setNote] = useState(existing?.note ?? "");
  const [tags, setTags] = useState(existing?.tags.join(", ") ?? "");
  const mutation = useMutation({ mutationFn: () => put(`/api/v1/annotations/${subjectType}/${subjectId}`, { triage_state: triageState, note, tags: tags.split(",").map((tag) => tag.trim()).filter(Boolean), expected_version: existing?.version ?? null, reason: "triage from the command center" }), onSuccess: onSaved });
  return <div className="annotation-editor"><div className="form-row"><label>Working status<select value={triageState} onChange={(event) => setTriageState(event.target.value)}><option value="unreviewed">Unreviewed</option><option value="watching">Watching</option><option value="investigating">Investigating</option><option value="ready_to_report">Ready to report</option><option value="reported">Reported</option><option value="dismissed">Dismissed</option></select></label><label>Tags<input value={tags} onChange={(event) => setTags(event.target.value)} placeholder="api, auth, priority"/></label></div><label>Notes<textarea rows={4} value={note} onChange={(event) => setNote(event.target.value)} placeholder="Hypotheses, next steps, and program context…"/></label>{mutation.error && <div className="callout callout-danger">{mutation.error.message}</div>}<Button kind="primary" icon={<CheckCircle2/>} onClick={() => mutation.mutate()} disabled={mutation.isPending}>{mutation.isPending ? "Saving…" : "Save triage"}</Button></div>;
}

function ChangesPage({ data }: { data: WorkspaceData }) {
  const client = useQueryClient();
  const [selected, setSelected] = useState<Change | null>(null);
  const [minimum, setMinimum] = useState(0);
  const changes = (data.changes.data?.items ?? []).filter((item) => (item.score ?? 0) >= minimum);
  return <><PageHeader eyebrow="Continuous diff" title="Changes that matter" description="Compare states, understand the score, and turn noise into an investigation queue."/>
    <div className="metrics-grid metrics-3"><Metric icon={<Zap/>} label="Changes" value={changes.length}/><Metric icon={<AlertTriangle/>} label="Score ≥70" value={changes.filter((item) => (item.score ?? 0) >= 70).length} tone="danger"/><Metric icon={<Globe2/>} label="Material HTTP" value={changes.filter((item) => item.kind === "material_http_change").length}/></div>
    <Card action={<label className="range">Minimum score <input type="range" min="0" max="100" step="10" value={minimum} onChange={(event) => setMinimum(Number(event.target.value))}/><strong>{minimum}</strong></label>}><div className="data-table"><div className="table-head change-row"><span>Score</span><span>Change</span><span>Program</span><span>Status</span><span>Observed</span><span></span></div>{changes.map((item) => <button className="table-row change-row" key={item.id} onClick={() => setSelected(item)}><span className={cls("score", (item.score ?? 0) >= 70 && "score-high")}>{item.score ?? 0}</span><span><strong>{changeLabels[item.kind] ?? item.kind}</strong><small>{Object.keys(item.score_components).map((key) => key.replaceAll("_", " ")).join(" · ")}</small></span><span>{item.program}</span><span><StatusBadge value={item.state}/></span><span>{formatDate(item.observed_at)}</span><ChevronRight/></button>)}</div></Card>
    {selected && <Modal title={changeLabels[selected.kind] ?? selected.kind} onClose={() => setSelected(null)} wide><div className="modal-body form-stack"><div className="event-heading"><span className={cls("score score-large", (selected.score ?? 0) >= 70 && "score-high")}>{selected.score ?? 0}</span><div><strong>{selected.program}</strong><span>{formatDate(selected.observed_at)}</span></div><StatusBadge value={selected.state}/></div><div className="diff-json"><div><h3>Previous state</h3><pre>{JSON.stringify(selected.previous ?? {}, null, 2)}</pre></div><div><h3>Current state</h3><pre>{JSON.stringify(selected.current, null, 2)}</pre></div></div><Card title="Triage and notes" icon={<ListChecks/>}><AnnotationEditor subjectType="event" subjectId={selected.id} annotations={data.annotations.data?.items ?? []} onSaved={async () => { await client.invalidateQueries({ queryKey: ["annotations"] }); }}/></Card></div></Modal>}
  </>;
}

function downloadReport(finding: Finding, note: string) {
  const markdown = `# ${finding.title ?? finding.rule_id}

**Program:** ${finding.program}
**Severity:** ${finding.severity}
**Status:** ${finding.status}
**Detector:** ${finding.detector}
**Rule:** ${finding.rule_id}
**Confidence:** ${Math.round(finding.confidence * 100)}%
**Last observed:** ${finding.last_seen}

## Researcher summary

${note || "To be completed."}

## Recorded evidence

\`\`\`json
${JSON.stringify(finding.metadata, null, 2)}
\`\`\`
`;
  const url = URL.createObjectURL(new Blob([markdown], { type: "text/markdown" }));
  const anchor = document.createElement("a"); anchor.href = url; anchor.download = `${finding.program}-${finding.rule_id}.md`; anchor.click(); URL.revokeObjectURL(url);
}

function FindingsPage({ data }: { data: WorkspaceData }) {
  const client = useQueryClient();
  const [selected, setSelected] = useState<Finding | null>(null);
  const [scanOpen, setScanOpen] = useState(false);
  const [statusValue, setStatusValue] = useState("");
  const findings = data.findings.data?.items ?? [];
  const annotation = selected ? (data.annotations.data?.items ?? []).find((item) => item.subject_type === "finding" && item.subject_id === selected.id) : undefined;
  const update = useMutation({ mutationFn: () => patch(`/api/v1/findings/${selected!.id}`, { status: statusValue, reason: "manual triage from the command center" }), onSuccess: async () => { await client.invalidateQueries(); setSelected(null); }});
  return <><PageHeader eyebrow="Validation" title="Findings and reports" description="Investigate signals, preserve context, and produce a draft ready for review."/>
    <div className="metrics-grid"><Metric icon={<Bug/>} label="Open" value={findings.filter((item) => !["rejected", "resolved", "stale"].includes(item.status)).length}/><Metric icon={<ShieldCheck/>} label="Verified" value={findings.filter((item) => item.status === "verified").length}/><Metric icon={<AlertTriangle/>} label="High / critical" value={findings.filter((item) => item.status === "verified" && ["high", "critical"].includes(item.severity)).length} tone="danger"/><Metric icon={<FileText/>} label="Ready to report" value={(data.annotations.data?.items ?? []).filter((item) => item.subject_type === "finding" && item.triage_state === "ready_to_report").length}/></div>
    <Card>{findings.length ? <div className="finding-list">{findings.map((item) => <button key={item.id} onClick={() => { setSelected(item); setStatusValue(item.status); }}><span className={severityClass(item.severity)}>{item.severity}</span><div><strong>{item.title ?? item.rule_id}</strong><span>{item.program} · {item.detector} · confidence {Math.round(item.confidence * 100)}%</span></div><StatusBadge value={item.status}/><time>{formatDate(item.last_seen)}</time><ChevronRight/></button>)}</div> : <Empty title="No findings" text="New signals and validation results will appear here."/>}</Card>
    {selected && <Modal title={selected.title ?? selected.rule_id} onClose={() => setSelected(null)} wide><div className="modal-body finding-detail"><div className="finding-summary"><span className={severityClass(selected.severity)}>{selected.severity}</span><StatusBadge value={selected.status}/><Badge>{selected.detector}</Badge><span>Confidence {Math.round(selected.confidence * 100)}%</span></div><div className="detail-columns"><div className="form-stack"><Card title="Technical context" icon={<TerminalSquare/>}><dl className="summary-list"><div><dt>Program</dt><dd>{selected.program}</dd></div><div><dt>Rule</dt><dd><code>{selected.rule_id}</code></dd></div><div><dt>First seen</dt><dd>{formatDate(selected.first_seen)}</dd></div><div><dt>Last seen</dt><dd>{formatDate(selected.last_seen)}</dd></div></dl><pre className="metadata">{JSON.stringify(selected.metadata, null, 2)}</pre></Card><Card title="Finding status" icon={<History/>}><div className="inline-action"><select value={statusValue} onChange={(event) => setStatusValue(event.target.value)}><option value="candidate">Candidate</option><option value="validating">Validating</option><option value="verified">Verified</option><option value="rejected">Rejected</option><option value="stale">Stale</option><option value="resolved">Resolved</option></select><Button kind="primary" disabled={statusValue === selected.status || update.isPending} onClick={() => update.mutate()}>Apply transition</Button></div>{update.error && <div className="callout callout-danger">{update.error.message}</div>}</Card></div><div className="form-stack"><Card title="Researcher notebook" icon={<FileText/>}><AnnotationEditor subjectType="finding" subjectId={selected.id} annotations={data.annotations.data?.items ?? []} onSaved={async () => { await client.invalidateQueries({ queryKey: ["annotations"] }); }}/></Card><div className="action-grid"><Button icon={<RefreshCw/>} onClick={() => setScanOpen(true)}>Revalidate</Button><Button icon={<FileText/>} onClick={() => downloadReport(selected, annotation?.note ?? "")}>Export draft</Button></div></div></div></div></Modal>}
    {selected && scanOpen && <ScanDialog program={selected.program!} subjectType="finding" subjectId={selected.id} stage="validate_finding" onClose={() => { setScanOpen(false); setSelected(null); }}/>}
  </>;
}

function ReconPage({ data }: { data: WorkspaceData }) {
  const programs = (data.programs.data?.items ?? []).filter((item) => item.enabled);
  const [program, setProgram] = useState(programs[0]?.slug ?? "");
  const selectedProgram = programs.find((item) => item.slug === program);
  const [stage, setStage] = useState("passive_discovery");
  const eligibleWeb = (data.webAssets.data?.items ?? []).filter((item) => item.program === program);
  const eligibleFindings = (data.findings.data?.items ?? []).filter((item) => item.program === program);
  const [subjectId, setSubjectId] = useState("");
  const subjectType = stage === "passive_discovery" ? "program" : stage === "validate_finding" ? "finding" : "web_asset";
  const effectiveSubject = stage === "passive_discovery" ? selectedProgram?.id ?? "" : subjectId;
  const [dialog, setDialog] = useState(false);
  useEffect(() => { setSubjectId(""); }, [program, stage]);
  return <><PageHeader eyebrow="Safe orchestration" title="Controlled recon" description="Every action is checked against scope, policy, revision, and budget before it enters the queue."/>
    <div className="workflow"><div className="workflow-step active"><span>1</span><div><strong>Target</strong><small>Program and asset</small></div></div><ChevronRight/><div className="workflow-step active"><span>2</span><div><strong>Preflight</strong><small>Scope and budget</small></div></div><ChevronRight/><div className="workflow-step"><span>3</span><div><strong>Confirmation</strong><small>Auditable job</small></div></div></div>
    <Card title="New run" icon={<Play/>} className="recon-card"><div className="form-grid"><label>Program<select value={program} onChange={(event) => setProgram(event.target.value)}><option value="">Select a program</option>{programs.map((item) => <option key={item.id} value={item.slug}>{item.name}</option>)}</select></label><label>Action<select value={stage} onChange={(event) => setStage(event.target.value)}><option value="passive_discovery">Passive recon</option><option value="crawl">Controlled crawl</option><option value="screenshot">Screenshot</option><option value="nuclei_scan">Safe Nuclei</option><option value="validate_finding">Revalidate finding</option></select></label>{stage !== "passive_discovery" && <label>Target<select value={subjectId} onChange={(event) => setSubjectId(event.target.value)}><option value="">Select a target</option>{stage === "validate_finding" ? eligibleFindings.map((item) => <option value={item.id} key={item.id}>{item.title ?? item.rule_id}</option>) : eligibleWeb.map((item) => <option value={item.id} key={item.id}>{item.canonical_origin}</option>)}</select></label>}</div><div className="policy-strip"><ShieldCheck/><div><strong>Controls always enabled</strong><span>Exact scope · immutable revision · UTC budget · safe allowlist · audit trail</span></div><Button kind="primary" icon={<Play/>} disabled={!program || !effectiveSubject} onClick={() => setDialog(true)}>Prepare run</Button></div></Card>
    <Card title="Capabilities" icon={<ServerCog/>}><div className="capability-grid">{[["Passive recon", "Wildcard roots and passive sources", true], ["Crawl", "Bounded depth and URL count", true], ["Screenshots", "Known surfaces only", true], ["Nuclei", "Reviewed and signed templates", false]].map(([name, detail, active]) => <div key={String(name)}><span className={cls("capability-icon", active ? "enabled" : "conditional")}>{active ? <CheckCircle2/> : <AlertTriangle/>}</span><strong>{name}</strong><small>{detail}</small></div>)}</div></Card>
    {dialog && <ScanDialog program={program} subjectType={subjectType} subjectId={effectiveSubject} stage={stage} onClose={() => setDialog(false)}/>}
  </>;
}

function OperationsPage({ data }: { data: WorkspaceData }) {
  const client = useQueryClient();
  const [tab, setTab] = useState<"jobs" | "runs" | "audit">("jobs");
  const [selectedJob, setSelectedJob] = useState<Job | null>(null);
  const [reason, setReason] = useState("operational intervention from the command center");
  const action = useMutation({ mutationFn: ({ actionName }: { actionName: "cancel" | "retry" }) => post(`/api/v1/jobs/${selectedJob!.id}/${actionName}`, { reason }), onSuccess: async () => { await client.invalidateQueries(); setSelectedJob(null); }});
  const jobs = data.jobs.data?.items ?? []; const runs = data.runs.data?.items ?? []; const audit = data.audit.data?.items ?? [];
  return <><PageHeader eyebrow="Observability" title="Operations" description="Track runs, identify blockers, and take action without losing the audit trail." actions={<Button icon={<RefreshCw/>} onClick={() => client.invalidateQueries()}>Refresh</Button>}/>
    <div className="metrics-grid"><Metric icon={<Clock3/>} label="Pending" value={jobs.filter((item) => ["queued", "leased", "running", "retry_wait"].includes(item.state)).length}/><Metric icon={<AlertTriangle/>} label="Failed" value={jobs.filter((item) => ["failed", "dead"].includes(item.state)).length} tone="danger"/><Metric icon={<ShieldCheck/>} label="Blocked" value={jobs.filter((item) => item.state.startsWith("blocked")).length}/><Metric icon={<Activity/>} label="Runs" value={runs.length}/></div>
    <Card><div className="toolbar"><div className="segmented"><button className={tab === "jobs" ? "active" : ""} onClick={() => setTab("jobs")}>Jobs</button><button className={tab === "runs" ? "active" : ""} onClick={() => setTab("runs")}>Runs</button><button className={tab === "audit" ? "active" : ""} onClick={() => setTab("audit")}>Audit</button></div></div>{tab === "jobs" && <div className="data-table"><div className="table-head job-row"><span>Stage</span><span>Program</span><span>Status</span><span>Attempts</span><span>Result</span><span>Updated</span><span></span></div>{jobs.map((item) => <button className="table-row job-row" key={item.id} onClick={() => setSelectedJob(item)}><span><strong>{stageLabels[item.stage] ?? item.stage}</strong><small>{item.reason}</small></span><span>{item.program}</span><span><StatusBadge value={item.state}/></span><span>{item.attempts}/{item.max_attempts}</span><span className="truncate">{item.last_error ?? (Object.entries(item.attempt_metrics).map(([key, value]) => `${key}: ${String(value)}`).join(" · ") || "—")}</span><span>{formatDate(item.updated_at)}</span><ChevronRight/></button>)}</div>}{tab === "runs" && <div className="data-table"><div className="table-head run-row"><span>Type</span><span>Program</span><span>Status</span><span>Tool</span><span>Result</span><span>Started</span></div>{runs.map((item) => <div className="table-row run-row" key={item.id}><span><strong>{stageLabels[item.kind] ?? item.kind}</strong></span><span>{item.program}</span><span><StatusBadge value={item.status}/></span><span>{item.tool_name ?? "recon-asm"} {item.tool_version ?? ""}</span><span className="truncate">{item.error_summary ?? JSON.stringify(item.stats)}</span><span>{formatDate(item.started_at ?? item.created_at)}</span></div>)}</div>}{tab === "audit" && <div className="data-table"><div className="table-head audit-row"><span>Action</span><span>Actor</span><span>Target</span><span>Reason</span><span>Result</span><span>Time</span></div>{audit.map((item) => <div className="table-row audit-row" key={item.id}><span><strong>{item.action}</strong></span><span>{item.actor}</span><span>{item.subject_type}</span><span className="truncate">{item.reason}</span><span><StatusBadge value={item.outcome === "failed" ? "failed" : "succeeded"}/></span><span>{formatDate(item.created_at)}</span></div>)}</div>}</Card>
    {selectedJob && <Modal title={stageLabels[selectedJob.stage] ?? selectedJob.stage} onClose={() => setSelectedJob(null)}><div className="modal-body form-stack"><div className="event-heading"><StatusBadge value={selectedJob.state}/><div><strong>{selectedJob.program}</strong><span>{selectedJob.id}</span></div></div><dl className="summary-list"><div><dt>Original reason</dt><dd>{selectedJob.reason}</dd></div><div><dt>Attempts</dt><dd>{selectedJob.attempts}/{selectedJob.max_attempts}</dd></div><div><dt>Last error</dt><dd>{selectedJob.last_error ?? "—"}</dd></div></dl><label>Action reason<textarea rows={2} value={reason} onChange={(event) => setReason(event.target.value)}/></label>{action.error && <div className="callout callout-danger">{action.error.message}</div>}<div className="modal-actions split"><div>{["queued", "leased", "running", "retry_wait"].includes(selectedJob.state) && <Button kind="danger" icon={<Square/>} onClick={() => action.mutate({ actionName: "cancel" })}>Cancel job</Button>}</div>{["failed", "dead", "cancelled", "blocked_policy", "noop"].includes(selectedJob.state) && <Button kind="primary" icon={<RotateCcw/>} onClick={() => action.mutate({ actionName: "retry" })}>Retry with current revision</Button>}</div></div></Modal>}
  </>;
}

function NumberSetting({ label: title, hint, value, min, max, step = 1, onChange }: { label: string; hint: string; value: number; min: number; max: number; step?: number; onChange: (value: number) => void }) {
  return <label className="setting-field"><span><strong>{title}</strong><small>{hint}</small></span><input type="number" value={value} min={min} max={max} step={step} onChange={(event) => onChange(Number(event.target.value))}/></label>;
}

function ToggleSetting({ label: title, hint, checked, disabled = false, onChange }: { label: string; hint: string; checked: boolean; disabled?: boolean; onChange: (value: boolean) => void }) {
  return <label className={cls("toggle-setting", disabled && "disabled")}><span><strong>{title}</strong><small>{hint}</small></span><input type="checkbox" checked={checked} disabled={disabled} onChange={(event) => onChange(event.target.checked)}/><i/></label>;
}

function ProgramPolicyEditor({ data }: { data: WorkspaceData }) {
  const client = useQueryClient();
  const programs = data.programs.data?.items ?? [];
  const [program, setProgram] = useState(programs.find((item) => item.enabled)?.slug ?? programs[0]?.slug ?? "");
  const [tab, setTab] = useState<"scope" | "limits" | "automation" | "identity">("limits");
  const [draft, setDraft] = useState<ProgramConfig | null>(null);
  const [headersText, setHeadersText] = useState("");
  const [reason, setReason] = useState("policy update from the command center");
  const [preview, setPreview] = useState<ProgramConfigPreview | null>(null);
  const [published, setPublished] = useState(false);
  useEffect(() => {
    if (!program && programs.length) {
      setProgram(programs.find((item) => item.enabled)?.slug ?? programs[0].slug);
    }
  }, [program, programs]);
  const config = useQuery({
    queryKey: ["program-config", program],
    enabled: Boolean(program),
    queryFn: () => api<ProgramConfigResponse>(`/api/v1/programs/${program}/config`),
  });
  useEffect(() => {
    if (!config.data) return;
    setDraft(structuredClone(config.data.config));
    setHeadersText(Object.entries(config.data.config.headers).map(([key, value]) => `${key}: ${value}`).join("\n"));
    setPreview(null);
    setPublished(false);
  }, [config.data]);
  function preparedConfig(): ProgramConfig {
    if (!draft) throw new Error("The configuration is not available yet");
    const headers = Object.fromEntries(headersText.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => {
      const separator = line.indexOf(":");
      if (separator < 1) throw new Error(`Invalid header: ${line}`);
      return [line.slice(0, separator).trim(), line.slice(separator + 1).trim()];
    }));
    return { ...draft, headers };
  }
  const previewMutation = useMutation({
    mutationFn: () => post<ProgramConfigPreview>(`/api/v1/programs/${program}/config/preview`, { config: preparedConfig() }),
    onSuccess: (result) => { setPreview(result); setPublished(false); },
  });
  const publishMutation = useMutation({
    mutationFn: () => put(`/api/v1/programs/${program}/config`, { config: preview!.proposed_config, expected_current_sha256: preview!.current_sha256, reason }),
    onSuccess: () => {
      setPublished(true);
      setPreview(null);
      window.setTimeout(() => { client.invalidateQueries({ queryKey: ["program-config", program] }); client.invalidateQueries({ queryKey: ["programs"] }); }, 7000);
    },
  });
  const updateLimit = (key: keyof ProgramConfig["limits"], value: number) => setDraft((current) => current ? { ...current, limits: { ...current.limits, [key]: value } } : current);
  const updateSchedule = (key: keyof ProgramConfig["schedule"], value: number) => setDraft((current) => current ? { ...current, schedule: { ...current.schedule, [key]: value } } : current);
  const updateFeature = (key: "passive_recon" | "bbot" | "crawling" | "screenshots" | "nuclei", value: boolean) => setDraft((current) => current ? { ...current, features: { ...current.features, [key]: value } } : current);
  const lines = (value: string) => value.split("\n").map((item) => item.trim()).filter(Boolean);

  return <div className="policy-editor"><div className="policy-editor-head"><label>Program<select value={program} onChange={(event) => setProgram(event.target.value)}>{programs.map((item) => <option key={item.id} value={item.slug}>{item.name}</option>)}</select></label>{config.data && <div className="revision-chip"><span>Revision</span><strong>{config.data.revision}</strong><code>{config.data.config_sha256.slice(0, 10)}</code></div>}</div>{config.isLoading || !draft ? <div className="inline-loading"><RefreshCw className="spin"/>Loading published policy…</div> : <><div className="settings-tabs">{([['scope', 'Scope'], ['limits', 'Limits'], ['automation', 'Automation'], ['identity', 'Identity']] as const).map(([value, title]) => <button key={value} className={tab === value ? "active" : ""} onClick={() => setTab(value)}>{title}</button>)}</div><div className="settings-form">
    {tab === "scope" && <div className="settings-section"><div className="section-intro"><Network/><div><h3>Effective scope</h3><p>One entry per line. Format and slug are validated before publication.</p></div></div><div className="form-row"><label>Domains<textarea rows={9} value={draft.scope.domains.join("\n")} onChange={(event) => setDraft({ ...draft, scope: { ...draft.scope, domains: lines(event.target.value) } })}/></label><label>Exclusions<textarea rows={9} value={draft.exclude.join("\n")} onChange={(event) => setDraft({ ...draft, exclude: lines(event.target.value) })}/></label></div><label>Authorized CIDRs<textarea rows={3} value={draft.scope.cidrs.join("\n")} onChange={(event) => setDraft({ ...draft, scope: { ...draft.scope, cidrs: lines(event.target.value) } })} placeholder="No CIDR ranges"/></label></div>}
    {tab === "limits" && <div className="settings-section"><div className="section-intro"><Gauge/><div><h3>Budget and network pressure</h3><p>Limits enforced by workers before any tool is executed.</p></div></div><div className="setting-grid"><NumberSetting label="Requests per second / host" hint="0.1–10" value={draft.limits.requests_per_second_per_host} min={0.1} max={10} step={0.1} onChange={(value) => updateLimit("requests_per_second_per_host", value)}/><NumberSetting label="Concurrency per host" hint="1–5" value={draft.limits.concurrency_per_host} min={1} max={5} onChange={(value) => updateLimit("concurrency_per_host", value)}/><NumberSetting label="Global concurrency" hint="1–50" value={draft.limits.global_concurrency} min={1} max={50} onChange={(value) => updateLimit("global_concurrency", value)}/><NumberSetting label="Timeout" hint="seconds · 3–60" value={draft.limits.timeout_seconds} min={3} max={60} onChange={(value) => updateLimit("timeout_seconds", value)}/><NumberSetting label="Crawl depth" hint="1–3" value={draft.limits.crawl_depth} min={1} max={3} onChange={(value) => updateLimit("crawl_depth", value)}/><NumberSetting label="Maximum URLs per origin" hint="1–2000" value={draft.limits.max_urls_per_origin} min={1} max={2000} onChange={(value) => updateLimit("max_urls_per_origin", value)}/><NumberSetting label="Nuclei units per origin" hint="10–5000" value={draft.limits.nuclei_request_units_per_origin} min={10} max={5000} onChange={(value) => updateLimit("nuclei_request_units_per_origin", value)}/><NumberSetting label="Daily budget" hint="100–1,000,000 units" value={draft.limits.daily_request_budget} min={100} max={1000000} step={100} onChange={(value) => updateLimit("daily_request_budget", value)}/></div></div>}
    {tab === "automation" && <div className="settings-section"><div className="section-intro"><RefreshCw/><div><h3>Modules and schedules</h3><p>Choose what the program automates and how often it runs.</p></div></div><div className="toggle-grid"><ToggleSetting label="Passive recon" hint="Schedule discovery cycles" checked={draft.features.passive_recon} onChange={(value) => updateFeature("passive_recon", value)}/><ToggleSetting label="BBOT" hint="Passive sources and correlation" checked={draft.features.bbot} onChange={(value) => updateFeature("bbot", value)}/><ToggleSetting label="Crawling" hint="Crawl changed surfaces only" checked={draft.features.crawling} onChange={(value) => updateFeature("crawling", value)}/><ToggleSetting label="Screenshots" hint="Capture newly discovered surfaces" checked={draft.features.screenshots} onChange={(value) => updateFeature("screenshots", value)}/><ToggleSetting label="Safe Nuclei" hint="Reviewed allowlist only" checked={draft.features.nuclei} onChange={(value) => updateFeature("nuclei", value)}/><ToggleSetting label="Port scan" hint="Blocked in this release" checked={false} disabled onChange={() => undefined}/></div><div className="setting-grid schedule-grid"><NumberSetting label="Passive recon" hint="minutes · 30–10080" value={draft.schedule.passive_interval_minutes} min={30} max={10080} onChange={(value) => updateSchedule("passive_interval_minutes", value)}/><NumberSetting label="HTTP refresh" hint="minutes · 60–10080" value={draft.schedule.http_refresh_minutes} min={60} max={10080} onChange={(value) => updateSchedule("http_refresh_minutes", value)}/><NumberSetting label="Change confirmation" hint="minutes · 2–120" value={draft.schedule.change_confirmation_minutes} min={2} max={120} onChange={(value) => updateSchedule("change_confirmation_minutes", value)}/><NumberSetting label="Deep-scan cooldown" hint="minutes · 60–10080" value={draft.schedule.deep_scan_cooldown_minutes} min={60} max={10080} onChange={(value) => updateSchedule("deep_scan_cooldown_minutes", value)}/></div></div>}
    {tab === "identity" && <div className="settings-section"><div className="section-intro"><KeyRound/><div><h3>Scanner identity</h3><p>Headers allowed by program rules and operational notes.</p></div></div><label>Display name<input value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })}/></label><label>HTTP headers <span className="optional">one per line, Name: value format</span><textarea rows={5} value={headersText} onChange={(event) => setHeadersText(event.target.value)} placeholder="X-Bug-Bounty: handle"/></label><label>Notes<textarea rows={5} value={draft.notes} onChange={(event) => setDraft({ ...draft, notes: event.target.value })}/></label></div>}
  </div><div className="policy-savebar"><div>{previewMutation.error && <span className="save-error">{previewMutation.error.message}</span>}{published && <span className="save-success"><CheckCircle2/>Change queued; it will be published in a few seconds.</span>}{!preview && !previewMutation.error && !published && <span>Changes are validated before publication.</span>}</div><Button icon={<RotateCcw/>} onClick={() => { if (config.data) { setDraft(structuredClone(config.data.config)); setHeadersText(Object.entries(config.data.config.headers).map(([key, value]) => `${key}: ${value}`).join("\n")); setPreview(null); } }}>Discard</Button><Button kind="primary" icon={<ShieldCheck/>} disabled={previewMutation.isPending} onClick={() => previewMutation.mutate()}>{previewMutation.isPending ? "Validating…" : "Review changes"}</Button></div></>}{preview && <Modal title="Publish new policy" onClose={() => setPreview(null)}><div className="modal-body form-stack"><div className="preflight-ok"><CheckCircle2/><div><strong>Valid configuration</strong><span>{preview.changed_sections.length ? `Changed: ${preview.changed_sections.join(", ")}` : "No differences"}</span></div></div><dl className="summary-list"><div><dt>Program</dt><dd>{preview.program}</dd></div><div><dt>Current revision</dt><dd><code>{preview.current_sha256.slice(0, 16)}</code></dd></div><div><dt>New revision</dt><dd><code>{preview.proposed_sha256.slice(0, 16)}</code></dd></div></dl><label>Change reason<textarea rows={3} value={reason} onChange={(event) => setReason(event.target.value)}/></label>{publishMutation.error && <div className="callout callout-danger">{publishMutation.error.message}</div>}<div className="modal-actions"><Button onClick={() => setPreview(null)}>Back</Button><Button kind="primary" icon={<Save/>} disabled={!preview.changed_sections.length || reason.length < 3 || publishMutation.isPending} onClick={() => publishMutation.mutate()}>{publishMutation.isPending ? "Publishing…" : "Publish revision"}</Button></div></div></Modal>}</div>;
}

function ConsolePreferences() {
  const [fontScale, setFontScale] = useState(() => localStorage.getItem("asm-font-scale") ?? "large");
  const [reducedMotion, setReducedMotion] = useState(() => localStorage.getItem("asm-reduced-motion") === "true");
  const [defaultQueue, setDefaultQueue] = useState(() => localStorage.getItem("asm-default-queue") ?? "priority");
  useEffect(() => {
    document.documentElement.dataset.fontScale = fontScale;
    document.documentElement.dataset.reducedMotion = String(reducedMotion);
    localStorage.setItem("asm-font-scale", fontScale);
    localStorage.setItem("asm-reduced-motion", String(reducedMotion));
    localStorage.setItem("asm-default-queue", defaultQueue);
  }, [fontScale, reducedMotion, defaultQueue]);
  return <div className="preferences-grid"><label><span><strong>Interface size</strong><small>Increase text and control sizes across the console.</small></span><select value={fontScale} onChange={(event) => setFontScale(event.target.value)}><option value="comfortable">Comfortable</option><option value="large">Large</option></select></label><label><span><strong>Default surface queue</strong><small>View shown when you open Attack surface.</small></span><select value={defaultQueue} onChange={(event) => setDefaultQueue(event.target.value)}><option value="priority">Priority</option><option value="all">All</option><option value="new">New</option><option value="api">API/Auth</option></select></label><ToggleSetting label="Reduce motion" hint="Disable pulses and movement transitions." checked={reducedMotion} onChange={setReducedMotion}/></div>;
}

function SettingsPage({ data }: { data: WorkspaceData }) {
  const [section, setSection] = useState<"programs" | "integrations" | "platform" | "preferences">("programs");
  const overview = data.overview.data;
  const system = data.system.data;
  const sections = [
    ["programs", "Program policies", SlidersHorizontal],
    ["integrations", "Integrations", Bell],
    ["platform", "Platform", ServerCog],
    ["preferences", "Preferences", Settings],
  ] as const;
  return <><PageHeader eyebrow="Administration" title="Settings" description="Manage policies, automation, integrations, and console preferences in one place."/><div className="settings-shell"><nav className="settings-nav">{sections.map(([value, title, Icon]) => <button key={value} className={section === value ? "active" : ""} onClick={() => setSection(value)}><Icon/><span>{title}</span><ChevronRight/></button>)}</nav><div className="settings-content">{section === "programs" && <Card title="Published policy" icon={<ShieldCheck/>}><ProgramPolicyEditor data={data}/></Card>}
    {section === "integrations" && <div className="settings-grid"><Card title="Webhook alerts" icon={<Bell/>}><div className="integration-card"><div><span className={cls("health-dot", system?.webhook_configured ? "healthy" : "warning")}/><div><strong>{system?.webhook_configured ? "Webhook configured" : "Webhook pending"}</strong><p>Deliver verified alerts to Discord, Slack, ntfy, or an HTTPS receiver.</p></div></div><Badge tone={system?.webhook_configured ? "success" : "warning"}>{system?.webhook_configured ? "Active" : "Not configured"}</Badge></div></Card><Card title="Safe Nuclei" icon={<ShieldCheck/>}><div className="integration-card"><div><span className={cls("health-dot", (system?.nuclei_allowlist_templates ?? 0) > 0 ? "healthy" : "warning")}/><div><strong>{system?.nuclei_allowlist_templates ?? 0} allowed templates</strong><p>Only templates explicitly included in the allowlist can run.</p></div></div><Badge tone={(system?.nuclei_allowlist_templates ?? 0) > 0 ? "success" : "warning"}>{(system?.nuclei_allowlist_templates ?? 0) > 0 ? "Ready" : "Blocked"}</Badge></div></Card><Card title="Passive sources" icon={<Database/>} className="span-2"><div className="integration-sources">{["SecurityTrails", "Shodan", "Censys", "VirusTotal", "URLScan", "GitHub"].map((source) => <div key={source}><Database/><strong>{source}</strong><span>Managed through BBOT secrets in the private deployment</span></div>)}</div></Card><Card title="Optional analyst" icon={<Bot/>} className="span-2"><div className="ai-panel"><Bot/><div><h3>Assisted prioritization without target access</h3><p>Disabled by default. When configured, it only receives stored, normalized data.</p></div><Badge>{system?.ai_configured ? "Active" : "Off"}</Badge></div></Card></div>}
    {section === "platform" && <div className="settings-grid"><Card title="Core services" icon={<ServerCog/>}><div className="health-list"><div><span className="health-dot healthy"/><div><strong>API and database</strong><small>Snapshot {formatDate(overview?.generated_at)}</small></div><Badge tone="success">Operational</Badge></div><div><span className="health-dot healthy"/><div><strong>Scheduler and workers</strong><small>{overview?.jobs_pending ?? 0} active or pending jobs</small></div><Badge tone="success">Connected</Badge></div><div><span className="health-dot healthy"/><div><strong>Recon ASM</strong><small>API {system?.version ?? "—"}</small></div><Badge tone="success">Deployed</Badge></div></div></Card><Card title="Mandatory controls" icon={<ShieldCheck/>}><ul className="policy-list"><li><CheckCircle2/>Scope is validated before every run.</li><li><CheckCircle2/>Budget is reserved atomically.</li><li><CheckCircle2/>Configuration changes require revision and audit.</li><li><CheckCircle2/>OAST, fuzzing, credentials, and port scans are blocked.</li><li><CheckCircle2/>Administrative services bind to loopback only.</li></ul></Card></div>}
    {section === "preferences" && <Card title="Console experience" icon={<Settings/>}><ConsolePreferences/></Card>}
  </div></div></>;
}

const nav = [
  ["/", "Today", LayoutDashboard], ["/programs", "Programs", Radar],
  ["/surface", "Attack surface", Globe2], ["/changes", "Changes", Zap],
  ["/findings", "Findings", Bug], ["/recon", "Recon", Play],
  ["/operations", "Operations", Activity], ["/settings", "Settings", Settings],
] as const;

export function App() {
  const client = useQueryClient();
  const location = useLocation();
  const [ready, setReady] = useState(false);
  const [sessionError, setSessionError] = useState("");
  const [program, setProgram] = useState("");
  const [search, setSearch] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  const data = useWorkspaceData(program, ready);
  useEffect(() => {
    document.documentElement.dataset.fontScale = localStorage.getItem("asm-font-scale") ?? "large";
    document.documentElement.dataset.reducedMotion = localStorage.getItem("asm-reduced-motion") ?? "false";
  }, []);
  useEffect(() => { startSession().then(() => setReady(true)).catch((error: Error) => setSessionError(error.message)); }, []);
  useEffect(() => { if (!ready) return; const stream = new EventSource("/events"); stream.addEventListener("refresh", () => client.invalidateQueries({ predicate: (item) => item.state.status !== "pending" })); return () => stream.close(); }, [ready, client]);
  useEffect(() => {
    function focusGlobalSearch(event: KeyboardEvent): void {
      const element = event.target as HTMLElement;
      if (event.key !== "/" || ["INPUT", "TEXTAREA", "SELECT"].includes(element.tagName)) return;
      event.preventDefault();
      searchRef.current?.focus();
    }
    window.addEventListener("keydown", focusGlobalSearch);
    return () => window.removeEventListener("keydown", focusGlobalSearch);
  }, []);
  const currentTitle = nav.find(([path]) => path === location.pathname)?.[1] ?? "Command center";
  const loading = Object.values(data).some((item) => item.isLoading);
  const error = Object.values(data).find((item) => item.error)?.error;
  if (sessionError) return <main className="fatal"><ShieldCheck/><h1>The console could not be opened</h1><p>{sessionError}</p><code>Check the private access path and dashboard service.</code></main>;
  if (!ready) return <main className="boot"><Radar/><h1>Recon ASM</h1><span>Opening private session…</span></main>;
  const programs = data.programs.data?.items ?? [];
  return <div className="app-shell"><aside className="sidebar"><div className="brand"><span><Radar/></span><div><strong>Recon ASM</strong><small>Command center</small></div></div><nav>{nav.map(([path, title, Icon]) => <NavLink key={path} to={path} end={path === "/"} className={({ isActive }) => isActive ? "active" : ""}><Icon/><span>{title}</span>{title === "Findings" && (data.overview.data?.findings_open ?? 0) > 0 && <em>{data.overview.data?.findings_open}</em>}</NavLink>)}</nav><div className="sidebar-footer"><div className="connection"><span/><div><strong>Private deployment</strong><small>Restricted operator access</small></div></div><code>{data.system.data ? `${data.system.data.version} · ${data.system.data.build_sha.slice(0, 12)}` : "version —"}</code></div></aside><div className="workspace"><header className="topbar"><div className="mobile-title"><Radar/><strong>{currentTitle}</strong></div><label className="global-search"><Search/><input ref={searchRef} value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search the attack surface…"/><kbd>/</kbd></label><div className="topbar-actions"><select value={program} onChange={(event) => setProgram(event.target.value)} aria-label="Global program"><option value="">All programs</option>{programs.map((item) => <option key={item.id} value={item.slug}>{item.name}</option>)}</select><button className="icon-button" title="Refresh" onClick={() => client.invalidateQueries()}><RefreshCw className={loading ? "spin" : ""}/></button><span className="live"><i/>Live</span></div></header><main className="content">{error && <div className="callout callout-danger sticky"><AlertTriangle/>{(error as Error).message}</div>}<Routes><Route path="/" element={<TodayPage data={data}/>}/><Route path="/programs" element={<ProgramsPage data={data}/>}/><Route path="/surface" element={<SurfacePage data={data} globalSearch={search}/>}/><Route path="/changes" element={<ChangesPage data={data}/>}/><Route path="/findings" element={<FindingsPage data={data}/>}/><Route path="/recon" element={<ReconPage data={data}/>}/><Route path="/operations" element={<OperationsPage data={data}/>}/><Route path="/settings" element={<SettingsPage data={data}/>}/></Routes></main></div></div>;
}
