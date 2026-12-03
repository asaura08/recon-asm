export type SurfaceAsset = {
  hostname: string;
  canonical_origin: string;
  title: string | null;
  technologies: string[];
  endpoint_count: number;
  status_code: number | null;
  response_ms: number | null;
  first_seen: string;
  last_seen: string;
};

export type SurfaceFilter = "all" | "priority" | "new" | "api" | "endpoints" | "errors";
export type SurfaceSort = "priority" | "newest" | "endpoints" | "latency";

const HIGH_VALUE_HOST = /(^|[.-])(admin|auth|sso|console)([.-]|$)/i;
const API_HOST = /(^|[.-])(api|graphql|swagger)([.-]|$)/i;
const NON_PRODUCTION_HOST = /(^|[.-])(dev|stage|staging|beta|internal|test)([.-]|$)/i;
const HIGH_VALUE_TECH = /(jenkins|grafana|keycloak|gitlab|argocd|graphql|swagger|openapi)/i;

export function isNewSurface(asset: SurfaceAsset, now = Date.now()): boolean {
  const seen = Date.parse(asset.first_seen);
  return Number.isFinite(seen) && now - seen <= 7 * 24 * 60 * 60 * 1000;
}

export function isApiSurface(asset: SurfaceAsset): boolean {
  const searchable = `${asset.hostname} ${asset.title ?? ""} ${asset.technologies.join(" ")}`;
  return API_HOST.test(asset.hostname) || /(graphql|swagger|openapi|api)/i.test(searchable);
}

export function surfacePriority(asset: SurfaceAsset, now = Date.now()): { score: number; reasons: string[] } {
  let score = 0;
  const reasons: string[] = [];
  if (isNewSurface(asset, now)) { score += 15; reasons.push("New this week"); }
  if (HIGH_VALUE_HOST.test(asset.hostname)) { score += 25; reasons.push("Access or administration host"); }
  else if (API_HOST.test(asset.hostname)) { score += 20; reasons.push("API surface"); }
  if (NON_PRODUCTION_HOST.test(asset.hostname)) { score += 20; reasons.push("Non-production environment"); }
  const interestingTech = asset.technologies.find((technology) => HIGH_VALUE_TECH.test(technology));
  if (interestingTech) { score += 20; reasons.push(`Technology: ${interestingTech}`); }
  if (asset.endpoint_count >= 100) { score += 20; reasons.push(`${asset.endpoint_count} endpoints`); }
  else if (asset.endpoint_count >= 20) { score += 12; reasons.push(`${asset.endpoint_count} endpoints`); }
  else if (asset.endpoint_count > 0) { score += 5; reasons.push("Has endpoints"); }
  if (asset.status_code !== null && asset.status_code < 400) score += 5;
  return { score: Math.min(score, 100), reasons };
}

export function matchesSurfaceFilter(asset: SurfaceAsset, filter: SurfaceFilter, now = Date.now()): boolean {
  if (filter === "priority") return surfacePriority(asset, now).score >= 35;
  if (filter === "new") return isNewSurface(asset, now);
  if (filter === "api") return isApiSurface(asset);
  if (filter === "endpoints") return asset.endpoint_count > 0;
  if (filter === "errors") return asset.status_code === null || asset.status_code >= 400;
  return true;
}

export function sortSurfaceAssets<T extends SurfaceAsset>(assets: T[], sort: SurfaceSort, now = Date.now()): T[] {
  return [...assets].sort((left, right) => {
    if (sort === "newest") return Date.parse(right.first_seen) - Date.parse(left.first_seen);
    if (sort === "endpoints") return right.endpoint_count - left.endpoint_count;
    if (sort === "latency") return (right.response_ms ?? -1) - (left.response_ms ?? -1);
    return surfacePriority(right, now).score - surfacePriority(left, now).score
      || right.endpoint_count - left.endpoint_count;
  });
}
