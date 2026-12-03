import { describe, expect, it } from "vitest";
import { matchesSurfaceFilter, sortSurfaceAssets, surfacePriority, SurfaceAsset } from "./surface";

const NOW = Date.parse("2026-10-15T12:00:00Z");
const base: SurfaceAsset = {
  hostname: "www.example.test",
  canonical_origin: "https://www.example.test",
  title: "Example",
  technologies: ["nginx"],
  endpoint_count: 0,
  status_code: 200,
  response_ms: 120,
  first_seen: "2026-01-01T00:00:00Z",
  last_seen: "2026-10-15T08:00:00Z",
};

describe("surface prioritization", () => {
  it("raises auth, non-production and endpoint-rich surfaces", () => {
    const result = surfacePriority({
      ...base,
      hostname: "auth-beta.example.test",
      technologies: ["Keycloak"],
      endpoint_count: 120,
      first_seen: "2026-10-14T12:00:00Z",
    }, NOW);

    expect(result.score).toBe(100);
    expect(result.reasons).toContain("Access or administration host");
    expect(result.reasons).toContain("Non-production environment");
    expect(result.reasons).toContain("Technology: Keycloak");
  });

  it("filters API and error surfaces", () => {
    expect(matchesSurfaceFilter({ ...base, hostname: "api.example.test" }, "api", NOW)).toBe(true);
    expect(matchesSurfaceFilter({ ...base, status_code: 404 }, "errors", NOW)).toBe(true);
    expect(matchesSurfaceFilter(base, "priority", NOW)).toBe(false);
  });

  it("sorts by useful endpoint inventory", () => {
    const sorted = sortSurfaceAssets([
      base,
      { ...base, hostname: "docs.example.test", endpoint_count: 42 },
    ], "endpoints", NOW);

    expect(sorted[0].hostname).toBe("docs.example.test");
  });
});
