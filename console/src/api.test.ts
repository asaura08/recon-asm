import { afterEach, describe, expect, it, vi } from "vitest";

import { post, query, startSession } from "./api";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("console API client", () => {
  it("builds encoded query strings", () => {
    vi.stubGlobal("window", { location: { origin: "http://localhost:8080" } });

    expect(query("/api/v1/assets", { program: "alpha team", page: 2 })).toBe(
      "/api/v1/assets?program=alpha+team&page=2",
    );
  });

  it("adds the session CSRF token to mutations", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ csrf_token: "csrf-test" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ accepted: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );
    vi.stubGlobal("fetch", fetchMock);

    await startSession();
    await post("/api/v1/jobs/example/cancel", { reason: "operator request" });

    const mutation = fetchMock.mock.calls[1] as [string, RequestInit];
    const headers = mutation[1].headers as Headers;
    expect(mutation[0]).toBe("/api/v1/jobs/example/cancel");
    expect(mutation[1].method).toBe("POST");
    expect(headers.get("X-CSRF-Token")).toBe("csrf-test");
    expect(headers.get("Idempotency-Key")).toBeTruthy();
  });
});
