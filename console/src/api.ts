export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type RecordItem = { id: string; program?: string; [key: string]: Json | undefined };
export type Page<T> = { items: T[]; page: number; page_size: number; total: number };

let csrfToken = "";

export async function startSession(): Promise<void> {
  const response = await fetch("/console/session", { credentials: "same-origin" });
  if (!response.ok) throw new Error("The private session could not be started");
  const data = (await response.json()) as { csrf_token: string };
  csrfToken = data.csrf_token;
}

export async function api<T>(path: string, init: RequestInit = {}, retried = false): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (init.body) headers.set("Content-Type", "application/json");
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    headers.set("X-CSRF-Token", csrfToken);
    headers.set("Idempotency-Key", crypto.randomUUID());
  }
  const response = await fetch(path, { ...init, headers, credentials: "same-origin" });
  if (response.status === 401) {
    if (retried) throw new Error("The session or API service is no longer valid");
    await startSession();
    return api<T>(path, init, true);
  }
  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    try {
      const body = (await response.json()) as { detail?: string };
      message = body.detail ?? message;
    } catch { /* response was not JSON */ }
    throw new Error(message);
  }
  return (await response.json()) as T;
}

export function query(path: string, params: Record<string, string | number | undefined>): string {
  const url = new URL(path, window.location.origin);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") url.searchParams.set(key, String(value));
  }
  return `${url.pathname}${url.search}`;
}

export function post<T>(path: string, body: unknown): Promise<T> {
  return api<T>(path, { method: "POST", body: JSON.stringify(body) });
}

export function patch<T>(path: string, body: unknown): Promise<T> {
  return api<T>(path, { method: "PATCH", body: JSON.stringify(body) });
}

export function put<T>(path: string, body: unknown): Promise<T> {
  return api<T>(path, { method: "PUT", body: JSON.stringify(body) });
}
