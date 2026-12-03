import { spawn, spawnSync } from "node:child_process";
import { mkdir, unlink } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { responseFor } from "../demo/fixtures.mjs";

const consoleDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repositoryDir = resolve(consoleDir, "..");
const outputDir = join(repositoryDir, "docs", "images");
const baseUrl = "http://127.0.0.1:4173";
const chromiumPath = process.env.RECON_ASM_CHROMIUM ?? "/usr/bin/chromium";
const missedFixtures = [];

const preview = spawn(process.execPath, ["node_modules/vite/bin/vite.js", "preview", "--host", "127.0.0.1", "--port", "4173", "--strictPort"], {
  cwd: consoleDir,
  stdio: ["ignore", "pipe", "pipe"],
});

function delay(milliseconds) {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, milliseconds));
}

async function waitForPreview() {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    try {
      const response = await fetch(baseUrl);
      if (response.ok) return;
    } catch {
      // Vite is still starting.
    }
    await delay(100);
  }
  throw new Error("Vite preview did not start on 127.0.0.1:4173");
}

function assertSafeText(text, label) {
  const forbidden = [
    /root@/i,
    /\/home\//i,
    /ssh tunnel/i,
  ];
  for (const pattern of forbidden) {
    if (pattern.test(text)) throw new Error(`${label} contains forbidden live-data marker: ${pattern}`);
  }
  const ipv4 = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
  if (ipv4.length) throw new Error(`${label} contains an IP address: ${ipv4.join(", ")}`);
  const urlHosts = [...text.matchAll(/https?:\/\/([^/\s]+)/gi)].map((match) => match[1].replace(/:\d+$/, ""));
  const nonSyntheticHosts = urlHosts.filter((host) => !host.toLowerCase().endsWith(".test"));
  if (nonSyntheticHosts.length) {
    throw new Error(`${label} contains a non-.test URL host: ${nonSyntheticHosts.join(", ")}`);
  }
}

async function installSyntheticApi(context) {
  await context.route("**/console/session", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(responseFor(route.request().url())) });
  });
  await context.route("**/api/v1/**", async (route) => {
    const request = route.request();
    try {
      const body = responseFor(request.url(), request.method());
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
    } catch (error) {
      missedFixtures.push(error.message);
      await route.fulfill({ status: 501, contentType: "application/json", body: JSON.stringify({ detail: error.message }) });
    }
  });
  await context.route("**/events", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/event-stream", body: "retry: 60000\n\n" });
  });
}

async function ready(page, heading) {
  await page.getByRole("heading", { name: heading, exact: true }).waitFor();
  await page.evaluate(async () => document.fonts.ready);
  await delay(120);
}

async function capture(page, name) {
  const bodyText = await page.locator("body").innerText();
  assertSafeText(bodyText, name);
  if (!bodyText.includes("Northstar") && name !== "recon-preflight.webp") {
    throw new Error(`${name} does not contain the synthetic Northstar dataset`);
  }
  const destination = join(outputDir, name);
  const temporaryPng = `${destination}.png`;
  await page.screenshot({ path: temporaryPng, type: "png", fullPage: false, animations: "disabled" });
  const converted = spawnSync("convert", [temporaryPng, "-quality", "92", "-strip", destination], { encoding: "utf8" });
  await unlink(temporaryPng);
  if (converted.status !== 0) throw new Error(`WebP conversion failed for ${name}: ${converted.stderr}`);
  const dimensions = spawnSync("identify", ["-format", "%wx%h", destination], { encoding: "utf8" });
  if (dimensions.status !== 0 || dimensions.stdout !== "1600x1000") {
    throw new Error(`${name} has unexpected dimensions: ${dimensions.stdout || dimensions.stderr}`);
  }
}

let browser;
try {
  await mkdir(outputDir, { recursive: true });
  await waitForPreview();
  browser = await chromium.launch({ executablePath: chromiumPath, headless: true, args: ["--no-sandbox"] });
  const context = await browser.newContext({ viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 1, colorScheme: "dark", locale: "en-GB", timezoneId: "UTC" });
  await context.addInitScript(() => {
    Date.now = () => Date.parse("2026-12-03T11:30:00Z");
    localStorage.setItem("asm-font-scale", "large");
    localStorage.setItem("asm-reduced-motion", "true");
    localStorage.setItem("asm-default-queue", "priority");
  });
  await installSyntheticApi(context);
  const page = await context.newPage();
  page.on("pageerror", (error) => missedFixtures.push(`page error: ${error.message}`));

  await page.goto(`${baseUrl}/`, { waitUntil: "domcontentloaded" });
  await ready(page, "What deserves your attention");
  await capture(page, "overview.webp");
  console.log("Captured overview.webp");

  await page.goto(`${baseUrl}/surface`, { waitUntil: "domcontentloaded" });
  await ready(page, "Attack surface");
  await page.locator(".surface-item").first().click();
  await page.getByText("Investigation priority", { exact: true }).waitFor();
  await page.getByText("/graphql", { exact: true }).waitFor();
  await capture(page, "surface-investigation.webp");
  console.log("Captured surface-investigation.webp");

  await page.goto(`${baseUrl}/recon`, { waitUntil: "domcontentloaded" });
  await ready(page, "Controlled recon");
  console.log("Opened controlled recon");
  await page.locator(".recon-card .form-grid select").first().selectOption("northstar-labs");
  await page.getByRole("button", { name: "Prepare run", exact: true }).click();
  console.log("Opened scan plan dialog");
  await page.getByRole("button", { name: "Run preflight", exact: true }).click();
  await page.getByText("Scope and policy validated", { exact: true }).waitFor();
  await capture(page, "recon-preflight.webp");
  console.log("Captured recon-preflight.webp");

  if (missedFixtures.length) throw new Error(`Synthetic capture had fixture/runtime errors:\n${missedFixtures.join("\n")}`);
  console.log(`Captured 3 synthetic screenshots in ${outputDir}`);
} finally {
  if (browser) await browser.close();
  preview.kill("SIGTERM");
}
