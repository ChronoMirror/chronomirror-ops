import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("../web/node_modules/playwright-core");

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

const FORBIDDEN_VISIBLE_JARGON = [
  "PriorAuthGate",
  "ProxyBiasAllocationGate",
  "PhiDataIntegrityGate",
  "SqliteHealthcareLedger",
  "BrainHarness",
  "Ed25519",
  "Layer 1",
  "ALLOW_TO_GATE",
  "Latency",
  "BLOCKED_LOCAL",
  "BLOCKED_LIVE",
  "ramen__healthcare_clinical_ops_invariance",
];

function findChromiumExecutable() {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  }
  const cacheDir = path.join(os.homedir(), "Library", "Caches", "ms-playwright");
  if (fs.existsSync(cacheDir)) {
    const dirs = fs
      .readdirSync(cacheDir)
      .filter((name) => name.startsWith("chromium_headless_shell-") || name.startsWith("chromium-"))
      .sort()
      .reverse();
    for (const dir of dirs) {
      const candidates = [
        path.join(cacheDir, dir, "chrome-headless-shell-mac-arm64", "chrome-headless-shell"),
        path.join(
          cacheDir,
          dir,
          "chrome-mac-arm64",
          "Google Chrome for Testing.app",
          "Contents",
          "MacOS",
          "Google Chrome for Testing",
        ),
        path.join(cacheDir, dir, "chrome-mac", "Chromium.app", "Contents", "MacOS", "Chromium"),
      ];
      for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
          return candidate;
        }
      }
    }
  }
  return undefined;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = http.createServer();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHealth(baseUrl, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.status === 200) {
        return await res.json();
      }
    } catch {
      // retry until server is listening
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/health`);
}

async function assertCleanLayoutAndCopy(page, label, width, extraForbidden = []) {
  const metrics = await page.evaluate(
    ({ jargonList, forbiddenStrings }) => {
      const doc = document.documentElement;
      const bodyText = document.body.innerText || "";
      const foundJargon = jargonList.filter((term) => bodyText.includes(term));
      const foundExtra = forbiddenStrings.filter((term) => bodyText.includes(term));
      const logo = document.querySelector('[data-testid="brand-logo"]');
      const logoLoaded = Boolean(logo && logo.complete && logo.naturalWidth > 0);
      const titleEl = document.querySelector('[data-testid="brand-title"]');
      const titleStyle = titleEl ? getComputedStyle(titleEl) : null;
      const titleClean = Boolean(
        titleEl &&
          titleEl.textContent.trim() === "ChronoMirror Ops" &&
          titleStyle &&
          !titleStyle.fontFamily.toLowerCase().includes("mono") &&
          (titleStyle.backgroundColor === "rgba(0, 0, 0, 0)" || titleStyle.backgroundColor === "transparent") &&
          titleStyle.borderTopWidth === "0px",
      );
      const panels = Array.from(
        document.querySelectorAll(".panel, .light-well, .mono-block, .audit-row, .issue-card, .scenario-card"),
      );
      const darkBoxes = [];
      for (const el of panels) {
        const bg = getComputedStyle(el).backgroundColor;
        const match = bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
        if (match) {
          const lum = 0.2126 * Number(match[1]) + 0.7152 * Number(match[2]) + 0.0722 * Number(match[3]);
          if (lum < 180) {
            darkBoxes.push({ cls: el.className, bg, lum });
          }
        }
      }
      return {
        innerWidth: window.innerWidth,
        scrollWidth: doc.scrollWidth,
        logoLoaded,
        logoWidth: logo ? logo.naturalWidth : 0,
        titleClean,
        foundJargon,
        foundExtra,
        darkBoxes,
        localStorageLen: window.localStorage.length,
        sessionStorageLen: window.sessionStorage.length,
        cookies: document.cookie,
      };
    },
    { jargonList: FORBIDDEN_VISIBLE_JARGON, forbiddenStrings: extraForbidden },
  );

  const overflow = Math.max(0, metrics.scrollWidth - metrics.innerWidth);
  if (overflow > 0) {
    throw new Error(`[${label} @ ${width}px] Horizontal overflow: ${overflow}px`);
  }
  if (!metrics.logoLoaded) {
    throw new Error(`[${label} @ ${width}px] Brand logo failed to load`);
  }
  if (!metrics.titleClean) {
    throw new Error(`[${label} @ ${width}px] Brand title must render cleanly as editorial non-pill typography`);
  }
  if (metrics.foundJargon.length > 0) {
    throw new Error(`[${label} @ ${width}px] Developer jargon leaked into UI: ${JSON.stringify(metrics.foundJargon)}`);
  }
  if (metrics.foundExtra.length > 0) {
    throw new Error(`[${label} @ ${width}px] Raw PHI leaked into UI: ${JSON.stringify(metrics.foundExtra)}`);
  }
  if (metrics.darkBoxes.length > 0) {
    throw new Error(`[${label} @ ${width}px] Dark boxes detected: ${JSON.stringify(metrics.darkBoxes)}`);
  }
  if (metrics.localStorageLen !== 0 || metrics.sessionStorageLen !== 0 || metrics.cookies !== "") {
    throw new Error(`[${label} @ ${width}px] Unexpected storage/cookie write`);
  }
  return { label, width, overflow, logoWidth: metrics.logoWidth };
}

async function runViewportSuite(browser, baseUrl, viewportName, width, height) {
  const context = await browser.newContext({ viewport: { width, height } });
  const page = await context.newPage();
  const consoleErrors = [];
  const pageErrors = [];
  const clerkRequests = [];

  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => pageErrors.push(String(err)));
  page.on("request", (req) => {
    if (req.url().toLowerCase().includes("clerk")) {
      clerkRequests.push(req.url());
    }
  });

  const checks = [];
  await page.goto(baseUrl, { waitUntil: "networkidle" });
  await page.waitForSelector('[data-testid="view-review"]');
  await page.waitForSelector('[data-testid="non-diagnostic-banner"]');

  const scenarioCards = await page.locator('[data-testid^="scenario-card-"]').count();
  if (scenarioCards !== 6) {
    throw new Error(`[${viewportName}] Expected 6 curated scenario cards, found ${scenarioCards}`);
  }
  checks.push(await assertCleanLayoutAndCopy(page, `${viewportName}-initial`, width));

  // 1. Quick Privacy & Compliance Scan on de-identified default packet
  await page.click('[data-testid="btn-quick-scan"]');
  await page.waitForSelector('[data-testid="quick-scan-panel"]');
  checks.push(await assertCleanLayoutAndCopy(page, `${viewportName}-quick-scan`, width));

  // 2. Hard Pre-Cloud Safe Harbor PHI Block on synthetic PHI paste (zero raw PHI in findings view)
  const phiCanary = "123-45-6789";
  await page.fill(
    '[data-testid="packet-textarea"]',
    `Patient Name: Alex Sampleton, SSN: ${phiCanary}, MRN: MRN-773311, DOB: 1981-08-14`,
  );
  await page.click('[data-testid="btn-full-check"]');
  await page.waitForSelector('[data-testid="view-findings"]');
  await page.waitForSelector('[data-testid="precloud-phi-summary"]');
  const phiVerdict = (await page.locator('[data-testid="verdict-badge"]').innerText()).trim();
  if (phiVerdict !== "Blocked: Action Needed") {
    throw new Error(`[${viewportName}] Expected 'Blocked: Action Needed' on PHI paste, got '${phiVerdict}'`);
  }
  checks.push(
    await assertCleanLayoutAndCopy(page, `${viewportName}-phi-blocked`, width, [
      phiCanary,
      "Alex Sampleton",
      "MRN-773311",
    ]),
  );

  // 3. Return to Compliance Review and run curated Clinician-Signed scenario -> Ready to Submit + Certificate
  await page.click('[data-testid="tab-review"]');
  await page.waitForSelector('[data-testid="view-review"]');
  await page.click('[data-testid="run-scenario-pa_clinician_signed_review"]');
  await page.waitForSelector('[data-testid="view-findings"]');
  const allowVerdict = (await page.locator('[data-testid="verdict-badge"]').innerText()).trim();
  if (allowVerdict !== "Ready to Submit") {
    throw new Error(`[${viewportName}] Expected 'Ready to Submit', got '${allowVerdict}'`);
  }
  await page.click('[data-testid="toggle-certificate"]');
  await page.waitForSelector('[data-testid="certificate-panel"]');
  checks.push(await assertCleanLayoutAndCopy(page, `${viewportName}-certificate`, width));

  // 4. Audit & Shadow Report view
  await page.click('[data-testid="tab-record"]');
  await page.waitForSelector('[data-testid="view-record"]');
  await page.waitForSelector('[data-testid="audit-entry"]');
  await page.waitForSelector('[data-testid="shadow-card"]');
  checks.push(
    await assertCleanLayoutAndCopy(page, `${viewportName}-audit-shadow`, width, [
      phiCanary,
      "Alex Sampleton",
    ]),
  );

  if (clerkRequests.length > 0) {
    throw new Error(`[${viewportName}] Unexpected Clerk calls in --mode local: ${JSON.stringify(clerkRequests)}`);
  }
  if (consoleErrors.length > 0 || pageErrors.length > 0) {
    throw new Error(
      `[${viewportName}] Browser errors: console=${JSON.stringify(consoleErrors)} page=${JSON.stringify(pageErrors)}`,
    );
  }
  await context.close();
  return checks;
}

async function main() {
  let serverProc = null;
  let tmpDataDir = null;
  let baseUrl = process.env.WORKBENCH_URL || "";
  let serverLogs = "";

  if (!baseUrl) {
    const port = await getFreePort();
    baseUrl = `http://127.0.0.1:${port}`;
    tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "chronomirror-local-e2e-"));
    serverProc = spawn(
      path.join(REPO_ROOT, ".venv", "bin", "python"),
      [
        "-m",
        "api.server",
        "--mode",
        "local",
        "--local",
        "--host",
        "127.0.0.1",
        "--port",
        String(port),
        "--data-dir",
        tmpDataDir,
      ],
      {
        cwd: REPO_ROOT,
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    serverProc.stdout.on("data", (d) => {
      serverLogs += d.toString();
    });
    serverProc.stderr.on("data", (d) => {
      serverLogs += d.toString();
    });
    await waitForHealth(baseUrl);
  }

  const executablePath = findChromiumExecutable();
  const browser = await chromium.launch({
    headless: true,
    ...(executablePath ? { executablePath } : {}),
  });

  try {
    const desktopChecks = await runViewportSuite(browser, baseUrl, "desktop-1440", 1440, 900);
    const mobileChecks = await runViewportSuite(browser, baseUrl, "mobile-390", 390, 844);
    const allChecks = [...desktopChecks, ...mobileChecks];
    console.log(
      JSON.stringify(
        {
          ok: true,
          executable: executablePath || "default",
          passed_checks: allChecks.length,
          checks: allChecks,
        },
        null,
        2,
      ),
    );
  } catch (err) {
    if (serverLogs) {
      console.error("Local Playwright check failed. Server logs:\n", serverLogs);
    }
    throw err;
  } finally {
    await browser.close();
    if (serverProc) {
      serverProc.kill("SIGTERM");
    }
    if (tmpDataDir) {
      fs.rmSync(tmpDataDir, { recursive: true, force: true });
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
