import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("../web/node_modules/playwright-core");

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const TEST_ISSUER = "https://clerk.ops.chronomirror.example";
const TEST_KID = "chronomirror-hosted-smoke-kid-1";

const FORBIDDEN_VISIBLE_JARGON = [
  "PriorAuthGate",
  "ProxyBiasAllocationGate",
  "PhiDataIntegrityGate",
  "BrainHarness",
  "Ed25519",
  "Layer 1",
  "ALLOW_TO_GATE",
  "Latency",
];

function b64url(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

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

function createRsaSigner() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const pubJwk = publicKey.export({ format: "jwk" });
  const jwks = {
    keys: [
      {
        ...pubJwk,
        kid: TEST_KID,
        alg: "RS256",
        use: "sig",
      },
    ],
  };

  function signJwt({ sub, iss = TEST_ISSUER, expOffsetSec = 300 }) {
    const now = Math.floor(Date.now() / 1000);
    const header = { alg: "RS256", typ: "JWT", kid: TEST_KID };
    const payload = {
      sub,
      iss,
      iat: now - 5,
      exp: now + expOffsetSec,
    };
    const headSeg = b64url(JSON.stringify(header));
    const bodySeg = b64url(JSON.stringify(payload));
    const signer = crypto.createSign("RSA-SHA256");
    signer.update(`${headSeg}.${bodySeg}`);
    signer.end();
    const sig = signer.sign(privateKey);
    return `${headSeg}.${bodySeg}.${b64url(sig)}`;
  }

  return { jwks, signJwt };
}

function startMockJwksServer(jwks) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (req.url === "/.well-known/jwks.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(jwks));
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port });
    });
  });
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
      // retry until listening
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/health`);
}

async function main() {
  const { jwks, signJwt } = createRsaSigner();
  const { server: jwksServer, port: jwksPort } = await startMockJwksServer(jwks);
  const appPort = await getFreePort();
  const baseUrl = `http://127.0.0.1:${appPort}`;
  const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "chronomirror-hosted-e2e-"));

  const serverProc = spawn(
    path.join(REPO_ROOT, ".venv", "bin", "python"),
    [
      "-m",
      "api.server",
      "--mode",
      "hosted",
      "--local",
      "--host",
      "127.0.0.1",
      "--port",
      String(appPort),
      "--public-origin",
      baseUrl,
      "--data-dir",
      tmpDataDir,
    ],
    {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        CLERK_JWKS_URL: `http://127.0.0.1:${jwksPort}/.well-known/jwks.json`,
        CLERK_ISSUER: TEST_ISSUER,
        CLERK_PUBLISHABLE_KEY: "pk_test_chronomirror_hosted_smoke",
        CLERK_FRONTEND_API_URL: TEST_ISSUER,
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  let serverLogs = "";
  serverProc.stdout.on("data", (d) => {
    serverLogs += d.toString();
  });
  serverProc.stderr.on("data", (d) => {
    serverLogs += d.toString();
  });

  const executablePath = findChromiumExecutable();
  let browser = null;

  try {
    const health = await waitForHealth(baseUrl);
    if (health.status !== "ok" || health.mode !== "hosted") {
      throw new Error(`Unexpected /health payload: ${JSON.stringify(health)}`);
    }

    // 1. Live HTTP hosted auth, leeway, & 20/20 -> 429 per-user quota checks
    const unauth = await fetch(`${baseUrl}/api/usage`, {
      headers: { "X-Forwarded-Proto": "https" },
    });
    if (unauth.status !== 401) {
      throw new Error(`Expected 401 on unauth /api/usage, got ${unauth.status}`);
    }

    const expiredJwt = signJwt({ sub: "user_expired", expOffsetSec: -120 });
    const expiredRes = await fetch(`${baseUrl}/api/usage`, {
      headers: { "X-Forwarded-Proto": "https", Authorization: `Bearer ${expiredJwt}` },
    });
    if (expiredRes.status !== 401) {
      throw new Error(`Expected 401 on expired JWT, got ${expiredRes.status}`);
    }

    const leewayJwt = signJwt({ sub: "user_leeway", expOffsetSec: -15 });
    const leewayRes = await fetch(`${baseUrl}/api/usage`, {
      headers: { "X-Forwarded-Proto": "https", Authorization: `Bearer ${leewayJwt}` },
    });
    if (leewayRes.status !== 200) {
      throw new Error(`Expected 200 within 30s leeway, got ${leewayRes.status}`);
    }

    const wrongIssJwt = signJwt({ sub: "user_wrong", iss: "https://wrong.issuer.example" });
    const wrongIssRes = await fetch(`${baseUrl}/api/usage`, {
      headers: { "X-Forwarded-Proto": "https", Authorization: `Bearer ${wrongIssJwt}` },
    });
    if (wrongIssRes.status !== 401) {
      throw new Error(`Expected 401 on wrong issuer, got ${wrongIssRes.status}`);
    }

    const userAJwt = signJwt({ sub: "user_ops_hosted_a" });
    const httpProtoRes = await fetch(`${baseUrl}/api/usage`, {
      headers: { "X-Forwarded-Proto": "http", Authorization: `Bearer ${userAJwt}` },
    });
    if (httpProtoRes.status !== 403) {
      throw new Error(`Expected 403 on X-Forwarded-Proto: http, got ${httpProtoRes.status}`);
    }

    const omittedProtoRes = await fetch(`${baseUrl}/api/usage`, {
      headers: { Authorization: `Bearer ${userAJwt}` },
    });
    if (omittedProtoRes.status !== 403) {
      throw new Error(`Expected 403 on omitted X-Forwarded-Proto, got ${omittedProtoRes.status}`);
    }

    // Verify strict CSP without script-src 'unsafe-inline' and external /auth/dialog.js
    const homeRes = await fetch(`${baseUrl}/`);
    const homeCsp = homeRes.headers.get("content-security-policy") || "";
    const scriptDirective = homeCsp
      .split(";")
      .map((s) => s.trim())
      .find((s) => s.startsWith("script-src")) || "";
    if (scriptDirective.includes("'unsafe-inline'")) {
      throw new Error(`Unexpected 'unsafe-inline' in hosted script-src CSP: ${scriptDirective}`);
    }
    const dlgRes = await fetch(`${baseUrl}/auth/dialog`);
    const dlgText = await dlgRes.text();
    if (!dlgText.includes('id="auth-dialog-config"') || !dlgText.includes('/auth/dialog.js')) {
      throw new Error("Expected /auth/dialog to use external /auth/dialog.js and application/json config");
    }

    // Trigger a User A block before quota loop so cross-tenant shadow/audit isolation is exercised
    const userABlock = await fetch(`${baseUrl}/api/evaluate`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: baseUrl,
        "X-Forwarded-Proto": "https",
        Authorization: `Bearer ${userAJwt}`,
      },
      body: JSON.stringify({ scenario_id: "alloc_cost_zip_proxy_bias" }),
    });
    if (userABlock.status !== 200) {
      throw new Error(`Expected 200 on User A block scenario, got ${userABlock.status}`);
    }

    for (let i = 0; i < 19; i += 1) {
      const evRes = await fetch(`${baseUrl}/api/evaluate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: baseUrl,
          "X-Forwarded-Proto": "https",
          Authorization: `Bearer ${userAJwt}`,
        },
        body: JSON.stringify({ scenario_id: "pa_clinician_signed_review" }),
      });
      if (evRes.status !== 200) {
        throw new Error(`Expected 200 on eval #${i + 2}, got ${evRes.status}`);
      }
    }
    const overQuota = await fetch(`${baseUrl}/api/evaluate`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: baseUrl,
        "X-Forwarded-Proto": "https",
        Authorization: `Bearer ${userAJwt}`,
      },
      body: JSON.stringify({ scenario_id: "pa_clinician_signed_review" }),
    });
    if (overQuota.status !== 429) {
      throw new Error(`Expected 429 on 21st eval, got ${overQuota.status}`);
    }

    // Cross-tenant isolation: User B must see 0 shadow cards, 0 occurrences, and 0 audit entries before running
    const userBJwt = signJwt({ sub: "user_ops_hosted_b" });
    const shadowB = await (
      await fetch(`${baseUrl}/api/shadow-report`, {
        headers: { "X-Forwarded-Proto": "https", Authorization: `Bearer ${userBJwt}` },
      })
    ).json();
    const auditB = await (
      await fetch(`${baseUrl}/api/audit`, {
        headers: { "X-Forwarded-Proto": "https", Authorization: `Bearer ${userBJwt}` },
      })
    ).json();
    if (shadowB.cards.length !== 0 || shadowB.report.totals.occurrences !== 0 || auditB.chain.entry_count !== 0) {
      throw new Error(
        `Cross-tenant leakage detected for User B: shadow=${JSON.stringify(shadowB.report.totals)} audit=${JSON.stringify(auditB.chain)}`,
      );
    }

    const userBRes = await fetch(`${baseUrl}/api/evaluate`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: baseUrl,
        "X-Forwarded-Proto": "https",
        Authorization: `Bearer ${userBJwt}`,
      },
      body: JSON.stringify({ scenario_id: "alloc_clinically_grounded" }),
    });
    if (userBRes.status !== 200) {
      throw new Error(`Expected 200 for isolated User B, got ${userBRes.status}`);
    }

    // 2. Headless Playwright hosted sign-in card (0 pre-signin API calls) + 390px layout check
    browser = await chromium.launch({
      headless: true,
      ...(executablePath ? { executablePath } : {}),
    });

    const anonCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const anonPage = await anonCtx.newPage();
    let preSignInApiCalls = 0;
    anonPage.on("request", (req) => {
      if (req.url().includes("/api/")) preSignInApiCalls += 1;
    });
    await anonPage.goto(`${baseUrl}/`, { waitUntil: "networkidle" });
    await anonPage.waitForSelector('[data-testid="hosted-signin-card"]');
    const anonOverflow = await anonPage.evaluate(() =>
      Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
    );
    if (preSignInApiCalls !== 0) {
      throw new Error(`Expected 0 /api/* calls before hosted sign-in, saw ${preSignInApiCalls}`);
    }
    if (anonOverflow !== 0) {
      throw new Error(`Hosted 390px sign-in horizontal overflow: ${anonOverflow}px`);
    }
    await anonCtx.close();

    // 3. OAuth redirect auto-resume via __client_uat cookie + [401, 200] skipCache retry
    const oauthCtx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      extraHTTPHeaders: { "X-Forwarded-Proto": "https" },
    });
    await oauthCtx.addCookies([
      {
        name: "__client_uat",
        value: String(Math.floor(Date.now() / 1000)),
        url: baseUrl,
      },
    ]);
    const oauthPage = await oauthCtx.newPage();
    const oauthConsoleErrors = [];
    const oauthPageErrors = [];
    const precheckStatuses = [];

    oauthPage.on("console", (msg) => {
      if (msg.type() === "error") oauthConsoleErrors.push(msg.text());
    });
    oauthPage.on("pageerror", (err) => oauthPageErrors.push(String(err)));
    oauthPage.on("response", (resp) => {
      if (new URL(resp.request().url()).pathname === "/api/precheck") {
        precheckStatuses.push(resp.status());
      }
    });

    const initialJwt = signJwt({ sub: "user_oauth_resume_ops" });
    const expiredCachedJwt = signJwt({ sub: "user_oauth_resume_ops", expOffsetSec: -120 });
    const refreshedJwt = signJwt({ sub: "user_oauth_resume_ops", expOffsetSec: 600 });

    await oauthPage.route(`${TEST_ISSUER}/npm/@clerk/ui@1/dist/ui.browser.js`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/javascript",
        body: "window.__internal_ClerkUICtor = class MockClerkUI { static version = '1.48.0'; };",
      });
    });
    await oauthPage.route(`${TEST_ISSUER}/npm/@clerk/clerk-js@6/dist/clerk.browser.js`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/javascript",
        body: `
          (function () {
            var initialJwt = ${JSON.stringify(initialJwt)};
            var expiredJwt = ${JSON.stringify(expiredCachedJwt)};
            var refreshedJwt = ${JSON.stringify(refreshedJwt)};
            window.__clerkGetTokenCalls = [];
            window.__forceNextTokenExpired = false;
            window.Clerk = {
              loaded: false,
              version: "6.50.6",
              session: null,
              load: function (opts) {
                window.__clerkLoadedWithUi = Boolean(opts && opts.ui && opts.ui.ClerkUI);
                this.loaded = true;
                this.session = {
                  getToken: function (tokenOpts) {
                    var skipCache = Boolean(tokenOpts && tokenOpts.skipCache);
                    window.__clerkGetTokenCalls.push({ skipCache: skipCache });
                    if (skipCache) {
                      window.__forceNextTokenExpired = false;
                      return Promise.resolve(refreshedJwt);
                    }
                    if (window.__forceNextTokenExpired) {
                      return Promise.resolve(expiredJwt);
                    }
                    return Promise.resolve(initialJwt);
                  },
                };
                return Promise.resolve();
              },
              addListener: function () { return function () {}; },
              openSignIn: function () { throw new Error("openSignIn must not run on OAuth auto-resume"); },
              signOut: function () {
                this.session = null;
                return Promise.resolve();
              },
            };
          })();
        `,
      });
    });

    // Clean URL with zero query params must auto-resume directly into Compliance Review
    await oauthPage.goto(`${baseUrl}/`, { waitUntil: "networkidle" });
    await oauthPage.waitForSelector('[data-testid="view-review"]', { timeout: 10000 });

    // Force next cached JWT to be expired -> trigger Quick Privacy & Compliance Scan -> [401, 200]
    await oauthPage.evaluate(() => {
      window.__forceNextTokenExpired = true;
    });
    await oauthPage.click('[data-testid="btn-quick-scan"]');
    await oauthPage.waitForSelector('[data-testid="quick-scan-panel"]', { timeout: 10000 });

    const oauthMetrics = await oauthPage.evaluate((jargonList) => {
      const bodyText = document.body.innerText || "";
      const foundJargon = jargonList.filter((t) => bodyText.includes(t));
      const panels = Array.from(document.querySelectorAll(".panel, .light-well, .scenario-card"));
      const darkBoxes = panels.filter((el) => {
        const m = getComputedStyle(el).backgroundColor.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
        if (!m) return false;
        return 0.2126 * Number(m[1]) + 0.7152 * Number(m[2]) + 0.0722 * Number(m[3]) < 180;
      });
      return {
        loadedWithUi: Boolean(window.__clerkLoadedWithUi),
        getTokenCalls: window.__clerkGetTokenCalls || [],
        overflow: Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
        foundJargon,
        darkBoxCount: darkBoxes.length,
        localStorageLen: window.localStorage.length,
        sessionStorageLen: window.sessionStorage.length,
      };
    }, FORBIDDEN_VISIBLE_JARGON);

    if (!oauthMetrics.loadedWithUi) {
      throw new Error("Expected Clerk Core 3 load() with { ui: { ClerkUI } }");
    }
    if (!oauthMetrics.getTokenCalls.some((c) => c.skipCache === true)) {
      throw new Error(`Expected skipCache=true retry, saw ${JSON.stringify(oauthMetrics.getTokenCalls)}`);
    }
    if (precheckStatuses.length !== 2 || precheckStatuses[0] !== 401 || precheckStatuses[1] !== 200) {
      throw new Error(`Expected /api/precheck [401, 200] retry sequence, got ${JSON.stringify(precheckStatuses)}`);
    }
    if (
      oauthMetrics.overflow !== 0 ||
      oauthMetrics.foundJargon.length > 0 ||
      oauthMetrics.darkBoxCount > 0 ||
      oauthMetrics.localStorageLen !== 0 ||
      oauthMetrics.sessionStorageLen !== 0
    ) {
      throw new Error(`Hosted UI invariant failed: ${JSON.stringify(oauthMetrics)}`);
    }

    // Sign out must return to sign-in card and stay signed out
    await oauthPage.click('[data-testid="btn-hosted-signout"]');
    await oauthPage.waitForSelector('[data-testid="hosted-signin-card"]', { timeout: 5000 });
    await oauthPage.waitForTimeout(200);
    if (!(await oauthPage.locator('[data-testid="hosted-signin-card"]').isVisible())) {
      throw new Error("Expected hosted-signin-card to stay visible after Sign Out");
    }

    const unexpectedConsoleErrors = oauthConsoleErrors.filter((m) => !m.includes("401"));
    if (unexpectedConsoleErrors.length > 0 || oauthPageErrors.length > 0) {
      throw new Error(
        `Hosted Playwright errors: console=${JSON.stringify(unexpectedConsoleErrors)} page=${JSON.stringify(oauthPageErrors)}`,
      );
    }
    await oauthCtx.close();

    // 4. Verify /auth/dialog runs cleanly with external /auth/dialog.js under strict CSP (0 console/page errors)
    const dialogCtx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      extraHTTPHeaders: { "X-Forwarded-Proto": "https" },
    });
    const dialogPage = await dialogCtx.newPage();
    const dialogConsoleErrors = [];
    const dialogPageErrors = [];
    dialogPage.on("console", (msg) => {
      if (msg.type() === "error") dialogConsoleErrors.push(msg.text());
    });
    dialogPage.on("pageerror", (err) => dialogPageErrors.push(String(err)));
    await dialogPage.route(`${TEST_ISSUER}/npm/@clerk/ui@1/dist/ui.browser.js`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/javascript",
        body: "window.__internal_ClerkUICtor = class MockDialogUI {};",
      });
    });
    await dialogPage.route(`${TEST_ISSUER}/npm/@clerk/clerk-js@6/dist/clerk.browser.js`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/javascript",
        body: "window.Clerk = { load: function () { return Promise.resolve(); }, mountSignIn: function () {}, addListener: function () { return function () {}; } };",
      });
    });
    await dialogPage.goto(`${baseUrl}/auth/dialog`, { waitUntil: "networkidle" });
    await dialogPage.waitForSelector('[data-testid="auth-dialog-card"]');
    const dialogStatus = (await dialogPage.locator('[data-testid="auth-dialog-status"]').innerText()).trim();
    if (!dialogStatus.includes("Sign in with your ChronoMirror Ops account")) {
      throw new Error(`Unexpected /auth/dialog status text: ${dialogStatus}`);
    }
    if (dialogConsoleErrors.length > 0 || dialogPageErrors.length > 0) {
      throw new Error(
        `Hosted /auth/dialog CSP/runtime errors: console=${JSON.stringify(dialogConsoleErrors)} page=${JSON.stringify(dialogPageErrors)}`,
      );
    }
    await dialogCtx.close();

    console.log(
      JSON.stringify(
        {
          ok: true,
          health_status: 200,
          unauth_status: unauth.status,
          expired_jwt_status: expiredRes.status,
          leeway_30s_status: leewayRes.status,
          wrong_issuer_status: wrongIssRes.status,
          http_proto_status: httpProtoRes.status,
          omitted_proto_status: omittedProtoRes.status,
          csp_no_script_unsafe_inline: true,
          cross_tenant_user_b_isolated: true,
          quota_21st_status: overQuota.status,
          isolated_user_b_status: userBRes.status,
          pre_signin_api_calls: preSignInApiCalls,
          signin_390_overflow_px: anonOverflow,
          oauth_auto_resume_ok: true,
          precheck_401_refresh_retry_statuses: precheckStatuses,
          signout_stays_signed_out: true,
          auth_dialog_external_js_ok: true,
          browser_storage_writes: 0,
          dark_boxes: 0,
          jargon_leaks: 0,
          console_errors: 0,
          page_errors: 0,
        },
        null,
        2,
      ),
    );
  } catch (err) {
    console.error("Hosted Playwright check failed. Server logs:\n", serverLogs);
    throw err;
  } finally {
    if (browser) {
      await browser.close();
    }
    serverProc.kill("SIGTERM");
    jwksServer.close();
    fs.rmSync(tmpDataDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
