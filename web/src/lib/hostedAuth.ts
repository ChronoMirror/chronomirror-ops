/**
 * Hosted Clerk Core 3 sign-in loader with OAuth redirect auto-resume and per-request token refresh.
 *
 * Security guarantees:
 * - Zero Clerk script loads in --mode local (strictly lazy in --mode hosted only).
 * - Uses Clerk Core 3 (@clerk/ui@1 + @clerk/clerk-js@6) loaded strictly from CLERK_FRONTEND_API_URL.
 * - Application code holds session tokens strictly in memory, fetches a fresh token via
 *   clerk.session.getToken() right before each /api/* call, and NEVER writes tokens to
 *   localStorage, sessionStorage, or app cookies.
 */

import type { ClerkRuntimeLike } from "../types/workbench";

const TOKEN_MESSAGE_TYPE = "chronomirror_auth_token";
export const CLERK_CORE3_UI_PATH = "/npm/@clerk/ui@1/dist/ui.browser.js";
export const CLERK_CORE3_JS_PATH = "/npm/@clerk/clerk-js@6/dist/clerk.browser.js";

export interface HostedClerkConfig {
  publishableKey?: string;
  frontendApiUrl?: string;
}

let clerkLoadPromise: Promise<ClerkRuntimeLike> | null = null;
let unsubscribeClerkListener: (() => void) | null = null;

function parseTokenPayload(raw: unknown): string | null {
  let obj: unknown = raw;
  if (typeof raw === "string") {
    try {
      obj = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  if (
    obj &&
    typeof obj === "object" &&
    "type" in obj &&
    (obj as { type?: unknown }).type === TOKEN_MESSAGE_TYPE &&
    "token" in obj &&
    typeof (obj as { token?: unknown }).token === "string"
  ) {
    const token = (obj as { token: string }).token.trim();
    return token.length > 0 ? token : null;
  }
  return null;
}

function loadScriptOnce(
  src: string,
  attributes: Record<string, string> = {},
  timeoutMs = 15000,
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (typeof document === "undefined") {
      reject(new Error("Browser document is required for sign-in."));
      return;
    }
    const existing = Array.from(document.querySelectorAll<HTMLScriptElement>("script[src]")).find(
      (el) => el.getAttribute("src") === src,
    );
    if (existing) {
      if (existing.dataset.loaded === "true") {
        resolve();
        return;
      }
      existing.addEventListener("load", () => resolve(), { once: true });
      existing.addEventListener(
        "error",
        () => reject(new Error("Unable to load authentication service.")),
        { once: true },
      );
      return;
    }

    let settled = false;
    const finish = (err?: Error) => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timer);
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    };

    const timer = window.setTimeout(() => {
      finish(new Error("Authentication service took too long to load. Please retry."));
    }, timeoutMs);

    const script = document.createElement("script");
    script.async = true;
    script.crossOrigin = "anonymous";
    for (const [k, v] of Object.entries(attributes)) {
      script.setAttribute(k, v);
    }
    script.src = src;
    script.onload = () => {
      script.dataset.loaded = "true";
      finish();
    };
    script.onerror = () => {
      script.remove();
      finish(new Error("Unable to load authentication service. Check network connectivity."));
    };
    document.head.appendChild(script);
  });
}

export function hasHostedClerkConfig(config: HostedClerkConfig): boolean {
  return Boolean(config.publishableKey?.trim() && config.frontendApiUrl?.trim());
}

export function hasClerkRedirectCallbackParams(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  const search = new URLSearchParams(window.location.search);
  const callbackKeys = [
    "__clerk_handshake",
    "__clerk_status",
    "__clerk_created_session",
    "__clerk_ticket",
    "__clerk_db_jwt",
    "code",
  ];
  if (callbackKeys.some((key) => search.has(key))) {
    return true;
  }
  return (
    window.location.hash.includes("sso-callback") ||
    window.location.pathname.includes("sso-callback")
  );
}

/**
 * Read-only check for Clerk's own first-party __client_uat session indicator (set by Clerk
 * after OAuth redirect completes). Never writes cookies.
 */
export function hasActiveClerkClientHint(): boolean {
  if (typeof document === "undefined") {
    return false;
  }
  const raw = document.cookie || "";
  if (!raw) {
    return false;
  }
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (name === "__client_uat" || name.startsWith("__client_uat_")) {
      const parsed = Number(val);
      if (Number.isFinite(parsed) && parsed > 0) {
        return true;
      }
    }
  }
  return false;
}

export function hasOAuthReturnReferrer(frontendApiUrl?: string): boolean {
  if (typeof document === "undefined" || !document.referrer) {
    return false;
  }
  let refHost = "";
  try {
    refHost = new URL(document.referrer).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (!refHost) {
    return false;
  }
  if (
    refHost === "login.microsoftonline.com" ||
    refHost === "login.live.com" ||
    refHost === "accounts.google.com" ||
    refHost.endsWith(".clerk.accounts.dev")
  ) {
    return true;
  }
  if (frontendApiUrl) {
    try {
      const fapiHost = new URL(frontendApiUrl).hostname.toLowerCase();
      if (refHost === fapiHost) {
        return true;
      }
      if (fapiHost.startsWith("clerk.")) {
        const accountsHost = `accounts.${fapiHost.slice("clerk.".length)}`;
        if (refHost === accountsHost) {
          return true;
        }
      }
    } catch {
      // Ignore malformed frontendApiUrl.
    }
  }
  return false;
}

export function shouldAutoResumeHostedClerk(config: HostedClerkConfig): boolean {
  if (!hasHostedClerkConfig(config)) {
    return false;
  }
  return (
    hasClerkRedirectCallbackParams() ||
    hasActiveClerkClientHint() ||
    hasOAuthReturnReferrer(config.frontendApiUrl)
  );
}

export async function loadHostedClerkCore3(
  config: HostedClerkConfig,
): Promise<ClerkRuntimeLike> {
  if (typeof window === "undefined") {
    throw new Error("Sign-in requires an interactive browser.");
  }
  const publishableKey = (config.publishableKey || "").trim();
  const frontendApi = (config.frontendApiUrl || "").trim().replace(/\/+$/, "");
  if (!publishableKey || !frontendApi) {
    throw new Error("Hosted authentication is not configured on this instance.");
  }

  if (window.Clerk?.loaded) {
    return window.Clerk;
  }

  if (!clerkLoadPromise) {
    clerkLoadPromise = (async () => {
      const uiUrl = `${frontendApi}${CLERK_CORE3_UI_PATH}`;
      const jsUrl = `${frontendApi}${CLERK_CORE3_JS_PATH}`;

      await loadScriptOnce(uiUrl);
      await loadScriptOnce(jsUrl, { "data-clerk-publishable-key": publishableKey });

      const clerk = window.Clerk;
      if (!clerk || typeof clerk.load !== "function") {
        throw new Error("Clerk Core 3 runtime failed to initialize.");
      }

      if (!clerk.loaded) {
        const uiCtor = window.__internal_ClerkUICtor;
        await clerk.load(uiCtor ? { ui: { ClerkUI: uiCtor } } : {});
      }
      return clerk;
    })().catch((err) => {
      clerkLoadPromise = null;
      throw err;
    });
  }

  return clerkLoadPromise;
}

function waitForHydratedSessionToken(
  clerk: ClerkRuntimeLike,
  waitTimeoutMs = 3000,
): Promise<string | null> {
  if (clerk.session) {
    return clerk.session
      .getToken()
      .then((tok) => (tok && tok.trim() ? tok.trim() : null))
      .catch(() => null);
  }
  const addListener = clerk.addListener;
  if (typeof addListener !== "function") {
    return Promise.resolve(null);
  }
  return new Promise<string | null>((resolve) => {
    let settled = false;
    let unsub: (() => void) | null = null;
    const finish = (token: string | null) => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timer);
      if (unsub) {
        try {
          unsub();
        } catch {
          // Ignore cleanup errors.
        }
        unsub = null;
      }
      resolve(token);
    };

    const timer = window.setTimeout(() => finish(null), waitTimeoutMs);
    unsub = addListener((state) => {
      if (settled || !state?.session) {
        return;
      }
      void state.session
        .getToken()
        .then((tok) => {
          if (tok && tok.trim()) {
            finish(tok.trim());
          }
        })
        .catch(() => {
          // Wait for subsequent event or timeout.
        });
    });
  });
}

export async function resumeHostedClerkSession(
  config: HostedClerkConfig,
  waitTimeoutMs = 3000,
): Promise<string | null> {
  if (!hasHostedClerkConfig(config)) {
    return null;
  }
  const clerk = await loadHostedClerkCore3(config);

  if (
    typeof window !== "undefined" &&
    (window.location.hash.includes("sso-callback") ||
      window.location.pathname.includes("sso-callback")) &&
    typeof clerk.handleRedirectCallback === "function"
  ) {
    try {
      await clerk.handleRedirectCallback({
        afterSignInUrl: window.location.origin + "/",
        afterSignUpUrl: window.location.origin + "/",
      });
    } catch {
      // Proceed to inspect hydrated session cleanly.
    }
  }

  return waitForHydratedSessionToken(clerk, waitTimeoutMs);
}

/**
 * Fetch a fresh short-lived Clerk session JWT strictly in memory right before each /api/* call.
 * On a 401 retry, pass skipCache=true to force Clerk to mint a brand-new JWT.
 */
export async function getFreshHostedToken(options: {
  skipCache?: boolean;
  fallbackToken?: string | null;
} = {}): Promise<string | null> {
  const skipCache = Boolean(options.skipCache);
  const clerk = typeof window !== "undefined" ? window.Clerk : undefined;
  if (clerk?.session && typeof clerk.session.getToken === "function") {
    try {
      const fresh = await clerk.session.getToken(skipCache ? { skipCache: true } : undefined);
      if (fresh && fresh.trim()) {
        return fresh.trim();
      }
    } catch {
      return null;
    }
    return null;
  }
  if (skipCache) {
    return null;
  }
  return options.fallbackToken && options.fallbackToken.trim()
    ? options.fallbackToken.trim()
    : null;
}

export async function signOutHostedClerk(): Promise<void> {
  if (unsubscribeClerkListener) {
    try {
      unsubscribeClerkListener();
    } catch {
      // Ignore cleanup errors.
    }
    unsubscribeClerkListener = null;
  }
  if (typeof window !== "undefined" && window.Clerk && typeof window.Clerk.signOut === "function") {
    try {
      await window.Clerk.signOut();
    } catch {
      // Always allow local in-memory sign-out to succeed cleanly.
    }
  }
}

export function signInWithHostedDialog(timeoutMs = 120000): Promise<string> {
  if (typeof window === "undefined") {
    return Promise.reject(new Error("Sign-in requires an interactive browser."));
  }
  const origin = window.location.origin;
  const popupUrl = `${origin}/auth/dialog`;
  return new Promise<string>((resolve, reject) => {
    const popup = window.open(
      popupUrl,
      "chronomirror-ops-signin",
      "width=480,height=640,menubar=no,toolbar=no,location=yes,status=no",
    );
    if (!popup) {
      reject(new Error("Popup was blocked by your browser. Please allow popups for this site and retry."));
      return;
    }

    let settled = false;
    const cleanup = () => {
      window.removeEventListener("message", onMessage);
      window.clearInterval(closedPoll);
      window.clearTimeout(timer);
    };

    const finish = (err: Error | null, token?: string) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (err) {
        reject(err);
      } else if (token) {
        resolve(token);
      } else {
        reject(new Error("Sign-in did not complete."));
      }
    };

    const onMessage = (event: MessageEvent) => {
      if (event.origin !== origin || event.source !== popup) {
        return;
      }
      const token = parseTokenPayload(event.data);
      if (token) {
        try {
          popup.close();
        } catch {
          // Ignore if already closed.
        }
        finish(null, token);
      }
    };

    const closedPoll = window.setInterval(() => {
      if (popup.closed) {
        finish(new Error("Sign-in window was closed before completing."));
      }
    }, 350);

    const timer = window.setTimeout(() => {
      try {
        popup.close();
      } catch {
        // Ignore if already closed.
      }
      finish(new Error("Sign-in timed out. Please try again."));
    }, timeoutMs);

    window.addEventListener("message", onMessage);
  });
}

export async function startHostedSignIn(params: {
  publishableKey?: string;
  frontendApiUrl?: string;
  onToken: (jwt: string) => void;
}): Promise<void> {
  const { publishableKey, frontendApiUrl, onToken } = params;

  if (hasHostedClerkConfig({ publishableKey, frontendApiUrl })) {
    const clerk = await loadHostedClerkCore3({ publishableKey, frontendApiUrl });
    if (clerk.session) {
      const existingToken = await clerk.session.getToken();
      if (existingToken && existingToken.trim()) {
        onToken(existingToken.trim());
        return;
      }
    }

    if (unsubscribeClerkListener) {
      unsubscribeClerkListener();
      unsubscribeClerkListener = null;
    }

    let delivered = false;
    if (typeof clerk.addListener === "function") {
      unsubscribeClerkListener = clerk.addListener((state) => {
        if (delivered || !state?.session) {
          return;
        }
        void state.session.getToken().then((tok) => {
          if (!delivered && tok && tok.trim()) {
            delivered = true;
            if (unsubscribeClerkListener) {
              unsubscribeClerkListener();
              unsubscribeClerkListener = null;
            }
            onToken(tok.trim());
          }
        });
      });
    }

    clerk.openSignIn({
      fallbackRedirectUrl: window.location.origin + "/",
    });
    return;
  }

  const jwt = await signInWithHostedDialog();
  onToken(jwt);
}
