import { NextResponse } from "next/server";
import { getSettings } from "@/lib/localDb";
import bcrypt from "bcryptjs";
import { cookies } from "next/headers";
import { setDashboardAuthCookie } from "@/lib/auth/dashboardSession";
import { isOidcConfigured } from "@/lib/auth/oidc";
import crypto from "node:crypto";

// ── B9: In-memory rate limiter ─────────────────────────────────────────
const loginAttempts = new Map();

const MAX_ATTEMPTS = 5;
const WINDOW_MS = 5 * 60 * 1000;      // 5 minutes
const LOCKOUT_AFTER = 10;
const LOCKOUT_MS = 15 * 60 * 1000;    // 15 minutes
const CLEANUP_INTERVAL_MS = 10 * 60 * 1000; // 10 minutes

let lastCleanup = Date.now();

function getClientIp(request) {
  return (
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    request.headers.get("x-real-ip") ||
    "unknown"
  );
}

function checkRateLimit(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);

  // Cleanup old entries periodically
  if (now - lastCleanup > CLEANUP_INTERVAL_MS) {
    for (const [k, v] of loginAttempts) {
      if (now - v.firstAttempt > LOCKOUT_MS * 2) loginAttempts.delete(k);
    }
    lastCleanup = now;
  }

  if (!entry) {
    loginAttempts.set(ip, { count: 1, firstAttempt: now, lockedUntil: null });
    return { allowed: true };
  }

  // Check lockout
  if (entry.lockedUntil && now < entry.lockedUntil) {
    const retryAfter = Math.ceil((entry.lockedUntil - now) / 1000);
    return { allowed: false, retryAfter, reason: "locked" };
  }

  // Reset window if expired
  if (now - entry.firstAttempt > WINDOW_MS) {
    loginAttempts.set(ip, { count: 1, firstAttempt: now, lockedUntil: null });
    return { allowed: true };
  }

  // Lockout after too many attempts
  if (entry.count >= LOCKOUT_AFTER) {
    entry.lockedUntil = now + LOCKOUT_MS;
    console.warn(`[SECURITY] Login lockout for IP ${ip} — ${LOCKOUT_MS / 60000}min`);
    return { allowed: false, retryAfter: Math.ceil(LOCKOUT_MS / 1000), reason: "locked" };
  }

  // Window exceeded
  if (entry.count >= MAX_ATTEMPTS) {
    const retryAfter = Math.ceil((entry.firstAttempt + WINDOW_MS - now) / 1000);
    return { allowed: false, retryAfter, reason: "window" };
  }

  return { allowed: true };
}

function recordFailedAttempt(ip) {
  const entry = loginAttempts.get(ip);
  if (entry) {
    entry.count++;
  } else {
    loginAttempts.set(ip, { count: 1, firstAttempt: Date.now(), lockedUntil: null });
  }
}

// ── B1: Tunnel check (unchanged) ───────────────────────────────────────
function isTunnelRequest(request, settings) {
  const host = (request.headers.get("host") || "").split(":")[0].toLowerCase();
  const tunnelHost = settings.tunnelUrl ? new URL(settings.tunnelUrl).hostname.toLowerCase() : "";
  const tailscaleHost = settings.tailscaleUrl ? new URL(settings.tailscaleUrl).hostname.toLowerCase() : "";
  return (tunnelHost && host === tunnelHost) || (tailscaleHost && host === tailscaleHost);
}

// ── POST /api/auth/login ───────────────────────────────────────────────
export async function POST(request) {
  try {
    const ip = getClientIp(request);

    // Rate limit check
    const rateLimit = checkRateLimit(ip);
    if (!rateLimit.allowed) {
      return NextResponse.json(
        { error: rateLimit.reason === "locked" ? "Too many attempts. Try again later." : "Too many requests. Please wait." },
        { status: 429, headers: { "Retry-After": String(rateLimit.retryAfter) } }
      );
    }

    const { password, newPassword } = await request.json();
    const settings = await getSettings();

    // Block login via tunnel/tailscale if dashboard access is disabled
    if (isTunnelRequest(request, settings) && settings.tunnelDashboardAccess !== true) {
      return NextResponse.json({ error: "Dashboard access via tunnel is disabled" }, { status: 403 });
    }

    const storedHash = settings.password;

    // OIDC takes priority
    if (settings.authMode === "oidc" && isOidcConfigured(settings)) {
      return NextResponse.json({ error: "Password login is disabled. Use OIDC sign in." }, { status: 403 });
    }

    // ── B1 FIX: No password set — FIRST RUN ──────────────────────────────
    if (!storedHash) {
      const { updateSettings } = await import("@/lib/localDb");

      // If user is setting up for the first time (provides newPassword)
      if (newPassword && typeof newPassword === "string" && newPassword.length >= 4) {
        const hashed = await bcrypt.hash(newPassword, 10);
        await updateSettings({ password: hashed, _tempPasswordHash: null });

        const cookieStore = await cookies();
        await setDashboardAuthCookie(cookieStore, request);
        loginAttempts.delete(ip);
        return NextResponse.json({ success: true, firstSetup: true });
      }

      // Check if we already generated a temp password (stored in settings)
      let tempHash = settings._tempPasswordHash;

      if (!tempHash) {
        // First ever request — generate one-time password and store its hash
        const tempPassword = crypto.randomBytes(8).toString("hex");
        tempHash = await bcrypt.hash(tempPassword, 10);
        await updateSettings({ _tempPasswordHash: tempHash });

        console.warn("");
        console.warn("╔══════════════════════════════════════════════════════════╗");
        console.warn("║  [SECURITY] 9Router — FIRST RUN DETECTED                ║");
        console.warn("║  No password has been configured.                       ║");
        console.warn("║  One-time setup password: " + tempPassword.padEnd(30) + "║");
        console.warn("║                                                        ║");
        console.warn("║  POST /api/auth/login with:                             ║");
        console.warn(`║  { "password": "${tempPassword}", "newPassword": "..." }  ║`);
        console.warn("║                                                        ║");
        console.warn("║  OR set INITIAL_PASSWORD in your environment.           ║");
        console.warn("╚══════════════════════════════════════════════════════════╝");
        console.warn("");
      }

      // Compare against stored temp password hash
      const isValid = await bcrypt.compare(password, tempHash);

      if (isValid) {
        // If they also send newPassword, complete setup
        if (newPassword && typeof newPassword === "string" && newPassword.length >= 4) {
          const hashed = await bcrypt.hash(newPassword, 10);
          await updateSettings({ password: hashed, _tempPasswordHash: null });

          const cookieStore = await cookies();
          await setDashboardAuthCookie(cookieStore, request);
          loginAttempts.delete(ip);
          return NextResponse.json({ success: true, firstSetup: true });
        }

        // They used temp password without setting new one — allow login but warn
        const cookieStore = await cookies();
        await setDashboardAuthCookie(cookieStore, request);
        loginAttempts.delete(ip);
        return NextResponse.json({ success: true, firstSetup: true, warning: "No permanent password set. Set one in Settings." });
      }

      // Wrong temp password
      recordFailedAttempt(ip);
      return NextResponse.json({
        error: "First-run setup required. Check server console for one-time password.",
        setupRequired: true
      }, { status: 401 });
    }

    // ── Normal login flow ────────────────────────────────────────────────
    const isValid = await bcrypt.compare(password, storedHash);

    if (isValid) {
      const cookieStore = await cookies();
      await setDashboardAuthCookie(cookieStore, request);
      loginAttempts.delete(ip); // Clear on success

      return NextResponse.json({ success: true });
    }

    // Failed login
    recordFailedAttempt(ip);
    return NextResponse.json({ error: "Invalid password" }, { status: 401 });

  } catch (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
