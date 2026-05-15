import crypto from "crypto";
import fs from "node:fs";
import path from "node:path";
import { DATA_DIR } from "@/lib/dataDir";

// ── B2 FIX: Dynamic secret — no more hardcoded fallback ────────────────
function loadApiKeySecret() {
  // Respect explicit env var for backward compat
  if (process.env.API_KEY_SECRET) return process.env.API_KEY_SECRET;
  const file = path.join(DATA_DIR, "api-key-secret");
  try {
    return fs.readFileSync(file, "utf8").trim();
  } catch {
    // First run — generate and persist
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const generated = crypto.randomBytes(32).toString("hex");
    fs.writeFileSync(file, generated, { mode: 0o600 });
    console.warn(
      `[SECURITY] Generated new API_KEY_SECRET in ${file}. ` +
      `All existing API keys are now INVALID. Reissue keys from the dashboard.`
    );
    return generated;
  }
}

const API_KEY_SECRET = loadApiKeySecret();

// ── B3 FIX: cryptoRandomInt instead of Math.random() ───────────────────
/**
 * Generate 6-char random keyId (crypto-safe)
 */
function generateKeyId() {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  let result = "";
  for (let i = 0; i < 6; i++) {
    result += chars.charAt(crypto.randomInt(chars.length));
  }
  return result;
}

// ── B4 FIX: CRC 16 hex chars (64-bit) instead of 8 (32-bit) ───────────
/**
 * Generate CRC (16-char HMAC = 64-bit security)
 */
function generateCrc(machineId, keyId) {
  return crypto
    .createHmac("sha256", API_KEY_SECRET)
    .update(machineId + keyId)
    .digest("hex")
    .slice(0, 16); // ← was 8, now 16
}

// ── API Key generation ─────────────────────────────────────────────────
/**
 * Generate API key with machineId embedded
 * Format: sk-{machineId}-{keyId}-{crc16}
 * @param {string} machineId - 16-char machine ID
 * @returns {{ key: string, keyId: string }}
 */
export function generateApiKeyWithMachine(machineId) {
  const keyId = generateKeyId();
  const crc = generateCrc(machineId, keyId);
  const key = `sk-${machineId}-${keyId}-${crc}`;
  return { key, keyId };
}

// ── API Key parsing (with B6: reject old format) ───────────────────────
/**
 * Parse API key and extract machineId + keyId
 * Supports ONLY new format: sk-{machineId}-{keyId}-{crc16}
 * Old format (sk-{random8}) is REJECTED by default.
 * Set ALLOW_OLD_API_KEYS=true for transition period.
 *
 * @param {string} apiKey
 * @returns {{ machineId: string, keyId: string, isNewFormat: boolean } | null}
 */
export function parseApiKey(apiKey) {
  if (!apiKey || !apiKey.startsWith("sk-")) return null;

  const parts = apiKey.split("-");

  // New format: sk-{machineId}-{keyId}-{crc16} = 4 parts
  if (parts.length === 4) {
    const [, machineId, keyId, crc] = parts;

    // Validate CRC
    const expectedCrc = generateCrc(machineId, keyId);
    if (crc !== expectedCrc) return null;

    return { machineId, keyId, isNewFormat: true };
  }

  // ── B6: Old format REJECTED by default ────────────────────────────────
  // Old format: sk-{random8} = 2 parts — NO CRC, inherently insecure
  if (parts.length === 2) {
    if (process.env.ALLOW_OLD_API_KEYS === "true") {
      console.warn(
        "[SECURITY] Old-format API key detected. " +
        "Migrate to new format ASAP. Old keys will be permanently rejected in a future update."
      );
      return { machineId: null, keyId: parts[1], isNewFormat: false };
    }
    return null; // Reject old format
  }

  return null;
}

/**
 * Verify API key CRC (only for new format)
 * @param {string} apiKey
 * @returns {boolean}
 */
export function verifyApiKeyCrc(apiKey) {
  const parsed = parseApiKey(apiKey);
  if (!parsed) return false;

  // Old format doesn't have CRC — only allowed if opted in
  if (!parsed.isNewFormat) return true;

  // New format already verified in parseApiKey
  return true;
}

/**
 * Check if API key is new format (contains machineId)
 * @param {string} apiKey
 * @returns {boolean}
 */
export function isNewFormatKey(apiKey) {
  const parsed = parseApiKey(apiKey);
  return parsed?.isNewFormat === true;
}
