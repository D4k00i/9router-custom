// ── B5 FIX: AES-256-GCM encryption for provider secrets ──────────────
// Encrypts apiKey, accessToken, refreshToken before storing in database.
// Key is auto-generated on first run and stored alongside JWT secret.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DATA_DIR } from "@/lib/dataDir";

const ALGORITHM = "aes-256-gcm";
const KEY_LENGTH = 32;   // 256 bits
const IV_LENGTH = 16;    // 128 bits
const TAG_LENGTH = 16;   // 128 bits (GCM auth tag)

// Fields to encrypt in provider connections
const SENSITIVE_FIELDS = ["apiKey", "accessToken", "refreshToken"];

// ── Master key management ───────────────────────────────────────────────

function loadMasterKey() {
  // 1. Explicit env var (for migration / key rotation)
  if (process.env.ENCRYPTION_KEY) {
    const key = Buffer.from(process.env.ENCRYPTION_KEY, "hex");
    if (key.length === KEY_LENGTH) return key;
    console.warn(
      `[SECURITY] ENCRYPTION_KEY must be ${KEY_LENGTH * 2} hex chars ` +
      `(${KEY_LENGTH} bytes). Got ${key.length} bytes. Falling back to auto-generated key.`
    );
  }

  // 2. Persisted key file
  const file = path.join(DATA_DIR, "encryption-key");
  try {
    const hex = fs.readFileSync(file, "utf8").trim();
    if (hex.length === KEY_LENGTH * 2) return Buffer.from(hex, "hex");
  } catch {
    // File doesn't exist or is corrupt — generate new key
  }

  // 3. Generate on first run
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const key = crypto.randomBytes(KEY_LENGTH);
  fs.writeFileSync(file, key.toString("hex"), { mode: 0o600 });
  console.warn(
    `[SECURITY] Generated new encryption key in ${file}. ` +
    `Existing encrypted secrets will become unreadable if this key changes.`
  );
  return key;
}

const MASTER_KEY = loadMasterKey();

// ── Encryption / Decryption ─────────────────────────────────────────────

/**
 * Encrypt a single secret value.
 * Format: base64(iv(16) + authTag(16) + ciphertext)
 * Returns null if input is null/undefined/empty.
 */
export function encryptSecret(plaintext) {
  if (!plaintext || typeof plaintext !== "string") return null;

  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, MASTER_KEY, iv);
  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  return Buffer.concat([iv, tag, encrypted]).toString("base64");
}

/**
 * Decrypt a single secret value.
 * If decryption fails (old plaintext data), returns the original value.
 * Returns null on null/undefined/empty input.
 */
export function decryptSecret(encoded) {
  if (!encoded || typeof encoded !== "string") return null;

  try {
    const data = Buffer.from(encoded, "base64");
    if (data.length < IV_LENGTH + TAG_LENGTH) {
      // Too short to be encrypted — likely plaintext
      return encoded;
    }

    const iv = data.subarray(0, IV_LENGTH);
    const tag = data.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH);
    const ciphertext = data.subarray(IV_LENGTH + TAG_LENGTH);

    const decipher = crypto.createDecipheriv(ALGORITHM, MASTER_KEY, iv);
    decipher.setAuthTag(tag);

    return Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]).toString("utf8");
  } catch {
    // Decryption failed — this is likely old plaintext data
    // Return as-is (will be encrypted on next write — automatic migration)
    return encoded;
  }
}

// ── Connection-level helpers ────────────────────────────────────────────

/**
 * Encrypt all sensitive fields in a provider connection object.
 * Returns a new object (does not mutate input).
 */
export function encryptConnection(conn) {
  if (!conn) return conn;
  const encrypted = { ...conn };
  for (const field of SENSITIVE_FIELDS) {
    if (encrypted[field] && typeof encrypted[field] === "string") {
      encrypted[field] = encryptSecret(encrypted[field]);
    }
  }
  return encrypted;
}

/**
 * Decrypt all sensitive fields in a provider connection object.
 * Returns a new object (does not mutate input).
 * Plaintext values pass through unchanged (automatic migration).
 */
export function decryptConnection(conn) {
  if (!conn) return conn;
  const decrypted = { ...conn };
  for (const field of SENSITIVE_FIELDS) {
    if (decrypted[field] && typeof decrypted[field] === "string") {
      decrypted[field] = decryptSecret(decrypted[field]);
    }
  }
  return decrypted;
}
