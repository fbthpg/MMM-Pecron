/*
 * credential-store.js — encrypted credential vault for MMM-Pecron.
 *
 * Uses ONLY Node.js built-in modules (no npm dependencies).
 *
 * Passwords are encrypted with AES-256-GCM before being written to
 * credentials.enc.json in this folder, so plaintext never touches disk after
 * the first run. The encryption key is derived with scrypt from either:
 *
 *   1. The environment variable MMM_PECRON_PASSPHRASE (strongest option:
 *      nothing on disk can decrypt the vault without the passphrase), or
 *   2. Machine-specific material (hostname + OS user), which protects the
 *      file if it is copied, synced, or backed up elsewhere — but NOT from
 *      someone with full access to this machine. See README.md for details.
 */

"use strict";

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const STORE_PATH = path.join(__dirname, "credentials.enc.json");
// Fixed salt used only in passphrase mode; the passphrase itself provides entropy.
const PASSPHRASE_SALT = "MMM-Pecron-v1-credential-vault";

let logInfo = function () {};
let logError = function () {};

function setLogger(infoFn, errorFn) {
  if (typeof infoFn === "function") logInfo = infoFn;
  if (typeof errorFn === "function") logError = errorFn;
}

function machineSeed() {
  let user = "unknown";
  try {
    user = os.userInfo().username || "unknown";
  } catch (e) {
    /* ignore */
  }
  return ["mmm-pecron", os.hostname(), user, os.platform(), os.arch()].join("|");
}

function blankVault(mode) {
  return {
    version: 1,
    // "machine"    -> key derived from machine-specific material + random salt
    // "passphrase" -> key derived from MMM_PECRON_PASSPHRASE env var
    mode: mode,
    salt: null, // base64, only used in machine mode
    entries: {}, // key: "<username>|<region>" -> { username, region, cipher }
  };
}

function readVaultFile() {
  try {
    const raw = fs.readFileSync(STORE_PATH, "utf8");
    const vault = JSON.parse(raw);
    if (!vault || typeof vault !== "object" || !vault.entries) return null;
    return vault;
  } catch (err) {
    if (err.code !== "ENOENT") {
      logError("MMM-Pecron: could not read credential vault:", err.message);
    }
    return null;
  }
}

function writeVaultFile(vault) {
  const tmp = STORE_PATH + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(vault, null, 2), { encoding: "utf8" });
  try {
    fs.chmodSync(tmp, 0o600); // no-op / best effort on Windows
  } catch (e) {
    /* ignore */
  }
  fs.renameSync(tmp, STORE_PATH);
}

function activeMode() {
  return process.env.MMM_PECRON_PASSPHRASE ? "passphrase" : "machine";
}

// Load the vault (creating it on first use when in machine mode).
function loadOrCreateVault() {
  let vault = readVaultFile();
  if (vault) return vault;

  const mode = activeMode();
  if (mode === "passphrase") {
    // In passphrase mode we refuse to silently create an empty vault on disk;
    // it gets created when the first credential is stored.
    return blankVault(mode);
  }
  vault = blankVault(mode);
  vault.salt = crypto.randomBytes(16).toString("base64");
  writeVaultFile(vault);
  logInfo("MMM-Pecron: created new encrypted credential vault.");
  return vault;
}

function deriveKey(vault) {
  if (vault.mode === "passphrase") {
    const pass = process.env.MMM_PECRON_PASSPHRASE;
    if (!pass) {
      throw new Error(
        "Credential vault is in passphrase mode but MMM_PECRON_PASSPHRASE is not set."
      );
    }
    return crypto.scryptSync(pass, PASSPHRASE_SALT, 32);
  }
  const salt = Buffer.from(vault.salt || "", "base64");
  if (!salt.length) {
    throw new Error("Credential vault is missing its key salt.");
  }
  return crypto.scryptSync(machineSeed(), salt, 32);
}

function encryptSecret(key, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return {
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: data.toString("base64"),
  };
}

function decryptSecret(key, enc) {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(enc.iv, "base64")
  );
  decipher.setAuthTag(Buffer.from(enc.tag, "base64"));
  return Buffer.concat([
    decipher.update(Buffer.from(enc.data, "base64")),
    decipher.final(),
  ]).toString("utf8");
}

function entryKey(username, region) {
  return String(username || "").trim().toLowerCase() + "|" + String(region || "na");
}

/**
 * Store a password encrypted. Returns true if the vault file was written.
 */
function setCredential(username, region, password) {
  if (!username || !password) return false;
  let vault = loadOrCreateVault();
  // If the vault mode doesn't match the current environment, rebuild the key
  // material accordingly (entries stored under the old mode become undecryptable
  // — we re-encrypt anything we can still read, and drop entries we cannot).
  if (vault.mode !== activeMode()) {
    const oldVault = vault;
    vault = blankVault(activeMode());
    if (vault.mode === "machine") {
      vault.salt = crypto.randomBytes(16).toString("base64");
    }
    // Try to carry over entries that the current environment can decrypt.
    const oldKey = deriveKey(oldVault);
    for (const k of Object.keys(oldVault.entries || {})) {
      try {
        const e = oldVault.entries[k];
        const pw = decryptSecret(oldKey, e.cipher);
        vault.entries[k] = { username: e.username, region: e.region, cipher: null };
        vault.entries[k]._plaintextForReencrypt = pw; // re-encrypted below
      } catch (err) {
        logError("MMM-Pecron: dropping vault entry", k, "(key mode changed)");
      }
    }
  }

  const key = deriveKey(vault);
  const k = entryKey(username, region);
  // Re-encrypt carried-over plaintexts as well.
  for (const ek of Object.keys(vault.entries)) {
    const e = vault.entries[ek];
    if (e && e._plaintextForReencrypt) {
      e.cipher = encryptSecret(key, e._plaintextForReencrypt);
      delete e._plaintextForReencrypt;
    }
  }
  vault.entries[k] = {
    username: String(username).trim(),
    region: region || "na",
    cipher: encryptSecret(key, String(password)),
  };
  writeVaultFile(vault);
  logInfo("MMM-Pecron: stored encrypted credential for", username, "(region", region || "na", ")");
  return true;
}

/**
 * Retrieve a decrypted password, or null if not stored / not decryptable.
 */
function getCredential(username, region) {
  const vault = readVaultFile();
  if (!vault) return null;
  try {
    const key = deriveKey(vault);
    const e = vault.entries[entryKey(username, region)];
    if (!e || !e.cipher) return null;
    return decryptSecret(key, e.cipher);
  } catch (err) {
    logError(
      "MMM-Pecron: could not decrypt stored credential for",
      username,
      "-",
      err.message,
      "(if you changed MMM_PECRON_PASSPHRASE or your machine identity, delete credentials.enc.json and re-enter the password once)"
    );
    return null;
  }
}

/** List stored usernames (for diagnostics). Passwords are never returned. */
function listStoredAccounts() {
  const vault = readVaultFile();
  if (!vault) return [];
  return Object.keys(vault.entries || {}).map((k) => {
    const e = vault.entries[k];
    return { username: e.username, region: e.region };
  });
}

module.exports = {
  setCredential,
  getCredential,
  listStoredAccounts,
  setLogger,
  STORE_PATH,
};