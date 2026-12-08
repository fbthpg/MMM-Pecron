/*
 * node_helper.js — backend for MMM-Pecron (MagicMirror² module).
 *
 * Talks to the Pecron/Quectel cloud (the same backend the official mobile app
 * uses) with ZERO npm dependencies: only Node.js built-ins are used
 * (https via global fetch, crypto, fs, path).
 *
 * Credentials provided in cleartext in the config are encrypted into
 * credentials.enc.json on first use (see credential-store.js).
 */

"use strict";

const fs = require("fs");
const path = require("path");
const os = require("os");
const net = require("net");
const crypto = require("crypto");
const credentialStore = require("./credential-store");
const localClient = require("./local-client");
const { EnergyStore } = require("./energy-store");

// ---------------------------------------------------------------------------
// Logging (use MagicMirror's Log when available, else console)
// ---------------------------------------------------------------------------

let _logInfo = function () {};
let _logError = function () {};

function initLogger() {
  try {
    // MagicMirror injects a global Log object in node_helper context on most
    // versions; fall back to console otherwise.
    if (typeof Log !== "undefined" && Log.info) {
      _logInfo = function () {
        Log.info.apply(Log, arguments);
      };
      _logError = function () {
        Log.error.apply(Log, arguments);
      };
    } else {
      _logInfo = function () {
        console.log("[MMM-Pecron]", ...arguments); // eslint-disable-line no-console
      };
      _logError = function () {
        console.error("[MMM-Pecron]", ...arguments); // eslint-disable-line no-console
      };
    }
  } catch (e) {
    /* keep console fallback */
  }
  credentialStore.setLogger(_logInfo, _logError);
}

// ---------------------------------------------------------------------------
// Cloud API constants (region endpoints + signing secrets, as used by the
// official Pecron app backend).
// ---------------------------------------------------------------------------

const REGIONS = {
  na: {
    name: "North America",
    baseUrl: "https://iot-api.landecia.com",
    userDomain: "C.DM.10351.1",
    userDomainSecret: "FA5ZHXSka8y9GHvU91Hz1vWvaDSHE2mGW5B7bpn3fXTW",
    userDomainFallback: "U.DM.10351.1",
    userDomainSecretFallback: "HARsQXfeex8vxyaPRAM8fyjqqVuH2uxAGQ3inJ8XxTiB",
  },
  eu: {
    name: "Europe",
    baseUrl: "https://iot-api.acceleronix.io",
    userDomain: "C.DM.10351.1",
    userDomainSecret: "FA5ZHXSka8y9GHvU91Hz1vWvaDSHE2mGW5B7bpn3fXTW",
  },
  cn: {
    name: "China",
    baseUrl: "https://iot-api.quectelcn.com",
    userDomain: "C.DM.5903.1",
    userDomainSecret: "EufftRJSuWuVY7c6txzGifV9bJcfXHAFa7hXY5doXSn7",
  },
};

const DEVICE_STATUS_LABELS = {
  0: "Shut Down",
  1: "Charging",
  2: "DC Discharge",
  3: "AC Discharge",
  4: "Standby",
  5: "Conservation",
};

const REQUEST_TIMEOUT_MS = 15000;
const MIN_UPDATE_MINUTES = 5; // cloud quota safety: spec asks for 5–10 min updates
const DOMAIN_CACHE_PATH = path.join(__dirname, "domain-cache.json");

function loadDomainCache() {
  try {
    return JSON.parse(fs.readFileSync(DOMAIN_CACHE_PATH, "utf8"));
  } catch (e) {
    return {};
  }
}

function saveDomainCache(cache) {
  try {
    fs.writeFileSync(DOMAIN_CACHE_PATH, JSON.stringify(cache), "utf8");
  } catch (e) {
    /* best effort */
  }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function randomAlphanumeric(len) {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let out = "";
  const bytes = crypto.randomBytes(len);
  for (let i = 0; i < len; i++) out += chars[bytes[i] % chars.length];
  return out;
}

function md5HexUpper(str) {
  return crypto.createHash("md5").update(str, "utf8").digest("hex").toUpperCase();
}

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

/** AES-128-CBC password encryption exactly as the Pecron app does it. */
function encryptPasswordForApi(password, rand) {
  const md5 = md5HexUpper(rand); // 32 hex chars
  const keyStr = md5.slice(8, 24); // 16 ASCII chars -> AES-128 key
  const ivStr = keyStr.slice(8, 16) + keyStr.slice(0, 8);
  const cipher = crypto.createCipheriv("aes-128-cbc", Buffer.from(keyStr, "ascii"), Buffer.from(ivStr, "ascii"));
  const enc = Buffer.concat([cipher.update(Buffer.from(password, "utf8")), cipher.final()]);
  return enc.toString("base64");
}

function buildAuthParams(email, password, region) {
  const rand = randomAlphanumeric(16);
  const encPwd = encryptPasswordForApi(password, rand);
  const signature = sha256Hex(email + encPwd + rand + region.userDomainSecret);
  return new URLSearchParams({
    email: email,
    pwd: encPwd,
    random: rand,
    userDomain: region.userDomain,
    signature: signature,
  }).toString();
}

function toNumber(v) {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/** Coerce an API string value into a native JS type where sensible. */
function coerceValue(val, dtype) {
  if (val === null || val === undefined) return val;
  const t = String(dtype || "").toLowerCase();
  if (typeof val === "object") return val;
  const s = String(val).trim();
  if (s === "") return val;
  if (s.startsWith("{") || s.startsWith("[")) {
    try {
      return JSON.parse(s);
    } catch (e) {
      return s;
    }
  }
  if (/^(int|integer|long|number|enum)$/i.test(t)) {
    const n = parseFloat(s);
    return Number.isFinite(n) ? Math.round(n) : s;
  }
  if (/^(float|double|decimal)$/i.test(t)) {
    const n = parseFloat(s);
    return Number.isFinite(n) ? n : s;
  }
  if (/^(bool|boolean)$/i.test(t)) {
    const low = s.toLowerCase();
    if (["true", "1", "on", "yes", "enabled"].includes(low)) return true;
    if (["false", "0", "off", "no", "disabled"].includes(low)) return false;
  }
  return val;
}

function truthy(v) {
  if (v === null || v === undefined) return false;
  if (typeof v === "boolean") return v;
  if (typeof v === "number") return v !== 0;
  const s = String(v).trim().toLowerCase();
  if (["", "0", "false", "off", "no", "disabled", "closed"].includes(s)) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Cloud API client
// ---------------------------------------------------------------------------

class PecronCloud {
  constructor(regionName) {
    const region = REGIONS[regionName];
    if (!region) throw new Error("Unknown region '" + regionName + "'. Use: na, eu, cn");
    this.regionName = regionName;
    this.region = region;
    this.token = null;
    this.uid = null;
    this.tokenExpiresAt = 0; // unix seconds
  }

  async _request(url, options) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const res = await fetch(url, { ...options, signal: controller.signal });
      const text = await res.text();
      let body;
      try {
        body = JSON.parse(text);
      } catch (e) {
        throw new Error("Non-JSON response from cloud (HTTP " + res.status + "): " + text.slice(0, 200));
      }
      return body;
    } finally {
      clearTimeout(timer);
    }
  }

  async _doLogin(email, password, domainOverride, secretOverride) {
    const region = domainOverride
      ? { ...this.region, userDomain: domainOverride, userDomainSecret: secretOverride }
      : this.region;
    const bodyStr = buildAuthParams(email, password, region);
    const body = await this._request(region.baseUrl + "/v2/enduser/enduserapi/emailPwdLogin", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: bodyStr,
    });
    if (body.code !== 200) {
      const err = new Error("Login failed (code " + body.code + "): " + (body.msg || JSON.stringify(body)));
      err.pecronCode = body.code;
      throw err;
    }
    const tokenData = body.data && body.data.accessToken;
    let token = null;
    if (typeof tokenData === "string") token = tokenData;
    else if (tokenData && typeof tokenData.token === "string") token = tokenData.token;
    if (!token) throw new Error("Login succeeded but no access token in response.");

    let exp = 0;
    let uid = null;
    try {
      const parts = token.split(".");
      if (parts.length >= 2) {
        let payload = parts[1].replace(/-/g, "+").replace(/_/g, "/");
        while (payload.length % 4) payload += "=";
        const decoded = JSON.parse(Buffer.from(payload, "base64").toString("utf8"));
        exp = decoded.exp || 0;
        uid = decoded.uid || null;
      }
    } catch (e) {
      /* token decoding is best-effort */
    }
    this.token = token;
    this.uid = uid;
    this.tokenExpiresAt = exp;
    _logInfo("MMM-Pecron: logged in to", region.name, "region as", email);
  }

  _secretForDomain(domain) {
    const r = this.region;
    if (domain === r.userDomain) return r.userDomainSecret;
    if (domain === r.userDomainFallback) return r.userDomainSecretFallback;
    return null;
  }

  async login(email, password) {
    const domainRetryCodes = new Set([5015, 5031, 5420]);
    // Attempt order: previously-successful domain (if cached), then the
    // region's primary, then its fallback. Caching skips the ~10s failing
    // attempt on every subsequent login.
    const attempts = [];
    const cachedDomain = loadDomainCache()[this.regionName];
    if (cachedDomain && cachedDomain !== this.region.userDomain && this._secretForDomain(cachedDomain)) {
      attempts.push(cachedDomain);
    }
    attempts.push(this.region.userDomain);
    if (this.region.userDomainFallback) attempts.push(this.region.userDomainFallback);

    let lastErr = null;
    for (const domain of attempts) {
      const secretOverride = domain === this.region.userDomain ? undefined : this._secretForDomain(domain);
      try {
        await this._doLogin(email, password, domain !== this.region.userDomain ? domain : undefined, secretOverride);
        if (domain !== this.region.userDomain) {
          const cache = loadDomainCache();
          cache[this.regionName] = domain;
          saveDomainCache(cache);
        }
        return;
      } catch (err) {
        lastErr = err;
        if (!domainRetryCodes.has(err.pecronCode)) throw err;
        _logInfo("MMM-Pecron: login on domain '" + domain + "' failed (code " + err.pecronCode + "); trying next.");
      }
    }
    throw lastErr;
  }

  _authHeaders() {
    if (!this.token) throw new Error("Not logged in.");
    return { Authorization: this.token };
  }

  async getJson(pathWithQuery) {
    const url = this.region.baseUrl + pathWithQuery;
    let body = await this._request(url, { headers: this._authHeaders() });
    // On auth-ish failures, re-login once and retry.
    if (body.code === 401 || body.code === 403 || body.code === 5014) {
      _logInfo("MMM-Pecron: token rejected (code " + body.code + "); re-authenticating.");
      await this.login(this._email, this._password);
      body = await this._request(url, { headers: this._authHeaders() });
    }
    return body;
  }

  async loginWithCredentials(email, password) {
    this._email = email;
    this._password = password;
    await this.login(email, password);
  }

  get tokenValid() {
    if (!this.token) return false;
    if (!this.tokenExpiresAt) return true;
    return Date.now() < (this.tokenExpiresAt - 60) * 1000;
  }

  async ensureSession() {
    if (!this.tokenValid) {
      if (!this._email) throw new Error("No credentials available for this account.");
      await this.login(this._email, this._password);
    }
  }

  /** Fetch all bound devices for the account (paginated). */
  async fetchUserDeviceList() {
    const devices = [];
    for (let page = 1; page <= 20; page++) {
      let body;
      try {
        body = await this.getJson("/v2/binding/enduserapi/userDeviceList?pageNum=" + page + "&pageSize=100");
      } catch (e) {
        break;
      }
      if (body.code !== 200) break;
      const data = body.data || {};
      let list = Array.isArray(data) ? data : data.list;
      if (!Array.isArray(list)) list = [];
      for (const d of list) {
        if (d && d.productKey && d.deviceKey) {
          devices.push({
            productKey: String(d.productKey),
            deviceKey: String(d.deviceKey),
            name: d.productName || d.deviceName || "Unknown",
            onlineStatus: d.onlineStatus !== undefined ? d.onlineStatus : null,
          });
        }
      }
      if (data && data.hasNextPage) continue;
      break;
    }
    return devices;
  }

  /**
   * Fetch the device's local-TCP authKey from the cloud (one-time; cached to
   * disk by the caller). Tries getAuthKey, then regenerateAuthKey — some
   * accounts/models only support one of the two.
   */
  async fetchAuthKey(productKey, deviceKey) {
    let lastErr = null;
    for (const endpoint of ["getAuthKey", "regenerateAuthKey"]) {
      try {
        const body = await this._request(this.region.baseUrl + "/v2/binding/enduserapi/" + endpoint, {
          method: "POST",
          headers: {
            Authorization: this.token,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: new URLSearchParams({ pk: productKey, dk: deviceKey }).toString(),
        });
        if (body.code === 200 && body.data && body.data.authKey) {
          return String(body.data.authKey); // base64
        }
        lastErr = body.msg || "code " + body.code;
      } catch (err) {
        lastErr = err.message;
      }
    }
    throw new Error("Failed to fetch local authKey: " + lastErr);
  }

  /** Read current device properties as a flat key/value map. */
  async fetchDeviceProperties(productKey, deviceKey) {
    const body = await this.getJson(
      "/v2/binding/enduserapi/getDeviceBusinessAttributes?pk=" +
        encodeURIComponent(productKey) +
        "&dk=" +
        encodeURIComponent(deviceKey)
    );
    if (body.code !== 200) {
      throw new Error("getDeviceBusinessAttributes failed (code " + body.code + "): " + (body.msg || ""));
    }
    const tslInfo = (body.data && body.data.customizeTslInfo) || [];
    const kv = {};
    for (const item of tslInfo) {
      const code = item.resourceCode;
      if (!code) continue;
      // NOTE: the API field really is spelled "resourceValce" (server typo).
      const value = coerceValue(item.resourceValce !== undefined ? item.resourceValce : item.resourceValue, item.dataType);
      kv[code] = value;
      // Flatten nested JSON objects so child codes are directly accessible.
      if (value && typeof value === "object" && !Array.isArray(value)) {
        for (const [k, v] of Object.entries(value)) {
          if (!(k in kv)) kv[k] = coerceValue(v, null);
        }
      }
    }
    return kv;
  }
}

// ---------------------------------------------------------------------------
// Snapshot normalization: raw cloud KV -> display model
// ---------------------------------------------------------------------------

function pickNumber(kv, candidates) {
  for (const c of candidates) {
    const n = toNumber(kv[c]);
    if (n !== null) return n;
  }
  return null;
}

function parseOnlineStatus(rawDevice) {
  if (!rawDevice) return null;
  const v = rawDevice.onlineStatus;
  if (v === null || v === undefined) return null;
  if (typeof v === "boolean") return v;
  if (typeof v === "number") return v !== 0;
  const s = String(v).trim().toLowerCase();
  if (["1", "true", "online"].includes(s)) return true;
  if (["0", "false", "offline"].includes(s)) return false;
  return null;
}

/** Determine charging direction from status + net power. */
function determineDirection(kv, acInW, pvInW, acOutW, dcOutW) {
  const status = toNumber(kv.device_status_hm);
  if (status !== null && DEVICE_STATUS_LABELS[status] !== undefined) {
    if (status === 1) return "charging";
    if (status === 2 || status === 3) return "discharging";
    return "idle";
  }
  const chargeStatus = toNumber(kv.host_packet_status);
  if (chargeStatus === 3) return "charging"; // Balanced charging etc.
  const inW = (acInW || 0) + (pvInW || 0);
  const outW = (acOutW || 0) + (dcOutW || 0);
  if (inW - outW > 10) return "charging";
  if (outW - inW > 10) return "discharging";
  return "idle";
}

/**
 * Convert a raw cloud KV map into the display snapshot used by the frontend.
 */
function buildSnapshot(kv, deviceMeta) {
  const snap = {
    name: (deviceMeta && deviceMeta.name) || "Pecron",
    productKey: (deviceMeta && deviceMeta.productKey) || null,
    deviceKey: (deviceMeta && deviceMeta.deviceKey) || null,
    online: parseOnlineStatus(deviceMeta && deviceMeta.rawDevice),
    error: null,
  };

  // State of charge (%)
  const soc = pickNumber(kv, ["battery_percentage", "host_packet_electric_percentage"]);
  snap.soc = soc === null ? null : Math.max(0, Math.min(100, Math.round(soc)));

  // Power flows (watts)
  const acIn = pickNumber(kv, ["ac_input_power", "ac_power", "total_input_power"]);
  const dcInTotal = pickNumber(kv, ["dc_input_power"]);
  let pvIn = null;
  if (dcInTotal !== null) {
    pvIn = dcInTotal;
  } else {
    // Sum per-port DC inputs when the aggregate is missing.
    const portKeys = Object.keys(kv).filter(
      (k) => /_input_power$/.test(k) && k !== "ac_input_power" && k !== "total_input_power"
    );
    let sum = 0;
    let any = false;
    for (const k of portKeys) {
      const n = toNumber(kv[k]);
      if (n !== null) {
        sum += Math.max(0, n);
        any = true;
      }
    }
    pvIn = any ? Math.round(sum) : null;
  }
  const totalIn = pickNumber(kv, ["total_input_power"]);
  snap.acInputW = acIn;
  snap.pvInputW = pvIn;
  snap.totalInputW = totalIn !== null ? totalIn : (acIn || 0) + (pvIn || 0);

  const acOut = pickNumber(kv, ["ac_output_power"]);
  const dcOut = pickNumber(kv, ["dc_output_power"]);
  const totalOut = pickNumber(kv, ["total_output_power"]);
  snap.acOutputW = acOut;
  snap.dcUsbOutputW = dcOut;
  snap.totalOutputW = totalOut !== null ? totalOut : (acOut || 0) + (dcOut || 0);

  // Direction + ETA (minutes). The cloud reports the SAME value in both
  // remain_time and remain_charging_time; only one is meaningful depending on
  // direction. 65535 / negative are "not available" sentinels.
  snap.direction = determineDirection(kv, acIn, pvIn, acOut, dcOut);
  const remainCharge = toNumber(kv.remain_charging_time);
  const remainDischarge = toNumber(kv.remain_time);
  const validMin = (v) => (v !== null && v >= 0 && v < 65535 ? v : null);
  let etaMinutes = null;
  if (snap.direction === "charging") etaMinutes = validMin(remainCharge);
  else if (snap.direction === "discharging") etaMinutes = validMin(remainDischarge);
  if (etaMinutes === null) {
    etaMinutes = validMin(remainCharge) !== null ? validMin(remainCharge) : validMin(remainDischarge);
  }
  snap.etaMinutes = etaMinutes;

  // Status label
  const statusNum = toNumber(kv.device_status_hm);
  snap.statusLabel =
    statusNum !== null && DEVICE_STATUS_LABELS[statusNum] !== undefined
      ? DEVICE_STATUS_LABELS[statusNum]
      : snap.direction === "charging"
      ? "Charging"
      : snap.direction === "discharging"
      ? "Discharging"
      : "Standby";

  // Flags / interesting extras
  snap.ecoMode = truthy(kv.eco_quite_mode_as);
  let heating = false;
  for (const k of Object.keys(kv)) {
    if (/heating/i.test(k) && truthy(kv[k])) {
      heating = true;
      break;
    }
  }
  snap.heatingMode = heating;
  snap.upsMode = truthy(kv.ups_status_hm);
  snap.acOutputOn = truthy(kv.ac_switch_hm);
  snap.dcOutputOn = truthy(kv.dc_switch_hm);

  const temp = pickNumber(kv, ["battery_temp", "host_packet_temp"]);
  snap.temperatureC = temp;
  const voltage = pickNumber(kv, ["host_packet_voltage", "battery_voltage"]);
  snap.voltage = voltage;
  const upsThreshold = pickNumber(kv, ["ups_start_charge_value_as"]);
  snap.upsChargeThreshold = upsThreshold;

  return snap;
}

// ---------------------------------------------------------------------------
// Module configuration handling
// ---------------------------------------------------------------------------

const DEFAULT_UPDATE_MINUTES = 8; // within the requested 5–10 minute window
const DEFAULT_LOCAL_POLL_SECONDS = 20; // fast LAN polling cadence (watts are live)
const AUTHKEY_CACHE_PATH = path.join(__dirname, "auth-keys.json");

function loadJsonFile(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (err) {
    if (err.code !== "ENOENT") _logError("MMM-Pecron: could not read", filePath, "-", err.message);
    return null;
  }
}

/**
 * Normalize user config into { updateIntervalMinutes, devices: [...] }.
 *
 * Two accepted shapes:
 *  1. Flat single-device shorthand (the documented simple path): top-level
 *     "username", "password" and "ip" keys (plus optional "region") describe
 *     exactly one battery.
 *  2. Advanced multi-account/multi-device: "accounts" and "devices" arrays,
 *     where devices reference shared accounts by name or carry inline
 *     credentials. See README "Multiple devices & accounts".
 */
function normalizeConfig(raw) {
  const cfg = raw && typeof raw === "object" ? raw : {};
  let updateMinutes = parseInt(cfg.updateIntervalMinutes, 10);
  if (!Number.isFinite(updateMinutes)) updateMinutes = DEFAULT_UPDATE_MINUTES;
  updateMinutes = Math.max(MIN_UPDATE_MINUTES, Math.min(24 * 60, updateMinutes));
  if (updateMinutes < MIN_UPDATE_MINUTES) updateMinutes = MIN_UPDATE_MINUTES;

  const accounts = {};
  const accountList = cfg.accounts || [];
  if (Array.isArray(accountList)) {
    for (const a of accountList) {
      if (a && a.name && a.username) accounts[String(a.name)] = a;
    }
  }

  let localPollSeconds = parseInt(cfg.localPollSeconds, 10);
  if (!Number.isFinite(localPollSeconds)) localPollSeconds = DEFAULT_LOCAL_POLL_SECONDS;
  localPollSeconds = Math.max(5, Math.min(600, localPollSeconds));

  let deviceList = Array.isArray(cfg.devices) ? cfg.devices : [];
  if (!deviceList.length && !Array.isArray(cfg.accounts) && (cfg.username || cfg.email)) {
    // Flat single-device shorthand: username/password/ip at the top level.
    deviceList = [
      {
        name: cfg.name || null,
        username: cfg.username || cfg.email,
        password: cfg.password || null,
        region: cfg.region || "na",
        source: cfg.source || "auto",
        ip: cfg.ip || cfg.lanIp || null,
        productKey: cfg.productKey || null,
        deviceKey: cfg.deviceKey || null,
      },
    ];
  }
  const devices = [];
  for (const d of deviceList) {
    if (!d || typeof d !== "object") continue;
    let account = null;
    if (d.account && accounts[d.account]) account = accounts[d.account];
    const username = (account && account.username) || d.username || d.email || null;
    const passwordInline = (account && account.password) || d.password || null;
    const regionName = String((account && account.region) || d.region || "na").toLowerCase();
    const explicitRegion = (account && account.region) || d.region;
    if (explicitRegion && !REGIONS[regionName]) {
      _logError(
        "MMM-Pecron: unknown region '" + String(explicitRegion) + "'. Valid regions are: na, eu, cn — using 'na'."
      );
    }
    const sourceRaw = String(d.source || "auto").toLowerCase();
    devices.push({
      name: d.name || d.deviceKey || username || "Pecron device",
      username: username ? String(username).trim() : null,
      passwordInline: passwordInline ? String(passwordInline) : null,
      region: REGIONS[regionName] ? regionName : "na",
      productKey: d.productKey ? String(d.productKey) : null,
      deviceKey: d.deviceKey ? String(d.deviceKey).toUpperCase() : null,
      // "auto" = try LAN first, fall back to cloud; "local" forces LAN;
      // "cloud" skips the LAN path entirely.
      source: ["auto", "local", "cloud"].includes(sourceRaw) ? sourceRaw : "auto",
      ip: d.ip || d.lanIp || null,
    });
  }

  return {
    updateMinutes: updateMinutes,
    localPollSeconds: localPollSeconds,
    devices: devices,
    accounts: accounts,
    autoDetect: Boolean(cfg.autoDetect),
  };
}

// ---------------------------------------------------------------------------
// Node helper
// ---------------------------------------------------------------------------

initLogger();

const NodeHelper = require("node_helper");

module.exports = NodeHelper.create({
    started: false,
    configLoaded: false,
    updateTimer: null,
    localTimer: null,
    pollInFlight: false,
    lastSnapshotByName: {}, // name -> snapshot (persisted to data-cache.json)
    clouds: new Map(), // "email|region" -> PecronCloud
    cachePath: path.join(__dirname, "data-cache.json"),
    energyStore: null, // EnergyStore instance (energy.json)
    localPollSeconds: DEFAULT_LOCAL_POLL_SECONDS,
    localBindAttempts: 0,
    lastCacheSaveAt: 0,

    start() {
      this.started = true;
      this.loadPersistedCache();

      // Auto-load pecron-config.json sitting next to this helper, if present.
      const fileCfg = loadJsonFile(path.join(__dirname, "pecron-config.json"));
      if (fileCfg) {
        _logInfo("MMM-Pecron: loaded configuration from pecron-config.json");
        this.applyConfig(fileCfg);
      } else {
        _logInfo(
          "MMM-Pecron: waiting for configuration (inline in config.js or pecron-config.json)."
        );
      }
    },

    socketNotificationReceived(notification, payload) {
      if (notification === "MMM_PECRON_CONFIG" && payload) {
        this.applyConfig(payload);
      } else if (notification === "MMM_PECRON_ALIVE") {
        _logInfo("MMM-Pecron: frontend is alive (socket OK); sending current data.");
        // The renderer may have booted after our startup broadcasts — push
        // the current snapshot(s) to it right away.
        this.seedFromCache();
      }
    },

    applyConfig(rawCfg) {
      if (this.configLoaded) return; // first config wins; restart MM to change
      this.configLoaded = true;

      // Optional external config file referenced from the inline MM config
      // ("configFile"). Used when no pecron-config.json was auto-loaded in
      // start(); relative paths resolve against this module folder.
      if (rawCfg && typeof rawCfg === "object" && rawCfg.configFile) {
        const p = path.isAbsolute(String(rawCfg.configFile))
          ? String(rawCfg.configFile)
          : path.join(__dirname, String(rawCfg.configFile));
        const fileCfg = loadJsonFile(p);
        if (fileCfg) {
          _logInfo("MMM-Pecron: loaded configuration from configFile:", rawCfg.configFile);
          rawCfg = fileCfg;
        }
      }

      const normalized = normalizeConfig(rawCfg);
      this.updateIntervalMinutes = normalized.updateMinutes;
      this.localPollSeconds = normalized.localPollSeconds || DEFAULT_LOCAL_POLL_SECONDS;
      this._devices = normalized.devices;
      this._errorByName = {};
      this.accountErrors = {};
      if (!this.energyStore) this.energyStore = new EnergyStore(path.join(__dirname, "energy.json"));

      // Auto-detect mode: on when explicitly requested, or whenever no
      // devices are listed at all — in that case every device bound to a
      // configured account is discovered and monitored automatically.
      const autoOn = normalized.autoDetect || !normalized.devices.length;

      // Pre-resolve credentials + clouds for explicitly configured devices…
      for (const d of normalized.devices) {
        this._ensureCloudFor(d);
        if (d.username) d.resolvedPassword = this.clouds.get(this._acctKey(d.username, d.region))._password || null;
      }
      // …and for every configured account when auto-detecting.
      if (autoOn) {
        for (const acct of Object.values(normalized.accounts || {})) {
          if (acct && acct.username) {
            const regionName = REGIONS[String(acct.region || "na").toLowerCase()] ? String(acct.region).toLowerCase() : "na";
            this._ensureCloudFor({ username: acct.username, region: regionName, passwordInline: acct.password || null });
          }
        }
      }

      if (!normalized.devices.length && !autoOn) {
        _logError(
          "MMM-Pecron: no devices configured. Add devices to the module config or create pecron-config.json (see pecron-config.example.json)."
        );
        this.broadcastError("No devices configured.");
        return;
      }

      const finish = () => {
        _logInfo(
          "MMM-Pecron: polling",
          this._devices.length,
          "device(s) every",
          this.updateIntervalMinutes,
          "minute(s).",
          "(LAN watts every", this.localPollSeconds + "s)"
        );
        // Show last-known-good data immediately instead of an empty "waiting"
        // state while the first live poll completes.
        this.seedFromCache();
        this.pollNow();
        this.updateTimer = setInterval(() => this.pollNow(), this.updateIntervalMinutes * 60 * 1000);
        // Local LAN path: wait briefly for the first cloud poll to resolve
        // device keys, then discover + bind direct TCP clients.
        setTimeout(() => {
          this.bindLocalDevices().then(
            () => this._startLocalTimer(),
            (err) => _logError("MMM-Pecron: local binding error:", err && err.message ? err.message : err)
          );
        }, 20000);
      };

      // Boot sequence: resolve keys for explicitly configured entries first,
      // then auto-detect any remaining bound devices (dedup by deviceKey now
      // works because configured entries carry their real keys).
      this._deviceLists = new Map();
      (async () => {
        try {
          await this.primeDeviceKeys();
        } catch (err) {
          _logError("MMM-Pecron: key priming error:", err && err.message ? err.message : err);
        }
        if (autoOn) {
          try {
            await this.ensureAutoDetected();
          } catch (err) {
            _logError("MMM-Pecron: auto-detection error:", err && err.message ? err.message : err);
          }
        }
        finish();
      })();
    },

    /**
     * Fetch each account's bound-device list once and use it to fill in
     * productKey/deviceKey for configured entries that omit them.
     */
    async primeDeviceKeys() {
      for (const [key, cloud] of this.clouds) {
        if (!cloud._password) continue;
        try {
          await cloud.ensureSession();
          this._deviceLists.set(key, await cloud.fetchUserDeviceList());
        } catch (err) {
          _logError("MMM-Pecron: could not list devices for", key, "-", err.message);
        }
      }
      for (const d of this._devices) {
        if (d.productKey && d.deviceKey) continue;
        const list = this._deviceLists.get(this._acctKey(d.username, d.region));
        if (!list || !list.length) continue;
        const wanted = String(d.name || "").trim().toLowerCase();
        let match = list.find((ad) => String(ad.name).trim().toLowerCase() === wanted);
        if (!match && wanted) {
          // Tolerate suffix/prefix differences (e.g. config "F5000LFP_C806"
          // vs cloud name "F5000LFP") — but only when unambiguous.
          const cands = list.filter((ad) => {
            const n = String(ad.name).trim().toLowerCase();
            return n.startsWith(wanted) || wanted.startsWith(n);
          });
          if (cands.length === 1) match = cands[0];
        }
        if (!match && list.length === 1) match = list[0];
        if (match) {
          d.deviceKey = String(match.deviceKey).toUpperCase();
          d.productKey = match.productKey;
          d._onlineStatus = match.onlineStatus;
          _logInfo(
            "MMM-Pecron: matched config entry '" + d.name + "' -> cloud device '" + match.name + "' (dk " + d.deviceKey + ")"
          );
        }
      }
    },

    _acctKey(username, region) {
      return String(username || "?").trim().toLowerCase() + "|" + (region || "na");
    },

    /**
     * Get (or create) a cached cloud session for an account. Resolves the
     * password from the encrypted vault; bootstraps the vault from an inline
     * cleartext password on first use.
     */
    _ensureCloudFor(deviceLike) {
      const username = deviceLike.username ? String(deviceLike.username).trim() : null;
      const regionName = REGIONS[deviceLike.region] ? deviceLike.region : "na";
      const key = this._acctKey(username, regionName);
      if (this.clouds.has(key)) return this.clouds.get(key);

      let password = username ? credentialStore.getCredential(username, regionName) : null;
      const inline = deviceLike.passwordInline || deviceLike.password;
      if (inline && inline !== "__encrypted__" && password !== inline) {
        // Bootstraps the encrypted vault on first run — and refreshes it when
        // the config carries a different password than what is stored (e.g.
        // after you change your Pecron password): the stored value always
        // mirrors the config until you remove the password from it.
        const bootstrapping = !password;
        credentialStore.setCredential(username, regionName, inline);
        password = inline;
        if (bootstrapping) {
          _logInfo(
            "MMM-Pecron: encrypted inline password for",
            username,
            "-> credentials.enc.json. You can now remove it from your config."
          );
        } else {
          _logInfo("MMM-Pecron: config password differs from the stored one — re-encrypted credentials.enc.json.");
        }
      }

      const cloud = new PecronCloud(regionName);
      cloud._email = username;
      cloud._password = password || null;
      this.clouds.set(key, cloud);

      if (!username) {
        this.accountErrors[key] = "No username configured for this device.";
      } else if (!password) {
        this.accountErrors[key] =
          "No password on file for account " + username + ". Add it once to the config (it will be encrypted automatically).";
      }
      return cloud;
    },

    /**
     * Auto-detect: list every device bound to each configured account and add
     * any not already explicitly configured. Device entries gain their real
     * productKey/deviceKey this way — no manual key hunting required.
     */
    async ensureAutoDetected() {
      for (const [key, cloud] of this.clouds) {
        try {
          await cloud.ensureSession();
          // Reuse the list fetched during priming when available.
          const list = this._deviceLists && this._deviceLists.has(key)
            ? this._deviceLists.get(key)
            : await cloud.fetchUserDeviceList();
          for (const ad of list || []) {
            const dk = String(ad.deviceKey || "").toUpperCase();
            if (!dk) continue;
            const exists = this._devices.some((d) => d.deviceKey === dk);
            if (exists) continue;
            this._devices.push({
              name: ad.name || "Pecron " + dk.slice(-4),
              username: cloud._email,
              region: cloud.regionName,
              productKey: ad.productKey,
              deviceKey: dk,
              passwordInline: null,
              resolvedPassword: cloud._password,
              _onlineStatus: ad.onlineStatus,
              autoDetected: true,
            });
            _logInfo(
              "MMM-Pecron: auto-detected '" + (ad.name || dk) + "' (pk=" + ad.productKey + ", dk=" + dk + ")"
            );
          }
        } catch (err) {
          _logError("MMM-Pecron: auto-detect failed for account", key, "-", err.message);
        }
      }
    },

    seedFromCache() {
      const names = new Set((this._devices || []).map((d) => d.name));
      const seeded = Object.values(this.lastSnapshotByName).filter((s) => names.has(s.name));
      if (seeded.length) {
        // Use the same assembly path as live broadcasts so energy totals and
        // error state are attached here too — otherwise a restart that ends on
        // this message would hide the footer until the next cloud poll.
        this.sendSocketNotification("PECRON_DATA", {
          devices: this._assembleDisplay(null),
          updatedAt: Date.now(),
          fatal: null,
          seeded: true,
        });
        _logInfo("MMM-Pecron: seeded frontend with", seeded.length, "cached snapshot(s).");
      }
    },

    loadPersistedCache() {
      const cached = loadJsonFile(this.cachePath);
      if (cached && Array.isArray(cached.devices)) {
        for (const d of cached.devices) {
          if (d && d.name) this.lastSnapshotByName[d.name] = d;
        }
        _logInfo("MMM-Pecron: restored", cached.devices.length, "cached device snapshot(s).");
      }
    },

    savePersistedCache() {
      try {
        const devices = Object.values(this.lastSnapshotByName);
        fs.writeFileSync(
          this.cachePath,
          JSON.stringify({ updatedAt: Date.now(), devices: devices }, null, 2),
          "utf8"
        );
      } catch (err) {
        _logError("MMM-Pecron: could not write data cache:", err.message);
      }
    },

    broadcastError(message) {
      this.sendSocketNotification("PECRON_DATA", {
        devices: [],
        updatedAt: Date.now(),
        fatal: message,
      });
    },

    async pollNow() {
      if (this.pollInFlight || !this.configLoaded) return;
      this.pollInFlight = true;
      try {
        const results = [];
        for (const d of this._devices || []) {
          // eslint-disable-line no-undef
          try {
            const snap = await this.fetchDevice(d);
            results.push(snap);
          } catch (err) {
            _logError("MMM-Pecron: fetch failed for", d.name, "-", err.message);
            const prev = this.lastSnapshotByName[d.name];
            results.push({
              name: d.name,
              online: false,
              error: err.message,
              stale: true,
              soc: prev ? prev.soc : null,
              direction: prev ? prev.direction : "idle",
              statusLabel: prev ? prev.statusLabel : "Unknown",
              updatedAt: prev ? prev.updatedAt : Date.now(),
            });
          }
          await new Promise((r) => setTimeout(r, 400)); // be gentle with the cloud quota
        }

        const updatedAt = Date.now();
        for (const r of results) {
          if (!r.error) {
            r.updatedAt = updatedAt;
            r.source = "cloud";
            this._recordEnergy(r);
            delete this._errorByName[r.name];
            this.lastSnapshotByName[r.name] = r;
          } else if (this._errorByName && !this.lastSnapshotByName[r.name]) {
            this._errorByName[r.name] = r.error;
          }
        }
        this.savePersistedCache();
        this.sendSocketNotification("PECRON_DATA", {
          devices: this._assembleDisplay(null),
          updatedAt: updatedAt,
          updateIntervalMinutes: this.updateIntervalMinutes,
          fatal: null,
        });
        _logInfo(
          "MMM-Pecron: broadcast", results.length, "device snapshot(s) to frontend."
        );
      } finally {
        this.pollInFlight = false;
      }
    },

    /**
     * Find the cloud-side productKey/deviceKey for a configured device by
     * matching the account's bound-device list (by name, or unambiguously
     * when only one device is bound). Throws a helpful error listing the
     * bound devices when no match can be made.
     */
    async resolveDeviceKeys(d, cloud) {
      const accountDevices = await cloud.fetchUserDeviceList();
      let match = null;
      if (accountDevices.length) {
        // Match by name (case-insensitive), or use the single bound device.
        const wanted = String(d.name || "").trim().toLowerCase();
        match =
          accountDevices.find((ad) => String(ad.name).trim().toLowerCase() === wanted) ||
          (accountDevices.length === 1 ? accountDevices[0] : null);
      }
      if (match) {
        d.deviceKey = match.deviceKey.toUpperCase();
        d.productKey = match.productKey;
        if (!d.name || d.name === d.username) d.name = match.name;
        d._onlineStatus = match.onlineStatus;
        _logInfo(
          "MMM-Pecron: resolved '" + d.name + "' -> pk=" + d.productKey + ", dk=" + d.deviceKey
        );
        return;
      }
      const bound = accountDevices.length
        ? accountDevices.map((ad) => "'" + ad.name + "' (dk " + ad.deviceKey + ")").join(", ")
        : "none — is the device added to this account?";
      throw new Error(
        "Could not resolve device keys for '" +
          d.name +
          "'. Devices bound to this account: " +
          bound +
          ". Set productKey/deviceKey in pecron-config.json to match."
      );
    },

    async fetchDevice(d) {
      const acctKey = (d.username || "?").toLowerCase() + "|" + d.region;
      if (this.accountErrors[acctKey]) throw new Error(this.accountErrors[acctKey]);

      const cloud = this.clouds.get(acctKey);
      await cloud.ensureSession();

      // Resolve product/device keys if not configured (or if explicitly
      // configured keys turn out to be wrong — see the retry below).
      const hadExplicitKeys = Boolean(d.productKey && d.deviceKey);
      if (!d.deviceKey || !d.productKey) {
        await this.resolveDeviceKeys(d, cloud);
      }

      let kv;
      try {
        kv = await cloud.fetchDeviceProperties(d.productKey, d.deviceKey);
      } catch (err) {
        // E.g. code 5041 "No permission": the configured pk/dk pair doesn't
        // match what this account has on file (typos, placeholders, or the
        // device belongs to a different account). Drop them, re-resolve from
        // the account's real bound-device list, and retry once.
        if (hadExplicitKeys && /5041|permission/i.test(String(err.message))) {
          _logInfo(
            "MMM-Pecron: configured keys for '" +
              d.name +
              "' were rejected; re-resolving from the account device list."
          );
          d.productKey = null;
          d.deviceKey = null;
          await this.resolveDeviceKeys(d, cloud);
          kv = await cloud.fetchDeviceProperties(d.productKey, d.deviceKey);
        } else {
          throw err;
        }
      }
      if (!kv || Object.keys(kv).length === 0) {
        throw new Error("Cloud returned no properties for this device.");
      }
      const meta = {
        name: d.name,
        productKey: d.productKey,
        deviceKey: d.deviceKey,
        rawDevice: d._onlineStatus !== undefined ? { onlineStatus: d._onlineStatus } : null,
      };
      return buildSnapshot(kv, meta);
    },

    // -------------------------------------------------------------------------
    // Energy totals (today = moving total, yesterday = locked actual)
    // -------------------------------------------------------------------------

    _energyKey(dOrSnap) {
      return dOrSnap.deviceKey || String(dOrSnap.name || "device").toUpperCase();
    },

    _recordEnergy(snap) {
      if (!this.energyStore) return;
      try {
        this.energyStore.record(this._energyKey(snap), {
          inW: snap.totalInputW || 0,
          outW: snap.totalOutputW || 0,
          acInW: snap.acInputW || 0,
          dcInW: snap.pvInputW || 0,
        });
      } catch (e) {
        /* never let accounting break the display */
      }
    },

    _attachEnergy(snap) {
      if (!this.energyStore) return snap;
      try {
        const key = this._energyKey(snap);
        const today = this.energyStore.getToday(key);
        const yday = this.energyStore.getYesterday(key);
        snap.todayInKwh = today ? today.inWh / 1000 : null;
        snap.todayOutKwh = today ? today.outWh / 1000 : null;
        snap.todayAcInKwh = today ? today.acInWh / 1000 : null;
        snap.todayDcInKwh = today ? today.dcInWh / 1000 : null;
        snap.ydayInKwh = yday ? yday.inWh / 1000 : null;
        snap.ydayOutKwh = yday ? yday.outWh / 1000 : null;
        snap.ydayAcInKwh = yday ? yday.acInWh / 1000 : null;
        snap.ydayDcInKwh = yday ? yday.dcInWh / 1000 : null;
      } catch (e) {
        /* ignore */
      }
      return snap;
    },

    /** Build the frontend device list from current snapshots (+ energy totals). */
    _assembleDisplay(fatal) {
      const devices = [];
      for (const d of this._devices || []) {
        let snap = this.lastSnapshotByName[d.name];
        if (!snap) {
          devices.push({
            name: d.name,
            online: false,
            error: (this._errorByName && this._errorByName[d.name]) || "Waiting for first update…",
            stale: true,
            soc: null,
            direction: "idle",
            statusLabel: "—",
          });
          continue;
        }
        snap = Object.assign({}, snap); // shallow copy — don't mutate the cache
        this._attachEnergy(snap);
        devices.push(snap);
      }
      return devices;
    },

    // -------------------------------------------------------------------------
    // Local LAN path: discovery, binding, fast polling
    // -------------------------------------------------------------------------

    _probeTcp(host, port, timeoutMs) {
      return new Promise((resolve) => {
        let done = false;
        const finish = (ok) => {
          if (done) return;
          done = true;
          try { sock.destroy(); } catch (e) { /* noop */ }
          resolve(ok);
        };
        const sock = net.createConnection({ host: host, port: port });
        sock.setTimeout(timeoutMs || 500);
        sock.once("connect", () => finish(true));
        sock.once("timeout", () => finish(false));
        sock.once("error", () => finish(false));
      });
    },

    /** Scan the local /24(s) for hosts with TCP/6607 open. Bounded + quick. */
    async lanScanPort(port) {
      const ifaces = os.networkInterfaces();
      const prefixes = new Set();
      for (const name of Object.keys(ifaces)) {
        for (const a of ifaces[name] || []) {
          if (a.family === "IPv4" && !a.internal) {
            const parts = String(a.address).split(".");
            if (parts.length === 4) prefixes.add(parts.slice(0, 3).join("."));
          }
        }
      }
      const found = [];
      for (const prefix of prefixes) {
        const queue = [];
        for (let i = 1; i <= 254; i++) queue.push(prefix + "." + i);
        const worker = async () => {
          while (queue.length) {
            const ip = queue.shift();
            // Generous timeout: a busy Pi over Wi-Fi drops SYNs under probe load,
            // and real hosts can take a moment to answer amid the noise.
            if (await this._probeTcp(ip, port, 1500)) found.push(ip);
          }
        };
        await Promise.all([worker(), worker(), worker(), worker(), worker(), worker(), worker(), worker()]);
      }
      return found;
    },

    /** Load (or fetch + cache) the local-TCP authKey for a device. */
    async _getAuthKeyFor(d) {
      const cache = loadJsonFile(AUTHKEY_CACHE_PATH) || {};
      const key = d.deviceKey || String(d.name).toUpperCase();
      if (cache[key] && cache[key].authKey) return cache[key].authKey;

      const acctKey = this._acctKey(d.username, d.region);
      const cloud = this.clouds.get(acctKey);
      if (!cloud || !d.deviceKey) return null;
      await cloud.ensureSession();
      const authKey = await cloud.fetchAuthKey(d.productKey, d.deviceKey);
      cache[key] = { authKey: authKey, updatedAt: Date.now() };
      try {
        fs.writeFileSync(AUTHKEY_CACHE_PATH, JSON.stringify(cache, null, 2), "utf8");
      } catch (e) {
        /* best effort */
      }
      _logInfo("MMM-Pecron: cached local authKey for", d.name);
      return authKey;
    },

    /**
     * Establish direct LAN clients for every device whose source allows it.
     * Best effort: failures simply leave the device on the cloud path.
     */
    async bindLocalDevices() {
      const needLocal = (this._devices || []).filter((d) => d.source !== "cloud" && !d._localClient);
      if (!needLocal.length) return;

      // Discover IPs once, only when something actually needs one.
      let scanIps = [];
      if (needLocal.some((d) => !d.ip)) {
        try {
          scanIps = await this.lanScanPort(6607);
          _logInfo(
            "MMM-Pecron: LAN scan found port 6607 on:",
            scanIps.length ? scanIps.join(", ") : "nothing"
          );
        } catch (err) {
          _logError("MMM-Pecron: LAN scan failed:", err.message);
        }
      }

      for (const d of needLocal) {
        try {
          if (!d.deviceKey || !d.productKey) continue; // keys resolve via first cloud poll
          let authKey = null;
          try {
            authKey = await this._getAuthKeyFor(d);
          } catch (err) {
            _logError("MMM-Pecron: could not obtain local authKey for", d.name, "-", err.message);
            continue;
          }
          if (!authKey) continue;

          const candidates = [];
          if (d.ip) candidates.push(d.ip);
          for (const ip of scanIps) if (!candidates.includes(ip)) candidates.push(ip);

          let bound = false;
          for (const ip of candidates) {
            const client = new localClient.PecronLocalClient(ip, authKey, { log: _logInfo });
            const ok = await client.ensureConnection();
            if (ok) {
              d._localClient = client;
              d._localIp = ip;
              bound = true;
              _logInfo("MMM-Pecron: direct LAN link to", d.name, "at", ip + ":6607");
              break;
            }
            try { client.disconnect(); } catch (e) { /* noop */ }
          }
          if (!bound) {
            _logInfo("MMM-Pecron: no LAN link for", d.name, "— staying on the cloud path.");
          }
        } catch (err) {
          _logError("MMM-Pecron: local bind failed for", d.name, "-", err.message);
        }
      }
    },

    _startLocalTimer() {
      const anyBound = (this._devices || []).some((d) => d._localClient);
      if (!anyBound) return; // cloud path only; nothing to schedule
      if (this.localTimer) return;
      this.localTimer = setInterval(() => this.pollLocal(), this.localPollSeconds * 1000);
      _logInfo("MMM-Pecron: LAN watts polling every", this.localPollSeconds, "second(s).");
    },


    async pollLocal() {
      let anyUpdated = false;
      for (const d of this._devices || []) {
        if (!d._localClient) continue;
        try {
          const kv = await d._localClient.readStatus();
          if (!kv || !Object.keys(kv).length) {
            // Some firmwares (notably F5000LFP) accept the LAN handshake but
            // never answer status reads — a documented hardware quirk. After a
            // few empty reads, give up on the LAN path for that device.
            d._localEmptyReads = (d._localEmptyReads || 0) + 1;
            if (d._localEmptyReads >= 5) {
              _logInfo(
                "MMM-Pecron: " +
                  d.name +
                  " accepts LAN login but never returns status data (firmware quirk); staying on the cloud path."
              );
              try { d._localClient.disconnect(); } catch (e) { /* noop */ }
              d._localClient = null;
            }
            continue;
          }
          d._localEmptyReads = 0;
          this._mergeLocalSample(d, kv);
          anyUpdated = true;
        } catch (err) {
          _logInfo("MMM-Pecron: LAN read failed for", d.name, "-", err.message);
        }
      }
      if (!anyUpdated) return; // nothing changed — don't wake the frontend
      this.sendSocketNotification("PECRON_DATA", {
        devices: this._assembleDisplay(null),
        updatedAt: Date.now(),
        updateIntervalMinutes: this.updateIntervalMinutes,
        fatal: null,
        local: true,
      });
    },

    /**
     * Fold a LAN read into the display snapshot. Watts and status flags come
     * from the LAN (live); SOC/ETA follow the cloud cadence per design — but
     * we still use fresher LAN values when the cloud data is missing/stale.
     */
    _mergeLocalSample(d, kv) {
      const meta = {
        name: d.name,
        productKey: d.productKey,
        deviceKey: d.deviceKey,
        rawDevice: { onlineStatus: true },
      };
      const local = buildSnapshot(kv, meta);
      local.source = "lan";
      local.updatedAt = Date.now();

      const prev = this.lastSnapshotByName[d.name];
      if (prev) {
        // Cloud remains the authority for SOC/ETA (per design), unless it is
        // missing or older than 3 cloud cycles.
        const cloudStale = !prev.updatedAt || Date.now() - prev.updatedAt > this.updateIntervalMinutes * 3 * 60 * 1000;
        if (!cloudStale) {
          if (prev.soc !== null && prev.soc !== undefined) local.soc = prev.soc;
          if (prev.etaMinutes !== null && prev.etaMinutes !== undefined) local.etaMinutes = prev.etaMinutes;
          if (prev.direction) local.direction = prev.direction;
          if (prev.statusLabel) local.statusLabel = prev.statusLabel;
        }
      }

      this._recordEnergy(local);
      delete this._errorByName[d.name];
      this.lastSnapshotByName[d.name] = local;
    },
});