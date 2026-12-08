/*
 * energy-store.js — daily energy totals for MMM-Pecron (zero dependencies).
 *
 * Tracks, per device: TODAY (moving total since local midnight) and YESTERDAY
 * (locked actual total from the previous local day). Midnight rollover happens
 * lazily on the first sample after 00:00. Totals are integrated with the
 * trapezoidal rule over power samples, split into DC input and AC input
 * components (plus the reported totals), persisted to energy.json with a write
 * throttle so the SD card is not hammered by fast LAN polling.
 */

"use strict";

const fs = require("fs");

function localDateKey(d) {
  // Local-time YYYY-MM-DD; midnight rollover follows the Pi's clock/timezone.
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return y + "-" + m + "-" + day;
}

const SERIES = ["inWh", "outWh", "acInWh", "dcInWh"];

class EnergyStore {
  /**
   * @param {string} filePath  energy.json location (inside the module folder)
   */
  constructor(filePath) {
    this.filePath = filePath;
    this.data = this._load(); // {key: {today:{...}, yesterday:{...}}}
    this.lastSamples = {}; // key -> {ts, inW, outW, acInW, dcInW} (in-memory only)
    this.lastWriteAt = 0;
    this.dirty = false;
  }

  _load() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
      if (parsed && typeof parsed === "object") {
        // Normalize older records that lack the split components.
        for (const key of Object.keys(parsed)) {
          const rec = parsed[key] || {};
          rec.today = this._normalizeDay(rec.today);
          rec.yesterday = this._normalizeDay(rec.yesterday);
          parsed[key] = rec;
        }
        return parsed;
      }
    } catch (e) {
      /* first run / unreadable — start fresh */
    }
    return {};
  }

  _emptyDay() {
    return { date: null, inWh: 0, outWh: 0, acInWh: 0, dcInWh: 0 };
  }

  _normalizeDay(day) {
    const out = this._emptyDay();
    if (day && typeof day === "object") {
      out.date = day.date || null;
      for (const s of SERIES) out[s] = Number.isFinite(day[s]) ? day[s] : 0;
    }
    return out;
  }

  /**
   * Record one power sample for a device and integrate it into the day totals.
   * @param {string} key     stable per-device key (deviceKey preferred)
   * @param {object} parts   {inW, outW, acInW, dcInW} watts at this sample
   * @param {number} [now]   timestamp ms (defaults to Date.now())
   */
  record(key, parts, now) {
    if (!key) return;
    now = now || Date.now();
    parts = parts || {};
    const num = (v) => (Number.isFinite(v) && v > 0 ? v : 0);
    const cur = { inW: num(parts.inW), outW: num(parts.outW), acInW: num(parts.acInW), dcInW: num(parts.dcInW) };

    const rec = this.data[key] || { today: this._emptyDay(), yesterday: this._emptyDay() };
    rec.today = this._normalizeDay(rec.today);
    rec.yesterday = this._normalizeDay(rec.yesterday);

    const todayKey = localDateKey(new Date(now));
    const prev = this.lastSamples[key];

    // Integrate the interval since the previous sample (trapezoidal rule).
    if (prev && now > prev.ts) {
      let dtSec = (now - prev.ts) / 1000;
      // Clamp absurd gaps (device off, MM restarted overnight) so a stale
      // reading can't fabricate kilowatt-hours.
      if (dtSec > 1800) dtSec = 1800;
      rec.today.inWh += (((prev.inW || 0) + cur.inW) / 2 * dtSec) / 3600;
      rec.today.outWh += (((prev.outW || 0) + cur.outW) / 2 * dtSec) / 3600;
      rec.today.acInWh += (((prev.acInW || 0) + cur.acInW) / 2 * dtSec) / 3600;
      rec.today.dcInWh += (((prev.dcInW || 0) + cur.dcInW) / 2 * dtSec) / 3600;
    }
    this.lastSamples[key] = { ts: now, inW: cur.inW, outW: cur.outW, acInW: cur.acInW, dcInW: cur.dcInW };

    // Midnight rollover: move today -> yesterday on the first sample of a new day.
    if (rec.today.date && rec.today.date !== todayKey) {
      rec.yesterday = this._normalizeDay(rec.today);
      rec.yesterday.date = rec.today.date;
      rec.today = this._emptyDay();
      rec.today.date = todayKey;
      this.dirty = true; // force an immediate persist so the rollover is not lost
    } else if (!rec.today.date) {
      rec.today.date = todayKey;
    }
    // A stored "yesterday" from an older calendar day is stale — clear it.
    const expectedYesterday = localDateKey(new Date(now - 86400000));
    if (rec.yesterday.date && rec.yesterday.date !== expectedYesterday) {
      rec.yesterday = this._emptyDay();
    }

    this.data[key] = rec;
    this.dirty = true;
    this._maybeFlush(now);
  }

  _maybeFlush(now) {
    if (!this.dirty) return;
    // Throttle SD writes to at most one per 60 seconds (rollovers bypass via dirty flag anyway).
    if (now - this.lastWriteAt < 60000) return;
    this.flush();
  }

  flush() {
    if (!this.dirty) return;
    try {
      fs.writeFileSync(this.filePath, JSON.stringify(this.data, null, 2), "utf8");
      this.lastWriteAt = Date.now();
      this.dirty = false;
    } catch (e) {
      /* best effort */
    }
  }

  /** @returns {object|null} today's running totals for a device ({inWh,outWh,acInWh,dcInWh}). */
  getToday(key) {
    const rec = this.data[key];
    if (!rec || !rec.today || !rec.today.date) return null;
    return rec.today;
  }

  /** @returns {object|null} yesterday's locked totals for a device. */
  getYesterday(key) {
    const rec = this.data[key];
    if (!rec || !rec.yesterday || !rec.yesterday.date) return null;
    return rec.yesterday;
  }
}

module.exports = { EnergyStore: EnergyStore };