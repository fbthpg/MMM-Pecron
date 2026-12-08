/*
 * MMM-Pecron.js — frontend for the MMM-Pecron MagicMirror² module.
 *
 * Layout (per the app-style sketch):
 *   - Header: device name + status badges
 *   - Top row:    INPUT total (left)  |  OUTPUT total (right)
 *   - Center:     SOC gauge ring with ETA above and status below
 *   - Bottom row: individual flows — inputs on the left ("0 W  PV"),
 *                 outputs mirrored on the right ("DC  0 W").
 *                 Values turn bold green while an input is active and
 *                 bold orange while an output is active.
 *
 * All heavy lifting (cloud API, credential encryption, polling) happens in
 * node_helper.js — this file only renders.
 */

/* global Module */

(function () {
  "use strict";

  function esc(s) {
    return String(s === null || s === undefined ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  /** Format a wattage value; null -> em dash. */
  function fmtW(v) {
    if (v === null || v === undefined || !isFinite(v)) return "—";
    return Math.round(v).toLocaleString("en-US");
  }

  function isActive(watts) {
    return watts !== null && watts !== undefined && isFinite(watts) && watts > 5;
  }

  /** Format minutes as the app does: e.g. "2h03min", with optional days. */
  function fmtEta(minutes) {
    if (minutes === null || minutes === undefined || !isFinite(minutes) || minutes < 0 || minutes >= 65535) {
      return "—";
    }
    var m = Math.round(minutes);
    var days = Math.floor(m / 1440);
    var hours = Math.floor((m % 1440) / 60);
    var mins = m % 60;
    var out = "";
    if (days > 0) out += days + "d ";
    out += hours + "h" + String(mins).padStart(2, "0") + "min";
    return out;
  }

  function timeAgo(ts) {
    if (!ts) return "never";
    var s = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (s < 90) return "just now";
    var m = Math.round(s / 60);
    if (m < 60) return m + " min ago";
    var h = Math.floor(m / 60);
    if (h < 24) return h + "h " + (m % 60) + "m ago";
    return Math.floor(h / 24) + "d ago";
  }

  function el(tag, className) {
    var e = document.createElement(tag);
    if (className) e.className = className;
    return e;
  }

  // ---- Tiny inline SVG bits ------------------------------------------------

  var ICONS = {
    clock:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">' +
      '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></svg>',
    bolt: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M13 2 4 14h6l-1 8 9-12h-6l1-8z"/></svg>',
  };

  var SVG_NS = "http://www.w3.org/2000/svg";

  Module.register("MMM-Pecron", {
    defaults: {
      // Poll interval in minutes. The cloud enforces a fair-use quota, so the
      // helper clamps this to a minimum of 5 minutes. 5–10 recommended.
      updateIntervalMinutes: 8,
      // Optional path (relative to this module folder, or absolute) to a JSON
      // config file describing multiple devices/accounts. If omitted, the
      // helper looks for pecron-config.json next to node_helper.js automatically.
      configFile: null,
      showBadges: true,
    },

    start: function () {
      Log.info("MMM-Pecron: module starting.");
      this.devices = [];
      this.fatal = null;
      this.lastUpdated = null;
      this.dataCount = 0;
      this.sendSocketNotification("MMM_PECRON_CONFIG", this.config);
      this.sendSocketNotification("MMM_PECRON_ALIVE", { ts: Date.now() });
      // Refresh the "x min ago" labels once a minute.
      var self = this;
      this.tickTimer = setInterval(function () {
        if (self.devices.length) self.updateDom(0);
      }, 60000);
    },

    suspend: function () {
      if (this.tickTimer) clearInterval(this.tickTimer);
      this.tickTimer = null;
    },

    resume: function () {
      if (!this.tickTimer) this.start_tick();
    },

    start_tick: function () {
      var self = this;
      this.tickTimer = setInterval(function () {
        if (self.devices.length) self.updateDom(0);
      }, 60000);
    },

    getStyles: function () {
      return ["MMM-Pecron.css"];
    },

    socketNotificationReceived: function (notification, payload) {
      if (notification !== "PECRON_DATA" || !payload) return;
      this.dataCount = (this.dataCount || 0) + 1;
      this.devices = Array.isArray(payload.devices) ? payload.devices : [];
      this.fatal = payload.fatal || null;
      this.lastUpdated = payload.updatedAt || null;
      this.updateDom(0);
    },

    getDom: function () {
      var wrapper = document.createElement("div");
      wrapper.className = "pecron-wrapper";

      try {
        return this.buildDom(wrapper);
      } catch (e) {
        // Surface render errors on-screen instead of failing silently.
        wrapper.innerHTML = "";
        var errEl = document.createElement("div");
        errEl.className = "pecron-fatal";
        errEl.style.color = "#f87171";
        errEl.textContent = "MMM-Pecron render error: " + (e && e.message ? e.message : e);
        wrapper.appendChild(errEl);
        return wrapper;
      }
    },

    buildDom: function (wrapper) {
      if (this.fatal && !this.devices.length) {
        var err = document.createElement("div");
        err.className = "pecron-fatal dimmed";
        err.textContent = "MMM-Pecron: " + this.fatal;
        wrapper.appendChild(err);
        return wrapper;
      }
      if (!this.devices.length) {
        var wait = document.createElement("div");
        wait.className = "pecron-fatal dimmed";
        wait.textContent =
          "MMM-Pecron: waiting for first cloud update… (socket msgs: " + (this.dataCount || 0) + ")";
        wrapper.appendChild(wait);
        return wrapper;
      }

      for (var i = 0; i < this.devices.length; i++) {
        wrapper.appendChild(this.renderCard(this.devices[i]));
      }
      return wrapper;
    },

    // -------------------------------------------------------------------------

    renderCard: function (d) {
      var card = document.createElement("div");
      card.className = "pecron-card" + (d.error ? " pecron-card-error" : "");

      // ----- header -----
      var header = document.createElement("div");
      header.className = "pecron-header";
      var titleRow = document.createElement("div");
      titleRow.className = "pecron-title-row";
      var nameEl = document.createElement("div");
      nameEl.className = "pecron-name";
      nameEl.textContent = d.name || "Pecron";
      titleRow.appendChild(nameEl);

      if (this.config.showBadges) {
        var badges = document.createElement("div");
        badges.className = "pecron-badges";
        var online = d.error ? false : d.online !== false;
        badges.appendChild(this.badge(online ? "ONLINE" : "OFFLINE", online ? "badge-ok" : "badge-off"));
        if (d.source === "lan") badges.appendChild(this.badge("LAN", "badge-lan"));
        if (d.ecoMode) badges.appendChild(this.badge("ECO", "badge-eco"));
        if (d.heatingMode) badges.appendChild(this.badge("HEAT", "badge-heat"));
        if (d.upsMode) badges.appendChild(this.badge("UPS", "badge-ups"));
        var updated = document.createElement("span");
        updated.className = "pecron-updated dimmed";
        updated.textContent = timeAgo(d.updatedAt || this.lastUpdated);
        badges.appendChild(updated);
        titleRow.appendChild(badges);
      }
      header.appendChild(titleRow);
      if (d.error) {
        var errLine = document.createElement("div");
        errLine.className = "pecron-error-line";
        errLine.textContent = d.error;
        errLine.title = d.error;
        header.appendChild(errLine);
      }
      card.appendChild(header);

      // ----- body (flow layout: totals row / gauge / individual rows) -----
      var body = document.createElement("div");
      body.className = "pecron-body";

      // Top row: INPUT total left, OUTPUT total right.
      var topRow = el("div", "pecron-toprow");
      topRow.appendChild(this.cornerBlock("INPUT", d.totalInputW, false));
      topRow.appendChild(this.cornerBlock("OUTPUT", d.totalOutputW, true));
      body.appendChild(topRow);

      // Center: SOC gauge ring with ETA + status overlay.
      body.appendChild(this.gaugeBlock(d));

      // Bottom row: individual flows. Inputs on the left ("0 W  PV"),
      // outputs mirrored on the right ("DC  0 W").
      var bottomRow = el("div", "pecron-bottomrow");
      bottomRow.appendChild(
        this.indColumn(
          [
            { label: "PV", watts: d.pvInputW, dir: "in" },
            { label: "AC", watts: d.acInputW, dir: "in" },
          ],
          false
        )
      );
      bottomRow.appendChild(
        this.indColumn(
          [
            { label: "DC", watts: d.dcUsbOutputW, dir: "out" },
            { label: "AC", watts: d.acOutputW, dir: "out" },
          ],
          true
        )
      );
      body.appendChild(bottomRow);

      // Energy footer: today (moving) / yesterday (locked), in kWh.
      var foot = this.energyFooter(d);
      if (foot) body.appendChild(foot);

      card.appendChild(body);
      return card;
    },

    /**
     * Small dimmed energy footer: one line per day with the input split into
     * its DC and AC components, e.g.
     *   TODAY  DC 0.12 / AC 0.45 IN · OUT 0.30 kWh
     * Returns null until the first sample has been recorded.
     */
    energyFooter: function (d) {
      var hasToday = d.todayInKwh !== null && d.todayInKwh !== undefined;
      var hasYday = d.ydayInKwh !== null && d.ydayInKwh !== undefined;
      if (!hasToday && !hasYday) return null;

      function fmt(v) {
        return v === null || v === undefined || !isFinite(v) ? "0.00" : v.toFixed(2);
      }
      function dayLine(label, inKwh, outKwh, acKwh, dcKwh) {
        return (
          label +
          "  DC " + fmt(dcKwh) +
          " / AC " + fmt(acKwh) +
          " IN · OUT " + fmt(outKwh) +
          " kWh"
        );
      }

      var wrap = el("div", "pecron-energy dimmed");
      if (hasToday) {
        wrap.appendChild(el("div", "pecron-energy-line")).textContent = dayLine(
          "TODAY", d.todayInKwh, d.todayOutKwh, d.todayAcInKwh, d.todayDcInKwh
        );
      }
      if (hasYday) {
        wrap.appendChild(el("div", "pecron-energy-line")).textContent = dayLine(
          "YDAY", d.ydayInKwh, d.ydayOutKwh, d.ydayAcInKwh, d.ydayDcInKwh
        );
      }
      return wrap;
    },

    badge: function (text, cls) {
      var b = document.createElement("span");
      b.className = "pecron-badge " + cls;
      b.textContent = text;
      return b;
    },

    /** Corner total block: small uppercase label above a large value. */
    cornerBlock: function (label, watts, rightAlign) {
      var box = el("div", "pecron-corner" + (rightAlign ? " pecron-align-right" : " pecron-align-left"));
      var lab = el("div", "pecron-corner-label");
      lab.textContent = label;
      var val = el("div", "pecron-corner-value");
      val.innerHTML = fmtW(watts) + '<span class="pecron-unit">W</span>';
      box.appendChild(lab);
      box.appendChild(val);
      return box;
    },

    /** Gauge ring + centered overlay (ETA, big %, status). */
    gaugeBlock: function (d) {
      var wrap = el("div", "pecron-gauge-wrap");

      // Ring
      var svg = document.createElementNS(SVG_NS, "svg");
      svg.setAttribute("class", "pecron-gauge-svg");
      svg.setAttribute("viewBox", "0 0 200 200");

      function circle(cls, dashArray) {
        var c = document.createElementNS(SVG_NS, "circle");
        c.setAttribute("cx", "100");
        c.setAttribute("cy", "100");
        c.setAttribute("r", "86");
        c.setAttribute("class", cls);
        if (dashArray) {
          c.setAttribute("stroke-dasharray", dashArray);
          c.setAttribute("transform", "rotate(-90 100 100)");
        }
        svg.appendChild(c);
      }

      circle("pecron-ring-track", null);
      var soc = d.soc === null || d.soc === undefined ? 0 : Math.max(0, Math.min(100, d.soc));
      var circumference = 2 * Math.PI * 86;
      var dash = (circumference * soc) / 100;
      circle(
        "pecron-ring-progress pecron-ring-" + (d.direction === "discharging" ? "drain" : "charge"),
        dash + " " + (circumference - dash)
      );
      wrap.appendChild(svg);

      // Overlay
      var center = el("div", "pecron-center");

      var etaLine = el("div", "pecron-eta dimmed");
      etaLine.innerHTML =
        '<span class="pecron-eta-icon">' + ICONS.clock + "</span>" + esc(fmtEta(d.etaMinutes));
      center.appendChild(etaLine);

      var socLine = el("div", "pecron-soc");
      var socVal = d.soc === null || d.soc === undefined ? "—" : d.soc;
      // The bolt only appears while the battery is actually charging.
      var boltHtml = d.direction === "charging" ? '<span class="pecron-bolt">' + ICONS.bolt + "</span>" : "";
      socLine.innerHTML =
        '<span class="pecron-soc-number">' + esc(socVal) + "</span>" +
        boltHtml +
        '<span class="pecron-pct-sign">%</span>';
      center.appendChild(socLine);

      var statusLine = el("div", "pecron-status");
      statusLine.textContent = d.statusLabel || "";
      center.appendChild(statusLine);

      wrap.appendChild(center);
      return wrap;
    },

    /**
     * A column of individual flow rows. Left (input) columns render as
     * "value LABEL"; mirrored right (output) columns render as "LABEL value".
     */
    indColumn: function (items, mirror) {
      var col = el("div", "pecron-indcol" + (mirror ? " pecron-indcol-mirror" : ""));
      for (var i = 0; i < items.length; i++) {
        var item = items[i];
        var row = el("div", "pecron-ind-row");
        var val = el(
          "span",
          "pecron-ind-value" + (isActive(item.watts) ? (item.dir === "in" ? " val-on-in" : " val-on-out") : "")
        );
        val.innerHTML = fmtW(item.watts) + '<span class="pecron-unit">W</span>';
        var lab = el("span", "pecron-ind-label");
        lab.textContent = item.label;
        if (mirror) {
          row.appendChild(lab);
          row.appendChild(val);
        } else {
          row.appendChild(val);
          row.appendChild(lab);
        }
        col.appendChild(row);
      }
      return col;
    },
  });
})();