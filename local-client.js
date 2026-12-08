/*
 * local-client.js — direct LAN communication with Pecron units (TCP/6607).
 *
 * Zero-dependency Node port of the TTLV protocol implemented by the companion
 * pecron-monitor project (pecron-monitor-src/protocol.py + local_transport.py):
 *
 *   Frame: 0xAA 0xAA | len(BE u16) | crc(sum&0xFF) | pid(BE u16) | cmd(BE u16)
 *          | payload — everything after the sync word is byte-stuffed
 *          (a 0x55 is inserted after any 0xAA followed by 0x55/0xAA).
 *
 *   Handshake:
 *     1. send cmd 0x7032 (empty)          -> recv 0x7033 with random string
 *        (TTLV BYTES field id=1)
 *     2. send cmd 0x7034, payload = plaintext BYTES field id=2 containing
 *        SHA-256(authKeyHex + ";" + randomString) as hex
 *                                            -> recv 0x7035 (result field == 0)
 *     3. all subsequent data payloads are AES-CBC encrypted with
 *        key = base64-decoded cloud authKey, iv = random string padded or
 *        truncated to 16 ASCII bytes.
 *
 *   Reads: send cmd 0x0011; the device replies with one or more 0x0014 data
 *   packets (plus 0x0012 ACKs). Some firmwares split telemetry across packets
 *   with multi-second gaps — we collect until a quiet timeout.
 */

"use strict";

const net = require("net");
const crypto = require("crypto");

// ---------------------------------------------------------------------------
// TSL id -> code maps (ported from protocol.py)
// ---------------------------------------------------------------------------

const TSL_TOP = {
  1: "battery_percentage",
  2: "remain_time",
  3: "remain_charging_time",
  4: "total_input_power",
  5: "total_output_power",
  27: "ups_status_hm",
  28: "dc_data_input_hm",
  29: "ac_data_input_hm",
  30: "dc_data_output_hm",
  31: "ac_data_output_hm",
  32: "ac_output_voltage_io",
  33: "ac_output_frequency_io",
  34: "noastime_io",
  35: "host_packet_data_jdb",
  36: "charging_pack_data_jdb",
  37: "device_status_hm",
  38: "dc_switch_hm",
  39: "add_bat_status_hm",
  40: "ac_switch_hm",
  41: "device_mode_info",
  42: "device_touch_locking_as",
  43: "auto_light_flag_as",
  44: "eco_quite_mode_as",
  45: "machine_screen_light_as",
  46: "ups_start_charge_value_as",
  47: "battery_temp",
  48: "charging_plate_temp",
  49: "inverter_temp",
  50: "ac_charging_power_ios",
  51: "device_standy_times_as",
  52: "device_manual",
  55: "dc_charging_power_enable",
  56: "bypass_enable",
  86: "battery_coding_us",
  87: "beep_voice_us",
  89: "battery_indicator_us",
  90: "FAULT_ALARM_ENUM",
  91: "battery_heating_mode",
  92: "charging_limit_voltage",
  93: "discharge_limiting_voltage",
  94: "charging_current_limit",
  95: "discharge_limiting_current",
  100: "high_frequency_reporting",
};

const TSL_STRUCT = {
  host_packet_data_jdb: {
    1: "host_packet_electric_percentage",
    2: "host_packet_voltage",
    3: "host_packet_current",
    4: "host_packet_temp",
    5: "host_packet_status",
  },
  ac_data_output_hm: {
    1: "ac_output_hz",
    2: "ac_output_voltage",
    3: "ac_output_pf",
    4: "ac_output_power",
  },
  dc_data_output_hm: { 1: "dc_output_power" },
  dc_data_input_hm: { 1: "dc_input_power" },
  ac_data_input_hm: { 1: "ac_power" },
  charging_pack_data_jdb: {
    1: "charging_pack_num",
    2: "charging_pack_status",
    3: "charging_pack_voltage",
    4: "charging_pack_current",
    5: "charging_pack_temp",
    6: "charging_pack_battery",
  },
};

// ---------------------------------------------------------------------------
// TTLV codec
// ---------------------------------------------------------------------------

function ttlvCrc(buf) {
  let s = 0;
  for (let i = 0; i < buf.length; i++) s = (s + buf[i]) & 0xff;
  return s;
}

/** Byte-stuff everything after the 0xAA 0xAA sync word (send side). */
function ttlvStuff(raw) {
  const out = Buffer.allocUnsafe(raw.length + 8);
  let o = 0;
  raw.copy(out, 0, 0, 2); // sync word is never stuffed
  o = 2;
  for (let i = 2; i < raw.length; i++) {
    out[o++] = raw[i];
    if (i < raw.length - 1 && raw[i] === 0xaa && (raw[i + 1] === 0x55 || raw[i + 1] === 0xaa)) {
      out[o++] = 0x55;
    }
  }
  return out.slice(0, o);
}

/** Remove stuffing bytes (receive side): drop a 0x55 that follows an 0xAA. */
function ttlvUnstageByte(prev, byte) {
  // Returns {skip:boolean}
  if (prev === 0xaa && byte === 0x55) return { skip: true };
  return { skip: false };
}

function buildPacket(packetId, cmd, payload) {
  payload = payload || Buffer.alloc(0);
  const inner = Buffer.alloc(4 + payload.length);
  inner.writeUInt16BE(packetId & 0xffff, 0);
  inner.writeUInt16BE(cmd & 0xffff, 2);
  payload.copy(inner, 4);
  const crc = ttlvCrc(inner);
  const len = inner.length + 1; // length counts crc byte + inner
  const head = Buffer.alloc(5);
  head.writeUInt8(0xaa, 0);
  head.writeUInt8(0xaa, 1);
  head.writeUInt16BE(len, 2);
  head.writeUInt8(crc, 4);
  return ttlvStuff(Buffer.concat([head, inner]));
}

/** Parse one complete (stuffed) frame into {cmd, packetId, payload(unencrypted)}. */
function parsePacket(stuffedFrame) {
  // Unstuff
  const out = [];
  let prev = null;
  for (let i = 0; i < stuffedFrame.length; i++) {
    const b = stuffedFrame[i];
    if (i >= 2 && prev === 0xaa && b === 0x55) {
      prev = 0xaa; // the 0x55 was a stuffing byte; keep prev as 0xAA? python resets prev to None
      continue;
    }
    out.push(b);
    prev = b;
  }
  const data = Buffer.from(out);
  if (data.length < 9 || data[0] !== 0xaa || data[1] !== 0xaa) return null;
  const pktLen = data.readUInt16BE(2);
  const packetId = data.readUInt16BE(5);
  const cmd = data.readUInt16BE(7);
  const end = Math.min(data.length, 4 + pktLen);
  return { cmd: cmd, packetId: packetId, payload: data.slice(9, end) };
}

/**
 * Parse TTLV fields from a (decrypted) payload into a flat list of
 * {id, type, value} entries — same ordering semantics as protocol.py.
 */
function parseFields(payload) {
  const fields = [];
  let i = 0;
  while (i < payload.length - 1) {
    const tagWord = payload.readUInt16BE(i);
    i += 2;
    const id = (tagWord >> 3) & 0x1fff;
    const type = tagWord & 0x07;
    if (type === 0 || type === 1) {
      fields.push({ id: id, type: "BOOL", value: type === 1 });
    } else if (type === 2) {
      if (i >= payload.length) break;
      const meta = payload[i];
      i += 1;
      const sign = (meta >> 7) & 1;
      const decimals = (meta >> 3) & 0x0f;
      const byteCount = (meta & 0x07) + 1;
      if (i + byteCount > payload.length) break;
      let val = 0;
      for (let b = 0; b < byteCount; b++) val = val * 256 + payload[i + b];
      i += byteCount;
      if (sign) val = -val;
      if (decimals > 0) val = val / Math.pow(10, decimals);
      fields.push({ id: id, type: "NUM", value: val });
    } else if (type === 3 || type === 5) {
      if (i + 2 > payload.length) break;
      const dlen = payload.readUInt16BE(i);
      i += 2;
      fields.push({ id: id, type: "BYTES", value: payload.slice(i, i + dlen) });
      i += dlen;
    } else if (type === 4) {
      if (i + 2 > payload.length) break;
      const count = payload.readUInt16BE(i);
      i += 2;
      fields.push({ id: id, type: "STRUCT", value: count });
    } else {
      break;
    }
  }
  return fields;
}

/**
 * Convert a flat field list into the same kv shape the cloud path produces,
 * with struct children flattened to top level (matching fetchDeviceProperties
 * flattening in node_helper). `idToCode` optionally overrides TSL_TOP per model.
 */
function fieldsToKv(fields, idToCode) {
  const codeFor = function (fid) {
    return (idToCode && idToCode[fid]) || TSL_TOP[fid] || null;
  };
  const kv = {};
  let i = 0;
  while (i < fields.length) {
    const f = fields[i];
    const code = codeFor(f.id);
    if (!code) {
      i += 1;
      continue;
    }
    if (f.type === "STRUCT") {
      const subMap = TSL_STRUCT[code] || {};
      const count = f.value;
      let j = i + 1;
      let consumed = 0;
      const sub = {};
      while (j < fields.length && consumed < count) {
        const sf = fields[j];
        const scode = subMap[sf.id] || "field_" + sf.id;
        if (sf.type === "STRUCT") {
          // Nested struct header: fold its children in positionally too.
          let k = j + 1;
          let ec = 0;
          const nestedCount = sf.value;
          const nested = {};
          while (k < fields.length && ec < nestedCount) {
            nested[subMap[fields[k].id] || "field_" + fields[k].id] = fields[k].value;
            ec += 1;
            k += 1;
          }
          sub[scode] = nested;
          j = k;
        } else {
          sub[scode] = sf.value;
          j += 1;
        }
        consumed += 1;
      }
      // Flatten struct children into the top level (cloud path does the same).
      for (const [k2, v2] of Object.entries(sub)) {
        if (!(k2 in kv)) kv[k2] = v2;
      }
      i = j;
    } else if (f.type === "BYTES") {
      try {
        kv[code] = f.value.toString("utf8");
      } catch (e) {
        kv[code] = f.value.toString("hex");
      }
      i += 1;
    } else {
      kv[code] = f.value;
      i += 1;
    }
  }
  return kv;
}

// ---------------------------------------------------------------------------
// Local client (persistent socket, auto-reconnect)
// ---------------------------------------------------------------------------

class PecronLocalClient {
  /**
   * @param {string} ip
   * @param {Buffer|string} authKey  base64-encoded or raw cloud authKey (AES key)
   * @param {object} [opts]   {timeoutMs, quietMs, maxPackets, idToCode, log}
   */
  constructor(ip, authKey, opts) {
    this.ip = ip;
    this.port = 6607;
    this.authKey = Buffer.isBuffer(authKey) ? authKey : Buffer.from(String(authKey || ""), "base64");
    this.opts = Object.assign(
      { timeoutMs: 8000, quietMs: 2500, maxPackets: 12, idToCode: null, log: function () {} },
      opts || {}
    );
    this.socket = null;
    this.iv = null;
    this.ready = false; // handshake complete + socket open
    this.pid = 0;
    this.connecting = null; // in-flight connect promise (dedupe)
    this.failCount = 0;
    this.nextRetryAt = 0;

    // Receive-side frame assembly state (mirrors Python _recv_packet).
    this._synced = false; // have we seen the AA AA sync word yet?
    this._body = []; // unstuffed bytes of the current frame, INCLUDING the sync word
    this._prevByte = null;
    this._lenKnown = false; // have we read the length field yet?
    this._needTotal = 0; // total frame size (sync + lenField + payload-area)
    this._frameQueue = []; // fully assembled, parsed frames {cmd, packetId, payload}
    this._frameWaiters = [];
    this._closedByPeer = false;
  }

  _nextPid() {
    this.pid = (this.pid + 1) & 0xffff;
    return this.pid;
  }

  // --- AES helpers ------------------------------------------------------

  _algoName() {
    if (this.authKey.length === 16) return "aes-128-cbc";
    if (this.authKey.length === 32) return "aes-256-cbc";
    throw new Error("Local client: unsupported authKey length " + this.authKey.length);
  }

  _aesEncrypt(plain) {
    const c = crypto.createCipheriv(this._algoName(), this.authKey, this.iv);
    return Buffer.concat([c.update(plain), c.final()]); // PKCS#7 padding
  }

  _aesDecrypt(data) {
    const d = crypto.createDecipheriv(this._algoName(), this.authKey, this.iv);
    const out = Buffer.concat([d.update(data), d.final()]);
    // Strip PKCS#7 padding defensively (Node already validates on final()).
    if (out.length && out[out.length - 1] <= 16) {
      const padLen = out[out.length - 1];
      let ok = padLen >= 1 && padLen <= 16;
      for (let i = 0; ok && i < padLen; i++) if (out[out.length - 1 - i] !== padLen) ok = false;
      if (ok) return out.slice(0, out.length - padLen);
    }
    return out;
  }

  // --- Frame assembly ---------------------------------------------------

  _resetFrameState() {
    this._synced = false;
    this._body = [];
    this._prevByte = null;
    this._lenKnown = false;
    this._needTotal = 0;
  }

  /** Feed raw socket bytes; complete frames land in the frame queue. */
  _feed(chunk) {
    for (let i = 0; i < chunk.length; i++) {
      const b = chunk[i];

      if (!this._synced) {
        // Hunt for the 0xAA 0xAA sync word.
        if (b === 0xaa && this._prevByte === 0xaa) {
          this._synced = true;
          this._body = [0xaa, 0xaa]; // body includes the sync word
          this._prevByte = null; // sync word itself is never stuffed
          this._lenKnown = false;
          this._needTotal = 0;
        } else if (b === 0xaa) {
          this._prevByte = 0xaa;
        } else {
          this._prevByte = null;
        }
        continue;
      }

      // Byte-unstuffing: a 0x55 directly after an 0xAA is a stuffing byte.
      if (this._prevByte === 0xaa && b === 0x55) {
        this._prevByte = null; // python resets prev to None here
        continue;
      }
      this._body.push(b);
      this._prevByte = b;

      // Unstuffed layout (incl. sync): sync(2) lenField(2) crc(1) pid(2) cmd(2) payload…
      // The length field value counts crc+pid+cmd+payload, so the whole frame
      // is 4 + lenField bytes.
      if (!this._lenKnown && this._body.length >= 4) {
        const pktLen = ((this._body[2] << 8) | this._body[3]);
        if (pktLen >= 5) {
          this._needTotal = pktLen + 4;
          this._lenKnown = true;
        } else {
          this.opts.log("MMM-Pecron local: bad frame length from " + this.ip);
          this._resetFrameState();
          continue;
        }
      }

      if (this._lenKnown && this._body.length >= this._needTotal) {
        const frame = Buffer.from(this._body.slice(0, this._needTotal));
        this._resetFrameState();
        // The frame is ALREADY unstuffed here — do not run parsePacket over it
        // (that would unstuff a second time and eat legitimate payload bytes).
        const parsed = {
          packetId: (frame[5] << 8) | frame[6],
          cmd: (frame[7] << 8) | frame[8],
          payload: frame.slice(9),
        };
        this._frameQueue.push(parsed);
        if (this._frameQueue.length > 64) this._frameQueue.splice(0, this._frameQueue.length - 64);
        while (this._frameWaiters.length && this._frameQueue.length) {
          const w = this._frameWaiters.shift();
          clearTimeout(w.timer);
          w.resolve(this._frameQueue.shift());
        }
      }
    }
  }

  /** Wait up to timeoutMs for the next assembled frame; null on timeout. */
  _waitForFrame(timeoutMs) {
    if (!this.socket || !this.ready) return Promise.resolve(null);
    if (this._frameQueue.length) return Promise.resolve(this._frameQueue.shift());
    return new Promise((resolve) => {
      const waiter = { resolve: resolve, timer: null };
      waiter.timer = setTimeout(() => {
        const idx = this._frameWaiters.indexOf(waiter);
        if (idx >= 0) this._frameWaiters.splice(idx, 1);
        resolve(null);
      }, timeoutMs);
      this._frameWaiters.push(waiter);
    });
  }

  _cancelWaiters() {
    while (this._frameWaiters.length) {
      const w = this._frameWaiters.shift();
      clearTimeout(w.timer);
      w.resolve(null);
    }
  }

  // --- Connection ---------------------------------------------------------

  /**
   * Ensure a live, handshaked connection. Dedupes concurrent callers and
   * applies exponential backoff between retries.
   */
  async ensureConnection() {
    if (this.ready && this.socket) return true;
    if (this.connecting) return this.connecting;
    if (Date.now() < this.nextRetryAt) return false;
    this.connecting = this._connectOnce().finally(() => {
      this.connecting = null;
    });
    return this.connecting;
  }

  _backoffDelay() {
    const base = Math.min(300000, 5000 * Math.pow(2, Math.min(this.failCount, 6)));
    return base;
  }

  async _connectOnce() {
    try {
      await this._openAndHandshake();
      this.ready = true;
      this.failCount = 0;
      return true;
    } catch (err) {
      this.failCount += 1;
      this.nextRetryAt = Date.now() + this._backoffDelay();
      this._teardown();
      this.opts.log("MMM-Pecron local: connect/handshake failed for " + this.ip + " - " + (err && err.message ? err.message : err));
      return false;
    }
  }

  _openAndHandshake() {
    return new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: this.ip, port: this.port });
      let settled = false;
      const finishErr = (err) => {
        if (settled) return;
        settled = true;
        try { sock.destroy(); } catch (e) { /* noop */ }
        reject(err);
      };
      const timer = setTimeout(() => finishErr(new Error("connect timeout")), this.opts.timeoutMs);

      sock.on("error", (err) => {
        clearTimeout(timer);
        finishErr(err);
      });

      sock.on("close", () => {
        clearTimeout(timer);
        if (!settled) finishErr(new Error("connection closed during handshake"));
        else {
          // Peer dropped us mid-session; mark disconnected, let next poll reconnect.
          this.ready = false;
          this._closedByPeer = true;
          this._cancelWaiters();
          this.failCount = Math.max(0, this.failCount); // keep backoff modest for LAN
          this.nextRetryAt = 0; // retry promptly on next poll
        }
      });

      sock.on("data", (chunk) => {
        this._closedByPeer = false;
        this._feed(chunk);
        // Handshake progression is driven by awaited frames below.
        if (!settled) this._pumpHandshake(sock).catch((e) => finishErr(e));
      });

      sock.on("connect", () => {
        this.socket = sock;
        this._teardownFrameState();
        // Step 1: request random/IV (cmd 0x7032).
        sock.write(buildPacket(this._nextPid(), 0x7032, Buffer.alloc(0)));
      });

      const handshakeDone = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve();
      };
      // Expose for the data handler.
      this._handshakeResolve = handshakeDone;
      this._handshakeReject = finishErr;
    });
  }

  /** Advance the state machine through 0x7033 -> send login -> await 0x7035. */
  async _pumpHandshake() {
    // Consumed only once; subsequent frames flow to the queue via _feed.
    if (!this._handshakeResolve) return;
    while (true) {
      const frame = this._frameQueue.length ? this._frameQueue.shift() : null;
      if (!frame) return; // need more data
      if (frame.cmd === 0x7033) {
        // Extract random string (TTLV BYTES field id=1).
        const fields = parseFields(frame.payload);
        let randomStr = null;
        for (const f of fields) {
          if (f.id === 1 && Buffer.isBuffer(f.value)) {
            randomStr = f.value.toString("utf8");
            break;
          }
        }
        if (!randomStr) throw new Error("no random/IV in 0x7033 response");

        // Set up the session IV: random ASCII padded/truncated to 16 bytes.
        let iv = Buffer.from(randomStr, "utf8");
        if (iv.length < 16) {
          const padded = Buffer.alloc(16);
          iv.copy(padded);
          iv = padded;
        } else if (iv.length > 16) {
          iv = iv.slice(0, 16);
        }
        this.iv = iv;

        // Step 2: login hash SHA-256(authKeyHex + ";" + randomStr), BYTES field id=2.
        const authHex = this.authKey.toString("hex");
        const loginHash = crypto.createHash("sha256").update(authHex + ";" + randomStr, "utf8").digest("hex");
        const hashBuf = Buffer.from(loginHash, "utf8");
        // TTLV BYTES field: tag word (type 3) + BE u16 length + data.
        const tagWord = ((2 << 3) & 0xfff8) | 3;
        const field = Buffer.concat([
          Buffer.from([(tagWord >> 8) & 0xff, tagWord & 0xff]),
          Buffer.from([(hashBuf.length >> 8) & 0xff, hashBuf.length & 0xff]),
          hashBuf,
        ]);
        if (this.socket) this.socket.write(buildPacket(this._nextPid(), 0x7034, field));
        // Continue looping to await the 0x7035 result on subsequent data.
      } else if (frame.cmd === 0x7035) {
        const fields = parseFields(frame.payload);
        for (const f of fields) {
          if (f.type === "NUM" && f.value !== 0) {
            throw new Error("local login rejected (result=" + f.value + ")");
          }
        }
        // Handshake complete: resolve the pending _openAndHandshake promise.
        // Trailing frames beyond 0x7035 stay queued for reads.
        const done = this._handshakeResolve;
        this._handshakeResolve = null;
        this._handshakeReject = null;
        if (done) done();
        return;
      } else {
        // Unexpected frame during handshake — queue it, keep trying.
        throw new Error("unexpected cmd 0x" + frame.cmd.toString(16) + " during handshake");
      }
    }
  }

  _teardownFrameState() {
    this._frameQueue = [];
    this._resetFrameState();
  }

  _teardown() {
    this.ready = false;
    this.iv = null;
    if (this.socket) {
      try { this.socket.destroy(); } catch (e) { /* noop */ }
      this.socket = null;
    }
    this._cancelWaiters();
    this._teardownFrameState();
  }

  // --- Reads ----------------------------------------------------------------

  /**
   * Send cmd 0x0011 and collect the (possibly multi-packet) response.
   * Resolves with a flat kv map ({}) when no data could be read — callers
   * treat an empty map as "local unavailable" and fall back to cloud.
   */
  async readStatus() {
    if (!(await this.ensureConnection())) return {};
    try {
      return await this._readCommand();
    } catch (err) {
      this.ready = false;
      this.nextRetryAt = 0; // retry on next poll
      this._teardown();
      return {};
    }
  }

  async _readCommand() {
    const sock = this.socket;
    if (!sock || !this.ready) throw new Error("not connected");

    let fields = [];
    let packetsRead = 0;
    // Some firmwares (E3600/E3800) split telemetry across packets with gaps.
    const collectDeadline = Date.now() + this.opts.timeoutMs + this.opts.quietMs * 2;

    sock.write(buildPacket(this._nextPid(), 0x0011, Buffer.alloc(0)));

    while (packetsRead < this.opts.maxPackets && Date.now() < collectDeadline) {
      const frame = await this._waitForFrame(this.opts.quietMs);
      if (!frame) break; // quiet timeout: no more packets coming
      if (frame.cmd === 0x0012) {
        packetsRead += 1; // ACK, skip
        continue;
      }
      if (frame.cmd === 0x0014) {
        try {
          const decrypted = this._aesDecrypt(frame.payload);
          fields = fields.concat(parseFields(decrypted));
        } catch (e) {
          this.opts.log("MMM-Pecron local: failed to decrypt payload from " + this.ip);
        }
        packetsRead += 1;
      } else {
        break; // unexpected command — stop collecting
      }
    }

    // E3800 quirk: first read after handshake can come back empty; retry once.
    if (!fields.length) {
      await new Promise((r) => setTimeout(r, 750));
      sock.write(buildPacket(this._nextPid(), 0x0011, Buffer.alloc(0)));
      while (packetsRead < this.opts.maxPackets * 2 && Date.now() < collectDeadline) {
        const frame = await this._waitForFrame(this.opts.quietMs);
        if (!frame) break;
        if (frame.cmd === 0x0012) { packetsRead += 1; continue; }
        if (frame.cmd === 0x0014) {
          try {
            fields = fields.concat(parseFields(this._aesDecrypt(frame.payload)));
          } catch (e) { /* skip bad packet */ }
          packetsRead += 1;
        } else break;
      }
    }

    return fieldsToKv(fields, this.opts.idToCode);
  }

  disconnect() {
    this._teardown();
  }
}

module.exports = { PecronLocalClient: PecronLocalClient, TSL_TOP, TSL_STRUCT, buildPacket, parsePacket, parseFields, fieldsToKv };