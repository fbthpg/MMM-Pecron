# MMM-Pecron

A [MagicMirror²](https://magicmirror.builders/) module showing your Pecron portable power station(s) with the same fundamentals as the official app — plus a daily generation/usage footer.

I made this because the first-party Pecron app falls short for monitoring: no data export, limited live view. This module is fully self-contained — you provide your Pecron username, password, and the battery's IP address; everything else (cloud API client, encrypted credential storage, direct LAN reader, daily energy integration) is built in. No external services, no dependencies, no data pipeline to assemble.

For each device, it shows:

- Device name + status badges: **ONLINE/OFFLINE**, **LAN** (direct unit link active), **ECO** mode, **HEAT** mode, **UPS** mode, and a "last updated" time
- Total **INPUT** and total **OUTPUT** watts
- Per-rail power: **PV/DC input**, **AC input**, **AC output**, **DC/USB output**
- **State of charge** — big % with a ring gauge (ring turns amber while discharging)
- **ETA line**: time-to-full while charging, time-to-empty while discharging
- Status word: Charging / DC Discharge / AC Discharge / Standby / …
- Footer: today's running input/output kWh and yesterday's locked actuals

## How it works

Two data paths, used automatically:

1. **Direct LAN reads (TCP port 6607).** The module connects to the battery's local IP and reads wattage straight from the unit — as live as the firmware allows, many times per minute, and this traffic never touches the cloud quota.
2. **Pecron cloud API.** State of charge, ETA, mode flags, and anything not available over LAN come from Pecron's regional cloud endpoint using your account. Polling is deliberately gentle (default every 8 minutes, clamped to a minimum of 5) to stay under the cloud's fair-use quota (~1280 polls/day/account).

Power samples feed a small daily energy integrator (trapezoidal integration over the samples; rolls over at local midnight and persists across restarts) that produces the footer totals. Last-known-good data is cached on disk, so cards render immediately after a MagicMirror restart even if the cloud is briefly unreachable. Failed devices show an OFFLINE badge with the error text.

## Requirements

- **MagicMirror²** (v2.x). Current releases ship Node.js ≥ 18, which provides the global `fetch` this module uses. There is nothing to `npm install` — zero dependencies by design.
- **Your Pecron account** — the username/password you use in the official app — and its **region**: one of `na`, `eu`, or `cn`. It must match where the account was created, or logins fail with a region error code (see Common errors).
- **The battery online and bound to that account** in the Pecron app. Cloud-sourced values require the unit to have internet access (i.e., be on your Wi-Fi). LAN wattage reads do not — but only firmware that actually answers them provides data; see the F5000LFP note under Common errors.

## Installation

```sh
cd ~/MagicMirror/modules
git clone https://github.com/fbthpg/MMM-Pecron.git MMM-Pecron
```

Then add the module to your `config/config.js` (see Configuration below) and restart MagicMirror (`pm2 restart magicmirror`, `sudo systemctl restart mm`, or Ctrl+C + `npm start server`, depending on your setup). To update later: `git pull` in the module folder, then restart.

No `npm install` is required — the module only uses Node.js built-ins (`crypto`, `fs`, global `fetch`).

## Configuration

You only need three values — your account **username**, **password**, and the battery's **IP address**:

```js
{
    module: "MMM-Pecron",
    position: "top_right",
    config: {
        username: "you@example.com", // your Pecron account email
        password: "your-password",   // encrypted to credentials.enc.json on first run; you may remove it afterwards
        ip: "192.168.0.50",         // the battery's LAN IP — used for live wattage when firmware allows
        region: "na"                 // na | eu | cn — where your account was created (default: na)
    }
}
```

On first run the password is encrypted with **AES-256-GCM** into `credentials.enc.json` and can then be deleted from your config — the vault keeps working. Alternatively, keep everything in a file: copy `pecron-config.example.json` to `pecron-config.json` in the module folder (it is auto-loaded when present and takes precedence over inline config) and `chmod 600` it. The shipped `.gitignore` already excludes all credential and runtime files — keep it that way so secrets never get committed.

### Options

| Option | Type | Default | Required | Description |
| --- | --- | --- | --- | --- |
| `username` | String | — | **Yes** | Your Pecron account email (the one used in the official app). |
| `password` | String | — | **Yes**\* | Encrypted into `credentials.enc.json` on first use; you may remove it from config afterwards. Putting a new password in the config and restarting re-encrypts the vault automatically. |
| `ip` | String | subnet scan | **Yes**\* | The battery's local IP address, used for direct LAN wattage reads. If omitted, the module scans your local subnet for TCP 6607 instead. |
| `region` | String | `na` | No | One of: `na`, `eu`, `cn`. Must match where your account was created. An invalid value is logged ("Valid regions are: na, eu, cn") and treated as `na`. |
| `updateIntervalMinutes` | Number | `8` | No | Cloud polling cadence in minutes; clamped to 5–1440 (minimum 5 enforced — cloud quota). 5–10 recommended. |
| `localPollSeconds` | Number | `20` | No | LAN wattage read cadence in seconds; clamped to 5–600. Costs nothing against the cloud quota. |
| `source` | String | `auto` | No | Per-device data policy: `auto` = read watts over LAN when the unit is reachable, cloud otherwise; `local` = prefer LAN; `cloud` = never use the LAN path. |
| `name` | String | cloud device name | No | Display-name override for the card header. |
| `productKey` / `deviceKey` | String | resolved automatically | No | Advanced: pin exact device identifiers instead of relying on automatic resolution from your account's device list. |
| `autoDetect` | Boolean | `false` | No | Monitor every device bound to your configured account(s). Also implied when no devices are listed (array form). |
| `accounts` / `devices` | Array | — | No | Advanced multi-account/multi-device form — see below. Not needed for a single battery. |
| `configFile` | String | `pecron-config.json` beside the helper | No | External JSON config file (absolute path, or relative to the module folder). Used when no `pecron-config.json` sits next to `node_helper.js`. |
| `showBadges` | Boolean | `true` | No | Frontend toggle for the ONLINE/LAN/ECO/HEAT/UPS badges and "updated" time. |

\* Required by this module's design (credentials + direct-LAN wattage). Both degrade gracefully: an omitted `ip` falls back to a subnet scan, and any value that doesn't yield LAN data simply means wattage arrives at the cloud cadence instead.

## Multiple devices & accounts (optional)

One battery? Skip this section — the flat three-value config above is all you need. To monitor more units (possibly across accounts/regions), use the array form instead of the top-level `username`/`password` keys:

```js
config: {
    updateIntervalMinutes: 8,
    accounts: [
        { name: "home", username: "you@example.com", password: "...", region: "na" }
    ],
    devices: [
        { name: "F5000LFP", account: "home" },
        { name: "E3600", account: "home", source: "auto", ip: null }
    ]
}
```

- Devices may reference a shared account by `name`, or carry their own inline `username`/`password`/`region`.
- `productKey`/`deviceKey` are optional; when omitted they are resolved from the cloud device list (a single bound device always matches; with several, match by setting `deviceKey` — the 12-hex-character code in the app under Device → Settings → Device Info — or by making `name` identical to the cloud-side product name).
- Set `autoDetect: true` (or omit `devices` entirely) to monitor every device bound to the configured account(s), with no key hunting at all.
- Only devices bound to a configured account are visible; a device shared from another account needs its own `accounts` entry.

## Cloud polling quota & fair use

The Pecron cloud enforces roughly **1280 polls/day/account**. The module clamps `updateIntervalMinutes` to a minimum of 5 (≈288 polls/day/device) and re-logs-in automatically when the ~2h cloud token expires. Multiple devices on one account share that budget — with several devices, raise the interval accordingly. Direct LAN reads never count against the quota.

## Credential storage (how secure is it?)

Passwords are encrypted at rest in `credentials.enc.json` with AES-256-GCM. The encryption key comes from one of two modes:

| Mode | Key source | Protection |
| --- | --- | --- |
| Default (`machine`) | hostname + OS username + random per-vault salt | Protects the file if copied/synced/backed up elsewhere. **Does not** protect against someone with full access to this machine — no local store can. |
| Passphrase | Set env `MMM_PECRON_PASSPHRASE` before starting MagicMirror | Strongest: the ciphertext on disk is undecryptable without the passphrase, which lives only in the MM environment, never on disk. |

- Authentication happens server-side in `node_helper.js` — the mirror's browser client only ever receives display data, never your password.
- Changing your Pecron password? Put the new one in the config once and restart; the vault re-encrypts automatically. (Or delete `credentials.enc.json` and restart.)
- Switching key modes (machine ↔ passphrase)? Delete `credentials.enc.json` first so the vault is rebuilt in the new mode.
- Never commit `pecron-config.json`, `credentials.enc.json`, `data-cache.json`, `domain-cache.json`, `energy.json`, or `auth-keys.json` — the shipped `.gitignore` already excludes all of them.

## Common errors

| Symptom / message | Cause | Fix |
| --- | --- | --- |
| `Login failed (code 5031)` (also 5015, 5420) | Your account lives on a different regional domain than the configured `region`. | Set `region` to where your account was created (`na` / `eu` / `cn`). The module auto-retries known fallback domains for these codes, but an explicitly wrong region should still be corrected. |
| `code 4026 "Insufficient resources"` | Your account hit the cloud's ~1280-polls/day quota. | Raise `updateIntervalMinutes`. Multiple devices on one account share the budget. |
| `No devices configured.` / module renders nothing useful | No config source found (no inline credentials, no `pecron-config.json`). | Provide `username`/`password` (+`ip`) in your MM config, or copy `pecron-config.example.json` → `pecron-config.json`. Restart MagicMirror after changes (first config wins). |
| `No password on file for account …` | The encrypted vault is empty and no inline password was provided. | Add the password to the config once — it is encrypted automatically, then may be removed again. |
| Console warning: `unknown region '…'. Valid regions are: na, eu, cn` | Typo in `region`. | Correct it; meanwhile the module uses `na`. |
| Device shows **OFFLINE** badge with error text | Unit not online, not bound to the configured account, or login failures (see rows above). | Check in the Pecron app that the unit is connected and visible for that account. |
| No **LAN** badge on an F5000LFP; watts only update at the cloud cadence | Known firmware quirk: the F5000LFP accepts the TCP 6607 handshake but never returns status data (local writes silently fail too). | Nothing to fix — the module falls back to the cloud path automatically. E3600/E3800-family units do answer LAN reads and show the LAN badge with ~20 s-warm wattage. |

## FAQ

**Do I need to run anything else — a logger, a bridge, Home Assistant?**
No. The module is entirely self-contained: it authenticates to the Pecron cloud and reads the unit directly over LAN when its firmware allows.

**Why can't I poll faster than every 5 minutes?**
The Pecron cloud enforces a fair-use quota (~1280 polls/day/account). The 5-minute floor keeps you safely under it. LAN wattage reads (`localPollSeconds`) have no such limit — they go straight to the unit.

**Does `npm install` do anything here?**
No — there are no dependencies. Don't run it; nothing to install.

**Can it work without internet access?**
Watts yes, on firmware that answers LAN reads. Live SOC/ETA require cloud reachability; with no connection the module keeps rendering last-known-good data (marked with its real update time) and shows OFFLINE for devices it can't reach.

**What happens if I change my Pecron password?**
Put the new one in the config once and restart — the stored credential is re-encrypted automatically.

**Does it support multiple batteries or accounts?**
Yes, optionally — see Multiple devices & accounts. A single battery needs none of that.

**Will it work with EcoFlow, Bluetti, or other brands?**
No — this module implements the Pecron protocol only.

**Where do I report bugs or request features?**
Open an issue at <https://github.com/fbthpg/MMM-Pecron/issues>.

## Credits

- API contract, region endpoints, and firmware quirks documented with help from [jsight/unofficial-pecron-api](https://github.com/jsight/unofficial-pecron-api), [attractify-logan/pecron-monitor](https://github.com/attractify-logan/pecron-monitor), and the Pecron community.
- README layout follows [fbthpg/MMM-Bambuddy](https://github.com/fbthpg/MMM-Bambuddy).

## License

MIT — see [LICENSE](LICENSE).