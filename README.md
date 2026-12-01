# Pecron Local — Home Assistant integration

Local-first control and telemetry for **Pecron portable power stations** over
Wi-Fi (TCP port 6607) and Bluetooth (BLE), with one-time cloud authentication
to fetch the device AES key. Telemetry and control stay local; the cloud is
only an optional fallback for ENUM writes.

## Credit
Protocol reverse-engineering by [attractify-logan/pecron-monitor](https://github.com/attractify-logan/pecron-monitor) (MIT) and [sentrifyio](https://github.com/sentrifyio)

Revamp by [sentrifyio](https://github.com/sentrifyio)


## Supported devices


- **E1000LFP** (product key `p11vxg`) and **F3000LFP** — the primary supported
  models. The E1000LFP has dedicated per-model data point IDs, select tables,
  control masking and sensor masking, all covered by the regression suite.
  The F3000LFP uses the generic protocol and cloud-TSL path; no
  F3000-specific overrides are currently defined.
- **Other Pecron models** using the QUEC_BLE / port 6607 protocol (E300, E3000,
  E2000, WB12200, E1500LFP, E3600LFP, E3800LFP) should work, with data point
  IDs taken from the cloud TSL when a device is added via the cloud path.
  E3600/E3800-family units spread one telemetry response over several TCP
  packets; local reads wait up to the model's documented inter-packet gap
  (5 s) so the later voltage/temperature packets are not dropped. Model-specific
  control availability is only pinned for the E1000LFP; other models use the
  generic control set plus whatever their cloud TSL provides.

## Installation

1. Install via HACS → Custom Repositories → add this repo → category: Integration
2. Restart Home Assistant
3. Settings → Devices & Services → Add Integration → search "Pecron Local"

For a manual install, copy `custom_components/pecron_local/` into your Home
Assistant `config/custom_components/` directory, restart, then add the
integration. Bluetooth discovery also finds devices advertising as
`QUEC_BLE`. The minimum supported Home Assistant version is listed in
`hacs.json`.

## Setup options

- **Bluetooth discovery** — automatic when the device is visible to an HA
  bluetooth adapter or ESPHome proxy.
- **LAN scan (opt-in) / manual IP** — probes port 6607 across your local subnet(s) via the "Scan the local network" checkbox in the setup flow.
- **Manual Bluetooth address** — for BLE without discovery.
- **Authentication** — sign in with a Pecron account (the cloud is used once
  to fetch the AES auth key and the TSL model; the email and password are
  stored so enum writes can fall back to the cloud REST route, and so the
  optional always-cloud route works) or paste a base64 auth key manually.

### Options (Configure → Options)

| Option | Default | Description |
|---|---|---|
| Poll interval | 30 s | Seconds between polls (10–3600 s) |
| Preferred transport | `ble` for Bluetooth-discovered and Bluetooth-only setups, `tcp` for IP-only and dual setups | Transport tried first; the other is the fallback |
| Keep Bluetooth connection alive | off | Bluetooth entries only. Keep the GATT connection open between polls for faster polls and continuous pushes. While it is up the device cannot advertise, so Signal strength goes `unknown` and the Bluetooth adapter cannot be used by another device at the same time |
| Reuse connection after a write | on | Bluetooth entries only. After a control write, keep the connection open so the following refresh reuses the same session instead of a second handshake |
| Route enum through the cloud connection | off | Force every select (enum) write through the Pecron cloud REST API instead of the local link. Local enum writes use the standard type-2 value encoding and wait for the device's write result; when a local write is rejected or not acknowledged, stored account credentials already trigger the cloud fallback automatically — this option makes the cloud route the only route. Read-back verification stays local; switches and telemetry never use the cloud. Requires stored account credentials (sign in during setup or Reconfigure); the checkbox is hidden otherwise |
| Minimum efficiency to report | 80 % | Efficiency readings below this are treated as unreliable and hidden (10–80 % in 10 % steps). Lower it to surface light-load readings dominated by unmeasured overhead — e.g. the inverter's idle draw while AC output runs without an AC load |
| External expansion battery | off | Model a non-Pecron battery on the device's DC bus (expansion port) |
| External battery power entity | — | Sensor (W) for the external battery — required when enabled |
| External battery SoC entity | empty | Optional battery % sensor; with it configured, "Battery" shows the average of device and external SoC |

**Reconfigure** (Configure → Reconfigure) changes the device address
(Wi-Fi IP and/or Bluetooth address — at least one required) and optionally the
auth key, with a live connection test before saving. Options changes reload
the entry automatically.

Saving the options flow stores exactly the fields it showed: keep-alive and
write-session reuse (no Bluetooth address) and cloud-routed enum writes (no
stored credentials) are dropped instead of lingering as inactive settings.

While a reconfigure flow runs, the existing connection is released: a held
BLE keep-alive session occupies the connection slot and stops the device
advertising, which would make the flow's connection test fail. The device
reconnects as soon as the flow finishes (the entry reloads on success;
aborts resume immediately; an abandoned flow recovers within ~5 minutes).
Entities stay available for the whole window and keep showing their last
readings — a suspended poll serves the cached data instead of failing.

## Cloud connection

The Pecron cloud is used for setup and, optionally, for enum writes — never
for telemetry. There is no runtime cloud polling: entities are fed by the
local TCP/BLE link only.

### What the account login is used for

| Purpose | When | Notes |
|---|---|---|
| AES auth key (`getAuthKey`) | once per setup/reconfigure | read-only endpoint; the key is stored on the entry and authenticates every local session |
| Datapoint model (`productTSL`) | once per cloud setup | best effort; a failure is non-fatal (built-in per-model knowledge still works) |
| ENUM writes (`batchControlDevice`) | optional, per write | forced by the "Route enum through the cloud connection" option, or used automatically when a local write is rejected/not acknowledged and credentials are stored |

The read-only `getAuthKey` endpoint is always tried first. The
`regenerateAuthKey` endpoint **rotates** the device credential (invalidating
the key held by other clients), so it is never called implicitly — setup
always requests `regenerate=False`.

### What is persisted

- **Entry data** — connection details (host and/or Bluetooth address), the
  device AES auth key, product/device key, detected model, and — for cloud
  setups — email, password, region and the normalized TSL datapoint blob.
- **Options** — poll interval, preferred transport, BLE keep-alive and
  write-session reuse, efficiency floor, external-battery settings, and the
  forced-cloud enum route.
- **Cloud token** — cached by `CloudSession` in memory only, never written
  to the entry or disk. It is fetched lazily on the first write; when the
  cached token is missing or within five minutes of its JWT expiry, the next
  write re-logins. A token without an `exp` claim is assumed valid for one
  hour. A token the cloud rejects is discarded and the write retried once
  with a fresh login.
- **Timeouts** — every cloud HTTP request is capped at 15 s
  (`cloud._CLOUD_TIMEOUT`); the config-flow credential path (device list +
  auth key + TSL) additionally has a 60 s aggregate budget, so a slow
  backend cannot hold the form open indefinitely.
- **Redaction** — diagnostics downloads replace the email, password, auth
  key, device key, host, MAC, device-manual URL and configured external
  battery entity ids with `**REDACTED**`, and the stored secret strings are
  masked when they appear inside the free-form `last_error` text.

### TSL lifecycle

1. A cloud setup (or reconfigure) logs in and fetches `productTSL` once,
   then converts the `properties[]` list into the normalized blob stored at
   `entry.data[CONF_TSL]`. The blob is never refreshed at runtime; a fetch
   failure is non-fatal.
2. The stored blob drives the cmd-17 poll id list (every datapoint id in
   the blob), the control dp-id precedence (cloud TSL → per-model
   overrides → built-in defaults) and the select option tables: per-model
   overrides first, then TSL ENUM/BOOL spec labels sorted by `value` with
   each label keeping its slot, then the built-in defaults. The list index
   therefore stays aligned with the device enum index.
3. Only codes the integration already knows are enriched — an unknown
   code in a new TSL revision cannot invent an entity.
4. Without a stored TSL (manual auth-key setup) the built-in per-model
   overrides and defaults apply, and the model detected from the device's
   manual URL is persisted to the entry.

### Setup paths

| | Manual auth key | Pecron account |
|---|---|---|
| Cloud traffic at setup | none | login + device list + `getAuthKey` + `productTSL` |
| Stored on the entry | auth key, connection details, model | email/password/region, auth key, product/device key, TSL blob |
| Model detection | BLE advertisement + local manual URL | the same, plus the authoritative TSL |
| Enum writes | local only until account credentials are added | local, with automatic cloud fallback |
| Forced cloud enum route | not offered (option hidden) | available |

## Model detection

When the model is not known (manual auth-key setup), it is detected
automatically from the `device_manual` URL the device reports in local
telemetry for the models in the built-in table (including the E1000LFP and
F3000LFP), and persisted to the entry. Bluetooth discovery additionally
parses the Quectel advertisement (company 0x5551, "EC" tag): the product
key and device key — shown as the serial number — are known before even
connecting, and the cloud login fetches the manufacturer's authoritative
TSL datapoint model (dp ids and enum specs). The detected model:

- selects the correct data point IDs (E1000LFP: AC charging power is dp 89
  and standby timeout is dp 90 instead of the E3800-family 50/51),
- selects the correct option tables (E1000-class firmware only accepts the
  4-step AC charge power: 25 %, 50 %, 75 %, 100 %; standby timeout uses the
  built-in TSL-derived table — 30 min / 2 h / 6 h / 24 h / 7 d — which
  takes precedence over a stored cloud TSL),
- hides controls the model does not support (on the E1000LFP: touch panel
  lock and eco mode switches, AC output voltage/frequency selects),
- hides sensors the model does not report (on the E1000LFP: battery,
  charging-plate and inverter temperature extras — the "Temperature" sensor
  reads the host battery-pack temperature and is unaffected),
- populates the device registry with the brand/model, a per-unit device
  name, and the advertised/cloud device key as the serial number.

You can also pick a listed model explicitly during setup ("Device model"
field on the auth-key form), or leave it on automatic detection. After the
first successful poll the detection persists, and when it changes the
control set the integration reloads itself automatically — newly hidden or
shown controls appear shortly after detection.

## Realtime updates (BLE)

The device pushes datapoint changes on its own while the Bluetooth
connection is up (cmd 28773, defined by the Pecron/Quectel protocol). With
keep-alive enabled the integration holds the session open and answers the
device's heartbeat protocol (config once,
then a ping every 27 s); pushes then update entities immediately instead
of waiting for the next poll. With the default per-poll mode, pushes
arrive during each poll window only. Every push is ACKed and the device's
time-sync requests are answered; if the pushes stop, the configured poll
interval remains the safety net.

## Entities

Entity names are shown as they appear in the UI; the entity id is prefixed
with the device name. All entities are enabled by default unless noted.

### Measurements

| Entity | Unit | Notes |
|---|---|---|
| Battery | % | Effective state of charge — averaged with an external battery's SoC when that option is configured |
| Host battery | % | Internal-pack SoC; created only when the external expansion battery option is enabled |
| Voltage | V | Host pack voltage |
| Current | A | Host pack current |
| Temperature | °C | Host pack temperature |
| Battery temperature / Charging plate temperature / Inverter temperature | °C | Extra temperature probes; hidden on the E1000LFP, whose firmware does not report them |
| Total input / Total output power | W | Device aggregate readings |
| AC input / AC output power | W | |
| DC input / DC output power | W | |
| AC output voltage / AC output frequency | V / Hz | |
| AC power factor | – | 0–1 ratio as reported by the device |
| Time to empty / Time to full | min | Device estimate; the `65535` sentinel is decoded as unknown |
| Device status | enum | Charging / AC discharge / DC discharge / Standby / Shut down / Protection, with the inferred status while charging in passthrough |
| Power | W | Signed `V × I` battery power (positive = charging) |
| Wasted power | W | Total system conversion loss (diagnostic) |
| Charge / Discharge efficiency, AC/DC charge and discharge efficiency, Inverter efficiency, DC-DC converter efficiency | % | Diagnostic; computed only during meaningful energy flow (≥ 5 W) — the discharge readings additionally require the battery to be net-supplying the output — and above the configurable minimum (default 80 %, 10–80 % in 10 % steps) |
| Link quality | % | Diagnostic; share of successful polls and pushes over the last 100 updates, with an `active_transport` attribute |
| Signal strength | dBm | Diagnostic, BLE-connected entries only; RSSI of the last advertisement, with `last_known_rssi` / `last_seen` attributes |

### Controls

| Platform | Entity | Notes |
|---|---|---|
| Switch | AC output | |
| Switch | DC output | |
| Switch | Touch panel lock | Hidden on the E1000LFP — its firmware does not expose it as a writable control |
| Switch | Auto screen light | |
| Switch | Eco mode | Hidden on the E1000LFP — its firmware does not expose it as a writable control |
| Binary sensor | UPS mode | Read-only: the E1000LFP firmware ignores write commands |
| Binary sensor | Expansion pack | Connectivity of a Pecron add-on battery; disabled by default |
| Select | AC charging power | E1000LFP: 4-step table (25 / 50 / 75 / 100 %) |
| Select | Screen brightness | |
| Select | Standby timeout | E1000LFP table from the TSL: 30 minutes / 2 h / 6 h / 24 h / 7 d |
| Select | AC output voltage | Hidden on the E1000LFP — not writable there |
| Select | AC output frequency | Hidden on the E1000LFP — not writable there |
| Select | Auto-off timer | |

Per-pack sensors (pack 0–3: battery, voltage, current, temperature, status)
are created for the packs observed when the entry is set up and are
**disabled by default** — enable them per entity in the entity settings if
needed. A pack hot-plugged later triggers an automatic reload so its
entities appear (existing installs keep their persisted enabled state).

## External expansion battery

A non-Pecron battery can hang on the device's expansion port — a direct DC
bus connection *after* the internal BMS, so the device's own `V × I`
telemetry never sees it. Configure it under **Configure → Options** (a
sensor with device class `power` is required, a battery-% sensor optional):

- **Sign convention** — the power entity is positive when the external
  battery is **charging** and negative when it is **discharging** (W).
- **What changes** — the external power is folded into the derived family
  only: the **Power** sensor, the charge/discharge efficiency
  denominators/numerators, wasted power, and the inverter/DC-converter path
  inputs. Device-measured values (total
  input/output power, raw voltage/current, device status) are never
  modified — the external battery is invisible to the device's sensors by
  design.
- **Battery SoC consolidation** — with the option enabled, the **Battery**
  sensor shows the average of the device SoC and the external battery SoC
  (there is no separate "Total battery" entity), and **Host battery**
  appears as the internal-pack view. With the option off, "Battery" shows
  the device/host reading and "Host battery" is not created.
- **Fallbacks** — each source degrades independently: if the power entity
  is `unknown`/`unavailable`, the battery power and efficiency math falls
  back to internal-only (host battery power); if the SoC entity is
  `unknown`/`unavailable`, "Battery" falls back to the device/host SoC.
- The activity gate (≥ 5 W) that guards the efficiency sensors also fires
  on external battery movement alone.

## Known quirks (E1000LFP)

These behaviors were observed on the E1000LFP and are handled in code:

- **Unmeasured inverter idle draw** — with AC output switched on but no AC
  load, the inverter's own consumption (~30–40 W; 35.9 W on the example
  unit) flows from the DC bus but is reported nowhere (`ac_output_power`
  stays 0 W). It is not a fixed offset: fixed losses are amortised as load
  rises, so the computed discharge efficiency slides with the operating
  point and approaches the true conversion efficiency under load. The low
  values are real output/drain ratios at the light-load end, not a formula
  artefact — e.g. a 68 W DC load with the battery family delivering 103.9 W
  computes to 65.5 % — and the minimum rejects them by default. Lower the
  **Minimum efficiency to report** option (or switch AC output off) to see
  them.
- **Discharge efficiency with solar input** — the discharge family is
  measured against the battery's contribution to the output only
  (output minus input), so it reports `unknown` while the input covers the
  output and the battery is not net-supplying. It no longer reads as a
  solar-utilisation ratio.
- **Telemetry arrives in `0x0012` packets** over local TCP — parsed, not
  skipped.
- **Different data point IDs** — `ac_charging_power_ios` is ID 89 and
  `device_standy_times_as` is ID 90 on the E1000LFP (the E3800 family uses
  50/51). IDs are resolved via per-model overrides or the stored cloud TSL.
- **UPS mode is read-only** — firmware ignores write commands for
  `ups_status_hm`; exposed as a binary sensor, not a switch.
- **The device's internal remaining-time calculation is broken** — it computes
  charge/discharge time from a delta between AC input (which excludes
  passthrough) and AC output (which includes it). Treat reported times with
  skepticism; `65535` is the sentinel for "unknown".
- **Two payload shapes** — "host" packets (contain `host_packet_data_jdb`)
  report the host battery %; "overall" packets report the total SoC. When
  host data is present, `battery_percentage` mirrors the host value and is
  not treated as overall SoC.
- **Placeholder zeros** — settings-only/host-shape packets carry placeholder
  zeros for `voltage` and the aggregate/remaining-time fields; those never
  overwrite cached non-zero values. All other fields (component powers,
  current, temperatures, SoC, device status) always update, including
  legitimate zeros — matching the established behavior. A
  0.0 V battery voltage is always a placeholder.
- **Frozen totals on AC unplug** — the placeholder-zero guard above would
  otherwise keep `total_input_power` at its last charging value forever
  after the grid drops, which then poisons
  `wasted_power` (overshoots by the stale AC term) and the shut-down
  status inference (reports "charging" while discharging). Standalone
  units re-aggregate the totals from the live AC+DC components whenever
  the top-level total was not accepted in a poll. "Standalone" is decided
  by the device's own dp-39 `add_bat_status_hm` ("expansion pack
  attached") flag — **not** by `charging_pack_data_jdb` slot occupancy:
  the E1000LFP reports its internal pack slots with status 0
  ("no charge"), not 4 ("no connection"), so a slot-presence test
  misclassifies it and silently disables the repair. Before this fix the
  stale values only corrected on an integration reload (which clears the
  cache) — the reported hang.
- **Pack battery/status swap** — over local transport some packs report these
  two fields reversed; corrected automatically.
- **Zero-frame after shutdown** — a local/BLE frame with SoC 0, no input,
  no output and no remaining time right after shutdown is suppressed: the
  poll succeeds but the last-known-good values are kept.

## Troubleshooting

- **"BLE device not found in the Home Assistant bluetooth manager"** — the
  device is not currently visible to any connectable adapter or proxy. Check
  that the device is awake and advertising, and that your ESPHome proxy
  firmware is reasonably current.
- **All transports failed** — check the diagnostics download
  (Device page → ⋮ → Download diagnostics) for `link_quality_percent` and the
  redacted `last_error` (the last transport exception).
- **BLE through ESPHome proxies** — works via HA's managed bluetooth stack;
  do not pair the device with the host OS at the same time.
- **Efficiency sensors unavailable** — efficiency readings only compute
  during meaningful energy flow (≥5 W), and the discharge family
  additionally requires the battery to be net-supplying the output; idle,
  solar-covered and charging moments therefore have no discharge reading
  rather than a noisy ratio.

## Known limitations

- Local ENUM control writes (selects) use the standard type-2 value encoding
  on the wire (``key + sign/len header + magnitude``, matching the protocol's
  enum value encoding) and wait up to 8 s for the device's cmd-28726 write
  result — the frame the protocol treats as the write confirmation (the
  protocol's request response timeout is 8 s; it allows 30 s before giving
  up). A 28726 that rejects the value fails the write immediately; when a
  write is rejected
  or not acknowledged and account credentials are stored, it is
  automatically re-sent through the cloud REST API
  (``batchControlDevice``) and then verified by read-back. Without stored
  credentials an unanswered write is treated as unconfirmed and the
  read-back verification decides (some firmware may never send 28726); a
  rejected write surfaces as an error. Every write is verified by
  read-back: if the device does not confirm the new value within a few
  seconds, the entity reverts to the device-reported state and a warning is
  logged. The explicit **Route enum through the cloud connection** option
  forces the cloud route from the start.
- The dp89 (``ac_charging_power_ios``) value space is only partly verified:
  the p11vxg TSL maps enum indices 0–3 to 25/50/75/100 %, while some firmware
  revisions expect a raw percentage 0–100. The integration deliberately
  writes the TSL index; a firmware that expects percent would misread the
  value.
- Write results are correlated by the echoed packet id, matching the
  protocol: a cmd-28726 frame only confirms or rejects the write whose
  pktID it carries, and late results of earlier (timed-out) writes are
  ignored. This echo behaviour is **assumed from the protocol's write-result
  behavior; it has not been verified against a 28726 frame from live
  hardware.** If a firmware does not echo the pktID, a success-shaped
  28726 seen while a write waits becomes that write's tentative candidate
  and is accepted when its 8 s deadline expires; the decision is made per
  write, and the warning is logged once per session. A later rejection
  shape clears the candidate, so the write stays unconfirmed, and
  read-back verification remains the judge. The write still blocks the
  full 8 s window — what the tentative acceptance avoids is the
  unconfirmed outcome and the automatic cloud re-send, not the stall.
  Once a session has echoed a pktID, strict matching protects against
  stale results. A select service call can therefore take up to ~8 s
  locally and about a minute when the cloud fallback runs.
- Setups created with a cloud login store the manufacturer's TSL model on
  the entry (authoritative dp ids and enum specs); manual auth-key setups
  rely on the built-in per-model overrides (the `p11vxg` / E1000LFP mapping
  is pinned) and telemetry-based model detection. Other models fall back to
  the generic control set and defaults.
- The BLE datapoint push (cmd 28773) value encoding is defined by the
  protocol's read/write paths; pushed values are decoded locally. Polling
  stays the fallback, so a mis-parsed push cannot corrupt long-term state.
- Energy dashboard (kWh) sensors are not yet implemented.
- No cloud fallback transport for telemetry at runtime — the cloud is
  used for the one-time auth key fetch and TSL download, and for ENUM
  select writes (`batchControlDevice` REST call): automatically when a
  local write is rejected or not acknowledged and credentials are stored,
  or always when the "Route enum through the cloud connection" option is
  on. Value readbacks, switches and polling are always local.
- Signal strength shows the RSSI of the **last BLE advertisement**. While the
  keep-alive session holds the GATT connection the device cannot advertise,
  and Home Assistant's Bluetooth manager removes devices it no longer sees
  advertising from its history (unavailable sweep) — the sensor then honestly
  reads `unknown`, with the last received RSSI and its timestamp available as
  the `last_known_rssi` / `last_seen` attributes. In per-poll mode
  (keep-alive off, the default) the device advertises between polls —
  confirmed on the E1000LFP — and the value refreshes with each poll;
  connection RSSI itself is not exposed by the Bluetooth stack HA uses.
- Link quality counts successful polls **and** device pushes over any
  transport — with a Wi-Fi fallback configured, a dead Bluetooth link can
  still yield a steady 100 %. The `active_transport` attribute on the sensor
  (and the diagnostics download) shows which transport is currently carrying
  the data.

## Use cases

The examples below use `pecron` as the device slug; replace it with the slug
of your own device (for example `e1000lfp` or `f3000lfp`).

**Backup / UPS.** The station keeps critical loads alive during an outage —
the **UPS mode** binary sensor and **AC output** switch show the live state,
and the **Battery** sensor tells you how much runtime is left. Alert before
the battery drains so you can shed load:

```yaml
automation:
  - alias: "Pecron: low battery warning"
    trigger:
      - platform: numeric_state
        entity_id: sensor.pecron_battery
        below: 20
        for: "00:02:00"
    action:
      - action: notify.mobile_app
        data:
          message: "Power station battery below 20 %"
```

**Peak shaving / off-peak charging.** Charge during cheap hours (or when the
solar input is high) and drop heavy AC loads when the tariff peaks. The
switches are ordinary HA entities, so a time or price trigger is enough:

```yaml
automation:
  - alias: "Pecron: shed AC load at peak tariff"
    trigger:
      - platform: time
        at: "17:00:00"
    action:
      - action: switch.turn_off
        target:
          entity_id: switch.pecron_ac_output
```

**Solar self-consumption.** Watch the **DC input power** (solar/DC source)
and run DC loads only while the panels actually produce; the DC output
switch turns off automatically when production fades:

```yaml
automation:
  - alias: "Pecron: run DC loads on solar surplus"
    trigger:
      - platform: numeric_state
        entity_id: sensor.pecron_dc_input_power
        above: 200
        for: "00:05:00"
    action:
      - action: switch.turn_on
        target:
          entity_id: switch.pecron_dc_output
```

## Example automation

```yaml
automation:
  - alias: "Drop AC load when the battery is full"
    trigger:
      - platform: numeric_state
        entity_id: sensor.pecron_battery
        above: 95
    action:
      - action: switch.turn_off
        target:
          entity_id: switch.pecron_ac_output
```

## Development / testing

The integration ships a Home Assistant pytest harness
(`pytest-homeassistant-custom-component`, Python 3.14, matching current Home
Assistant tooling). The harness requires Python 3.14 or newer; use that
interpreter for the virtual environment. The integration tests import the
real integration modules; the standalone tool has its own stdlib suite (see
below).

```sh
python3.14 -m venv .venv
.venv/bin/pip install -r requirements_test.txt

# Full suite with the 100 % line coverage gate
.venv/bin/pytest tests -q --cov=custom_components.pecron_local \
  --cov-report=term-missing --cov-fail-under=100

# Lint and type checks
.venv/bin/pip install -r requirements_lint.txt
.venv/bin/ruff check .
.venv/bin/mypy custom_components/pecron_local tests
```

The threshold also lives in `[tool.coverage.report]` (`fail_under = 100`) in
`pyproject.toml`; branch coverage is deliberately not enforced — the
maintainer gate is 100 % of the integration's line statements.

`mypy` is permissive on purpose: strict typing is not claimed yet
(`quality_scale.yaml` marks the Platinum `strict-typing` rule exempt), so the
strict family (`disallow_untyped_defs`, `disallow_any_generics`, ...) stays
off. Both the integration and the test suite are nevertheless clean under the
documented command — the type sweep passes today and new annotation errors
fail it.

## Out-of-band provisioning tool

`tools/` contains a standalone, experimental command-line tool for binding and
Wi-Fi provisioning without Home Assistant (emergency use if the Pecron cloud
is ever unavailable); it also covers Pecron account registration and the
cloud-assisted binding path when that cloud is still reachable. It has its
own requirements, tests and documentation:
see [`tools/pecron_provision/README.md`](tools/pecron_provision/README.md).
It is not part of the integration, its test/coverage gate or the quality
scale.

## Removal

1. Remove the device from **Settings → Devices & Services → Pecron Local**.
2. Remove the integration from HACS (or delete the
   `custom_components/pecron_local/` folder).
3. Restart Home Assistant.
