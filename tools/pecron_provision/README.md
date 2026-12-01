# Pecron out-of-band provisioning tool (EXPERIMENTAL)

A standalone command-line tool that talks to a Pecron portable power station
over a **local Bluetooth adapter** — no Home Assistant, no ESPHome proxy, and
no Pecron cloud account required for its core purpose. It exists for one
emergency: **if Pecron's cloud ever disappears, you can still bind/provision a
device and export the credential the local Home Assistant integration needs.**

> **EXPERIMENTAL / UNVERIFIED.** The tool is built from the documented
> Pecron/Quectel protocol and the integration's protocol implementation, and has
> **never been validated against live hardware or a live cloud**. No physical
> Pecron device and no real account round trip were available while it was
> written. Every path is marked either *documented*, *speculative* or
> *unverified*. Treat it as a last-resort recovery tool, not a supported
> product.

---

## Part 1 — For non-technical users

### What this is for

Normally you add a Pecron station to Home Assistant by signing in with the
Pecron account so Home Assistant can fetch the device's secret "auth key"
from the cloud. If that cloud is ever shut down or unreachable, there is no
sign-in anymore.

This tool is the fallback. Run on a laptop with Bluetooth, it can:

1. find the device over Bluetooth,
2. ask the **device itself** to reveal or accept a credential,
3. export that credential as a file you can paste into Home Assistant's
   manual "auth key" setup form or keep as a backup.

It can also (optionally) use the Pecron cloud while it still exists: create a
real account, and perform the same cloud-assisted binding flow — the cloud
issues/records the device credential and the tool saves it.

### Creating a Pecron account with this tool (please read first)

`register` is a convenience for the cloud-assisted path, not a normal client
replacement. Unlike everything else in this tool it:

- **creates a real account on Pecron's servers** (or whichever vendor cloud
  the selected region uses) — there is no test/offline mode;
- **sends a real verification email** to the address you give;
- stores **nothing** locally unless you explicitly pass `--store-account
  FILE` (then the password is written to that file with `0600` permissions);
- requires you to type `--accept-terms` to acknowledge all of the above, and
  it refuses to run without that flag;
- sets no nationality/language/timezone by default, because other clients
  also omit them on the email-registration path you are using.

If the email address already has an account, the tool stops after the check
and tells you to log in with your existing password instead.

### Cloud-assisted binding (`cloud-bind`, please read first)

The cloud binding flow does not just talk to the device — it registers the binding
with the Pecron cloud. `cloud-bind` reproduces that:

- it logs in with an existing account (or a `--token` you already have), then
  binds over Bluetooth **and** calls the vendor's cloud bind endpoint;
- the device credential (auth key) is then either returned by the cloud or
  read back from the cloud device record and stored/masked like every other
  captured credential;
- when the cloud cannot produce a credential, the tool falls back to a
  plaintext `id9` from the device response if one is present (logged), and
  if the near-field reset credential is missing, empty or the fetch fails it
  continues with a plain `{id1:1}` bind exactly like the device protocol; pass
  `--require-reset-code` if you would rather abort in that case;
- it needs an account; if you do not have one, `register` can create it, but
  that is a real account (see above);
- it is entirely **unverified against the real cloud** — the request shapes
  come from the protocol, but no live call has been made from this
  tool.

### What you need

- A computer with a working Bluetooth adapter (Linux, macOS or Windows) and
  Python 3.11+.
- The folder that contains this README (`tools/pecron_provision/`) plus its
  parent `tools/` directory — you can **copy `tools/` anywhere**; it is
  self-contained and does not need Home Assistant or this repository.
- The power station **powered on and within a few metres**.
- The **device disconnected from any other client**. Only one client can hold
  a Bluetooth connection at a time.
- The device **not connected to Home Assistant** at the same time (stop the
  integration or use another computer/phone).
- For the Wi-Fi steps: a **2.4 GHz** Wi-Fi network (the device firmware does
  not support 5 GHz), and the Wi-Fi name/password.

### What to watch out for (please read)

- **Wi-Fi passwords can leave in plain text.** The older `28688` provisioning
  command sends the SSID and password **unencrypted over the air**. Anyone
  nearby with a Bluetooth sniffer can read them. Prefer the `28757` mode when
  you can (its v2 variant only obfuscates — see below), or use a guest network
  and change the password afterwards.
- **The binding code/auth key is the master key of your device.** Anyone who
  has it can control the device. The tool masks it when printing unless you
  pass `--reveal`, but the exported file contains it in full.
- **There may be no recovery if you lose the key.** Binding creates a
  credential with no Pecron cloud record. Unbinding/resetting without a
  vendor-issued certificate is **unverified** — the tool cannot promise it
  will work. Back up the exported file somewhere safe (and offline).
- **The Pecron cloud may rotate keys.** Do not bind the same device from both
  the client/cloud and this tool at the same time; a cloud "regenerateAuthKey"
  invalidates any locally exported key.
- **Keep other people off your Bluetooth during provisioning.** Binding and
  Wi-Fi provisioning are accepted from any nearby client, and the plaintext
  `28688` path exposes Wi-Fi credentials.
- **Do not run this while Home Assistant holds the device.** A held GATT
  session stops the device advertising and blocks a second connection.
- **`register` creates a real vendor account and emails a real address.** It
  refuses to run without `--accept-terms`, and it never stores the password
  unless you pass `--store-account FILE` (0600, plaintext).
- **`cloud-bind` uploads device bind material and your account token to the
  vendor cloud.** The device's `id3/id4/id5/id10` fields and your account are
  sent to Pecron's servers. If that is not acceptable, use `bind`/`wifi`
  instead (BLE only).
- This tool is **experimental**. If something behaves unexpectedly, stop and
  power-cycle the device before retrying.

### The short version

```sh
# 0. copy the tools folder somewhere and install its own dependencies
#    (never Home Assistant; needs Python 3.11+ and internet once)
cp -r /path/to/ha-pecron-local/tools ~/pecron-tools
cd ~/pecron-tools
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt     # Windows: .venv\Scripts\pip

# 1. find your device and note its Bluetooth address
./.venv/bin/python -m pecron_provision scan

# 2. bind it and export the credential (BLE only)
./.venv/bin/python -m pecron_provision bind \
    --address AA:BB:CC:DD:EE:FF --mode ble-only --reveal

# 3. save the printed key to a file with locked-down permissions
./.venv/bin/python -m pecron_provision key export \
    --out ~/pecron-key.json

# 4. (optional) now give it your Wi-Fi as well
./.venv/bin/python -m pecron_provision wifi \
    --address AA:BB:CC:DD:EE:FF --ssid "MyWiFi" --password "secret"
```

Then in Home Assistant add the integration manually and paste the exported
`binding_code_b64` as the auth key. If the integration cannot reach the
device over Wi-Fi afterwards, see *Recovery* below.

---

## Part 2 — Technical reference

### How to run it

The tool is a self-contained package: **copy the `tools/` folder anywhere**
(it does not read anything from this repository) and run it from that folder
with its own virtual environment. It never needs to be installed and never
touches Home Assistant.

```sh
# out-of-tree (the normal way; see "The short version" above for setup)
cd ~/pecron-tools
./.venv/bin/python -m pecron_provision --help

# development inside this repository (uses the repo venv; equivalent)
cd tools
../.venv/bin/python -m pecron_provision --help
```

Dependencies (`tools/requirements.txt`, installed into the tool's own venv):
**bleak** (BLE), **aiohttp** (cloud REST), **cryptography** (AES). None of
them is Home Assistant; the package contains no `homeassistant` or
`custom_components` import (verified by the smoke check).

Software-only self-test (fake scanner, no hardware, no network):

```sh
cd ~/pecron-tools
./.venv/bin/python -m pecron_provision.smoke
```

### Testing / validation

The full software-only validation suite lives in `tools/tests/` (stdlib
`unittest`, no extra dependencies): byte-exact protocol vectors, the
credential model, mode orchestration against a fake BLE client, the
standalone guarantee, and — when the integration source is present — a
vendored-protocol drift check. Nothing in it touches hardware or a network.

```sh
# out of tree (the tool's own minimal venv)
cd ~/pecron-tools
./.venv/bin/python -m unittest discover -s tests -t .

# development inside this repository (uses the repo venv)
cd tools
../.venv/bin/python -m unittest discover -s tests -t .
```

Every protocol and credential claim the tool makes, the software check
that pins it, and the behavior that remains hardware-unverified are mapped
in [VALIDATION.md](VALIDATION.md). **The suite validates bytes and
software logic only — it does not validate any device behavior.**

### CLI surface

```
pecron_provision [--version] <command> [options]

scan        [--timeout S] [--json]
probe       --address MAC [--key CODE] [--no-scan] [--scan-timeout S]
            [--read-timeout S] [--connect-timeout S] [--json]
login-test  --address MAC --key CODE [--connect-timeout S] [--json]
bind        --address MAC [--mode ble-only|bind-then-wifi|wifi-then-bind]
            [--key CODE] [--ssid S] [--password P] [--region na|eu|cn]
            [--url U] [--mcc N] [--duration S] [--pk PK] [--dk DK]
            [--scan-timeout S] [--legacy-code C] [--reset-code C]
            [--verify-login] [--timeout S] [--json]
wifi        --address MAC --ssid S [--password P] [--mode 28688|28757]
            [--key CODE] [--pk PK] [--dk DK] [--region na|eu|cn]
            [--url U] [--mcc N] [--duration S] [--reset-certificate C]
            [--timeout S] [--json]
unbind      --address MAC [--init | --id6 1|2] [--timeout S] [--json]
reset       --address MAC (--certificate C | --certificate-file F) [--timeout S]
enum-write  --dp N --value V [--local|--cloud]
            [--address MAC --key CODE] [--read-back] [--ack-timeout S]
            [--email E --password P|--password-stdin --pk PK --dk DK]
            [--region na|eu|cn] [--json]
cloud-info  --email E (--password P | --password-stdin) [--region na|eu|cn]
            [--auth-key PK DK] [--tsl PK] [--regenerate] [--json]
register    --email E (--password P | --password-stdin) --accept-terms
            [--code C] [--region na|eu|cn] [--nationality N] [--lang N]
            [--timezone N] [--privacy-version V --service-version V]
            [--store-account FILE] [--json]
cloud-bind  --address MAC --variant pure-bt|near-field
            (--email E --password P|--password-stdin | --token T)
            [--region na|eu|cn] [--pk PK] [--dk DK] [--device-name N]
            [--capabilities N]
            [--no-reset-code | --require-reset-code]   (near-field only)
            [--verify-login]
            [--timeout S] [--connect-timeout S] [--scan-timeout S] [--json]
key show    [--store FILE] [--address MAC] [--device-key DK] [--key CODE] [--reveal]
key export  --out FILE [--store FILE] [--address MAC] [--device-key DK] [--key CODE]
```

Common options on every data command: `--json` (machine output), `--verbose`
(debug logging), `--store FILE` (credential store, default
`~/.config/pecron_provision/credentials.json`), `--no-store`, `--reveal`
(do not mask secrets in output).

A credential `CODE` is 16 raw bytes, accepted as bare base64 (padded or
unpadded), 32 hex chars, or `hex:`/`base64:` prefixed.

### Provisioning modes

The modes mirror the documented binding-mode values:

| Mode | Provisioning mode | What happens | Needs cloud? | Wi-Fi password exposure | Credential source |
|---|---|---|---|---|---|
| `ble-only` | 1 (`bind`) | BLE connect → bind `28695` → read response | no | none | response `id9` (if present) |
| `bind-then-wifi` | 2 (`bindAndNetConfig`) | bind `28695`, then `28757` net config (session-encrypted when the bind returned `id9`, or with `--key`; otherwise the v2 public-key cipher) | no | encrypted session, or obfuscation only | `id9` from either response |
| `wifi-then-bind` | 3 (`netConfigAndBind`) | `28688` net config first, then bind `28695` | no | **plaintext** | `id9` from either response |
| `wifi --mode 28688` | — | net config only, pre-login | no | **plaintext** | `id9` |
| `wifi --mode 28757` + `--key` | — | login → `28757`, password in `id5` inside AES session | no | encrypted session | response `id9` (if present) |
| `wifi --mode 28757` (no key) | — | v2: password AES-obfuscated in `id13` with **public** advert keys | no | obfuscation only | response `id9` (if present) |
| `cloud-bind --variant pure-bt` | 1 (+ cloud) | `28695 {id1:1}` → `deviceBindingByPureBt` (id3/id4/id5/id10) → credential from cloud `deviceInfo.bindingCode`, else device `id9` | **yes** | n/a | cloud `bindingCode`, else device `id9` |
| `cloud-bind --variant near-field` | 1 (+ cloud) | `batchGetPureBtResetCredentials` → `28695 {id1:1, id7:resetCode}` → `deviceBindingByNearField` (id4/id10); a missing reset credential continues with `{id1:1}` unless `--require-reset-code` | **yes** | n/a | cloud `authKey`, else device `id9` |
| cloud-assisted (`enum-write --cloud`, `cloud-info`) | — | account login, device list, `getAuthKey`, TSL, `batchControlDevice` | yes | n/a | cloud `authKey` |

Binding mode 2 sends **28757** for the Wi-Fi step (not `28688` — that is
mode 3, whose second half is a cloud HTTP bind poll, not a second BLE
bind). In mode 3 the device reports scanning → connecting → cloud-authing
→ cloud-login → cloud-resting → cloud-binding through cmd `28692`; this
tool's BLE-only `bind` stops after the BLE steps, while `cloud-bind`
performs the cloud half explicitly.

Cloud-bind credential precedence (protocol-faithful): the cloud response is the
source of truth after a successful bind — `deviceInfo.bindingCode` for
`pure-bt`, `data.authKey` for `near-field`; a device `id9` in the `28695`
response is only the fallback when the cloud path yields no usable
credential (the protocol itself never reads `id9` on a cloud bind). Every
fallback is logged with its source.

### Account registration and cloud binding (technical)

All cloud user endpoints live under `<base_url>/v2/enduser/enduserapi/…`,
the mail endpoint under `<base_url>/v2/mail/enduserapi/v2/sendEmail`, and the
device endpoints under `<base_url>/v2/binding/enduserapi/…`. `<base_url>` is
the selected `--region` (`REGIONS` in `const.py`).

Registration (`register`, documented V1 path):

| Step | Method/endpoint | Body/params | Notes |
|---|---|---|---|
| Check | GET `/v2/enduser/enduserapi/checkEmailRegister` | query `email`, `userDomain` | response is declared as a boolean; a non-boolean `data` is rejected as malformed. `data == true` = **already registered** — documented only / inferred from the protocol error code `error_email_already_registered` and the boolean response type |
| Send code | POST `/v2/mail/enduserapi/v2/sendEmail` | form `email`, `emailType="1"`, `userDomain` | `emailType` 1 = register, 2 = reset password |
| Register | POST `/v2/enduser/enduserapi/emailPwdRegister` | form `code`, `pwd`, `email`, `random`, `userDomain`, optional `nationality`/`lang`/`timezone` | `pwd` = AES-CBC/PKCS5 of the password under key `MD5(random.upper hex)[8:24]` and IV = that block's `[8:16]+[0:8]`; **no `signature` field** (unlike login) |
| Register (consent) | POST `/v2/enduser/enduserapi/v2/emailPwdRegister` | JSON `registration JSON model`: `code`, `pwd`, `email`, `random`, `userDomain`, `agreementList` (privacy `protocolType` 1 + service `protocolType` 2) | only with `--privacy-version` **and** `--service-version`; exactly one of the two is rejected by both the CLI and the client API; the endpoint takes both consent versions |

The registration flow passes `null` for nationality/lang/timezone, so those
fields are omitted unless you pass the matching option. `register` never prints or
persists the password; `--store-account FILE` is the only (explicit,
0600, plaintext) persistence.

Cloud bind (`cloud-bind`; device binding):

| Variant | Steps | Cloud request body (JSON) | Signature | Credential source |
|---|---|---|---|---|
| `pure-bt` (V2) | `28695 {id1:1}` → parse `id2/id3/id4/id5/id10` → pure-BT bind endpoint → device-info endpoint | `encryptedBindingCode` (id3), `pk`, `dk`, `pwd` (`""`), `random` (id10), optional `deviceName`, `capabilitiesBitmask` (>0, string), `encryptedNewBindingSecret` (id4), `encryptedOldBindingSecret` (id5) | `SHA256(pk + dk + encryptedBindingCode + pwd + userDomainSecret)` | cloud device-info `bindingCode`, normalised as the UTF-8 bytes the protocol base64-encodes for login; device `id9` only as fallback |
| `near-field` (V3) | reset-credential endpoint → `28695 {id1:1, id7:resetCode}` → parse `id2/id3/id4/id10` → near-field bind endpoint | `pk`, `dk`, `pwd` (`""`), `random` (id10), optional `deviceName`/`capabilitiesBitmask`, `encryptedBindingSecret` (id4) | `SHA256(pk + dk + random + encryptedBindingSecret + userDomainSecret)` | response `data.authKey`; device `id9` only as fallback |

Every bind branch requires the `28695` reply to carry a non-null `id2 == 0`
result, `id3` (`encryptedBindingCode`), `id4` (new/near secret) and `id10`
(random), matching the protocol's null checks; a malformed reply is rejected
before any cloud call. `--no-reset-code` skips the reset-credential fetch,
mirroring provisioning mode 3 (a plain `28695 {id1:1}`); when the fetch runs
but returns no credential (or fails outright), the tool logs it and continues
with the same plain bind unless `--require-reset-code` is passed. The
V2 cloud response is `Unit` (no key), so the credential is read back from
the cloud record first, then the device response; a failed `deviceInfo`
fetch falls back the same way. The V3 response carries `authKey` directly.

Cloud registration/device endpoints are documented in [VALIDATION.md](VALIDATION.md)
with their protocol evidence and the parts that remain unverified.

Cloud response envelopes (`code`) use numeric coercion, so a numeric string
(`"200"`) is accepted exactly like a protocol integer; non-numeric codes are
business errors. Credentials (binding codes, auth
keys, `deviceInfo.bindingCode`) accept padded and unpadded base64 and 32-hex
forms; the tool retries base64 with padding restored before rejecting a
value.

### What is vendored vs standalone

| Component | Origin | Notes |
|---|---|---|
| `protocol/crypto.py`, `fields.py`, `framing.py`, `report.py`, `protocol/__init__.py` | **vendored copies** of `custom_components/pecron_local/protocol/` | header comment per file; imports rewritten to the vendored `const`; keep in sync manually |
| `const.py` | **vendored subset** of `custom_components/pecron_local/const.py` (TSL tables, `REGIONS`, BLE ids) | HA-only constants deliberately not copied |
| `provision.py` | standalone (new) | pure provisioning payloads/parsers, status tables, v2 password crypto, advertisement parser (also vendored from `custom_components/pecron_local/tsl.py`) |
| `ble.py` | standalone, **bleak only** | no HA bluetooth manager, no ESPHome proxy; plain `BleakClient` |
| `cloud.py` | standalone cloud client | standalone aiohttp session, no `async_get_clientsession`; user-registration and device-bind methods follow the Quectel protocol |
| `modes.py`, `cli.py`, `store.py`, `output.py`, `smoke.py` | standalone (new) | CLI, credential store (0600), smoke check |

### Packet / command tables

All ids are decimal; hex in parentheses. Some reply command ids are ambiguous
in the protocol constants and are matched **by echoed pktID with a tolerant
command filter** (see below).

| Command | Hex | Direction | Session | Payload | Response |
|---|---|---|---|---|---|
| `28688` | 0x7010 | host → device | **plaintext, pre-login** | `{id1: ssid, id2: password (omitted if empty), id11: WiFi pairing timeout (omitted when 0), id13: cloud/MQ URL, id12: MCC}` | requires `id4 == true` (no id2 shortcut); `id9` = bindingCode/authCode |
| `28689`/`28690`/`28696` | 0x7011/0x7012/0x7018 | device → host | plaintext | netconfig result / bind result; `id2` = result (0 ok); strings `id3/id4/id5/id10` = encrypted material; possibly `id9` = plaintext credential | — |
| `28692` | 0x7014 | device → host | plaintext | status push: `id10` status, `id11` error | — |
| `28695` | 0x7017 | host → device | plaintext | bind `{id1:1}`; legacy `{id1:1, id3: code}`; v2 `{id1:1, id7: resetCode}`; unbind `{id1:2, id6: 1\|2}` (1 = non-init, 2 = init flag); reset `{id1:3, id7: resetCertificate}` | `28690`/`28696` with `id2` result |
| `28722` → `28723` | 0x7032 → 0x7033 | host ↔ device | plaintext | empty IV request → random string in `id1` | — |
| `28724` → `28725` | 0x7034 → 0x7035 | host ↔ device | plaintext | login `id2` = `SHA256(hex(auth_key) + ";" + random)` | `id3` = result (0 ok, 2 unbound, else fail) |
| `28726` | 0x7036 | device → host | encrypted | write result: exactly `{id1: 0}` = success | — |
| `28727` | 0x7037 | host → device | plaintext | empty keep-alive ping; not sent within 2.5 s of any other write | `28728` echo |
| `28729` | 0x7039 | host → device | encrypted | heartbeat config `{id1: 30, id2: 1}`, once after login | echoed config result |
| `28757` | 0x7055 | host → device | encrypted session **or** v2-obfuscated | `{id1: ssid, id5: password, id6: MCC, id7: URL, id11: resetCertificate?}`; v2 variant emits protocol order `{id1: ssid, id13: AES-CBC/PKCS5 password, id6: MCC, id7: URL, id11?}`, key=`SHA256(pk+dk)[0:16]`, iv=`SHA256(pk+dk)[16:32]` | `28758`: `id12 == false` means refused |
| `28758` | 0x7056 | device → host | — | netconfig v2 result | — |

`id9` is the only plausible **cloud-free** credential source: the plaintext
binding code/auth code the device may return on `28688`/`28690`. The tool
normalises it from raw 16 bytes, base64 or 32-hex, stores it and can display
it masked or with `--reveal`.

### Status / error codes (cmd 28692)

`id10` status — **verified against the protocol**:

| Value | Meaning |
|---|---|
| 16 | scanning |
| 32 | connecting |
| 48 | cloud authing |
| 64 | cloud login |
| 80 | cloud resting |
| 96 | cloud binding |
| 0xFFFE | success |
| 0xFFFF | fail |

`id11` error — **documented only**: these four codes come from the protocol
notes; no independent reference confirms them. They are kept purely for human
diagnostics (no decision logic depends on them) and unknown values always
print numerically:

| Value | Meaning |
|---|---|
| 257 | connect failed |
| 259 | wrong password |
| 262 | DHCP failed |
| 265 | no internet |

### Timeouts

| Operation | Host budget | Source |
|---|---|---|
| `28688` net config response | **120 s** | protocol budget |
| `28757` net config response | **60 s** | protocol budget |
| bind / unbind / reset response | 60 s / 30 s / 30 s | tool defaults (configurable) |
| local enum write `28726` result | 5 s | tool default (the integration waits 8 s; the protocol allows 30 s) |
| GATT connect (incl. find advertisement) | 30 s | tool default |
| cloud REST request | 15 s | integration default |

### Reply matching and command-id ambiguity

The protocol correlates a reply with the pending request by the **echoed pktID**.
The protocol constants disagree on the bind response id (`28690` vs
`28696`), the `28688` response id is not confirmed (`28689`/`28690`), and
`28758` is shared with the v2 net-config result. The tool therefore:

1. matches primarily on `packet_id == sent pktID` with a **tolerant command
   filter** (it accepts any of the candidate response ids), and
2. if the wait expires with exactly one tolerated-command frame whose pktID
   differed, accepts it with a warning (devices that do not echo pktID).

Frames observed while waiting (`28692` status, heartbeats, time-sync) are
reported by `observe` and the device's `28773` pushes / `28768` time-syncs are
auto-ACKed/answered once a session is established.

### Unverified / speculative list

Everything below is **not validated against live hardware**:

1. **Host-supplied `id3` bind** (`bind --legacy-code`) — the field
   type/meaning is unknown.
2. **Plaintext `id9` availability** — the make-or-break unknown. Devices may
   derive the credential server-side and return only encrypted material
   (`id3/id4/id5/id10`), leaving nothing cloud-free to export.
3. **Cloud-free LAN 6607** — after provisioning, the station's local TCP
   server is expected to accept the exported key, but that has not been
   demonstrated end-to-end with only out-of-band credentials.
4. **`unbind` / `reset` without a vendor certificate** — the unbind `id6`
   mapping (1 = non-init, 2 = init flag) is verified against the protocol,
   but the firmware-side *meaning* of the flag is unverified;
   `reset --certificate` only works with a real vendor-issued certificate.
5. **Reply command ids** — the `28690`/`28696`/`28689` ambiguity and the
   `28688` response id.
6. **`dp89` value space** — for `ac_charging_power_ios` the TSL says enum
   index 0–3 = 25/50/75/100 %, an older protocol revision says raw percent; the tool
   writes the raw `--value` you give it.
7. **v2 password derivation** — `SHA256(pk + dk)` with pk/dk taken as the
   advertised ASCII/hex strings; no live device has confirmed the exact
   concatenation or the AES-CBC/PKCS5 layout.
8. **MCC defaults** — the tool uses US/DE/CN country codes per region when
   `--mcc` is not given; the client derives MCC from the phone.
9. **Advertisement parsing** — this tool follows the Quectel protocol's
   little-endian flag combination, which can differ from the integration's
   documented big-endian reading for adverts whose key has a trailing zero or
   needs uppercasing; the tool has never scanned a live device itself. See
   `VALIDATION.md`.
10. **`batchControlDevice` form fallback** — the primary JSON body mirrors the
    protocol; the form-encoded fallback (`json`, `cacheTime=86400`, `isCache=2`,
    `isCover=2`, `dataFormat=2`, `type=2`) is unverified.
11. **The whole cloud user API** (`register`) — endpoints, field names and
    crypto are verified against the Quectel protocol, but no
    live request has been made from this tool: the send-email endpoint may
    require additional client metadata, and the `checkEmailRegister` boolean
    semantics are **documented only / inferred** (protocol error code plus the
    boolean response type), not verified against the server.
12. **Cloud device binding** (`cloud-bind`) — request paths, JSON field names
    and SHA256 signatures are verified against the protocol, but
    server acceptance is not. The device-info `bindingCode` semantics (whether
    it is the raw 16-byte key text, base64 or hex) are inferred; the tool tries
    the protocol's raw-UTF-8 interpretation first and then base64/hex. Whether
    `authKey` is always issued on a near-field bind is unverified.
13. **Reset credentials** — the reset-credential fetch and the
    `28695 {id1:1, id7:resetCode}` ordering are verified against the protocol;
    whether the server returns `resetCredentials` for a given
    device/account is not. When it does not, the tool falls back to a plain
    bind like the protocol (`--require-reset-code` aborts instead). The
    reset-code selection prefers a pk/dk-matching `successList` entry and
    otherwise takes the **last** successful entry; that pk/dk-first difference
    is deliberate and tested.

### Credential store and export

- Captured credentials are stored at `~/.config/pecron_provision/credentials.json`
  (override with `--store`), directory `0700`, file `0600`, plaintext JSON.
- `key show` masks the middle of the key by default; `--reveal` shows it.
- Response material (`id3/id4/id5/id9/id10/id13`) is masked in text output,
  and the TTLV field-debug lines replace every BYTES value with a length
  placeholder, unless `--reveal` is set. `--verbose` never dumps raw
  frames, so no credential material reaches the console by default.
- `key export --out FILE` writes the full credential with `0600` permissions
  (or prints to stdout with `--out -`).
- The exported `binding_code_b64` is exactly what the Home Assistant
  integration's manual auth-key setup expects (Login password =
  `Base64(binding_code)`, AES key = raw 16 bytes).
- `--no-store` keeps the credential out of the store and only prints it
  (masked unless `--reveal`).

### Troubleshooting / recovery

| Symptom | What to do |
|---|---|
| `scan` finds nothing | Check the Bluetooth adapter is on and not blocked (`rfkill`), keep the device awake, close any other client, move closer, re-run with a longer `--timeout`. |
| `not found` on connect | The device stopped advertising (another client holds it, or it went to sleep). Press a button/wake it, disconnect the other client and Home Assistant, retry. |
| `login rejected (result=1)` | Wrong binding code, or the client/cloud rotated it (`regenerateAuthKey`). Re-run `bind`/`wifi` to capture a fresh one. |
| `device is not bound (result=2)` | The device has no credential yet — run `bind` first. |
| Bind times out | Firmware may not implement `28695` reply; re-run, try `bind-then-wifi` (some firmware only answers after net config), and watch for `28692` status lines. |
| No `id9` in the response | The most likely failure mode: the credential may be cloud-derived only (see unverified #2). The bind itself may still have succeeded; try `login-test` with the key from your first export, and keep the cloud route (`cloud-info --auth-key PK DK`) as fallback while it exists. |
| Wi-Fi provisioning fails with `wrong password` (259) | 2.4 GHz network only; check the password, keep the phone hotspot/AP in range during provisioning, retry. `no internet` (265) usually means the credentials were accepted but the network has no route. |
| Device unreachable after a bad bind | Power-cycle the station and retry. `unbind`/`reset` are unverified; if the device refuses both, another client (if still available) or a vendor certificate is the only supported escape. |
| Lost the exported key | If the credential store still has it, `key export`; if not, there is no known software-only recovery — prevent this by keeping the offline backup. |

### Safety notes for advanced users

- Prefer `wifi --mode 28757 --key CODE` over `28688`: the session path keeps
  the Wi-Fi password inside the AES session.
- The v2 `28757` variant is **obfuscation only** — the AES key/IV are derived
  from the public advertisement (`pk`/`dk`), so the password is effectively
  readable by anyone who recorded the advert and the frame.
- `cloud-info --regenerate` **rotates** the device key and invalidates any
  existing client credential; use it only when deliberately re-keying.
- Never commit the credential store or exports to a repository; the store and
  export permissions (`0600`) are the only default protection.
