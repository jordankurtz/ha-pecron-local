# Software-only validation — what is checked, and what is not

**No hardware was available. Nothing in this document is a hardware
validation.** Every claim below is labelled either *software-validated*
(the property is pinned by an automated test against the protocol) or
*unverified* (it can only be confirmed against a real device). The tool
itself remains EXPERIMENTAL; see the warnings in `README.md`.

The evidence used by the suite is:

- the TTLV wire rules as implemented in
  `pecron_provision/protocol/fields.py` (`(id << 3) | type`; type-2 meta
  `(neg << 7) | (decimals << 3) | (len - 1)` + big-endian magnitude;
  type-3 `u16` length + bytes),
- exact byte shapes defined by the Pecron/Quectel protocol (notes in the comments of `provision.py` and `protocol/crypto.py`),
- the command/status/timeout tables in `pecron_provision/README.md`
  (from the same protocol),
- the integration's protocol package (`custom_components/pecron_local/protocol/`),
  which is the implementation these files are vendored from.

## How to run the suite

```sh
# from the repository root
cd tools
../.venv/bin/python -m unittest discover -s tests -t .

# the pre-existing software-only smoke check (fake scanner, no network)
../.venv/bin/python -m pecron_provision.smoke
```

The suite lives in `tools/tests/`, uses only the standard library plus the
tool's own `requirements.txt` dependencies, and never opens a network
socket or a Bluetooth adapter. It runs 223 tests in the repository; the 8
vendored-drift tests compare the tool's protocol copies against the
integration's implementation. The cloud client suite drives
``CloudClient`` through a fake in-process aiohttp session; no HTTP request
is made.

The suite is also mutation-checked on an out-of-tree copy. The final
post-fix run injects 36 string-exact faults and kills all 36. That set
covers: the original fidelity/remediation faults (secret redaction,
heartbeat, mode mapping, v2 field order, 28688/28758 acceptance, unbind
semantics, identity header), the cloud-assist fidelity mutants (signature field
order for PureBt and NearField, endpoint paths, a JSON body field name, the
registration MD5-derived AES key slice, the V3 reset-code condition and
payload, the near-field reset-code gate, and a genuine reordering that
moves the `batchGetPureBtResetCredentials` fetch after the `28695`
request), the follow-up audit's adversarial set — including the six that
survived the pre-fix suite (one-sided consent, missing-`id4` material,
missing-`id2` rejection, id9/authKey precedence, pk/dk reset-code
filtering, authKey parse form) — and new pins for the fixes: numeric coercion
of the code, non-boolean `checkEmailRegister` data, the unpadded-base64
retry, the pure-BT flag validation, the V1 plain-bind fallback (both the
empty and the failed fetch), and the pure-BT cloud-first precedence. The
check is a scratch-copy procedure, not part of the committed suite.

## Fidelity notes

These are places where the tool deliberately follows the Quectel protocol
(protocol wins over docs and over the integration) or where a claim rests
on weaker evidence:

- **Advertisement flags (protocol vs doc/integration).** The tool combines the
  two on-air flag bytes **little-endian**, exactly like the protocol decoder
  (little-endian flag combination). The integration deliberately keeps the
  big-endian reading (flags 0x0714); on that advert the two readings only
  disagree on the dk *case* (protocol LE sets bit 12 and uppercases; the
  integration normalizes case itself), so both work. For an advert whose dk ends in a zero, the readings disagree
  on trimming and the tool intentionally follows the protocol. This divergence
  is confined to ``provision.parse_quec_advertisement``; the integration is
  unchanged. Pinned by
  ``AdvertisementVectors.test_flags_pair_is_combined_little_endian`` and
  ``..._test_flags_bit_twelve_uppercases_from_the_second_byte``.
- **28692 `id11` error codes are documented only.** 257/259/262/265 appear
  only in the protocol notes and are not independently confirmed (the status
  table itself is verified against the protocol). They are kept
  for diagnostics only and no decision logic uses them.
- **Identity header.** The client sends
  ``[<model>][<manufacturer>][<device>][<client>]``; the exact client build
  values are unavailable, so the tool sends its own truthful identity in
  that shape (``[pecron_provision][standalone][python<M.m>][<version>]``),
  overridable with ``PECRON_CLIENT_INFO``. No client values are invented.
- **Unbind `id6`.** The wire mapping (1 = non-init, 2 = init flag) is
  verified against the protocol; the firmware-side meaning of
  the flag remains unverified.
- **`checkEmailRegister` boolean semantics are documented only / inferred.**
  The response type (boolean) is verified against the protocol, but the
  "true = already registered" meaning rests on the
  protocol error code ``error_email_already_registered``; it is not verified
  against a server. The tool rejects a non-boolean ``data`` rather than
  coercing it to False.
- **Reset-code selection.** The reset-info fallback keeps the *last*
  successful ``successList`` entry with no pk/dk filtering; the tool prefers
  a pk/dk match first (the request carries one device) and otherwise takes
  the last successful entry. That deliberate difference is pinned by a
  multi-entry test.
- **`getAuthKey` vs `regenerateAuthKey` transport.** ``regenerateAuthKey``
  is verified against the protocol as a POST with ``pk``/``dk``
  query parameters and no body. ``getAuthKey`` is **documented only** with
  respect to the protocol and keeps the integration's documented
  form-body shape.
- **Credential precedence.** On a successful cloud bind the cloud
  credential wins (``deviceInfo.bindingCode`` for pure-BT, ``authKey`` for
  near-field); a device ``id9`` is only the logged fallback. The protocol never
  reads ``id9`` on a cloud bind, so id9-first would be wrong.

## Software-validated claims

| Claim | Check (test module / class) | Evidence |
|---|---|---|
| TTLV tag/value rules: `(id<<3)|type`, NUM meta + minimal magnitude, BYTES u16 length | `test_protocol_vectors` / `TtlvRoundTrips`, `WriteResultVectors` | Hand-derived from `protocol/fields.py`; the protocol's `dp89 index 3` shape `02 CA 00 03` is frozen |
| `28695` bind v1 `{id1:1, id3:code}` | `BindPayloadVectors.test_legacy_bind_carries_id3_bytes` | `provision.build_bind_legacy` docstring (client builder exists, no caller in the documented protocol) |
| `28695` bind v2 `{id1:1, id7:resetCode}` | `BindPayloadVectors.test_v2_bind_carries_id7_reset_code` | `provision.build_bind_v2` docstring |
| `28695` unbind `{id1:2, id6:2 if init flag else 1}` (never 0) | `BindPayloadVectors.test_unbind_non_init_sends_id6_one`, `.test_unbind_is_init_sends_id6_two` | the unbind command; the firmware-side *meaning* of the flag stays unverified |
| `28695` reset `{id1:3, id7:certificate}` | `BindPayloadVectors.test_reset_carries_id7_certificate` | `provision.build_reset` docstring |
| `28688` `{id1:ssid, id2:pwd?, id11:timeout?, id13:url, id12:mcc}` incl. id2 omitted when password empty and id11 omitted when the timeout is not positive | `NetconfigVectors.test_28688_full_payload/_omits_id2/_omits_id11_when_duration_not_positive` | `provision.build_netconfig_28688`; the net-config command rules |
| `28757` `{id1:ssid, id5:pwd, id6:mcc, id7:url, id11?}` | `NetconfigVectors.test_28757_session_payload/_appends_optional_id11` | `provision.build_netconfig_28757`; README command table row `28757` |
| `28757` v2 variant puts the password in `id13`, AES-CBC/PKCS#7, key/IV = `SHA256(pk+dk)[0:16]/[16:32]` | `NetconfigVectors.test_v2_cipher_key_iv_and_ciphertext` | `provision.v2_password_cipher` / `v2_encrypt_password` docstrings; ciphertext independently cross-checked with `openssl enc -aes-128-cbc` (PKCS#7) |
| `28726` write result: success is exactly one NUM `id1 == 0`; any other shape is a rejection; other cmds return None | `WriteResultVectors` (6 tests) | `protocol/report.py` `parse_write_result` docstring (the write-result parser) |
| `28692` status mapping (16/32/48/64/80/96, 0xFFFE success, 0xFFFF fail) verified against the protocol; `id11` error names 257/259/262/265 **documented only** (diagnostics only, no decision logic) | `StatusVectors` (4 tests), `test_protocol_vectors` / `NetconfigResponseVectors` | the status table; the error names come from the protocol only (see Fidelity notes) |
| TTLV decode round-trips, sign/decimal shifts, BOOL/BYTES items, truncation stops cleanly | `TtlvRoundTrips` (7 tests) | `protocol/fields.py` parser semantics (integration implementation) |
| Frame layout `AA AA | len | crc8 | pktID | cmd | payload`, checksum, byte stuffing, partial-stream extraction | `FramingVectors` (4 tests) | `protocol/framing.py` `build_packet` (integration `tests/test_framing.py` mirrors the same vectors); framing rule |
| Login digest `SHA256(hex(raw_binding_code) + ";" + random)`, sent as id2/type3 | `test_credential_model` / `LoginDerivation` | `protocol/crypto.py` `build_login_payload` docstring: the login request carries TTLV id 2, type 3, with the digest; the login response parser reads id3; passwords are `Base64(binding_code)` |
| The binding code is exactly 16 raw bytes; base64/hex/raw forms accepted (padded or unpadded), every other length rejected | `BindingCodeValidator` (9 tests) | `provision.parse_binding_code` / `normalize_binding_code`; `protocol/crypto.py` `AUTH_KEY_BYTES` |
| Secret masking by default, `--reveal` opt-in, store/export files 0600 (dir 0700); text output masks response materials and replaces BYTES field-debug values with a length placeholder (also under `--verbose`) | `SecretMasking`, `CredentialStore`, `KeyCli`, `test_modes_orchestration` / `SecretRedaction`, `test_ble_exchange` / `PktIdMatching.test_bad_checksum_frames_are_dropped_without_dumping_them` | `store.write_private`; `provision.field_debug_lines` / `display_material`; README "Credential store and export" |
| `bind` modes follow the protocol's `binding mode`: `ble-only` = 28695; `bind-then-wifi` = 28695 then 28757 (provisioning mode 2); `wifi-then-bind` = 28688 then 28695 (aborts if refused, provisioning mode 3); 120 s/60 s/60 s budgets | `test_modes_orchestration` / `BindOrchestration` | the bind-then-net-config and net-config-then-bind flows; `modes.py` ordering and timeout constants |
| `wifi` modes: `28688` plaintext; `28757 --key` logs in and sends encrypted; `28757` without key sends the v2 id13 cipher; 28758 refusal exits 1 | `WifiOrchestration` (6 tests) | `modes._send_netconfig_28757`; README mode table |
| `28692` status pushes observed and rendered during waits (scanning → … → success, fail + wrong password) | `BindOrchestration.test_status_frames_are_observed_during_waits`, `WifiOrchestration.test_status_transitions_include_wrong_password_failure` | `modes._status_observer`; status table |
| Reply matching by echoed pktID, tolerant command filter, single mismatched-pktID fallback, ambiguous/timeout errors; corrupt frames are dropped without dumping their bytes | `test_ble_exchange` / `PktIdMatching` (9 tests) | `ble.QuecClient` docstring; README "Reply matching and command-id ambiguity" |
| Writes are chunked at `mtu - 3` | `PktIdMatching.test_writes_are_chunked_at_mtu_minus_three` | `ble._write_frame` docstring (the GATT write rule) |
| Session replies are AES-decrypted and flagged; plaintext status frames survive; login 0/2/other results; IV extraction | `SessionCrypto` (6 tests) | `ble.QuecClient._decrypt`, `login`; `protocol/crypto.py` `derive_iv` |
| Device 28773 pushes are ACKed and 28768 time-sync requests answered (encrypted 28769) | `AutoResponses` | `ble.QuecClient._auto_respond`; `protocol/report.py` `build_time_sync_payload` |
| The tool has no `homeassistant`/`custom_components` import statement anywhere under `tools/`; the package and CLI import and run in a subprocess with those absent; `requirements.txt` is HA-free | `test_standalone` (4 tests) | `tools/requirements.txt`; `smoke.py` |
| The vendored `protocol/` copies have not drifted from the integration's implementation (constants, TTLV, framing, crypto, report parsing, TSL blob) | `test_vendored_drift` (8 tests, in-repo only) | "VENDORED COPY" headers; side-by-side imports of both packages |
| The QUEC advertisement parser follows the protocol's little-endian flag combination (and accepts the protocol's 10-byte on-air minimum) | `test_protocol_vectors` / `AdvertisementVectors` | the little-endian flag combination, incl. the ``< 12`` reconstructed-length check; integration `tests/helpers.py` `SAMPLE_ADV` (synthetic sample, not from this tool) |
| `28688` requests omit `id11` when the timeout is not positive and always require an `id4 == true` response (no `id2` shortcut); `28758` is refused only on `id12 == false` | `NetconfigVectors.test_28688_omits_id11_when_duration_not_positive`, `NetconfigResponseVectors` | the net-config command rules and response checks |
| `28757` v2 field order is the protocol's `id1, id13, id6, id7, id11` | `NetconfigVectors.test_28757_v2enc_puts_cipher_in_id13` | the v2 net-config field order |
| Login sends the protocol's 28729 heartbeat config `{id1:30, id2:1}` once; 28727 pings are skipped within the 2.5 s quiet window | `test_ble_exchange` / `Heartbeat` (3 tests), `BleModuleConstants.test_session_command_ids` | the heartbeat config; integration transport `_heartbeat_loop` |
| Cloud login crypto (MD5 key, `last 8 || first 8` IV), login/JWT parsing, fallback domain retry, authKey/regenerate, TSL and batchControlDevice JSON/form requests | `test_cloud_client` (54 tests, fake aiohttp session, no network) | `cloud.py` login crypto helpers; the protocol's form-encoded login and JSON batch body |
| `checkEmailRegister` GET shape (`email`, `userDomain`), strict boolean `data` (non-boolean raises) and `true` = already registered | `test_cloud_client` / `CheckEmailRegister` (6 tests) | the email-check endpoint (GET query params, boolean response type); the already-registered meaning is **documented only / inferred** from the protocol error code `error_email_already_registered` |
| Envelope `code` is coerced using the protocol's numeric coercion, so a numeric string `"200"` succeeds (register and bind helpers) | `test_cloud_client` / `CheckEmailRegister.test_string_business_code_is_coerced_to_int`, `RegisterByEmail.test_string_business_code_is_coerced_to_int`, `DeviceInfo.test_string_business_code_is_coerced_to_int` | numeric coercion of `code` |
| `regenerateAuthKey` is a POST with `pk`/`dk` query params and no body; `getAuthKey` keeps the documented form body | `test_cloud_client` / `AuthKey.test_regenerate_uses_query_params_on_the_rotate_endpoint` | the auth-key endpoint with query parameters; `getAuthKey` is absent from the protocol |
| One-sided consent (`privacy_version` xor `service_version`) raises at the client API level too, before any request | `test_cloud_client` / `RegisterByEmail.test_one_sided_consent_is_rejected` | the email-registration endpoint builds a two-entry `agreementList`; CLI enforces the same pairing |
| Registration email code uses `POST /v2/mail/enduserapi/v2/sendEmail` form `email`, `emailType="1"`, `userDomain` | `test_cloud_client` / `SendRegisterEmailCode` (3 tests) | the email-send endpoint with type 1; the legacy `/enduserapi/sendEmailRegisterCode` has no protocol caller |
| `emailPwdRegister` form body `code/pwd/email/random/userDomain` (+ optional id strings), AES-CBC/PKCS5 `pwd` under `MD5(random)[8:24]` with the swapped-halves IV, and **no** `signature` field | `test_cloud_client` / `RegisterByEmail.test_form_body_crypto_and_no_signature`, `.test_optional_ids_are_sent_as_strings` | the email-registration endpoint (form body, optional ids only when non-null); optional ids are passed as null; the AES key and IV are MD5-derived |
| Consent registration uses `POST /v2/enduser/enduserapi/v2/emailPwdRegister` with `registration JSON model` JSON incl. `agreementList` protocolType 1/2 | `RegisterByEmail.test_v2_consent_uses_the_json_register_params` | the email-registration endpoint (JSON body); `registration JSON model` JSON fields |
| `batchGetPureBtResetCredentials` JSON array `[{pk,dk}]`; parses `successList`/`failList` entries `{pk,dk,resetCredentials,msg}` | `test_cloud_client` / `ResetCredentials` (4 tests) | the reset-credential endpoint and response |
| `deviceBindingByPureBt` JSON fields and `SHA256(pk+dk+encryptedBindingCode+pwd+secret)` signature; optional fields omitted when empty/0 | `BindPureBt` (5 tests) | the pure-BT bind endpoint (field order/conditions); lowercase SHA-256 hex |
| `deviceBindingByNearField` JSON fields, `SHA256(pk+dk+random+encryptedBindingSecret+secret)` signature, `data.authKey` returned | `BindNearField` (3 tests) | the near-field bind endpoint and response |
| `deviceInfo` GET `pk`/`dk` returns the device-info response record (incl. `bindingCode`) | `DeviceInfo` (2 tests) | the device-info endpoint |
| 28695 cloud-bind material mapping: `id2` result, `id3` encryptedBindingCode, `id4` new/encrypted secret, `id5` old secret, `id10` random | `test_credential_model` / `CloudBindMaterial` (5 tests) | the device binding step via TTLV item ids (not position) |
| `cloud-bind` order: reset-credential fetch (V3) before `28695 {id1:1, id7:resetCode}`, cloud bind after; V2 sends `{id1:1}`; `--no-reset-code` mirrors `provisioning mode 3`; a missing, empty or failed reset credential continues with a plain bind like the reset-info fallback, while `--require-reset-code` aborts; `--no-reset-code`/`--require-reset-code` are rejected for pure-BT; credential precedence is cloud-first (`deviceInfo.bindingCode`/`authKey`) with a logged `id9` fallback (a failed `deviceInfo` fetch also falls back); device rejection and missing `id2`/`id3`/`id4` abort before the cloud call; reset-code selection prefers pk/dk then the last success entry | `test_modes_orchestration` / `CloudBindOrchestration` (26 tests, fake BLE + fake cloud shared event log) | the device binding step and reset-info fallback (null-check abort and catch-and-continue), the pairing command builder and request builder; pins the required ordering |
| Unpadded base64 credentials (22-char 16-byte form) are padded and accepted in `parse_binding_code`/both normalisers | `test_credential_model` / `BindingCodeValidator.test_unpadded_base64_is_padded_before_decoding` | standard base64 always pads; the retry is a cheap interop allowance |
| `register` flow: check → send code → register; already-registered abort; `--accept-terms` gate; paired consent versions; password never printed; `--store-account` is the only persistence and writes 0600 | `test_modes_orchestration` / `RegisterOrchestration` (10 tests) | `modes.run_register` / `_store_account`; secret-redaction assertions; the check→send ordering follows the protocol registration flow (see Fidelity notes) |

## Hardware-unverified / speculative

Everything below is **not** validated against a live device; the software
tests only pin the bytes the tool sends, never how firmware reacts.

1. **Host-supplied `id3` bind** (`bind --legacy-code`) — no caller is documented for the
   builder; the field type/meaning is unknown.
2. **Plaintext `id9` availability** — the make-or-break unknown. Devices
   may derive the credential server-side and return only encrypted
   material (`id3/id4/id5/id10`), leaving nothing cloud-free to export.
   The tests only cover the parser's handling of each plausible shape.
3. **Cloud-free LAN 6607** — after provisioning, the station's local TCP
   server is *expected* to accept the exported key, but no end-to-end run
   with only out-of-band credentials has been demonstrated.
4. **`unbind` / `reset` without a vendor certificate** — the unbind `id6`
   mapping (1 non-init / 2 `init flag`) is protocol-verified but the firmware-side
   *meaning* of `init flag` is not, and `reset --certificate` only works with
   a real vendor-issued certificate; only the request byte shapes are
   tested.
5. **Reply command ids** — the `28690`/`28696` bind ambiguity and the
   unconfirmed `28688` response id (`28689`/`28690`); the tests prove the
   tolerant matching logic, not which id firmware actually sends.
6. **`dp89` value space** — the live TSL says enum index 0–3 =
   25/50/75/100 %, an older protocol revision says raw percent; the tool writes the
   raw `--value` it is given (the `02 CA 00 03` shape is only the encoding).
7. **v2 password derivation** — `SHA256(pk + dk)` over the advertised
   ASCII/hex strings and the AES-CBC/PKCS#7 layout are protocol-defined;
   no live device has confirmed the exact concatenation.
8. **MCC defaults** — `--region` implies US/DE/CN country codes
   (`REGION_DEFAULT_MCC`); the client derives MCC from the phone's network.
9. **Cloud user API acceptance** (`register`) — every endpoint, field name
   and crypto primitive is verified against the protocol, but no live registration has
   been made from this tool. The server may require additional client metadata
   (the tool sends truthful identity/random headers), and
   `checkEmailRegister == true` is verified only in the protocol, not against
   the server response.
10. **Cloud bind acceptance** (`cloud-bind`) — request paths, JSON field
    names and signatures are verified against the protocol; server acceptance, whether
    `deviceInfo.bindingCode` is really the raw credential text (INFERRED
    from the protocol's login credential handling), and whether `authKey` is
    always issued by a near-field bind are not.
11. **Reset-credential availability** — the
    `batchGetPureBtResetCredentials` → `28695 {id1:1, id7:resetCode}`
    ordering is verified against the protocol; whether the server hands out
    `resetCredentials` for a given account/device is not. When it does
    not, the tool continues with a plain `{id1:1}` bind like the protocol's
    reset-info fallback (or aborts with `--require-reset-code`); only the
    fallback's shape is tested, never a server's answer.

Additional consequences of the same lack of hardware evidence:

- **No flow is proven end to end.** Orchestration tests use fake BLE and
  fake cloud clients; a real device or server may reject payloads or stay
  silent at any step.
- **Advertisement parsing by this tool** is vendored and unit-tested
  against one example advertisement, but the tool's own scan/connect path
  has never seen a device.
- **Cloud-assisted paths** (`cloud-info`, `enum-write --cloud`, `register`,
  `cloud-bind`) are covered at the crypto and request-shape level by
  `test_cloud_client` (fake session) and the orchestration tests, but no
  live cloud round trip has been validated. `regenerateAuthKey` is
  verified against the protocol (POST with `pk`/`dk` query
  params and no body); the `getAuthKey` endpoint used by the integration
  remains documented only (not found in the protocol this tool was built
  from) and keeps the documented form-body shape. The exact nationality/timezone/language list
  endpoints (`/v2/enduser/enduserapi/getNationalityList`, `getTimezoneList`,
  `getLanguageList`, GET) were located in the protocol but have no caller in the
  protocol's email-registration path and are not implemented.
