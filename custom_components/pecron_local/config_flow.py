"""Config flow for the Pecron Local integration."""

import asyncio
from collections.abc import Iterator, Mapping
import contextlib
import ipaddress
import itertools
import logging
import math
import re
from typing import Any, override

from homeassistant.components import bluetooth, network as hass_network
from homeassistant.components.bluetooth import (
    BluetoothServiceInfoBleak,
    async_discovered_service_info,
)
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlowWithReload,
)
from homeassistant.const import CONF_HOST
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import selector
import voluptuous as vol

from .cloud import (
    CloudAuthError,
    cloud_login,
    fetch_auth_key,
    fetch_product_tsl,
    fetch_user_devices,
)
from .const import (
    BLE_COMPANY_ID,
    CONF_AUTH_KEY,
    CONF_DEVICE_KEY,
    CONF_EFFICIENCY_FLOOR_PCT,
    CONF_EMAIL,
    CONF_ENUM_VIA_CLOUD,
    CONF_EXTERNAL_BATTERY_ENABLED,
    CONF_EXTERNAL_BATTERY_POWER_ENTITY,
    CONF_EXTERNAL_BATTERY_SOC_ENTITY,
    CONF_KEEP_ALIVE,
    CONF_MAC,
    CONF_MODEL,
    CONF_PASSWORD,
    CONF_POLL_INTERVAL,
    CONF_PREFERRED_TRANSPORT,
    CONF_PRODUCT_KEY,
    CONF_REGION,
    CONF_REUSE_WRITE_SESSION,
    CONF_TSL,
    DEFAULT_EFFICIENCY_FLOOR_PCT,
    DEFAULT_KEEP_ALIVE,
    DEFAULT_POLL_INTERVAL,
    DEFAULT_PORT,
    DEFAULT_REUSE_WRITE_SESSION,
    DOMAIN,
    EFFICIENCY_FLOOR_OPTIONS,
    MIN_POLL_INTERVAL,
    MODEL_URL_NAMES,
    PRODUCT_MODELS,
    REGIONS,
    TransportPreference,
)
from .coordinator import PecronCoordinator
from .entity import async_sync_device_connections
from .protocol import (
    build_packet,
    decode_auth_key,
    extract_frames,
    extract_iv_from_fields,
    held_aa_completes_frame,
    parse_fields,
    parse_unstuffed,
    unstuff_increment,
    verify_frame,
)
from .transport.base import PecronTransport, TransportError
from .transport.ble import BleTransport
from .transport.tcp import TcpTransport
from .tsl import detect_model, parse_quec_advertisement

_LOGGER = logging.getLogger(__name__)

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

# "Detect automatically from the device" — the model is read from the
# device_manual URL in local telemetry (coordinator model detection).
_MODEL_AUTO = "auto"


def _model_choices() -> list[str]:
    """Manual model picker values: product key when known, else the name.

    The option labels live in strings.json/translations under
    ``selector.model`` (``SelectSelector`` translation), so the values are
    the stable product keys (or model names for keys without a mapping).
    Automatic detection stays the default: the picked model only drives
    the initial control set and is replaced once the device's own
    ``device_manual`` telemetry identifies the model.
    """
    named_keys = [
        next(
            (pk for pk, model in PRODUCT_MODELS.items() if model == name), name
        )
        for name in MODEL_URL_NAMES
    ]
    # URL-known names first (product keys where a mapping exists), then any
    # remaining product keys; deduplicated with order preserved.
    return [_MODEL_AUTO, *dict.fromkeys([*named_keys, *PRODUCT_MODELS])]


_MODEL_OPTIONS = _model_choices()

# auth_method keys (labels: translations, selector.auth_method.options).
_AUTH_KEEP = "keep"
_AUTH_CREDENTIALS = "credentials"
_AUTH_MANUAL = "manual"

# User-picker keys (labels: translations, selector.device.options).
_PICK_MANUAL_IP = "manual_ip"
_PICK_MANUAL_MAC = "manual_mac"


def _auth_method_selector(options: list[str]) -> selector.SelectSelector:
    """Translated auth-method dropdown (same key on reconfigure/reauth)."""
    return selector.SelectSelector(
        selector.SelectSelectorConfig(
            options=options, translation_key="auth_method"
        )
    )

# Connection labels used in the probe-failure messages. Transport-specific
# but free of internals; see config.error.cannot_connect and
# config.abort.cannot_connect.
_TCP_SOURCE = "Wi-Fi (local TCP)"
_BLE_SOURCE = "Bluetooth"

# LAN scan tuning. Connect timeout: a live LAN host answers the TCP SYN in
# milliseconds, so 250 ms rejects dead addresses without stalling the sweep
# (worst case is SCAN_MAX_PROBES / SCAN_CONCURRENCY x (connect + fingerprint)
# ~20 s when every address accepts but none answers the handshake).
SCAN_PROBE_TIMEOUT = 0.25
# Fingerprint read timeout: the device answers the plaintext 0x7032 IV
# request within milliseconds on a LAN; 1 s is a wide margin that still
# keeps every probe bounded.
SCAN_FINGERPRINT_TIMEOUT = 1.0
# Hard cap on probed addresses across all subnets: bounds large networks
# (/16) and multi-adapter hosts, and is spread over each subnet by the
# probe order instead of drowning in the first addresses.
SCAN_MAX_PROBES = 512
# Simultaneous probes: keeps file descriptors and event-loop load bounded
# on small Home Assistant hosts.
SCAN_CONCURRENCY = 32

# test-before-configure probe timeouts. TcpTransport's timeout applies to
# each wait: connect, IV response and login response each get 8 s, and read
# collection gets 3 s for the first packet plus the model's inter-packet
# window (tcp._PER_PACKET_TIMEOUT_S / base.inter_packet_timeout — the probe
# runs before any model detection, so the 3 s default applies). A
# host that accepts TCP but never answers could chain those waits, so every
# probe transport runs under an overall budget and a stalled handshake is
# cut short; a working device completes the handshake in well under a second.
CONFIG_FLOW_TCP_PROBE_TIMEOUT_S = 8.0
# Overall budget for the TCP probe (connect + handshake + one report read).
CONFIG_FLOW_TCP_PROBE_BUDGET_S = 10.0
# Overall budget for the BLE probe: the 20 s cap cuts a stalled
# establish+handshake short. It does not "fit" the worst case:
# establish_connection retries carry their own per-attempt timeouts and the
# transport waits up to 5 s twice for the IV/login collection windows, so a
# connectable-but-silent device can exceed 30 s — the budget is what bounds
# the form.
CONFIG_FLOW_BLE_PROBE_BUDGET_S = 20.0
# Overall budget for the cloud credentials step (single-device path): login
# (including the NA user-domain fallback), device list, authKey and
# productTSL run sequentially, each capped at 15 s by cloud._CLOUD_TIMEOUT —
# ~75 s worst case. The aggregate cap keeps a slow chain from holding the
# form forever while the per-request timeouts still bound each call.
CLOUD_CREDENTIALS_BUDGET_S = 60.0

# Fingerprint handshake commands (same exchange as the TCP transport's
# handshake): plaintext IV request and its response carrying `id1` random.
_CMD_IV_REQUEST = 0x7032
_CMD_IV_RESPONSE = 0x7033
# Packet-id convention: counter from 1000; a fresh probe connection starts
# there.
_SCAN_PACKET_ID = 1000


async def _async_local_subnets(hass: HomeAssistant) -> list[ipaddress.IPv4Network]:
    """Local IPv4 subnets from Home Assistant's tracked network adapters.

    Uses the network component — no socket probing, no external routing
    dependency. Docker-bridge installs only see the bridge subnet;
    host-networked installs see the LAN.
    """
    adapters = await hass_network.async_get_adapters(hass)
    subnets: dict[str, ipaddress.IPv4Network] = {}
    for adapter in adapters:
        if not adapter["enabled"]:
            continue
        for ip_info in adapter["ipv4"]:
            net = ipaddress.IPv4Network(
                f"{ip_info['address']}/{ip_info['network_prefix']}", strict=False
            )
            subnets[str(net)] = net
    return list(subnets.values())


def _probe_order(subnets: list[ipaddress.IPv4Network]) -> Iterator[str]:
    """Deterministic, lazily-built host order for the LAN scan.

    Each subnet is strided so SCAN_MAX_PROBES spreads over the whole subnet
    instead of saturating its first addresses (a /16 is sampled roughly
    every 128th host), then the per-subnet streams are interleaved so every
    adapter's subnet is probed. Nothing is materialised up front.
    """
    if not subnets:
        return iter(())
    # Per-subnet share of the global probe budget; the caller's islice
    # still enforces the hard cap.
    per_subnet = max(1, SCAN_MAX_PROBES // len(subnets))
    streams = []
    for subnet in subnets:
        host_count = max(0, subnet.num_addresses - 2)
        stride = max(1, math.ceil(host_count / per_subnet))
        streams.append(itertools.islice(subnet.hosts(), 0, None, stride))
    return (
        str(host)
        for host in itertools.chain.from_iterable(
            itertools.zip_longest(*streams, fillvalue=None)
        )
        if host is not None
    )


def _unique_hosts(hosts: Iterator[str]) -> Iterator[str]:
    """Yield every host once — overlapping adapters can share a subnet."""
    seen: set[str] = set()
    for host in hosts:
        if host in seen:
            continue
        seen.add(host)
        yield host


async def _async_fingerprint_pecron(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> bool:
    """Minimal Pecron fingerprint: answer to the random-challenge request.

    Any service can accept TCP port 6607, so a host is only offered when it
    answers the same plaintext cmd 0x7032 IV request the transport
    handshake uses with a valid cmd 0x7033 frame carrying the random string
    (no auth key required). Returns False on timeout, EOF, a malformed
    frame, or a response without the random field.
    """
    writer.write(build_packet(_SCAN_PACKET_ID, _CMD_IV_REQUEST))
    await writer.drain()
    raw = b""
    unstuffed = bytearray()
    try:
        async with asyncio.timeout(SCAN_FINGERPRINT_TIMEOUT):
            while True:
                chunk = await reader.read(1024)
                if not chunk:
                    return False
                data = raw + chunk
                piece, consumed = unstuff_increment(data)
                raw = data[consumed:]
                unstuffed += piece
                if held_aa_completes_frame(unstuffed, raw):
                    # The held-back 0xAA is the last byte of the frame just
                    # parsed around (frames are length-delimited), not the
                    # start of a stuffed pair: flush it so a valid 0x7033
                    # response whose final byte is 0xAA is not missed while
                    # waiting for a following read (same pattern as the
                    # transports' _recv_packet).
                    unstuffed += raw
                    raw = b""
                for frame in extract_frames(unstuffed):
                    if not verify_frame(frame):
                        continue
                    response = parse_unstuffed(frame)
                    if response.get("cmd") != _CMD_IV_RESPONSE:
                        continue
                    fields = parse_fields(response.get("payload", b""))
                    return extract_iv_from_fields(fields) is not None
    except TimeoutError:
        return False


async def _async_probe_host(ip: str) -> dict | None:
    """Probe one address: connect, fingerprint, and keep it when Pecron."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, DEFAULT_PORT),
            timeout=SCAN_PROBE_TIMEOUT,
        )
    except Exception as exc:  # noqa: BLE001
        # Unreachable/refusing/timeout: expected during a sweep, so debug.
        _LOGGER.debug("%s: LAN scan probe failed: %s", ip, exc)
        return None
    try:
        try:
            verified = await _async_fingerprint_pecron(reader, writer)
        except Exception as exc:  # noqa: BLE001
            # A host that accepts :6607 and then resets or errors mid-probe
            # (ConnectionResetError/OSError out of drain/read) is simply not
            # a Pecron device: contain it per host so one hostile/broken
            # address cannot abort the whole sweep as an unhandled error.
            _LOGGER.debug("%s: fingerprint exchange failed: %s", ip, exc)
            return None
        if not verified:
            # Port open but no Pecron handshake: another service owns 6607.
            _LOGGER.debug("%s: port %d open but not a Pecron device", ip, DEFAULT_PORT)
            return None
        return {"host": ip, "name": "Pecron"}
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


async def scan_for_devices(
    subnets: list[ipaddress.IPv4Network],
) -> list[dict]:
    """Probe the LAN for Pecron devices and return ``[{host, name}]``.

    Sweeps up to SCAN_MAX_PROBES addresses (strided across every local
    subnet) with bounded concurrency, and verifies each host that accepts
    port 6607 with the Pecron random-challenge exchange before offering it.
    """
    sem = asyncio.Semaphore(SCAN_CONCURRENCY)

    async def probe(ip: str) -> dict | None:
        async with sem:
            return await _async_probe_host(ip)

    hosts = itertools.islice(
        _unique_hosts(_probe_order(subnets)), SCAN_MAX_PROBES
    )
    found = await asyncio.gather(*(probe(ip) for ip in hosts))
    return [device for device in found if device is not None]


class PecronLocalConfigFlow(ConfigFlow, domain=DOMAIN):
    """Config flow for Pecron Local."""

    VERSION = 2

    def __init__(self) -> None:
        """Initialize the flow state."""
        self._host: str | None = None
        self._mac: str | None = None
        self._device_key: str | None = None
        self._product_key: str | None = None
        self._region_key: str = "na"
        self._token: str | None = None
        # Account credentials (credentials auth path only): stored on the
        # entry so cloud-routed ENUM writes can re-login when the token
        # expires. None for the manual auth-key path.
        self._email: str | None = None
        self._password: str | None = None
        # Loaded coordinator of the entry being reconfigured/reauthenticated
        # (None in the create flow / when the entry isn't loaded). Suspended
        # for the duration of the flow so its BLE keep-alive session lets go
        # of the connection slot — the device resumes advertising and the
        # flow's connection probe can reach it.
        self._suspended_coordinator: PecronCoordinator | None = None
        self._cloud_devices: list[dict] = []
        self._discovered_name: str | None = None
        self._found_devices: list[dict] = []
        self._is_reconfigure: bool = False
        self._is_reauth: bool = False
        # Explicitly picked model name: product keys without a known
        # mapping are stored by name and only drive the visible controls.
        self._manual_model: str | None = None
        # Model detected in-flow from one report read in the probe
        # (device_manual URL, same dp the coordinator uses post-setup).
        self._detected_model: str | None = None
        # Cloud TSL blob (productTSL properties[] transform) stored on the
        # entry for authoritative per-model dp ids and enum specs.
        self._tsl: dict = {}
        # Transport(s) that failed the last connection probe (config.error.
        # cannot_connect / config.abort.cannot_connect placeholder).
        self._probe_failure: str | None = None
        # Form to re-show if the connection probe fails: the user corrects
        # the connection details instead of restarting the flow.
        self._reshow_step: str | None = None
        self._reshow_schema: vol.Schema | None = None

    @callback
    def _unique_id_for_flow(self) -> str | None:
        """Unique-ID source: MAC or cloud device key.

        IP addresses are an unacceptable unique-ID source (config-flow docs) —
        TCP-only setups are deduplicated via _async_abort_entries_match.
        """
        if self._mac:
            return self._mac.lower()
        if self._device_key:
            return f"cloud:{self._device_key}"
        return None

    @callback
    def _known_model(self) -> str | None:
        """Model for titles: probe-detected name, explicit pick, or key mapping."""
        return (
            self._detected_model
            or self._manual_model
            or (PRODUCT_MODELS.get(self._product_key) if self._product_key else None)
        )

    @callback
    def _title_qualifier(self, unique: str) -> str:
        """Title qualifier: '<model> (<unique>)', '<model>', or '(<unique>)'.

        When the unique identifier already is the model (firmware that
        broadcasts the model as its BLE name) it is not repeated, so a
        device advertising "E1000LFP" titles as "Pecron E1000LFP".
        """
        model = self._known_model()
        if not model:
            return f"({unique})"
        if unique.lower() == model.lower():
            return model
        return f"{model} ({unique})"

    @callback
    def _entry_title(self) -> str:
        """Human device name: brand + discovered name or unique qualifier."""
        unique = self._host or self._mac or self._device_key
        qualifier = self._discovered_name or f"({unique})"
        return f"Pecron {qualifier}"

    def _required_probe_media(self) -> tuple[bool, bool]:
        """Which transports the connection probe must prove reachable.

        The create flow and reauth keep the either-transport fallback: a
        stale IP must not block saving a working Bluetooth setup (and vice
        versa). A reconfigure with a newly supplied or changed address must
        additionally prove that address, even when the other transport
        still answers — otherwise a typo'd Bluetooth address (or IP) is
        saved untested and only fails at runtime. Media left unchanged keep
        the fallback.
        """
        if not self._is_reconfigure:
            return False, False
        entry = self._get_reconfigure_entry()
        stored_host = entry.data.get(CONF_HOST) or None
        stored_mac = (entry.data.get(CONF_MAC) or "").upper()
        require_tcp = self._host is not None and self._host != stored_host
        require_ble = self._mac is not None and self._mac.upper() != stored_mac
        return require_tcp, require_ble

    async def _async_test_connection(self, auth_key: str) -> bool:
        """test-before-configure: verify the configured transport(s).

        The probe passes as soon as an unchanged transport authenticates
        (see ``_required_probe_media`` for the reconfigure rules). On
        failure, ``_probe_failure`` names the transport(s) that were tried
        for the user-facing error.
        """
        # Re-arm the config-flow suspension right before probing — the
        # probe needs the BLE connection slot (and the device
        # advertising) free. No-op in the create flow.
        await self._async_keep_suspended()
        self._probe_failure = None
        # Decode before any transport construction: a malformed stored or
        # cloud-fetched key would otherwise raise binascii.Error out of
        # TcpTransport/BleTransport and surface as a generic unknown flow
        # error instead of the translated connection failure.
        if decode_auth_key(auth_key) is None:
            self._probe_failure = " and ".join(
                source
                for configured, source in (
                    (self._host, _TCP_SOURCE),
                    (self._mac, _BLE_SOURCE),
                )
                if configured
            )
            return False
        require_tcp, require_ble = self._required_probe_media()
        failures: list[str] = []
        tcp_ok = False
        if self._host:
            tcp_transport: TcpTransport | None = None
            try:
                tcp_transport = TcpTransport(
                    host=self._host,
                    auth_key_b64=auth_key,
                    timeout=CONFIG_FLOW_TCP_PROBE_TIMEOUT_S,
                )
                async with asyncio.timeout(CONFIG_FLOW_TCP_PROBE_BUDGET_S):
                    await tcp_transport.connect()
                    await self._async_apply_report_model(tcp_transport)
            except (TransportError, TimeoutError, ValueError) as exc:
                # ValueError also covers a decode failure should the guard
                # above ever be relaxed; TransportError/TimeoutError are the
                # reachable failures.
                failures.append(_TCP_SOURCE)
                _LOGGER.debug("%s: probe failed (TCP): %s", self._host, exc)
            else:
                tcp_ok = True
                if not require_ble:
                    return True
            finally:
                if tcp_transport is not None:
                    with contextlib.suppress(Exception):
                        await tcp_transport.disconnect()

        ble_ok = False
        if self._mac:
            try:
                ble_device = bluetooth.async_ble_device_from_address(
                    self.hass, self._mac, connectable=True
                )
            except RuntimeError:
                # The bluetooth manager is not set (no adapter / bluetooth
                # integration not loaded): the device cannot be reached over
                # BLE right now.
                ble_device = None
            if ble_device is None:
                failures.append(_BLE_SOURCE)
            else:
                ble_transport: BleTransport | None = None
                try:
                    ble_transport = BleTransport(self.hass, self._mac, auth_key)
                    async with asyncio.timeout(CONFIG_FLOW_BLE_PROBE_BUDGET_S):
                        await ble_transport.connect()
                        await self._async_apply_report_model(ble_transport)
                except (TransportError, TimeoutError, ValueError) as exc:
                    failures.append(_BLE_SOURCE)
                    _LOGGER.debug("%s: probe failed (BLE): %s", self._mac, exc)
                else:
                    ble_ok = True
                    if not require_tcp:
                        return True
                finally:
                    if ble_transport is not None:
                        with contextlib.suppress(Exception):
                            await ble_transport.disconnect()

        if (not require_tcp or tcp_ok) and (not require_ble or ble_ok) and (
            tcp_ok or ble_ok
        ):
            return True
        self._probe_failure = " and ".join(failures)
        return False

    async def _async_apply_report_model(self, transport: PecronTransport) -> None:
        """Best-effort model detection from one report read.

        Called after a successful probe connect: reads a single report
        and resolves the model from the ``device_manual`` dp (the same
        mechanism the coordinator applies post-setup), so manual and
        scan-added entries can be titled with the model before entry
        creation. A failed or empty read never fails the probe — the
        coordinator's post-setup detection remains the backstop.
        """
        try:
            kv = await transport.read()
        except Exception:  # noqa: BLE001
            return
        if not kv:
            return
        product_key, model_name = detect_model(kv.get("device_manual"))
        if model_name:
            self._detected_model = model_name
            if product_key and not self._product_key:
                self._product_key = product_key
            _LOGGER.debug(
                "Probe detected model %s (product_key=%s)", model_name, product_key
            )

    async def _async_fetch_auth_key(self) -> str:
        """Fetch the device auth key plus the product TSL model (best effort).

        The TSL blob carries the manufacturer-authoritative dp ids and enum
        specs; a TSL fetch failure is non-fatal (built-in per-model
        overrides cover the known models).

        ``regenerate=False``: setup must never rotate the device credential
        behind the user's back — ``regenerateAuthKey`` invalidates the key
        stored by other clients.
        """
        auth_key = await fetch_auth_key(
            self.hass,
            token=self._token or "",
            region_key=self._region_key,
            product_key=self._product_key or "",
            device_key=self._device_key or "",
            regenerate=False,
        )
        if self._product_key and self._token:
            try:
                self._tsl = await fetch_product_tsl(
                    self.hass,
                    token=self._token,
                    region_key=self._region_key,
                    product_key=self._product_key,
                )
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug("productTSL fetch failed (non-fatal): %s", exc)
        return auth_key

    @override
    async def async_step_bluetooth(
        self, discovery_info: BluetoothServiceInfoBleak
    ) -> ConfigFlowResult:
        """Handle BLE discovery via the manifest bluetooth matchers.

        Quectel devices advertise their product key and device key in the
        manufacturer data (company 21841, payload starting "EC"), so the
        model identity is known before connecting.
        """
        await self.async_set_unique_id(discovery_info.address.lower())
        self._abort_if_unique_id_configured()
        self._mac = discovery_info.address
        adv = parse_quec_advertisement(
            discovery_info.advertisement.manufacturer_data.get(BLE_COMPANY_ID)
        )
        if adv:
            self._product_key = adv["product_key"]
            # Cloud convention: uppercase hex device key (serial number).
            self._device_key = adv["device_key"].upper()
            _LOGGER.debug(
                "Quectel advertisement (pk=%s, dk=%s)",
                adv["product_key"],
                self._device_key,
            )
            # The advertisement's device key identifies the physical unit:
            # an entry created via the cloud keeps its `cloud:<dk>` unique
            # id, so MAC-based discovery alone would not catch it.
            self._async_abort_entries_match({CONF_DEVICE_KEY: self._device_key})
        # Title: model from the advertisement + full BLE name for
        # multi-unit disambiguation (flow_title "Pecron {name}").
        self._discovered_name = self._title_qualifier(
            discovery_info.name or discovery_info.address
        )
        self.context["title_placeholders"] = {"name": self._discovered_name}
        return await self.async_step_auth_method()

    @callback
    def _async_resolve_ble_identity(self, mac: str) -> str | None:
        """Title qualifier from the manager's cached advertisements.

        Manual MAC entry: when Home Assistant has seen the address, the
        cached advertisement yields the BLE name and the Quectel payload
        (product key → model), so the title can carry the model before
        the probe runs. None → the MAC itself qualifies the title. The
        bluetooth manager may not be running (no adapter): identity then
        stays unknown instead of failing the flow.
        """
        try:
            discovered = async_discovered_service_info(self.hass)
        except RuntimeError:
            return None
        for info in discovered:
            if info.address.upper() != mac:
                continue
            adv = parse_quec_advertisement(
                info.advertisement.manufacturer_data.get(BLE_COMPANY_ID)
            )
            if adv:
                self._product_key = self._product_key or adv["product_key"]
                self._device_key = self._device_key or adv["device_key"].upper()
            return self._title_qualifier(info.name or mac)
        return None

    @override
    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        # The network scan is opt-in: the flow opens instantly and manual
        # address entry never waits on a sweep. Found devices accumulate
        # in the flow state; checking the box re-runs the scan and
        # re-shows this step with a fresh list.
        if user_input is not None and user_input.get("scan"):
            subnets = await _async_local_subnets(self.hass)
            self._found_devices = await scan_for_devices(subnets)
            return await self.async_step_user()

        options: list[selector.SelectOptionDict] = [
            {"value": device["host"], "label": f"{device['name']} ({device['host']})"}
            for device in self._found_devices
        ]
        options.append(
            {"value": _PICK_MANUAL_IP, "label": "Enter an IP address manually"}
        )
        options.append(
            {"value": _PICK_MANUAL_MAC, "label": "Enter a Bluetooth address manually"}
        )

        if user_input is not None:
            selection = user_input["device"]
            if selection == _PICK_MANUAL_IP:
                return await self.async_step_manual_host()
            if selection == _PICK_MANUAL_MAC:
                return await self.async_step_manual_mac()
            self._host = selection
            return await self.async_step_auth_method()

        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {
                    vol.Optional("scan", default=False): bool,
                    vol.Required("device"): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=options, translation_key="device"
                        )
                    ),
                }
            ),
        )

    async def async_step_manual_host(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manual IPv4 address entry for devices absent from the scan."""
        errors: dict[str, str] = {}
        if user_input is not None:
            host = user_input["host"].strip()
            try:
                ipaddress.IPv4Address(host)
            except ipaddress.AddressValueError:
                errors["host"] = "invalid_host"
            else:
                self._host = host
                return await self.async_step_auth_method()

        return self.async_show_form(
            step_id="manual_host",
            data_schema=vol.Schema({vol.Required("host"): str}),
            errors=errors,
        )

    async def async_step_manual_mac(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manual Bluetooth address entry for devices not advertising yet."""
        errors: dict[str, str] = {}
        if user_input is not None:
            mac = user_input["mac"].strip()
            if _MAC_RE.match(mac):
                self._mac = mac.upper()
                self._discovered_name = self._async_resolve_ble_identity(
                    self._mac
                )
                return await self.async_step_auth_method()
            errors["mac"] = "invalid_mac"

        return self.async_show_form(
            step_id="manual_mac",
            data_schema=vol.Schema({vol.Required("mac"): str}),
            errors=errors,
        )

    async def async_step_auth_method(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose the account sign-in or a pasted auth key (keep on reconfigure)."""
        await self._async_keep_suspended()
        if user_input is None:
            options: list[str] = []
            # Reconfigure-only fast path: keep the stored auth key so a
            # connection change does not demand fresh credentials.
            if self._is_reconfigure:
                entry = self._get_reconfigure_entry()
                if entry.data.get(CONF_AUTH_KEY):
                    options.append(_AUTH_KEEP)
            options += [_AUTH_CREDENTIALS, _AUTH_MANUAL]
            return self.async_show_form(
                step_id="auth_method",
                data_schema=vol.Schema(
                    {vol.Required("auth_method"): _auth_method_selector(options)}
                ),
            )
        if user_input["auth_method"] == _AUTH_KEEP:
            entry = self._get_reconfigure_entry()
            return await self._async_finish(entry.data[CONF_AUTH_KEY])
        if user_input["auth_method"] == _AUTH_MANUAL:
            return await self.async_step_manual_key()
        return await self.async_step_credentials()

    async def async_step_manual_key(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Paste a base64 auth key, optionally with an explicit model."""
        await self._async_keep_suspended()
        errors: dict[str, str] = {}
        if user_input is not None:
            auth_key = user_input.get("auth_key", "").strip()
            if decode_auth_key(auth_key) is None:
                errors["auth_key"] = "invalid_auth_key"
            else:
                model = user_input.get("model", _MODEL_AUTO)
                if model != _MODEL_AUTO:
                    if model in PRODUCT_MODELS:
                        self._product_key = model
                    else:
                        # Model without a known product key: remember the
                        # name for the title/control set until detection
                        # confirms it.
                        self._manual_model = model
                return await self._async_finish(auth_key)

        schema = vol.Schema(
            {
                vol.Required("auth_key"): str,
                vol.Required("model", default=_MODEL_AUTO): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=_MODEL_OPTIONS, translation_key="model"
                    )
                ),
            }
        )
        self._reshow_step, self._reshow_schema = "manual_key", schema
        return self.async_show_form(
            step_id="manual_key",
            data_schema=schema,
            errors=errors,
        )

    async def async_step_credentials(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Sign in to the Pecron account to fetch the device auth key."""
        await self._async_keep_suspended()
        errors: dict[str, str] = {}
        if user_input is not None:
            auth_key: str | None = None
            try:
                # One aggregate budget for the whole cloud chain (login +
                # device list + authKey + TSL): per-request timeouts still
                # bound each call, this bounds the form. The connection
                # probe in _async_finish runs outside it — it has its own
                # budgets and must not surface as a cloud timeout.
                async with asyncio.timeout(CLOUD_CREDENTIALS_BUDGET_S):
                    token_data = await cloud_login(
                        self.hass, user_input["email"], user_input["password"], user_input["region"]
                    )
                    self._region_key = user_input["region"]
                    self._token = token_data["token"]
                    self._email = user_input["email"]
                    self._password = user_input["password"]

                    devices = await fetch_user_devices(self.hass, self._token, self._region_key)
                    if not devices:
                        errors["base"] = "no_devices_found"
                    elif len(devices) == 1:
                        self._product_key = devices[0]["product_key"]
                        self._device_key = devices[0]["device_key"]
                        self._discovered_name = self._title_qualifier(
                            devices[0]["name"] or self._device_key
                        )
                        auth_key = await self._async_fetch_auth_key()
                    else:
                        self._cloud_devices = devices
                        return await self.async_step_pick_cloud_device()
            except TimeoutError:
                _LOGGER.debug(
                    "Cloud credentials step exceeded its %s s budget",
                    CLOUD_CREDENTIALS_BUDGET_S,
                )
                errors["base"] = "cloud_timeout"
            except CloudAuthError as exc:
                _LOGGER.debug("Cloud auth error: %s", exc)
                errors["base"] = "login_failed"
            except Exception:
                _LOGGER.exception("Unexpected error during cloud auth")
                errors["base"] = "login_failed"
            if auth_key is not None:
                return await self._async_finish(auth_key)

        schema = vol.Schema(
            {
                vol.Required("email"): str,
                vol.Required("password"): str,
                vol.Required("region", default="na"): vol.In(
                    {key: region["name"] for key, region in REGIONS.items()}
                ),
            }
        )
        self._reshow_step, self._reshow_schema = "credentials", schema
        return self.async_show_form(
            step_id="credentials",
            data_schema=schema,
            errors=errors,
        )

    async def async_step_pick_cloud_device(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Pick one of several devices on the account."""
        await self._async_keep_suspended()
        if user_input is None:
            options = {
                d["device_key"]: f"{d['name']} ({d['device_key']})"
                for d in self._cloud_devices
            }
            schema = vol.Schema(
                {vol.Required("device_key"): vol.In(options)}
            )
            self._reshow_step, self._reshow_schema = "pick_cloud_device", schema
            return self.async_show_form(
                step_id="pick_cloud_device", data_schema=schema
            )

        device_key = user_input["device_key"]
        selected = next(d for d in self._cloud_devices if d["device_key"] == device_key)
        self._product_key = selected["product_key"]
        self._device_key = selected["device_key"]
        self._discovered_name = self._title_qualifier(
            selected["name"] or self._device_key
        )

        try:
            async with asyncio.timeout(CLOUD_CREDENTIALS_BUDGET_S):
                auth_key = await self._async_fetch_auth_key()
        except TimeoutError:
            _LOGGER.debug(
                "authKey/TSL fetch exceeded its %s s budget",
                CLOUD_CREDENTIALS_BUDGET_S,
            )
            return self.async_show_form(
                step_id="pick_cloud_device",
                data_schema=self._reshow_schema,
                errors={"base": "cloud_timeout"},
            )
        except CloudAuthError as exc:
            _LOGGER.debug("authKey fetch failed: %s", exc)
            self._resume_suspended_entry()
            return self.async_abort(reason="auth_key_fetch_failed")
        except Exception:
            # Unexpected failure (e.g. a malformed cloud response): keep the
            # picker usable like the credentials step instead of letting the
            # exception escape the flow. The schema was stored when the
            # picker form was shown.
            _LOGGER.exception("Unexpected error fetching the device auth key")
            return self.async_show_form(
                step_id="pick_cloud_device",
                data_schema=self._reshow_schema,
                errors={"base": "auth_key_fetch_failed"},
            )
        return await self._async_finish(auth_key)

    # ------------------------------------------------------------------
    # Reauthentication
    # ------------------------------------------------------------------

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Repair a rejected device auth key or cloud account.

        Triggered by ``ConfigEntryAuthFailed`` from the coordinator (login
        result 1/2 on either transport, or rejected cloud credentials).
        HA's flow manager already aborts concurrent reconfigure/reauth
        flows for the entry; the stored connection is seeded so the user
        only supplies new credentials, and the running coordinator is
        suspended so its rejected session does not hold the BLE slot
        during the probe.
        """
        self._is_reauth = True
        entry = self._get_reauth_entry()
        # The entry data is authoritative (a directly started reauth flow
        # may carry no data payload).
        self._host = entry.data.get(CONF_HOST)
        self._mac = entry.data.get(CONF_MAC)
        await self._async_suspend_loaded_entry(entry)
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose how to reauthenticate: paste a key or sign in to the account."""
        await self._async_keep_suspended()
        if user_input is None:
            return self.async_show_form(
                step_id="reauth_confirm",
                data_schema=vol.Schema(
                    {
                        vol.Required("auth_method"): _auth_method_selector(
                            [_AUTH_MANUAL, _AUTH_CREDENTIALS]
                        )
                    }
                ),
            )
        if user_input["auth_method"] == _AUTH_MANUAL:
            return await self.async_step_manual_key()
        return await self.async_step_credentials()

    # ------------------------------------------------------------------
    # Completion (shared by create, reconfigure and reauth paths)
    # ------------------------------------------------------------------

    async def _async_suspend_loaded_entry(self, entry: ConfigEntry) -> None:
        """Suspend the entry's loaded coordinator for the flow's probe.

        No-op when the entry is not loaded (a first-refresh auth failure
        leaves it in setup retry with no runtime data). The suspension is
        re-armed before every probe, cleared on abort and auto-expires
        (CONFIG_FLOW_SUSPEND_S) if the flow is abandoned, so the entry
        always recovers.
        """
        coordinator: PecronCoordinator | None = getattr(
            entry, "runtime_data", None
        )
        if coordinator is None:
            return
        self._suspended_coordinator = coordinator
        await coordinator.async_suspend_for_config_flow()

    async def _async_keep_suspended(self) -> None:
        """(Re)arm the suspension of the loaded coordinator.

        No-op in the create flow and when the entry isn't loaded. Each
        re-arm refreshes the auto-expiry window and disconnects the
        transports, so the BLE connection slot (and the device's
        advertisements) stay free for the probe that follows.
        """
        if self._suspended_coordinator is not None:
            await self._suspended_coordinator.async_suspend_for_config_flow()

    def _resume_suspended_entry(self) -> None:
        """Resume the suspended coordinator when the flow aborts without a reload."""
        if self._suspended_coordinator is not None:
            self._suspended_coordinator.async_resume()

    def _probe_failed(self) -> ConfigFlowResult:
        """Re-show the last form (or abort) after a failed connection probe.

        The error names the connection that failed through the
        ``connection`` placeholder; the user can correct the details and
        retry instead of restarting the flow.
        """
        placeholders = {
            "connection": self._probe_failure or "the configured connection"
        }
        if self._reshow_step and self._reshow_schema:
            return self.async_show_form(
                step_id=self._reshow_step,
                data_schema=self._reshow_schema,
                errors={"base": "cannot_connect"},
                description_placeholders=placeholders,
            )
        self._resume_suspended_entry()
        return self.async_abort(
            reason="cannot_connect", description_placeholders=placeholders
        )

    async def _async_finish(self, auth_key: str) -> ConfigFlowResult:
        """Test the connection, then create or update the entry."""
        if self._is_reauth:
            return await self._async_finish_reauth(auth_key)
        if self._is_reconfigure:
            return await self._async_finish_reconfigure(auth_key)

        # Deduplicate before probing: a second attempt at an already
        # configured device or host must abort without touching the network.
        if self._device_key:
            # The device key identifies the physical unit: an entry already
            # configured under another identity scheme (e.g. a cloud
            # `cloud:<device key>` entry or a BLE discovery) must not be
            # configured a second time.
            self._async_abort_entries_match({CONF_DEVICE_KEY: self._device_key})
        if unique_id := self._unique_id_for_flow():
            await self.async_set_unique_id(unique_id)
            self._abort_if_unique_id_configured()
        else:
            # No MAC/device key (TCP-only manual setup): deduplicate on the
            # host instead — IP is not an acceptable unique-ID source.
            self._async_abort_entries_match({CONF_HOST: self._host})

        if not await self._async_test_connection(auth_key):
            return self._probe_failed()
        if self._discovered_name is None:
            unique = self._host or self._mac or self._device_key
            if unique:
                self._discovered_name = self._title_qualifier(unique)
        return self.async_create_entry(
            title=self._entry_title(),
            data=self._build_data(auth_key),
        )

    async def _async_finish_reauth(self, auth_key: str) -> ConfigFlowResult:
        """Verify the new credentials, then update and reload the entry.

        Only credential material is updated: the connection details and
        the entry's identity stay untouched, and reauth never switches the
        entry to another device.
        """
        entry = self._get_reauth_entry()
        if not await self._async_test_connection(auth_key):
            return self._probe_failed()

        entry_device_key = entry.data.get(CONF_DEVICE_KEY)
        if (
            entry_device_key
            and self._device_key
            and self._device_key.upper() != entry_device_key.upper()
        ):
            # The account path resolved another device: reauth repairs the
            # entry it was started for, it never replaces its identity.
            self._resume_suspended_entry()
            return self.async_abort(reason="wrong_device")

        data_updates: dict[str, Any] = {CONF_AUTH_KEY: auth_key}
        if self._email:
            # Account path: store the re-verified credentials, the
            # refreshed product TSL and the identity they were fetched for.
            data_updates.update(
                {
                    CONF_EMAIL: self._email,
                    CONF_PASSWORD: self._password,
                    CONF_REGION: self._region_key,
                }
            )
            if self._product_key:
                data_updates[CONF_PRODUCT_KEY] = self._product_key
            if self._device_key:
                data_updates[CONF_DEVICE_KEY] = self._device_key
            if self._tsl:
                data_updates[CONF_TSL] = self._tsl
        elif self._manual_model or self._product_key:
            # Manual path with an explicit model pick.
            if self._product_key:
                data_updates[CONF_PRODUCT_KEY] = self._product_key
            if model := self._known_model():
                data_updates[CONF_MODEL] = model

        return self.async_update_reload_and_abort(entry, data_updates=data_updates)

    async def _async_finish_reconfigure(self, auth_key: str) -> ConfigFlowResult:
        entry = self._get_reconfigure_entry()
        if not await self._async_test_connection(auth_key):
            return self._probe_failed()

        unique_id: str | None = entry.unique_id
        if self._mac:
            if self._device_key is None:
                self._async_resolve_ble_identity(self._mac)
            entry_device_key = entry.data.get(CONF_DEVICE_KEY)
            if (
                entry_device_key
                and self._device_key
                and self._device_key.upper() != entry_device_key.upper()
            ):
                # The advertisement proves the MAC belongs to another
                # device than the entry's cloud identity: refuse the swap.
                self._resume_suspended_entry()
                return self.async_abort(reason="wrong_device")
            if entry.unique_id is not None and not entry.unique_id.startswith(
                "cloud:"
            ):
                # MAC-identity entry: the flow's identity must match the
                # entry's, otherwise the user is swapping devices. The
                # guard cannot be bypassed by re-adding an address.
                await self.async_set_unique_id(self._mac.lower())
                self._resume_suspended_entry()
                self._abort_if_unique_id_mismatch(reason="wrong_device")
            existing = self.hass.config_entries.async_entry_for_domain_unique_id(
                DOMAIN, self._mac.lower()
            )
            if existing is not None and existing.entry_id != entry.entry_id:
                # Another entry already owns this Bluetooth address.
                self._resume_suspended_entry()
                return self.async_abort(reason="already_configured")
            if not (entry.unique_id or "").startswith("cloud:"):
                # Persist the MAC as the entry identity (a TCP-only entry
                # gaining a MAC does it here) so later reconfigures and
                # Bluetooth discovery enforce the wrong-device guard.
                unique_id = self._mac.lower()
        elif entry.unique_id is not None and not entry.unique_id.startswith(
            "cloud:"
        ):
            # MAC removed: clear the stale identity so the freed device can
            # be discovered and added again.
            unique_id = None

        data_updates = self._build_data(auth_key)
        # Preserve the device identity (model, cloud keys) already stored on
        # the entry unless this flow provides fresh values. Credentials and
        # region survive a manual-key reconfigure the same way — they are
        # only overwritten by a credentials-path reconfigure.
        for key in (
            CONF_PRODUCT_KEY,
            CONF_MODEL,
            CONF_DEVICE_KEY,
            CONF_REGION,
            CONF_TSL,
            CONF_EMAIL,
            CONF_PASSWORD,
        ):
            if not data_updates.get(key):
                data_updates[key] = entry.data.get(key)

        # Refresh the human-readable title when the identity it describes
        # changed (Bluetooth address or model); an unchanged reconfigure
        # keeps the stored title verbatim. unique_id and the device identity
        # semantics are untouched.
        title = entry.title
        mac_changed = (self._mac or "").upper() != (
            entry.data.get(CONF_MAC) or ""
        ).upper()
        model_changed = (data_updates.get(CONF_MODEL) or None) != (
            entry.data.get(CONF_MODEL) or None
        )
        if mac_changed or model_changed:
            if self._known_model() is None and data_updates.get(CONF_MODEL):
                # No live detection this run: keep the persisted model
                # qualifier in the refreshed title.
                self._manual_model = data_updates[CONF_MODEL]
            unique = self._host or self._mac or self._device_key
            if self._discovered_name is None and unique:
                self._discovered_name = self._title_qualifier(unique)
            title = self._entry_title()

        result = self.async_update_reload_and_abort(
            entry,
            unique_id=unique_id,
            title=title,
            data_updates=data_updates,
        )
        # HA merges DeviceInfo.connections into the registry device and
        # never removes a value, so a MAC change (A→B) or removal would
        # leave the old Bluetooth connection behind. Replace the registered
        # set from the MAC just persisted (empty when it was removed).
        async_sync_device_connections(self.hass, entry)
        return result

    def _build_data(self, auth_key: str) -> dict[str, Any]:
        # Transport preference by what was added: BLE discovery and
        # Bluetooth-only entries prefer BLE (faster, works without Wi-Fi);
        # IP-only and dual (IP + Bluetooth address) entries prefer TCP.
        preferred = (
            TransportPreference.BLE
            if self._mac and not self._host
            else TransportPreference.TCP
        )
        data = {
            CONF_HOST: self._host,
            CONF_MAC: self._mac,
            CONF_AUTH_KEY: auth_key,
            CONF_DEVICE_KEY: self._device_key,
            CONF_PRODUCT_KEY: self._product_key,
            CONF_PREFERRED_TRANSPORT: preferred,
            CONF_TSL: self._tsl,
        }
        model = self._known_model()
        if model:
            data[CONF_MODEL] = model
        # Region and account credentials only apply to the credentials
        # auth path — storing region unconditionally would reset it to
        # "na" on a manual-key reconfigure of a non-"na" entry, breaking
        # the preserved credentials' re-login.
        if self._email:
            data[CONF_REGION] = self._region_key
            data[CONF_EMAIL] = self._email
            data[CONF_PASSWORD] = self._password
        return data

    # ------------------------------------------------------------------
    # Reconfigure
    # ------------------------------------------------------------------

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Reconfigure connection details and optionally the auth key.

        Both fields are optional — at least one of IP address or Bluetooth
        address is required (validated below).

        On submit, the running coordinator is suspended for the rest of
        the flow: its keep-alive GATT session holds the device's BLE
        connection slot (and connected devices do not advertise), which
        would make this flow's connection probe fail. The connection is
        re-established by the entry reload on success, resumed
        immediately on abort, and auto-expires if the flow is abandoned.
        """
        entry = self._get_reconfigure_entry()
        if user_input is None:
            schema = self._reconfigure_schema(
                entry.data.get(CONF_HOST) or "", entry.data.get(CONF_MAC) or ""
            )
            self._reshow_step, self._reshow_schema = "reconfigure", schema
            return self.async_show_form(step_id="reconfigure", data_schema=schema)

        host = (user_input.get(CONF_HOST) or "").strip() or None
        mac = (user_input.get(CONF_MAC) or "").strip() or None
        errors: dict[str, str] = {}
        if not host and not mac:
            errors["base"] = "invalid_connection"
        if mac and not _MAC_RE.match(mac):
            errors["base"] = "invalid_mac"
        if host:
            try:
                ipaddress.IPv4Address(host)
            except ipaddress.AddressValueError:
                errors["base"] = "invalid_host"
        if errors:
            # Re-show with the submitted values so clearing one field sticks.
            schema = self._reconfigure_schema(host or "", mac or "")
            self._reshow_step, self._reshow_schema = "reconfigure", schema
            return self.async_show_form(
                step_id="reconfigure", data_schema=schema, errors=errors
            )

        self._is_reconfigure = True
        self._host = host
        self._mac = mac.upper() if mac else None
        # Quit the running connection while this flow owns the device: a
        # held GATT session (keep-alive) keeps the device from
        # advertising and occupies the proxy/adapter connection slot, so
        # the probe and any BLE reconnect would fail. The reload after a
        # successful reconfigure re-establishes it; aborts resume
        # immediately; an abandoned flow auto-expires.
        await self._async_suspend_loaded_entry(entry)
        return await self.async_step_auth_method()

    @staticmethod
    def _reconfigure_schema(host: str, mac: str) -> vol.Schema:
        return vol.Schema(
            {
                vol.Optional(CONF_HOST, description={"suggested_value": host}): str,
                vol.Optional(CONF_MAC, description={"suggested_value": mac}): str,
            }
        )

    # ------------------------------------------------------------------
    # Options
    # ------------------------------------------------------------------

    @staticmethod
    @override
    @callback
    def async_get_options_flow(
        config_entry: ConfigEntry,
    ) -> PecronOptionsFlow:
        """Get the options flow for this handler."""
        return PecronOptionsFlow()


OPTIONS_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_POLL_INTERVAL): vol.All(
            vol.Coerce(int), vol.Range(min=MIN_POLL_INTERVAL, max=3600)
        ),
        vol.Required(CONF_PREFERRED_TRANSPORT): selector.SelectSelector(
            selector.SelectSelectorConfig(
                options=[TransportPreference.BLE, TransportPreference.TCP],
                translation_key="preferred_transport",
            )
        ),
        vol.Required(CONF_KEEP_ALIVE): bool,
        vol.Optional(CONF_REUSE_WRITE_SESSION, default=True): bool,
        vol.Required(
            CONF_EFFICIENCY_FLOOR_PCT, default=DEFAULT_EFFICIENCY_FLOOR_PCT
        ): vol.In(EFFICIENCY_FLOOR_OPTIONS),
        vol.Required(CONF_EXTERNAL_BATTERY_ENABLED, default=False): bool,
        vol.Optional(CONF_EXTERNAL_BATTERY_POWER_ENTITY): selector.EntitySelector(
            selector.EntitySelectorConfig(
                filter=selector.EntityWithDeviceFilterSelectorConfig(
                    domain="sensor", device_class="power"
                )
            )
        ),
        vol.Optional(CONF_EXTERNAL_BATTERY_SOC_ENTITY): selector.EntitySelector(
            selector.EntitySelectorConfig(
                filter=selector.EntityWithDeviceFilterSelectorConfig(
                    domain="sensor", device_class="battery"
                )
            )
        ),
    }
)


class PecronOptionsFlow(OptionsFlowWithReload):
    """Options flow: poll interval, preferred transport, keep-alive.

    ``OptionsFlowWithReload`` reloads the entry when the options change, so
    no separate update listener (and no double reload after reconfigure) is
    needed.
    """

    def _options_schema(self) -> vol.Schema:
        """Base options schema, with connection-specific fields removed.

        The "route enum through cloud connection" checkbox requires stored
        account credentials (credentials auth path); it is hidden entirely
        otherwise. The BLE-only keep-alive/write-session toggles are hidden
        for entries without a Bluetooth address, where they have no effect.
        Manual-key entries enable the cloud option via Reconfigure →
        "Sign in with Pecron account".
        """
        schema = dict(OPTIONS_SCHEMA.schema)
        data = self.config_entry.data
        if not data.get(CONF_MAC):
            schema.pop(vol.Required(CONF_KEEP_ALIVE))
            schema.pop(vol.Optional(CONF_REUSE_WRITE_SESSION, default=True))
        if data.get(CONF_EMAIL) and data.get(CONF_PASSWORD):
            schema[vol.Optional(CONF_ENUM_VIA_CLOUD, default=False)] = bool
        return vol.Schema(schema)

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Show the options form, or save the submitted options."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input.get(CONF_EXTERNAL_BATTERY_ENABLED) and not user_input.get(
                CONF_EXTERNAL_BATTERY_POWER_ENTITY
            ):
                errors[CONF_EXTERNAL_BATTERY_POWER_ENTITY] = (
                    "external_entity_required"
                )
            if not errors:
                # Saving applies the form values to the entry; fields hidden
                # for this entry (no MAC / no credentials) are dropped from
                # the stored options, so no stale setting can stay active.
                return self.async_create_entry(title="", data=user_input)
        schema = self.add_suggested_values_to_schema(
            self._options_schema(),
            # Pre-fill with the EFFECTIVE configuration — the same
            # options → data → default chain async_setup_entry resolves —
            # so the form opens showing what is actually running (BLE
            # preferred for discovery entries, keep-alive on) and saving
            # it as displayed is a no-op instead of silently flipping
            # keep-alive off or the preferred transport to TCP. Entity
            # selector fields carry no default: only saved options apply.
            {
                **self._effective_options(),
                **self.config_entry.options,
                **(user_input or {}),
            },
        )
        return self.async_show_form(step_id="init", data_schema=schema, errors=errors)

    def _effective_options(self) -> dict[str, Any]:
        """Effective option values for pre-filling the options form."""
        data = self.config_entry.data
        options = self.config_entry.options
        return {
            CONF_POLL_INTERVAL: options.get(
                CONF_POLL_INTERVAL,
                data.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL),
            ),
            CONF_PREFERRED_TRANSPORT: options.get(
                CONF_PREFERRED_TRANSPORT,
                data.get(CONF_PREFERRED_TRANSPORT, TransportPreference.TCP),
            ),
            CONF_KEEP_ALIVE: options.get(CONF_KEEP_ALIVE, DEFAULT_KEEP_ALIVE),
            CONF_REUSE_WRITE_SESSION: options.get(
                CONF_REUSE_WRITE_SESSION, DEFAULT_REUSE_WRITE_SESSION
            ),
            CONF_EFFICIENCY_FLOOR_PCT: options.get(
                CONF_EFFICIENCY_FLOOR_PCT, DEFAULT_EFFICIENCY_FLOOR_PCT
            ),
            CONF_EXTERNAL_BATTERY_ENABLED: options.get(
                CONF_EXTERNAL_BATTERY_ENABLED, False
            ),
            CONF_ENUM_VIA_CLOUD: options.get(CONF_ENUM_VIA_CLOUD, False),
        }
