"""Data update coordinator for the Pecron Local integration."""
import asyncio
from collections import deque
import contextlib
from datetime import datetime, timedelta
import logging
import threading
import time
from typing import override

from homeassistant.components import bluetooth
from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .analytics import (
    compute,
    is_shutdown_zero_frame,
    merge_into_cache,
    with_diagnostics,
)
from .cloud import CloudAuthError, CloudSession, CloudWriteError, cloud_set_properties
from .const import (
    CONF_DEVICE_KEY,
    CONF_ENUM_VIA_CLOUD,
    CONF_MAC,
    CONF_MODEL,
    CONF_PRODUCT_KEY,
    CONF_REGION,
    CONF_TSL,
    CONFIG_FLOW_SUSPEND_S,
    DEFAULT_EFFICIENCY_FLOOR_PCT,
    MODEL_HIDDEN_SENSORS,
    RETRY_BACKOFF_S,
)
from .transport.base import PecronTransport, TransportAuthError, TransportError
from .tsl import (
    build_effective_controls,
    detect_model,
    ha_to_cloud_code,
    model_supports_control,
    poll_datapoint_ids,
    resolve_select_options,
)

_LOGGER = logging.getLogger(__name__)

type PecronConfigEntry = ConfigEntry["PecronCoordinator"]


class PecronCoordinator(DataUpdateCoordinator[dict]):
    """Poll device via preferred transport with fallback, then compute derived values.

    Maintains a zero-preserving cache across polls (firmware alternates
    telemetry-only and settings-only packets carrying placeholder zeros) and
    a link-quality history for diagnostics.
    """

    def __init__(
        self,
        hass: HomeAssistant,
        config_entry: PecronConfigEntry,
        transports: list[PecronTransport],
        poll_interval: int = 30,
        effective_controls: dict | None = None,
        efficiency_floor_pct: float = DEFAULT_EFFICIENCY_FLOOR_PCT,
        cloud_session: CloudSession | None = None,
    ) -> None:
        """Store the transports/options and start with an empty cache."""
        super().__init__(
            hass,
            _LOGGER,
            name="Pecron Local",
            config_entry=config_entry,
            update_interval=timedelta(seconds=poll_interval),
            # Data is a plain dict comparable with __eq__: skip listener
            # dispatches when a poll produced no changes.
            always_update=False,
        )
        # DataUpdateCoordinator's attribute is optional (it supports the
        # legacy context-var lookup); this integration always passes the
        # entry, so pin the type for the platform code and mypy.
        self.config_entry: PecronConfigEntry = config_entry
        self._transports = transports
        self.effective_controls = effective_controls or {}
        self.active_transport: PecronTransport | None = None
        # Optional cloud session for ENUM writes: built whenever account
        # credentials are stored, so a local write that is rejected or not
        # acknowledged can fall back to the cloud REST route even when the
        # forced-cloud option is off. None → all writes stay local.
        self.cloud_session = cloud_session
        self._cache: dict = {}
        self._merge_meta: dict = {
            "total_input_accepted": False,
            "total_output_accepted": False,
        }
        self._link_quality: deque[bool] = deque(maxlen=100)
        # Single-flight post-write verification (see async_verify_refresh).
        self._verify_lock = asyncio.Lock()
        self._last_success_monotonic: float = 0.0
        # External DC-bus battery (options flow): latest power W (positive =
        # charging the external battery) and SoC % from the linked source
        # entities; None when absent/unavailable (contribution drops out).
        self.external_battery_power: float | None = None
        self.external_battery_soc: float | None = None
        # Efficiency reporting minimum (options flow; see analytics.compute).
        self.efficiency_floor_pct = efficiency_floor_pct
        # Last known BLE RSSI + when it was observed. The bluetooth
        # manager's unavailable sweep removes devices that stop
        # advertising (e.g. while our keep-alive GATT session is up), so
        # the live lookup returns None then — the cached pair keeps the
        # Signal strength sensor attributes informative.
        self._last_known_rssi: int | None = None
        self._last_rssi_seen: datetime | None = None
        # Highest per-pack entity count the entry has exposed; a later
        # sample with more packs schedules a reload so the missing entities
        # appear (see _async_detect_packs).
        self._observed_pack_count = 0
        # One reload per detection burst: a model change and a pack change
        # in the same sample must not queue two reload tasks. Reset when the
        # coordinator shuts down (the reload unloads and recreates it).
        self._reload_scheduled = False
        # Config-flow suspension deadline (monotonic). While active,
        # polls raise UpdateFailed instead of reconnecting, leaving the
        # BLE connection slot and the device's advertisements free for
        # the flow's connection probe (see async_suspend_for_config_flow).
        self._suspended_until: float = 0.0

    def control_id(self, code: str, default: int) -> int:
        """Resolve a writable data point ID from effective controls."""
        info = self.effective_controls.get(code) or {}
        dp_id = info.get("id")
        return dp_id if isinstance(dp_id, int) else default

    def control_options(self, code: str, default_options: list[str]) -> list[str]:
        """Resolve the option table for a select control.

        Uses per-model overrides for the entry's product key (e.g. the
        E1000LFP only accepts 4 AC charge-power steps).
        """
        product_key = self.config_entry.data.get(CONF_PRODUCT_KEY)
        info = self.effective_controls.get(code) or {}
        return resolve_select_options(
            code, default_options, product_key, info.get("specs")
        )

    def control_supported(self, code: str) -> bool:
        """Return True when the detected model's firmware can write this control."""
        return model_supports_control(
            self.config_entry.data.get(CONF_PRODUCT_KEY), code
        )

    @property
    def enum_via_cloud(self) -> bool:
        """True when the user forced ENUM select writes through the cloud.

        The explicit "Route enum through the cloud connection" option
        always wins; it needs stored credentials to have any effect (the
        setup path warns and stays local otherwise).
        """
        return bool(
            self.config_entry.options.get(CONF_ENUM_VIA_CLOUD)
        ) and self.cloud_session is not None

    @property
    def cloud_enum_available(self) -> bool:
        """True when stored credentials can carry an ENUM write.

        With credentials present a ``CloudSession`` is always built, so
        this is the automatic-fallback capability: a local write that the
        device rejects or does not acknowledge can be re-sent through the
        cloud REST API even when the forced-cloud option is off.
        """
        return self.cloud_session is not None

    async def _async_cloud_token(self) -> str:
        """Fetch a valid cloud token, mapping failures to domain errors.

        Cloud login rejections (invalid/rotated account credentials) become
        ``ConfigEntryAuthFailed`` so Home Assistant starts the reauth flow;
        transient HTTP failures stay ``CloudWriteError`` (the write can be
        retried after the next successful login).
        """
        if self.cloud_session is None:
            # async_cloud_write_enum rejects this case earlier; the explicit
            # check keeps the behaviour when cloud_write is called directly
            # and replaces a control-flow assert (vanishes under python -O).
            raise CloudWriteError("No cloud session (no stored credentials)")
        try:
            return await self.cloud_session.async_get_token(self.hass)
        except CloudAuthError as exc:
            # The account credentials were rejected by the cloud (the
            # REST equivalent of a 401): surface it as an auth failure so
            # the user can reauthenticate instead of watching writes fail
            # forever. This runs in a select service call, not a coordinator
            # refresh, and HA only auto-starts reauth inside its own refresh
            # handler — so start the flow explicitly here.
            self.config_entry.async_start_reauth_if_available(self.hass)
            raise ConfigEntryAuthFailed(f"Cloud login failed: {exc}") from exc
        except Exception as exc:
            # cloud_login's raw HTTP layer (timeouts, connection errors)
            # raises aiohttp/asyncio exceptions — surface them as write
            # failures instead of leaking raw tracebacks into the entity.
            raise CloudWriteError(f"Cloud login error: {exc}") from exc

    async def async_cloud_write_enum(self, ha_code: str, idx: int) -> None:
        """Send an ENUM write through the Pecron cloud REST API.

        Local enum writes use the protocol's type-2 value encoding; this route is
        the option for firmware that still ignores a particular enum
        setting, relaying the command through the device's cloud session.
        Read-back verification stays local — the cloud is never polled.

        A failed first attempt invalidates the cached token and retries
        once with a fresh login, so a token revoked server-side before
        its JWT expiry (or an optimistic assumed TTL for tokens without
        an exp claim) self-heals instead of failing until the window
        expires.
        """
        if self.cloud_session is None:
            raise CloudWriteError("No cloud session (no stored credentials)")
        data = self.config_entry.data
        product_key = data.get(CONF_PRODUCT_KEY)
        device_key = data.get(CONF_DEVICE_KEY)
        region_key = data.get(CONF_REGION)
        if not (product_key and device_key and region_key):
            raise CloudWriteError(
                "Missing cloud identity (product/device key or region) "
                "for the enum write"
            )
        cloud_code = ha_to_cloud_code(ha_code)
        properties = {cloud_code: idx}
        for attempt in (1, 2):
            token = await self._async_cloud_token()
            if await cloud_set_properties(
                self.hass, token, region_key, product_key, device_key, properties
            ):
                _LOGGER.debug("Cloud enum write %s=%d", cloud_code, idx)
                return
            if attempt == 1:
                # The cached token may have been revoked server-side
                # before its JWT expiry — discard it and retry once
                # with a fresh login.
                _LOGGER.debug(
                    "Cloud write %s=%d failed — retrying with a fresh login",
                    cloud_code,
                    idx,
                )
                self.cloud_session.invalidate_token()
        raise CloudWriteError(f"Cloud rejected {cloud_code}={idx}")

    def sensor_supported(self, key: str) -> bool:
        """Return True when the detected model reports this sensor.

        The E1000LFP has no top-level battery/charging-plate/inverter
        temperature datapoints (ids 47/48/49 absent from its TSL).
        """
        product_key = self.config_entry.data.get(CONF_PRODUCT_KEY)
        hidden = MODEL_HIDDEN_SENSORS.get(product_key) if product_key else None
        return hidden is None or key not in hidden

    @property
    def link_quality(self) -> int:
        """Percentage of successful updates over the last 100 attempts."""
        if not self._link_quality:
            return 100
        return round(100 * sum(self._link_quality) / len(self._link_quality))

    @property
    def signal_strength(self) -> int | None:
        """RSSI (dBm) of the last BLE advertisement, or None (no BLE device)."""
        mac = self.config_entry.data.get(CONF_MAC)
        if not mac:
            return None
        try:
            service_info = bluetooth.async_last_service_info(
                self.hass, mac, connectable=True
            )
        except RuntimeError:
            # The bluetooth manager is not (yet) set (e.g. during early
            # startup or a manager teardown): RSSI is unknown rather than a
            # poll failure.
            return None
        return service_info.rssi if service_info else None

    def _tracked_signal_strength(self) -> int | None:
        """Current RSSI, caching the last known value for sensor attributes.

        Called at every data-producing site (with_diagnostics): a non-None
        reading updates the cache; None (device removed from the bluetooth
        manager's history by its unavailable sweep) leaves it intact.
        """
        rssi = self.signal_strength
        if rssi is not None:
            self._last_known_rssi = rssi
            self._last_rssi_seen = dt_util.utcnow()
        return rssi

    @property
    def last_known_rssi(self) -> int | None:
        """Last non-None RSSI observed (survives the manager history sweep)."""
        return self._last_known_rssi

    @property
    def last_rssi_seen(self) -> datetime | None:
        """Wall-clock time the last known RSSI was observed."""
        return self._last_rssi_seen

    def _schedule_reload_once(self) -> None:
        """Schedule one entry reload per detection burst.

        ``async_schedule_reload`` creates a task (HA's documented in-callback
        pattern), so this is safe to call from an update or push handler.
        The flag keeps a model change and a pack change in the same sample
        from queueing two reloads; it resets in ``async_shutdown``.
        """
        if self._reload_scheduled:
            return
        self._reload_scheduled = True
        self.hass.config_entries.async_schedule_reload(self.config_entry.entry_id)

    def _async_detect_model(self) -> bool:
        """Detect the model from the local device_manual URL and persist it.

        Returns True when newly detected. Re-derives the effective controls
        (per-model data point IDs) and pushes them to the transports so
        decoded ids stay correct without reconnecting. When the detected
        product key changes the effective control set while the entry is
        already loaded, a reload is scheduled so the platforms expose the
        controls the model actually supports; detection during setup needs
        no reload because platform setup reads the updated entry data.
        """
        if self.config_entry.data.get(CONF_MODEL):
            return False
        product_key, model_name = detect_model(self._cache.get("device_manual"))
        if not model_name:
            return False
        data = {**self.config_entry.data, CONF_MODEL: model_name}
        if product_key:
            data[CONF_PRODUCT_KEY] = product_key
        self.hass.config_entries.async_update_entry(self.config_entry, data=data)
        _LOGGER.debug(
            "Detected model %s (product_key=%s) from device telemetry",
            model_name,
            product_key,
        )
        new_controls = build_effective_controls(
            data.get(CONF_TSL, {}), data.get(CONF_PRODUCT_KEY)
        )
        controls_changed = new_controls != self.effective_controls
        self.effective_controls = new_controls
        new_read_ids = poll_datapoint_ids(
            data.get(CONF_TSL, {}), data.get(CONF_PRODUCT_KEY)
        )
        for transport in self._transports:
            transport.set_controls(self.effective_controls)
            transport.set_read_ids(new_read_ids)
            # The model name selects the telemetry collection window
            # (E3600/E3800 family waits 5 s between packets).
            transport.set_model(model_name)
        if controls_changed and self.config_entry.state is ConfigEntryState.LOADED:
            # The model value is persisted (so this runs at most once per
            # entry) and only a real control-set change reloads; platforms
            # were already set up with the old key, so a manual reload
            # would otherwise be required for the new controls to appear.
            self._schedule_reload_once()
        return True

    def _async_detect_packs(self) -> bool:
        """Reload when a sample reports more packs than the entry exposed.

        Platform setup builds the per-pack entities from the sample
        available at setup; a device that gains pack(s) later (hot-plugged
        expansion pack, firmware change) would otherwise never expose them
        until a manual reload. The highest count ever observed is
        remembered, so a stable sample cannot schedule reloads forever, and
        a sample without a pack shape leaves the count untouched. Counts
        above the platform cap of four are clamped: no fifth entity set
        exists to create.
        """
        packs = self._cache.get("charging_pack_data_jdb")
        if not isinstance(packs, list):
            return False
        observed = min(len(packs), 4)
        if observed <= self._observed_pack_count:
            return False
        self._observed_pack_count = observed
        if self.config_entry.state is ConfigEntryState.LOADED:
            _LOGGER.debug(
                "Observed %d charging pack(s) — reloading entry", observed
            )
            self._schedule_reload_once()
        return True

    @override
    async def async_shutdown(self) -> None:
        """Disconnect every transport and stop the coordinator."""
        for transport in self._transports:
            with contextlib.suppress(Exception):
                await transport.disconnect()
        self._reload_scheduled = False
        await super().async_shutdown()

    async def _async_disconnect_inactive(self, active: PecronTransport) -> None:
        """Drop every connected transport except the one that just succeeded.

        A failover can leave another transport connected: with BLE
        ``keep_alive`` enabled, a BLE session established while TCP was down
        stays up when TCP recovers. Holding that GATT session blocks the
        device's advertising and its adapter/proxy connection slot, and its
        router keeps pushing data, so only the active transport survives.
        """
        for transport in self._transports:
            if transport is active or not transport.connected:
                continue
            with contextlib.suppress(Exception):
                await transport.disconnect()
            _LOGGER.debug(
                "Disconnected inactive transport %s after %s succeeded",
                type(transport).__name__,
                type(active).__name__,
            )

    async def async_suspend_for_config_flow(self) -> None:
        """Disconnect transports and pause polling for a config-flow probe.

        BLE devices stop advertising while our GATT session (keep-alive)
        holds them, and the session occupies the proxy/adapter connection
        slot — so the config flow's test-before-configure probe fails
        with "No backend with an available connection slot" until the
        running coordinator lets go. Re-arming calls refresh the window;
        it auto-expires after CONFIG_FLOW_SUSPEND_S so an abandoned flow
        cannot leave the entry dead.
        """
        self._suspended_until = time.monotonic() + CONFIG_FLOW_SUSPEND_S
        for transport in self._transports:
            with contextlib.suppress(Exception):
                await transport.disconnect()
        self.active_transport = None

    @callback
    def async_resume(self) -> None:
        """Clear the config-flow suspension; the next poll reconnects."""
        self._suspended_until = 0.0

    def _suspended(self) -> bool:
        return time.monotonic() < self._suspended_until

    def push_kv(self, kv: dict) -> None:
        """Ingest a device-initiated push (cmd 28773 / spontaneous report).

        The BLE frame router calls this with a decrypted kv fragment; the
        same zero-preserving merge and derived-math pipeline as a poll
        applies, and ``async_set_updated_data`` dispatches to entities
        (resetting the poll timer — a device that pushes frequently rarely
        needs polling).

        Deliberately does NOT update ``_last_success_monotonic``: counting
        cmd-28773/0x0014 pushes as "fresh" would make
        ``async_verify_refresh`` skip polls when a push arrives, risking a
        stale optimistic state if the push didn't carry the control field.
        Correctness first; revisit as a bandwidth optimization later.
        """
        if not kv or is_shutdown_zero_frame(kv):
            return
        self._cache, self._merge_meta = merge_into_cache(self._cache, kv)
        self._async_detect_model()
        self._async_detect_packs()
        # A received push is proof of a healthy link: count it like a
        # successful poll so push-heavy operation does not starve the
        # link-quality history (async_set_updated_data postpones polls).
        self._link_quality.append(True)
        self.async_set_updated_data(
            with_diagnostics(
                compute(
                    self._cache,
                    self._merge_meta,
                    self.external_battery_power,
                    self.external_battery_soc,
                    self.efficiency_floor_pct,
                ),
                self.link_quality,
                self._tracked_signal_strength(),
            )
        )

    async def async_verify_refresh(self, since: float) -> None:
        """Single-flight refresh for post-write verification.

        Concurrent verifiers coalesce into one device poll; a caller whose
        write happened before the last successful poll skips it entirely.
        """
        async with self._verify_lock:
            if self._last_success_monotonic >= since:
                return
            await self.async_refresh()

    @callback
    def async_recompute_external(self) -> None:
        """Recompute derived values from cached device data + external battery.

        Uses ``async_update_listeners`` — NOT ``async_set_updated_data`` —
        so a chatty external source entity can never reset the device poll
        schedule (that would starve device polling).

        Callers are the external-battery state tracker and the setup seed.
        The tracker is fed by other integrations, and some of them deliver
        state changes from worker threads; HA requires state to be touched
        on the event loop (``async_write_ha_state`` raises a
        non-thread-safe RuntimeError otherwise, observed in production).
        Off-loop calls are therefore re-dispatched onto the loop — do not
        remove this guard as "dead code".
        """
        if self.hass.loop_thread_id != threading.get_ident():
            self.hass.loop.call_soon_threadsafe(self.async_recompute_external)
            return
        # Inject diagnostics here too: this path replaces ``self.data``
        # wholesale, so a bare compute() would drop the two keys and blank
        # the diagnostic sensors to unknown. No link-quality append — a
        # local recompute is not link evidence.
        self.data = with_diagnostics(
            compute(
                self._cache,
                self._merge_meta,
                self.external_battery_power,
                self.external_battery_soc,
                self.efficiency_floor_pct,
            ),
            self.link_quality,
            self._tracked_signal_strength(),
        )
        self.async_update_listeners()

    async def _async_note_transport_failure(
        self,
        transport: PecronTransport,
        reason: str,
        attempt: int,
        errors: list[str],
    ) -> None:
        """Record a failed transport attempt and back off or fail over.

        Shared by the exception handler and the empty-read branch so both
        take the same disconnect/backoff path without using an exception as
        control flow.
        """
        _LOGGER.debug(
            "Transport %s attempt %d failed: %s",
            type(transport).__name__,
            attempt + 1,
            reason,
        )
        with contextlib.suppress(Exception):
            await transport.disconnect()
        if attempt == 0:
            # Backoff between retries of the SAME transport so a
            # saturated adapter/slot can settle; failover to the
            # next transport must not be delayed.
            await asyncio.sleep(RETRY_BACKOFF_S)
        else:
            errors.append(f"{type(transport).__name__}: {reason}")

    @override
    async def _async_update_data(self) -> dict:
        if self._suspended():
            # A config flow (reconfigure/reauth) owns the device right now:
            # do not touch the transports or count this as a link failure.
            # Returning the last-known data keeps ``last_update_success``
            # true and every entity available (showing the last readings)
            # for the form-filling window instead of flapping them to
            # unavailable and logging a coordinator error.
            return self.data if self.data is not None else {}
        errors: list[str] = []
        for transport in self._transports:
            # Attempt up to 2 tries per transport: once with an existing
            # connection and once after a fresh connect. Pecron firmware
            # closes the TCP socket after each response, so the second
            # attempt handles the reconnect transparently.
            for attempt in range(2):
                if self._suspended():
                    # A config flow suspended the coordinator while this
                    # poll was already in flight (between attempts or
                    # transports): the flow's probe owns the device now, so
                    # never reconnect/read again — return the last-known
                    # data exactly like the top-of-poll suspension check.
                    return self.data if self.data is not None else {}
                try:
                    if not transport.connected:
                        await transport.connect()
                    kv = await transport.read()
                    if not kv:
                        # A transport only returns {} after its own
                        # recovery attempts (TCP re-sends the read once;
                        # BLE raises when no response arrives): an empty
                        # read reaching here means the session is
                        # persistently desynced or degraded. Treat it as a
                        # transport failure: the reconnect forces a fresh
                        # handshake (new AES IV) — the only remedy for a
                        # desynced-but-receiving session, which the
                        # keep-alive watchdog cannot detect because raw
                        # bytes keep arriving. Persistently empty reads
                        # then surface as UpdateFailed instead of silently
                        # stale entities. The failure is recorded once, at
                        # the tail of the loop (a single poll must not push
                        # three failures into the link-quality window).
                        await self._async_note_transport_failure(
                            transport,
                            "returned no parseable data",
                            attempt,
                            errors,
                        )
                        continue
                    if is_shutdown_zero_frame(kv):
                        # Local shutdown-window zero-frame: keep the
                        # last-known-good cache.
                        _LOGGER.debug(
                            "Suppressing shutdown zero-frame from %s",
                            type(transport).__name__,
                        )
                    else:
                        self._cache, self._merge_meta = merge_into_cache(
                            self._cache, kv
                        )
                        self._async_detect_model()
                        self._async_detect_packs()
                    self.active_transport = transport
                    await self._async_disconnect_inactive(transport)
                    self._link_quality.append(True)
                    self._last_success_monotonic = time.monotonic()
                    return with_diagnostics(
                        compute(
                            self._cache,
                            self._merge_meta,
                            self.external_battery_power,
                            self.external_battery_soc,
                            self.efficiency_floor_pct,
                        ),
                        self.link_quality,
                        self._tracked_signal_strength(),
                    )
                except TransportAuthError as exc:
                    # Permanent credential failure (login result 1/2): no
                    # retry or failover can fix a rotated/rejected auth
                    # key. Release the session and let Home Assistant
                    # start the reauth flow instead of retrying setup.
                    _LOGGER.debug(
                        "Transport %s rejected the auth key: %s",
                        type(transport).__name__,
                        exc,
                    )
                    with contextlib.suppress(Exception):
                        await transport.disconnect()
                    raise ConfigEntryAuthFailed(str(exc)) from exc
                except TransportError as exc:
                    await self._async_note_transport_failure(
                        transport, str(exc), attempt, errors
                    )

        self.active_transport = None
        self._link_quality.append(False)
        raise UpdateFailed(f"All transports failed — {'; '.join(errors)}")
