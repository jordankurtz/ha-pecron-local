"""The Pecron Local integration: local TCP/BLE polling with cloud-once auth."""

import logging
import threading

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import (
    Event,
    EventStateChangedData,
    HomeAssistant,
    State,
    callback,
)
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryError
from homeassistant.helpers.event import async_track_state_change_event

from .cloud import CloudSession
from .const import (
    CONF_AUTH_KEY,
    CONF_EFFICIENCY_FLOOR_PCT,
    CONF_EMAIL,
    CONF_ENUM_VIA_CLOUD,
    CONF_EXTERNAL_BATTERY_ENABLED,
    CONF_EXTERNAL_BATTERY_POWER_ENTITY,
    CONF_EXTERNAL_BATTERY_SOC_ENTITY,
    CONF_HOST,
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
    DEFAULT_REUSE_WRITE_SESSION,
    DOMAIN,
    PLATFORMS,
    TransportPreference,
)
from .coordinator import PecronConfigEntry, PecronCoordinator
from .protocol import decode_auth_key
from .transport.base import PecronTransport
from .transport.ble import BleTransport
from .transport.tcp import TcpTransport
from .tsl import build_effective_controls, poll_datapoint_ids

_LOGGER = logging.getLogger(__name__)


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Migrate pre-v2 config entries (normalize data keys)."""
    if entry.version > 2:
        return False

    if entry.version < 2:
        data = {**entry.data}
        # v1 entries may lack the host/mac keys entirely (transport-less
        # rows); normalize them to explicit None. Their poll/transport
        # settings live in entry data and stay there — async_setup_entry
        # reads them as fallbacks, so nothing is renamed here.
        data.setdefault(CONF_HOST, None)
        data.setdefault(CONF_MAC, None)
        hass.config_entries.async_update_entry(entry, data=data, version=2)
        _LOGGER.debug("Migrated config entry %s to version 2", entry.entry_id)
    return True


def _detach_runtime_data(entry: ConfigEntry) -> None:
    """Detach a shut-down coordinator from its config entry.

    Home Assistant only deletes ``runtime_data`` after a successful unload
    (or a successful setup), so a setup failure after the coordinator was
    attached must detach it itself — otherwise the next retry (or a
    diagnostics download) sees a stale coordinator. The ``hasattr`` guard
    tolerates an attribute already deleted by Home Assistant.
    """
    if hasattr(entry, "runtime_data"):
        object.__delattr__(entry, "runtime_data")


async def async_setup_entry(hass: HomeAssistant, entry: PecronConfigEntry) -> bool:
    """Set up Pecron Local from a config entry."""
    auth_key_b64 = entry.data.get(CONF_AUTH_KEY)
    if not isinstance(auth_key_b64, str) or decode_auth_key(auth_key_b64) is None:
        # A migrated/hand-edited entry can miss the key or carry a
        # malformed one; both would otherwise crash the transport
        # constructors (KeyError / binascii.Error) and park the entry in a
        # generic SETUP_ERROR. With stored account credentials,
        # reauthentication can fetch a fresh key, so surface the failure
        # that starts the reauth flow; otherwise the user must reconfigure.
        if entry.data.get(CONF_EMAIL) and entry.data.get(CONF_PASSWORD):
            raise ConfigEntryAuthFailed(
                translation_domain=DOMAIN,
                translation_key="stored_auth_key_invalid",
            )
        raise ConfigEntryError(
            translation_domain=DOMAIN,
            translation_key="stored_auth_key_invalid",
        )
    host = entry.data.get(CONF_HOST)
    mac = entry.data.get(CONF_MAC)
    if not host and not mac:
        # Permanently invalid configuration (neither transport can ever
        # be built): ConfigEntryError stops the setup-retry loop instead
        # of a ConfigEntryNotReady the entry can never recover from.
        _LOGGER.warning(
            "Config entry %s has neither an IP address nor a Bluetooth "
            "address; add one via Reconfigure. Setup cannot continue.",
            entry.entry_id,
        )
        raise ConfigEntryError(
            "No connection data: configure an IP address or a Bluetooth "
            "address"
        )
    poll_interval = entry.options.get(
        CONF_POLL_INTERVAL,
        entry.data.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL),
    )
    preferred = entry.options.get(
        CONF_PREFERRED_TRANSPORT,
        entry.data.get(CONF_PREFERRED_TRANSPORT, TransportPreference.TCP),
    )
    keep_alive = entry.options.get(CONF_KEEP_ALIVE, DEFAULT_KEEP_ALIVE)
    reuse_write_session = entry.options.get(
        CONF_REUSE_WRITE_SESSION, DEFAULT_REUSE_WRITE_SESSION
    )
    efficiency_floor_pct = entry.options.get(
        CONF_EFFICIENCY_FLOOR_PCT, DEFAULT_EFFICIENCY_FLOOR_PCT
    )

    effective_controls = build_effective_controls(
        entry.data.get(CONF_TSL, {}), entry.data.get(CONF_PRODUCT_KEY)
    )
    read_ids = poll_datapoint_ids(
        entry.data.get(CONF_TSL, {}), entry.data.get(CONF_PRODUCT_KEY)
    )

    tcp = (
        TcpTransport(
            host=host,
            auth_key_b64=auth_key_b64,
            controls=effective_controls,
            read_ids=read_ids,
            model=entry.data.get(CONF_MODEL),
        )
        if host
        else None
    )
    ble = (
        BleTransport(
            hass=hass,
            mac=mac,
            auth_key_b64=auth_key_b64,
            controls=effective_controls,
            keep_alive=keep_alive,
            reuse_write_session=reuse_write_session,
            read_ids=read_ids,
            model=entry.data.get(CONF_MODEL),
        )
        if mac
        else None
    )

    first = tcp if preferred == TransportPreference.TCP else ble
    second = ble if preferred == TransportPreference.TCP else tcp
    transports: list[PecronTransport] = [
        t for t in (first, second) if t is not None
    ]

    # Cloud session for ENUM writes: built whenever the entry stores
    # account credentials (setup via the Pecron account path), so the
    # forced-cloud option works and a rejected/unacknowledged local write
    # can fall back automatically. The token is fetched lazily on the
    # first write — no cloud traffic at setup, and readbacks never use
    # the cloud either way.
    email = entry.data.get(CONF_EMAIL)
    password = entry.data.get(CONF_PASSWORD)
    region_key = entry.data.get(CONF_REGION)
    cloud_session: CloudSession | None = None
    if email and password and region_key:
        cloud_session = CloudSession(email, password, region_key)
    elif entry.options.get(CONF_ENUM_VIA_CLOUD):
        _LOGGER.warning(
            "Route-enum-through-cloud is enabled but no account "
            "credentials are stored on the entry; select writes stay "
            "local. Reconfigure with 'Sign in with Pecron account' to "
            "store them."
        )

    coordinator = PecronCoordinator(
        hass,
        entry,
        transports,
        poll_interval=poll_interval,
        effective_controls=effective_controls,
        efficiency_floor_pct=efficiency_floor_pct,
        cloud_session=cloud_session,
    )
    if ble is not None:
        # Device-initiated pushes (cmd 28773) ingested by the BLE router.
        ble.push_callback = coordinator.push_kv

    # runtime_data is attached only after the first refresh succeeded, so
    # a failed setup never leaves a stale coordinator (or its transports)
    # on the entry: HA's retry/reauth paths and diagnostics then see a
    # clean entry instead of half-initialised runtime data.
    try:
        await coordinator.async_config_entry_first_refresh()
    except Exception:
        await coordinator.async_shutdown()
        raise
    entry.runtime_data = coordinator

    try:
        if entry.options.get(CONF_EXTERNAL_BATTERY_ENABLED):
            _setup_external_battery(hass, entry, coordinator)

        # Options changes reload the entry via OptionsFlowWithReload;
        # reconfigure reloads via async_update_reload_and_abort — no
        # update listener needed.
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    except Exception:
        # A platform failing after the coordinator started must not leak
        # its transports/tasks: HA does not call async_unload_entry for a
        # setup that raised.
        await coordinator.async_shutdown()
        _detach_runtime_data(entry)
        raise
    return True


def _external_state_value(state: State | None) -> float | None:
    """Numeric value of a source entity state, or None (not usable)."""
    if state is None or state.state in (STATE_UNAVAILABLE, STATE_UNKNOWN):
        return None
    try:
        return float(state.state)
    except (TypeError, ValueError):
        return None


@callback
def _setup_external_battery(
    hass: HomeAssistant, entry: PecronConfigEntry, coordinator: PecronCoordinator
) -> None:
    """Link the external-battery source entities to the coordinator.

    State changes of the linked sensors update the coordinator attributes
    and recompute the derived values without touching the device poll
    schedule. Unsubscribed automatically via entry.async_on_unload.
    """
    power_entity = entry.options.get(CONF_EXTERNAL_BATTERY_POWER_ENTITY)
    soc_entity = entry.options.get(CONF_EXTERNAL_BATTERY_SOC_ENTITY)
    entities = [e for e in (power_entity, soc_entity) if e]
    if not entities:
        return

    def _apply(entity_id: str, value: float | None) -> None:
        if entity_id == power_entity:
            coordinator.external_battery_power = value
        elif entity_id == soc_entity:
            coordinator.external_battery_soc = value

    def _on_state_changed(event: Event[EventStateChangedData]) -> None:
        # The tracker only fires for the linked entity ids, so the event's
        # entity id always matches one of the two sources. Source
        # integrations may deliver the state change from a worker thread;
        # marshal the whole callback so ``_apply`` also writes the
        # coordinator attributes on the event loop (HA's loop-only state
        # contract; see async_recompute_external for the observed error).
        if hass.loop_thread_id != threading.get_ident():
            hass.loop.call_soon_threadsafe(_on_state_changed, event)
            return
        _apply(
            event.data["entity_id"],
            _external_state_value(event.data.get("new_state")),
        )
        coordinator.async_recompute_external()

    # Seed current values so a fresh setup shows combined math before the
    # source entity's next state change.
    for entity_id in entities:
        _apply(entity_id, _external_state_value(hass.states.get(entity_id)))
    coordinator.async_recompute_external()

    entry.async_on_unload(
        async_track_state_change_event(hass, entities, _on_state_changed)
    )


async def async_unload_entry(hass: HomeAssistant, entry: PecronConfigEntry) -> bool:
    """Unload a config entry, disconnecting all transports."""
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unloaded:
        coordinator: PecronCoordinator | None = getattr(entry, "runtime_data", None)
        if coordinator is not None:
            await coordinator.async_shutdown()
    return unloaded


async def async_remove_config_entry_device(
    hass: HomeAssistant, entry: PecronConfigEntry, device_entry
) -> bool:
    """Allow manual removal of the device from the registry (stale-devices rule)."""
    return True
