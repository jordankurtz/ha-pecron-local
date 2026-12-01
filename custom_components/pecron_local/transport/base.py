"""Abstract transport interface for Pecron local communication."""
from abc import ABC, abstractmethod

from custom_components.pecron_local.const import (
    COLLECT_FAST_SILENCE_S,
    INTER_PACKET_TIMEOUT_DEFAULT_S,
    INTER_PACKET_TIMEOUT_OVERRIDES_S,
    MODEL_URL_NAMES,
)


def inter_packet_timeout(model: str | None) -> float:
    """Post-first-packet wait for the next telemetry packet of a model.

    Protocol behavior: a read waits up to a per-packet socket timeout —
    3.0 s default, 5.0 s for E3600/E3600LFP/E3800/E3800LFP, which split one
    snapshot over 3-4 packets with documented 3-4 s gaps. This keeps the
    short fast-path window for the other *known* models (documented as
    single-packet) and uses the default for an unknown model so a newly seen
    device is never cut off at the fast window.
    """
    if model in INTER_PACKET_TIMEOUT_OVERRIDES_S:
        return INTER_PACKET_TIMEOUT_OVERRIDES_S[model]
    if model in MODEL_URL_NAMES:
        return COLLECT_FAST_SILENCE_S
    return INTER_PACKET_TIMEOUT_DEFAULT_S


# How long a cmd-19 datapoint write waits for the device's cmd-28726 write
# result before giving up. The protocol assigns each request an 8 s response
# timeout and allows up to 30 s before the same values are re-sent through
# the cloud. Home Assistant service calls must stay
# responsive, so the local wait is capped at 8 s — far longer
# than a healthy local round trip (the device answers immediately, BLE
# included). A missing result is "unconfirmed, not failed": some firmware
# may never emit 28726, so the entity layer keeps read-back verification as
# the oracle (see the error classes). Caller-visible latency is not bounded
# by this constant alone: a select with stored credentials may additionally
# run the cloud fallback (two cloud round trips, ~60 s worst case) inside
# the service call, and the wait holds the transport lock so a scheduled
# poll queues behind it for up to WRITE_ACK_TIMEOUT_S.
WRITE_ACK_TIMEOUT_S = 8.0


class TransportError(Exception):
    """Raised when a transport operation fails."""


class WriteAckTimeoutError(TransportError):
    """Raised when no cmd-28726 write result arrived within WRITE_ACK_TIMEOUT_S.

    The write frame was delivered but the device did not confirm it, so
    the outcome is unknown ("unconfirmed", not "failed"): the device may
    apply the write without ever emitting 28726. Callers with a cloud
    route re-send the values through the cloud REST API; callers without
    one fall back to read-back verification.
    """


class WriteRejectedError(TransportError):
    """Raised when the device's cmd-28726 write result rejects the write.

    A 28726 frame arrived with a payload other than the protocol's success
    shape, so the firmware explicitly refused the datapoint write and a
    local retry is pointless.
    """


class TransportAuthError(TransportError):
    """Raised when the device rejects the auth key during the login handshake.

    Login result 1 (rejected) and 2 (unbound) are permanent credential
    failures, not transient link failures: the same key will be rejected on
    every reconnect until the user supplies a new one. The coordinator maps
    this to ``ConfigEntryAuthFailed`` so Home Assistant starts the reauth
    flow instead of retrying the setup forever.
    """


class PecronTransport(ABC):
    """Abstract transport interface for Pecron local communication."""

    # Effective controls mapping (TSL code → {id, type}); updated in place
    # by the coordinator after model detection.
    controls: dict | None = None
    # Sorted, unique datapoint ids the cmd-17 poll requests. Replaced (never
    # mutated in place) by the coordinator alongside controls after model
    # detection; the default is the built-in TSL model (tsl.poll_datapoint_ids).
    read_ids: list[int] = []
    # Marketing model name (e.g. "E3800LFP") used to resolve the model's
    # documented telemetry collection window (inter_packet_timeout). Stays
    # None until detection and then uses the safe default.
    model: str | None = None

    @property
    @abstractmethod
    def connected(self) -> bool:
        """True if transport has an active authenticated session."""

    @abstractmethod
    async def connect(self) -> None:
        """Establish connection and perform handshake. Raises TransportError on failure."""

    @abstractmethod
    async def disconnect(self) -> None:
        """Close connection."""

    @abstractmethod
    async def read(self) -> dict:
        """Send read command and return parsed kv dict. Raises TransportError on failure."""

    @abstractmethod
    async def write(self, data_point_id: int, value: int, ctrl_type: str) -> None:
        """Send write command and wait for the device's write result.

        ``value`` is a bool for BOOL controls and an enum index for ENUM
        controls (bool is an int subtype).

        Raises:
            WriteRejectedError: the device's cmd-28726 result explicitly
                rejected the write (a local retry is pointless; callers may
                re-send through the cloud when a session is stored).
            WriteAckTimeoutError: no matching 28726 result within
                ``WRITE_ACK_TIMEOUT_S``, or the session died while waiting.
                The write is unconfirmed, not failed; callers without a
                cloud route keep read-back verification as the oracle.
            TransportError: any other delivery/link failure.
        """

    def set_controls(self, controls: dict | None) -> None:
        """Update the effective-controls mapping used to decode ids.

        Called by the coordinator after the device model is detected so
        per-model data point IDs (e.g. E1000LFP dp 89/90) decode correctly
        without reconnecting.
        """
        self.controls = controls

    def set_read_ids(self, read_ids: list[int]) -> None:
        """Update the datapoint ids the next cmd-17 poll requests.

        Called by the coordinator after model detection (the same moment
        the effective controls change) so the poll targets the detected
        model's ids; the list is already sorted and unique.
        """
        self.read_ids = read_ids

    def set_model(self, model: str | None) -> None:
        """Update the detected model name used for the collection window.

        Called by the coordinator when the device_manual URL reveals the
        model after setup, so the next read waits the model's documented
        inter-packet gap (E3600/E3800 family) instead of the fast window.
        """
        self.model = model
