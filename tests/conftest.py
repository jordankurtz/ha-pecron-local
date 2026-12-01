"""Shared pytest fixtures for the test suite."""

from collections.abc import Generator
from typing import override
from unittest.mock import patch

from habluetooth import HaScanner
from homeassistant.components import bluetooth
from homeassistant.components.bluetooth import BluetoothServiceInfoBleak
from homeassistant.core import HomeAssistant
import pytest


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations) -> None:
    """Enable loading custom integrations in this test package."""


@pytest.fixture(autouse=True)
def mock_ha_scanner(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the bluetooth component's scanner with one that never starts a radio.

    phacc's ``mock_bleak_scanner_start`` (pulled in by ``enable_bluetooth``)
    patches ``habluetooth.scanner.HaScanner``, but
    ``homeassistant.components.bluetooth`` imported the class by value before
    the patch is applied. Without this the bluetooth config entry tries to
    start a real scanner and fails on hosts without ``dbus-fast``, so
    advertisement injection would not dispatch to config flows.
    """

    class NoopScanner(HaScanner):
        """A real ``HaScanner`` whose start/stop never touch a radio."""

        @override
        async def async_start(self) -> None:
            """No-op start (the injected advertisements stand in for a radio)."""

        @override
        async def async_stop(self) -> None:
            """No-op stop."""

    monkeypatch.setattr(
        "homeassistant.components.bluetooth.HaScanner", NoopScanner
    )


@pytest.fixture(autouse=True)
def mock_bluez_history() -> Generator[None]:
    """Empty BlueZ history: the test host has no D-Bus/dbus-fast available."""
    with patch(
        "bluetooth_adapters.systems.linux.LinuxAdapters.history",
        {},
    ):
        yield


def inject_advertisement(
    hass: HomeAssistant, service_info: BluetoothServiceInfoBleak
) -> None:
    """Inject an advertisement through the real bluetooth manager.

    Pair with phacc's ``enable_bluetooth`` fixture (which sets up the
    bluetooth config entry) in BLE-discovery tests:

        async def test_discovery(hass, enable_bluetooth):
            inject_advertisement(hass, make_service_info())
    """
    bluetooth.async_get_advertisement_callback(hass)(service_info)
