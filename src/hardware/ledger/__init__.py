"""Ledger hardware-device support."""

from .device import LedgerDevice, LedgerDeviceInfo, connect_ledger_device, discover_ledger_devices
from .exceptions import (
    AppNotOpenError,
    HardwareDependencyError,
    LedgerApplicationError,
    LedgerCommunicationError,
    LedgerError,
    LedgerProtocolError,
    LedgerStatusError,
    UserRejectedError,
)

__all__ = [
    "AppNotOpenError",
    "HardwareDependencyError",
    "LedgerApplicationError",
    "LedgerCommunicationError",
    "LedgerDevice",
    "LedgerDeviceInfo",
    "LedgerError",
    "LedgerProtocolError",
    "LedgerStatusError",
    "UserRejectedError",
    "connect_ledger_device",
    "discover_ledger_devices",
]
