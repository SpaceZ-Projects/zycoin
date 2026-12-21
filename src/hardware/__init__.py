"""Optional hardware-wallet support for ZyCoin.

Importing this package does not import USB/HID dependencies. Those are loaded
only when device discovery or connection is requested.
"""

from .base import CoinSupport, SupportStatus, get_coin_support
from .ledger.device import LedgerDevice, connect_ledger_device, discover_ledger_devices

__all__ = [
    "CoinSupport",
    "LedgerDevice",
    "SupportStatus",
    "connect_ledger_device",
    "discover_ledger_devices",
    "get_coin_support",
]
