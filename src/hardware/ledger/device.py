"""Ledger HID discovery, connection, and application identification."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from ..base import APDUTransport
from .exceptions import (
    AppNotOpenError,
    HardwareDependencyError,
    LedgerApplicationError,
    LedgerCommunicationError,
    LedgerDeviceNotFoundError,
    LedgerDeviceSelectionError,
    LedgerProtocolError,
    LedgerStatusError,
)


LEDGER_VENDOR_ID = 0x2C97
BOLOS_CLA = 0xB0
BOLOS_GET_APP_AND_VERSION = 0x01
ZCASH_CLA = 0xE0
ZCASH_GET_VERSION = 0xC4


@dataclass(frozen=True)
class LedgerDeviceInfo:
    _hid_path: bytes = field(repr=False)
    product_string: str | None = None

    @property
    def device_id(self) -> str:
        """Return a path-derived opaque ID for deterministic current-device selection."""
        return hashlib.sha256(self._hid_path).hexdigest()


@dataclass(frozen=True)
class LedgerApplicationInfo:
    name: str
    version: str
    numeric_version: tuple[int, int, int]


def discover_ledger_devices() -> tuple[LedgerDeviceInfo, ...]:
    """List Ledger HID interfaces without opening a connection."""
    try:
        import hid
    except ImportError as exc:
        raise HardwareDependencyError(
            'Ledger support requires the optional extra: '
            'pip install "zycoin[hardware]"'
        ) from exc

    try:
        entries = hid.enumerate(LEDGER_VENDOR_ID, 0)
    except Exception as exc:
        raise LedgerCommunicationError("Ledger HID discovery failed") from exc

    devices = []
    seen_paths = set()
    for entry in entries:
        if (
            entry.get("interface_number") != 0
            and entry.get("usage_page") != 0xFFA0
        ):
            continue
        path = entry.get("path")
        if not isinstance(path, bytes) or not path or path in seen_paths:
            continue
        seen_paths.add(path)
        product = entry.get("product_string")
        devices.append(LedgerDeviceInfo(path, product if isinstance(product, str) else None))
    return tuple(sorted(devices, key=lambda item: item._hid_path))


class LedgerDevice:
    """An open Ledger transport with app name/version inspection."""

    def __init__(self, transport: APDUTransport):
        self._transport = transport
        self._closed = False

    @property
    def is_open(self) -> bool:
        return not self._closed

    def exchange(
        self,
        cla: int,
        ins: int,
        p1: int = 0,
        p2: int = 0,
        data: bytes = b"",
    ) -> tuple[int, bytes]:
        if self._closed:
            raise LedgerCommunicationError("Ledger connection is closed")
        try:
            return self._transport.exchange(cla, ins, p1, p2, data)
        except (LedgerCommunicationError, LedgerProtocolError) as exc:
            self._closed = True
            try:
                self._transport.close()
            except Exception as close_exc:
                raise LedgerCommunicationError(
                    f"Ledger exchange failed ({exc}); transport cleanup also failed "
                    f"({close_exc})"
                ) from exc
            raise

    def application_info(self) -> LedgerApplicationInfo:
        info = self.identify_application()
        if info.name != "Zcash":
            raise LedgerApplicationError(
                f"Expected the Zcash application, but {info.name!r} is open"
            )

        status, version_response = self.exchange(
            ZCASH_CLA, ZCASH_GET_VERSION, 0, 0, b""
        )
        _require_success(status)
        if len(version_response) != 8 or version_response[:2] != b"\x38\x30":
            raise LedgerProtocolError("Malformed Ledger application version response")
        numeric_version = tuple(version_response[2:5])
        if info.version != ".".join(str(part) for part in numeric_version):
            raise LedgerProtocolError(
                "BOLOS application version does not match the app version command"
            )
        return LedgerApplicationInfo(info.name, info.version, numeric_version)

    def identify_application(self) -> LedgerApplicationInfo:
        """Return the generic BOLOS application identity without assuming an app."""
        status, response = self.exchange(
            BOLOS_CLA, BOLOS_GET_APP_AND_VERSION, 0, 0, b""
        )
        _require_success(status)
        name, version = _parse_app_and_version(response)
        numeric_version = tuple(int(part) for part in version.split("."))
        return LedgerApplicationInfo(name, version, numeric_version)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._transport.close()

    def __enter__(self):
        if self._closed:
            raise LedgerCommunicationError("Ledger connection is closed")
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


def connect_ledger_device(
    device: LedgerDeviceInfo | bytes | None = None,
    *,
    timeout_ms: int = 120_000,
) -> LedgerDevice:
    """Open one selected Ledger device; selection is required if several exist."""
    if device is None:
        devices = discover_ledger_devices()
        if not devices:
            raise LedgerDeviceNotFoundError("No Ledger HID device was found")
        if len(devices) != 1:
            raise LedgerDeviceSelectionError(
                f"Found {len(devices)} Ledger devices; pass one LedgerDeviceInfo"
            )
        path = devices[0]._hid_path
    elif isinstance(device, LedgerDeviceInfo):
        path = device._hid_path
    elif isinstance(device, bytes):
        path = device
    else:
        raise TypeError("device must be LedgerDeviceInfo, HID path bytes, or None")

    from .transport import LedgerHIDTransport

    return LedgerDevice(LedgerHIDTransport(path, timeout_ms=timeout_ms))


def _require_success(status: int) -> None:
    if status == 0x9000:
        return
    if status == 0x6D00:
        raise AppNotOpenError("Open the required Ledger application")
    raise LedgerStatusError(status)


def _parse_app_and_version(response: bytes) -> tuple[str, str]:
    if not response:
        raise LedgerProtocolError("Empty BOLOS application-identification response")
    cursor = 1  # format identifier
    fields = []
    for field in range(3):
        if cursor >= len(response):
            raise LedgerProtocolError("Truncated BOLOS application-identification response")
        length = response[cursor]
        cursor += 1
        end = cursor + length
        if end > len(response):
            raise LedgerProtocolError("Invalid BOLOS application-identification field length")
        fields.append(response[cursor:end])
        cursor = end
    if cursor != len(response):
        raise LedgerProtocolError("Unexpected trailing BOLOS application-identification data")
    try:
        name = fields[0].decode("ascii")
        version = fields[1].decode("ascii")
    except UnicodeDecodeError as exc:
        raise LedgerProtocolError("Non-ASCII Ledger application identity") from exc
    if not name or not version:
        raise LedgerProtocolError("Ledger application name and version must be present")
    parts = version.split(".")
    if len(parts) != 3 or any(not part.isdecimal() for part in parts):
        raise LedgerProtocolError(f"Unsupported Ledger application version: {version!r}")
    numeric_version = tuple(int(part) for part in parts)
    if any(part > 255 for part in numeric_version):
        raise LedgerProtocolError("Ledger application version component exceeds one byte")
    return name, version
