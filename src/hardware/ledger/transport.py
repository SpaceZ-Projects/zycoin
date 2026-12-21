"""Timed Ledger HID transport using LedgerCOMM's APDU/HID implementation."""

from __future__ import annotations

from .exceptions import (
    HardwareDependencyError,
    LedgerCommunicationError,
    LedgerProtocolError,
    LedgerTimeoutError,
)


class LedgerHIDTransport:
    """A selected Ledger HID connection with bounded APDU response waits."""

    CHANNEL = b"\x01\x01"
    TAG = 0x05
    MAX_SHORT_APDU_DATA = 255

    def __init__(self, device_path: bytes, timeout_ms: int = 120_000):
        if not isinstance(device_path, bytes) or not device_path:
            raise ValueError("device_path must be non-empty HID path bytes")
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
            raise TypeError("timeout_ms must be an integer")
        if timeout_ms <= 0:
            raise ValueError("timeout_ms must be positive")
        try:
            from ledgercomm.interfaces.hid_device import HID
        except ImportError as exc:
            raise HardwareDependencyError(
                'Ledger support requires the optional extra: '
                'pip install "zycoin[hardware]"'
            ) from exc

        try:
            self._hid = HID()
        except ImportError as exc:
            raise HardwareDependencyError(
                'Ledger support requires the optional extra: '
                'pip install "zycoin[hardware]"'
            ) from exc
        except Exception as exc:
            raise LedgerCommunicationError(
                "Could not initialize the selected Ledger HID backend"
            ) from exc
        self._hid.path = device_path
        self._timeout_ms = timeout_ms
        self._closed = False
        try:
            self._hid.open()
        except Exception as exc:
            self._closed = True
            cleanup_error = None
            try:
                # LedgerCOMM only marks itself open after setup completes, so its
                # close() can miss a handle opened before setup failed.
                self._hid.device.close()
            except Exception as close_exc:
                cleanup_error = close_exc
            message = "Could not open the selected Ledger HID device"
            if cleanup_error is not None:
                message += f"; closing the partially opened device also failed: {cleanup_error}"
            raise LedgerCommunicationError(
                message
            ) from exc

    def exchange(
        self,
        cla: int,
        ins: int,
        p1: int = 0,
        p2: int = 0,
        data: bytes = b"",
    ) -> tuple[int, bytes]:
        if self._closed:
            raise LedgerCommunicationError("Ledger HID connection is closed")
        for field_name, value in (("CLA", cla), ("INS", ins), ("P1", p1), ("P2", p2)):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 255:
                raise ValueError(f"{field_name} must be a byte")
        if not isinstance(data, bytes):
            raise TypeError("APDU data must be bytes")
        if len(data) > self.MAX_SHORT_APDU_DATA:
            raise ValueError("APDU data exceeds the short-APDU limit of 255 bytes")

        apdu = bytes((cla, ins, p1, p2, len(data))) + data
        try:
            self._hid.send(apdu)
            return self._receive_response()
        except LedgerTimeoutError:
            self.close()
            raise
        except LedgerProtocolError:
            self.close()
            raise
        except Exception as exc:
            self.close()
            raise LedgerCommunicationError(
                "Ledger HID exchange failed; the device may have disconnected"
            ) from exc

    def _receive_response(self) -> tuple[int, bytes]:
        device = self._hid.device
        device.set_nonblocking(False)
        try:
            first = self._read_frame(device)
            if len(first) < 7:
                raise LedgerProtocolError("Truncated first Ledger HID response frame")
            if int.from_bytes(first[3:5], "big") != 0:
                raise LedgerProtocolError("Unexpected first Ledger HID response sequence")
            expected_length = int.from_bytes(first[5:7], "big")
            if expected_length < 2:
                raise LedgerProtocolError("Ledger HID response omitted its status word")
            response = bytearray(first[7:])
            sequence = 1
            while len(response) < expected_length:
                frame = self._read_frame(device)
                self._validate_frame(frame, sequence)
                response.extend(frame[5:])
                sequence += 1
            if len(response) < expected_length:
                raise LedgerProtocolError("Truncated Ledger HID response")
            payload = bytes(response[:expected_length])
        finally:
            device.set_nonblocking(True)

        return int.from_bytes(payload[-2:], "big"), payload[:-2]

    def _read_frame(self, device) -> bytes:
        try:
            frame = bytes(device.read(65, timeout_ms=self._timeout_ms))
        except Exception as exc:
            if isinstance(exc, TimeoutError):
                raise LedgerTimeoutError(
                    f"Ledger did not respond within {self._timeout_ms} ms"
                ) from exc
            raise
        if not frame:
            raise LedgerTimeoutError(
                f"Ledger did not respond within {self._timeout_ms} ms"
            )
        if len(frame) == 65 and frame[0] == 0:
            frame = frame[1:]
        if len(frame) < 5:
            raise LedgerProtocolError("Truncated Ledger HID frame header")
        if frame[:2] != self.CHANNEL or frame[2] != self.TAG:
            raise LedgerProtocolError("Unexpected Ledger HID channel or tag")
        return frame

    def _validate_frame(self, frame: bytes, sequence: int) -> None:
        if len(frame) < 5:
            raise LedgerProtocolError("Truncated Ledger HID continuation frame")
        if frame[:2] != self.CHANNEL or frame[2] != self.TAG:
            raise LedgerProtocolError("Unexpected Ledger HID continuation channel or tag")
        if int.from_bytes(frame[3:5], "big") != sequence:
            raise LedgerProtocolError("Out-of-order Ledger HID response frame")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._hid.close()
        except Exception as exc:
            raise LedgerCommunicationError("Failed to close Ledger HID device") from exc
