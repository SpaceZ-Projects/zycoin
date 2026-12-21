"""Ledger transport, application, and protocol exceptions."""


class LedgerError(Exception):
    """Base class for Ledger hardware failures."""


class HardwareDependencyError(LedgerError, ImportError):
    """Raised when the optional hardware extra is not installed."""


class LedgerCommunicationError(LedgerError):
    """USB/HID communication failed."""


class LedgerTimeoutError(LedgerCommunicationError, TimeoutError):
    """The device did not respond before the configured timeout."""


class LedgerDeviceNotFoundError(LedgerError):
    """No Ledger HID device was discovered."""


class LedgerDeviceSelectionError(LedgerError):
    """The caller must select one of several discovered Ledger devices."""


class LedgerApplicationError(LedgerError):
    """The wrong Ledger application is open or its protocol is unavailable."""


class AppNotOpenError(LedgerApplicationError):
    """The required Ledger application is not open."""


class LedgerProtocolError(LedgerError):
    """A malformed or unexpected APDU response was received."""


class LedgerStatusError(LedgerError):
    """The device returned a non-success status word."""

    def __init__(self, status_word: int, message: str | None = None):
        self.status_word = status_word
        detail = message or _STATUS_MESSAGES.get(
            status_word, "Ledger returned an error status"
        )
        super().__init__(f"{detail} (status 0x{status_word:04X})")


class UserRejectedError(LedgerStatusError):
    """The user rejected the on-device review."""


class UnsupportedCoinError(LedgerError):
    """No verified Ledger adapter supports the requested coin operation."""


class SessionCleanupError(LedgerError):
    """An operation failed and the device session could not be cancelled."""

    def __init__(self, operation_error: Exception, cleanup_error: Exception):
        self.operation_error = operation_error
        self.cleanup_error = cleanup_error
        super().__init__(
            "Ledger operation failed and session cancellation also failed: "
            f"{operation_error}; cleanup: {cleanup_error}"
        )


_STATUS_MESSAGES = {
    0x6700: "Malformed APDU length",
    0x6985: "User rejected the transaction",
    0x6A80: "Invalid transaction or APDU data",
    0x6A84: "Ledger device memory limit reached",
    0x6B00: "Invalid APDU parameters",
    0x6D00: "Required Ledger application is not open or does not support this command",
    0x6E00: "Ledger APDU class is unsupported",
    0xB007: "Invalid or incomplete Ledger transaction session",
    0x6F00: "Ledger transaction signing failed",
}
