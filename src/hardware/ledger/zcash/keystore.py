"""Reusable keystore lifecycle and derivation for the Zcash Ledger family."""

from __future__ import annotations

from ....coin_loader import CoinConfig
from ..exceptions import UnsupportedCoinError
from .app import ZCASH_FAMILY_COIN_TYPES


class ZcashFamilyKeyStoreMixin:
    """Common coin binding, account paths, derivation, and device lifecycle."""

    APP_CLASS = None

    @staticmethod
    def validate_coin(coin: CoinConfig, expected_coin_id: str) -> None:
        if not isinstance(coin, CoinConfig):
            raise TypeError("coin must be a CoinConfig")
        expected_coin_type = ZCASH_FAMILY_COIN_TYPES.get(expected_coin_id)
        if (
            expected_coin_type is None
            or coin.ID != expected_coin_id
            or coin.BIP44_COIN_TYPE != expected_coin_type
        ):
            raise UnsupportedCoinError(
                f"The {expected_coin_id.upper()} Ledger keystore cannot load "
                f"coin {coin.ID!r}"
            )

    @staticmethod
    def validate_account_index(data: dict, symbol: str) -> int:
        account_index = data.get("account_index", 0)
        if (
            isinstance(account_index, bool)
            or not isinstance(account_index, int)
            or not 0 <= account_index <= 100
        ):
            raise ValueError(
                f"{symbol} Ledger account_index must be between 0 and 100"
            )
        return account_index

    def dump(self) -> dict:
        return {
            "type": "hardware",
            "hw_type": self.HW_TYPE,
            "account_index": self.account_index,
        }

    def bind_device(self, device) -> None:
        if self.APP_CLASS is None:
            raise NotImplementedError("A coin-specific Zcash Ledger app is required")
        self._app = self.APP_CLASS(device, self.coin)

    def close(self) -> None:
        app = getattr(self, "_app", None)
        device = getattr(app, "device", None)
        if device is not None and getattr(device, "is_open", False):
            device.close()
        self._app = None

    def derive_pubkey(self, for_change: int, n: int) -> str:
        return self._require_app().derive_public_key(
            self._derivation_path(for_change, n)
        ).public_key.hex()

    def derive_address(self, for_change: int, n: int) -> str:
        return self._require_app().derive_public_key(
            self._derivation_path(for_change, n)
        ).address

    def ready_to_sign(self) -> bool:
        app = getattr(self, "_app", None)
        device = getattr(app, "device", None)
        return app is not None and bool(getattr(device, "is_open", False))

    def can_sign(self, tx) -> bool:
        return (
            self.ready_to_sign()
            and getattr(getattr(tx, "coin", None), "ID", None) == self.coin.ID
        )

    def _derivation_path(self, for_change: int, address_index: int) -> str:
        if isinstance(for_change, bool) or for_change not in (0, 1):
            raise ValueError("for_change must be 0 (receive) or 1 (internal)")
        if (
            isinstance(address_index, bool)
            or not isinstance(address_index, int)
            or not 0 <= address_index <= 0x7FFFFFFF
        ):
            raise ValueError("address index must be an unhardened BIP32 index")
        return (
            f"m/44'/{self.coin.BIP44_COIN_TYPE}'/{self.account_index}'/"
            f"{for_change}/{address_index}"
        )


def __getattr__(name: str):
    if name == "ZcashFamilyLedgerKeyStore":
        from .btcz import BtczLedgerKeyStore

        return BtczLedgerKeyStore
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ZcashFamilyKeyStoreMixin",
    "ZcashFamilyLedgerKeyStore",
]
