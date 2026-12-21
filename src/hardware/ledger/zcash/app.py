"""Shared Zcash-family Ledger application and public-key handling."""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType

from ecdsa import SECP256k1, VerifyingKey

from .... import crypto
from ....coin_loader import CoinConfig
from ..device import LedgerDevice
from ..exceptions import (
    LedgerApplicationError,
    LedgerProtocolError,
    LedgerStatusError,
    UnsupportedCoinError,
)


ZCASH_CLA = 0xE0
ZCASH_INS_GET_PUBLIC_KEY = 0x40
ZCASH_FAMILY_COIN_TYPES = MappingProxyType({"btcz": 177, "zec": 133})
_BIP44_PATH = re.compile(r"^m/44'/([0-9]+)'/([0-9]+)'/([01])/([0-9]+)$")


@dataclass(frozen=True)
class DerivedPublicKey:
    path: str
    public_key: bytes
    address: str
    chain_code: bytes


class ZcashFamilyApp:
    """Common Zcash app identity and transparent public-key derivation."""

    allow_compressed_public_key_response = True
    application_error_message = "The connected Ledger application is not the Zcash app"

    def __init__(self, device: LedgerDevice | None, coin: CoinConfig):
        if not isinstance(coin, CoinConfig):
            raise TypeError("coin must be a CoinConfig")
        expected_coin_type = ZCASH_FAMILY_COIN_TYPES.get(coin.ID)
        if expected_coin_type is None or coin.BIP44_COIN_TYPE != expected_coin_type:
            raise UnsupportedCoinError(
                f"Coin {coin.ID!r} is not configured for the Zcash Ledger family"
            )
        self.coin = coin
        self.device = device
        self.application_info = None
        if device is not None:
            self.application_info = device.application_info()
            if self.application_info.name != "Zcash":
                raise LedgerApplicationError(self.application_error_message)

    @classmethod
    def from_transport(cls, transport, coin: CoinConfig):
        return cls(LedgerDevice(transport), coin=coin)

    def derive_public_key(self, path: str) -> DerivedPublicKey:
        components, _, _, _ = parse_zcash_bip44_path(
            path,
            self.coin.BIP44_COIN_TYPE,
            self.coin.SYMBOL,
        )
        if self.device is None:
            raise UnsupportedCoinError(
                "Zcash Ledger public-key derivation requires a bound device"
            )
        path_data = bytes((len(components),)) + b"".join(
            component.to_bytes(4, "big") for component in components
        )
        status, response = self.device.exchange(
            ZCASH_CLA,
            ZCASH_INS_GET_PUBLIC_KEY,
            0,
            0,
            path_data,
        )
        self._require_public_key_success(status)
        public_key, address, chain_code = parse_zcash_public_key_response(
            response,
            allow_compressed=self.allow_compressed_public_key_response,
        )
        compressed_key = compress_zcash_public_key(public_key)
        expected_address = crypto.public_key_to_p2pkh(compressed_key, self.coin)
        if address != expected_address:
            raise LedgerProtocolError(
                "Ledger address response does not match the derived public key"
            )
        return DerivedPublicKey(
            path=path,
            public_key=compressed_key,
            address=expected_address,
            chain_code=chain_code,
        )

    def _require_public_key_success(self, status: int) -> None:
        if status != 0x9000:
            raise LedgerStatusError(status)


def parse_zcash_bip44_path(
    path: str,
    coin_type: int,
    symbol: str,
) -> tuple[tuple[int, ...], int, int, int]:
    if not isinstance(path, str):
        raise TypeError("BIP44 path must be a string")
    match = _BIP44_PATH.fullmatch(path)
    if match is None:
        raise ValueError(
            f"{symbol} path must be m/44'/{coin_type}'/account'/change/address_index"
        )
    actual_coin_type, account_index, change, address_index = map(
        int,
        match.groups(),
    )
    if actual_coin_type != coin_type:
        raise ValueError(f"{symbol} path must use BIP44 coin type {coin_type}")
    if account_index > 100:
        raise ValueError(f"{symbol} account index must be 0..100")
    if address_index > 0x7FFFFFFF:
        raise ValueError("Address index must fit an unhardened BIP32 component")
    components = (
        0x8000002C,
        0x80000000 | coin_type,
        0x80000000 | account_index,
        change,
        address_index,
    )
    return components, account_index, change, address_index


def parse_zcash_public_key_response(
    response: bytes,
    *,
    allow_compressed: bool = True,
) -> tuple[bytes, str, bytes]:
    if not isinstance(response, bytes) or not response:
        raise LedgerProtocolError("Empty Zcash GET_PUBLIC_KEY response")
    key_length = response[0]
    key_end = 1 + key_length
    if key_end >= len(response):
        raise LedgerProtocolError("Truncated public key in GET_PUBLIC_KEY response")
    public_key = response[1:key_end]
    address_length = response[key_end]
    address_start = key_end + 1
    address_end = address_start + address_length
    if address_end + 32 != len(response):
        raise LedgerProtocolError(
            "Malformed address or chain code in GET_PUBLIC_KEY response"
        )
    try:
        address = response[address_start:address_end].decode("ascii")
    except UnicodeDecodeError as exc:
        raise LedgerProtocolError("Ledger address response is not ASCII") from exc
    valid_uncompressed = len(public_key) == 65 and public_key[0] == 4
    valid_compressed = (
        allow_compressed
        and len(public_key) == 33
        and public_key[0] in (2, 3)
    )
    if not (valid_uncompressed or valid_compressed) or not address:
        raise LedgerProtocolError("Unexpected Ledger public-key response format")
    try:
        VerifyingKey.from_string(public_key, curve=SECP256k1)
    except (ValueError, AssertionError) as exc:
        raise LedgerProtocolError("Ledger returned an invalid secp256k1 public key") from exc
    return public_key, address, response[address_end:]


def compress_zcash_public_key(public_key: bytes) -> bytes:
    if len(public_key) == 33:
        if public_key[0] not in (2, 3):
            raise LedgerProtocolError("Ledger returned an invalid compressed public key")
        try:
            VerifyingKey.from_string(public_key, curve=SECP256k1)
        except (ValueError, AssertionError) as exc:
            raise LedgerProtocolError(
                "Ledger returned an invalid secp256k1 public key"
            ) from exc
        return public_key
    if len(public_key) != 65 or public_key[0] != 4:
        raise LedgerProtocolError("Ledger returned a malformed uncompressed public key")
    try:
        VerifyingKey.from_string(public_key[1:], curve=SECP256k1)
    except (ValueError, AssertionError) as exc:
        raise LedgerProtocolError("Ledger returned an invalid secp256k1 public key") from exc
    return bytes((2 | (public_key[-1] & 1),)) + public_key[1:33]


def __getattr__(name: str):
    legacy_names = {
        "ZcashFamilyLedgerApp",
        "BTCZ_CLA",
        "INS_GET_PUBLIC_KEY",
        "INS_BEGIN",
        "INS_TRANSACTION_CHUNK",
        "INS_INPUT",
        "INS_PREVIOUS_TRANSACTION_CHUNK",
        "INS_REVIEW_AND_SIGN",
        "INS_CANCEL",
        "SW_OK",
        "SW_WRONG_LENGTH",
        "SW_BAD_STATE",
        "SW_DENY",
        "MAX_TRANSACTION_BYTES",
        "MAX_PREVIOUS_TRANSACTION_BYTES",
        "MAX_SESSION_BYTES",
        "MAX_INPUTS",
        "MAX_OUTPUTS",
        "MAX_ACCOUNT_INDEX",
        "MAX_APDU_CHUNK_BYTES",
        "SIGHASH_ALL",
        "btcz_zip243_digest",
        "raw_bytes",
    }
    if name in legacy_names:
        from . import btcz

        if name == "ZcashFamilyLedgerApp":
            return btcz.BtczLedgerApp
        return getattr(btcz, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "DerivedPublicKey",
    "ZCASH_CLA",
    "ZCASH_FAMILY_COIN_TYPES",
    "ZCASH_INS_GET_PUBLIC_KEY",
    "ZcashFamilyApp",
    "ZcashFamilyLedgerApp",
    "BTCZ_CLA",
    "INS_BEGIN",
    "INS_CANCEL",
    "INS_GET_PUBLIC_KEY",
    "INS_INPUT",
    "INS_PREVIOUS_TRANSACTION_CHUNK",
    "INS_REVIEW_AND_SIGN",
    "INS_TRANSACTION_CHUNK",
    "MAX_ACCOUNT_INDEX",
    "MAX_APDU_CHUNK_BYTES",
    "MAX_INPUTS",
    "MAX_OUTPUTS",
    "MAX_PREVIOUS_TRANSACTION_BYTES",
    "MAX_SESSION_BYTES",
    "MAX_TRANSACTION_BYTES",
    "SIGHASH_ALL",
    "SW_BAD_STATE",
    "SW_DENY",
    "SW_OK",
    "SW_WRONG_LENGTH",
    "btcz_zip243_digest",
    "compress_zcash_public_key",
    "parse_zcash_bip44_path",
    "parse_zcash_public_key_response",
    "raw_bytes",
]
