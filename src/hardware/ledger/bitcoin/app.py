"""Bitcoin-family Ledger application clients and transaction helpers."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, replace
from typing import Sequence

from ....coin_loader import CoinConfig
from ..device import LedgerApplicationInfo, LedgerDevice
from ..exceptions import (
    HardwareDependencyError,
    LedgerApplicationError,
    LedgerCommunicationError,
    UserRejectedError,
)


_PATH = re.compile(r"^m/44'/([0-9]+)'/([0-9]+)'/([01])/([0-9]+)$")
_ACCOUNT_PATH = re.compile(r"^m/44'/([0-9]+)'/([0-9]+)'$")


@dataclass(frozen=True)
class DerivedPublicKey:
    path: str
    public_key: bytes


class _DeviceTransportClient:
    """Adapt ZyCoin's selected LedgerDevice to Ledger's Python client API."""

    def __init__(self, device: LedgerDevice, apdu_exception: type[Exception]):
        self._device = device
        self._apdu_exception = apdu_exception

    def apdu_exchange(
        self,
        cla: int,
        ins: int,
        data: bytes = b"",
        p1: int = 0,
        p2: int = 0,
    ) -> bytes:
        status, response = self._device.exchange(cla, ins, p1, p2, data)
        if status != 0x9000:
            raise self._apdu_exception(status, response)
        return response

    def stop(self) -> None:
        pass


class _LegacyUserRejectedSignal(BaseException):
    """Prevent the legacy client's broad fallback handler from swallowing a denial."""


class _LitecoinLegacyTransportClient(_DeviceTransportClient):
    def apdu_exchange(
        self,
        cla: int,
        ins: int,
        data: bytes = b"",
        p1: int = 0,
        p2: int = 0,
    ) -> bytes:
        status, response = self._device.exchange(cla, ins, p1, p2, data)
        if status == 0x6985:
            raise _LegacyUserRejectedSignal
        if status != 0x9000:
            raise self._apdu_exception(status, response)
        return response


class BitcoinFamilyLedgerApp:
    """Coin-explicit BTC/LTC adapter over their distinct Ledger app protocols."""

    def __init__(
        self,
        device: LedgerDevice,
        coin: CoinConfig,
        *,
        client=None,
    ):
        if not isinstance(coin, CoinConfig):
            raise TypeError("coin must be a CoinConfig")
        if coin.ID not in ("btc", "ltc"):
            raise ValueError(f"Bitcoin-family Ledger does not support {coin.ID!r}")
        if coin.BIP44_COIN_TYPE != {"btc": 0, "ltc": 2}[coin.ID]:
            raise ValueError(f"Invalid BIP44 coin type for {coin.ID.upper()}")

        self.device = device
        self.coin = coin
        self.application_info: LedgerApplicationInfo = device.identify_application()
        expected_names = {
            "btc": ("Bitcoin", "Bitcoin Legacy"),
            "ltc": ("Litecoin",),
        }[coin.ID]
        if self.application_info.name not in expected_names:
            raise LedgerApplicationError(
                f"{coin.SYMBOL} requires the {expected_names[0]} Ledger application; "
                f"{self.application_info.name!r} is open"
            )
        if coin.ID == "ltc" and self.application_info.numeric_version < (2, 4, 15):
            raise LedgerApplicationError(
                "Litecoin Ledger app version 2.4.15 or newer is required"
            )

        self.client = client if client is not None else self._create_client()

    def derive_public_key(self, path: str) -> DerivedPublicKey:
        _parse_path(path, self.coin)
        from .... import crypto

        extended_key = self.client.get_extended_pubkey(path)
        public_key = crypto.deserialize_xpub(extended_key, coin=self.coin)[-1]
        if len(public_key) != 33:
            raise ValueError("Ledger returned an invalid compressed public key")
        return DerivedPublicKey(path=path, public_key=public_key)

    def get_extended_pubkey(self, path: str) -> str:
        match = _ACCOUNT_PATH.fullmatch(path) if isinstance(path, str) else None
        if match is None:
            raise ValueError("Path must be m/44'/coin_type'/account'")
        coin_type, account = map(int, match.groups())
        if coin_type != self.coin.BIP44_COIN_TYPE:
            raise ValueError(f"Path coin type does not match {self.coin.SYMBOL}")
        if account > 100:
            raise ValueError("Ledger account index must be between 0 and 100")
        extended_key = self.client.get_extended_pubkey(path)
        if not isinstance(extended_key, str) or not extended_key:
            raise ValueError("Ledger returned an invalid extended public key")
        return extended_key

    def get_master_fingerprint(self) -> bytes:
        fingerprint = self.client.get_master_fingerprint()
        if not isinstance(fingerprint, bytes) or len(fingerprint) != 4:
            raise ValueError("Ledger returned an invalid master fingerprint")
        return fingerprint

    def sign_psbt(self, psbt: bytes, wallet):
        if self.coin.ID == "ltc":
            try:
                from ledger_bitcoin.psbt import normalize_psbt
            except ImportError as exc:
                raise HardwareDependencyError(
                    'Litecoin Ledger support requires the optional extra: '
                    'pip install "zycoin[hardware]"'
                ) from exc
            parsed_psbt = normalize_psbt(psbt)
            if any(
                psbt_input.sighash not in (None, 0x01)
                for psbt_input in parsed_psbt.inputs
            ):
                raise ValueError("Litecoin Ledger supports only SIGHASH_ALL PSBT inputs")
        try:
            signatures = self.client.sign_psbt(
                base64.b64encode(psbt).decode("ascii"),
                wallet,
                None,
            )
        except _LegacyUserRejectedSignal as exc:
            raise UserRejectedError(0x6985) from exc
        except OSError as exc:
            if self.coin.ID != "ltc":
                raise
            raise LedgerCommunicationError(
                "Litecoin Ledger communication failed during signing"
            ) from exc
        if self.coin.ID != "ltc":
            return signatures
        return [
            (
                input_index,
                replace(partial, signature=bytes(partial.signature))
                if isinstance(getattr(partial, "signature", None), bytearray)
                else partial,
            )
            for input_index, partial in signatures
        ]

    def create_wallet_policy(
        self,
        account_index: int,
        fingerprint: bytes,
        account_xpub: str,
    ):
        try:
            from ledger_bitcoin import WalletPolicy
        except ImportError as exc:
            raise HardwareDependencyError(
                'Bitcoin-family Ledger support requires the optional extra: '
                'pip install "zycoin[hardware]"'
            ) from exc

        key_origin = (
            f"{fingerprint.hex()}/44'/{self.coin.BIP44_COIN_TYPE}'/"
            f"{account_index}'"
        )
        return WalletPolicy(
            "",
            "pkh(@0/**)",
            [f"[{key_origin}]{account_xpub}"],
        )

    def close(self) -> None:
        if self.device.is_open:
            self.device.close()

    def _create_client(self):
        try:
            from ledger_bitcoin import Chain, createClient
            from ledger_bitcoin.client_base import ApduException
        except ImportError as exc:
            raise HardwareDependencyError(
                'Bitcoin-family Ledger support requires the optional extra: '
                'pip install "zycoin[hardware]"'
            ) from exc

        if self.coin.ID == "btc":
            transport = _DeviceTransportClient(self.device, ApduException)
            return createClient(comm_client=transport, chain=Chain.MAIN)

        try:
            from ledger_bitcoin import client_legacy
            from ledger_bitcoin.common import Chain as LegacyChain
        except ImportError as exc:
            raise HardwareDependencyError(
                'Litecoin Ledger support requires the optional extra: '
                'pip install "zycoin[hardware]"'
            ) from exc

        transport = _LitecoinLegacyTransportClient(self.device, ApduException)

        class LitecoinLegacyClient(client_legacy.LegacyClient):
            def __init__(self):
                client_legacy.Client.__init__(self, transport, LegacyChain.MAIN)
                self.app = client_legacy.btchip(
                    client_legacy.DongleAdaptor(transport)
                )
                if self.app.getAppName() != "Litecoin":
                    raise LedgerApplicationError(
                        "The connected Ledger application is not the Litecoin app"
                    )

        return LitecoinLegacyClient()


def build_psbt(
    unsigned_transaction: bytes,
    previous_transactions: Sequence[bytes],
    input_public_keys: Sequence[bytes],
    master_fingerprint: bytes,
    derivation_paths: Sequence[str],
    output_maps: Sequence[Sequence[tuple[bytes, bytes]]] | None = None,
) -> bytes:
    """Serialize a PSBTv0 for legacy P2PKH inputs and optional output maps."""
    count = len(input_public_keys)
    if not (
        count
        == len(previous_transactions)
        == len(derivation_paths)
    ):
        raise ValueError("Each PSBT input requires a previous transaction and path")
    if not isinstance(master_fingerprint, bytes) or len(master_fingerprint) != 4:
        raise ValueError("master_fingerprint must be four bytes")

    global_map = _serialize_map(((b"\x00", unsigned_transaction),))
    input_maps = []
    for previous, public_key, path in zip(
        previous_transactions, input_public_keys, derivation_paths
    ):
        components = _parse_path(path, None)
        key = b"\x06" + public_key
        value = master_fingerprint + b"".join(
            component.to_bytes(4, "little") for component in components
        )
        input_maps.append(
            _serialize_map(
                (
                    (b"\x00", previous),
                    (key, value),
                )
            )
        )
    output_count = _transaction_output_count(unsigned_transaction)
    if output_maps is None:
        serialized_output_maps = [b"\x00" for _ in range(output_count)]
    else:
        if not isinstance(output_maps, Sequence) or len(output_maps) != output_count:
            raise ValueError("Provide exactly one PSBT output map per transaction output")
        serialized_output_maps = []
        for entries in output_maps:
            if not isinstance(entries, Sequence):
                raise TypeError("PSBT output map entries must be a sequence")
            keys = set()
            for entry in entries:
                if not isinstance(entry, Sequence) or len(entry) != 2:
                    raise ValueError("PSBT output map entries must be key/value pairs")
                key, value = entry
                if not isinstance(key, bytes) or not key:
                    raise ValueError("PSBT output map keys must be non-empty bytes")
                if not isinstance(value, bytes):
                    raise TypeError("PSBT output map values must be bytes")
                if key in keys:
                    raise ValueError("PSBT output map contains a duplicate key")
                keys.add(key)
            serialized_output_maps.append(_serialize_map(entries))
    return (
        b"psbt\xff"
        + global_map
        + b"".join(input_maps)
        + b"".join(serialized_output_maps)
    )


def _serialize_map(entries) -> bytes:
    return b"".join(
        _compact_size(len(key))
        + key
        + _compact_size(len(value))
        + value
        for key, value in entries
    ) + b"\x00"


def _compact_size(value: int) -> bytes:
    if value < 0xFD:
        return bytes((value,))
    if value <= 0xFFFF:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xFFFFFFFF:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def _transaction_output_count(raw: bytes) -> int:
    cursor = 4
    input_count, cursor = _read_compact_size(raw, cursor)
    for _ in range(input_count):
        cursor += 36
        script_length, cursor = _read_compact_size(raw, cursor)
        cursor += script_length + 4
    output_count, _ = _read_compact_size(raw, cursor)
    return output_count


def _read_compact_size(raw: bytes, cursor: int) -> tuple[int, int]:
    if cursor >= len(raw):
        raise ValueError("Truncated legacy transaction")
    prefix = raw[cursor]
    cursor += 1
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}.get(prefix)
    if width is None:
        return prefix, cursor
    end = cursor + width
    if end > len(raw):
        raise ValueError("Truncated legacy transaction length")
    return int.from_bytes(raw[cursor:end], "little"), end


def _parse_path(path: str, coin: CoinConfig | None) -> tuple[int, ...]:
    if not isinstance(path, str):
        raise TypeError("BIP44 path must be a string")
    match = _PATH.fullmatch(path)
    if match is None:
        raise ValueError("Path must be m/44'/coin_type'/account'/change/address_index")
    coin_type, account, change, address = map(int, match.groups())
    if coin is not None and coin_type != coin.BIP44_COIN_TYPE:
        raise ValueError(f"Path coin type does not match {coin.SYMBOL}")
    if account > 100:
        raise ValueError("Ledger account index must be between 0 and 100")
    if address > 0x7FFFFFFF:
        raise ValueError("Address index must fit an unhardened BIP32 component")
    return (
        0x8000002C,
        0x80000000 | coin_type,
        0x80000000 | account,
        change,
        address,
    )
