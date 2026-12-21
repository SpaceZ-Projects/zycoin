from collections.abc import Mapping
from typing import Any


class ClientCapabilityError(NotImplementedError):
    """Raised when a client cannot provide a requested protocol capability."""


class ClientDataError(ValueError):
    """Raised when a protocol response cannot be normalized safely."""


def _optional_number(value: Any, field: str):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ClientDataError(f"Client returned an invalid {field}")
    return value


def normalize_balance(balance: Any) -> dict[str, int | None]:
    if not isinstance(balance, Mapping):
        raise ClientDataError("Client returned a malformed balance")
    confirmed = _optional_number(balance.get("confirmed"), "confirmed balance")
    unconfirmed = _optional_number(
        balance.get("unconfirmed"),
        "unconfirmed balance",
    )
    total = _optional_number(
        balance.get("total", balance.get("valueZat")),
        "total balance",
    )
    if total is None and confirmed is not None and unconfirmed is not None:
        total = confirmed + unconfirmed
    return {
        "confirmed": confirmed,
        "unconfirmed": unconfirmed,
        "total": total,
    }


def _first_present(data: Mapping, *keys: str):
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return None


def normalize_utxos(
    utxos: Any,
    address: str | None,
) -> list[dict[str, Any]]:
    if not isinstance(utxos, (list, tuple)):
        raise ClientDataError("Client returned a malformed UTXO list")
    normalized = []
    for index, utxo in enumerate(utxos):
        if not isinstance(utxo, Mapping):
            raise ClientDataError(f"Client returned malformed UTXO {index}")
        tx_hash = _first_present(utxo, "tx_hash", "txid")
        tx_pos = _first_present(utxo, "tx_pos", "vout")
        value = _first_present(utxo, "value", "satoshis", "valueZat")
        height = utxo.get("height")
        if (
            not isinstance(tx_hash, str)
            or not tx_hash
            or isinstance(tx_pos, bool)
            or not isinstance(tx_pos, int)
            or tx_pos < 0
            or isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise ClientDataError(f"Client returned malformed UTXO {index}")
        if height is not None and (
            isinstance(height, bool)
            or not isinstance(height, int)
            or height < 0
        ):
            raise ClientDataError(f"Client returned invalid UTXO height {index}")
        script = _first_present(utxo, "script", "scriptPubKey")
        if isinstance(script, Mapping):
            script = script.get("hex")
        verified = utxo.get("previous_transaction_verified", False)
        if not isinstance(verified, bool):
            raise ClientDataError(
                f"Client returned invalid UTXO verification state {index}"
            )
        normalized.append({
            "tx_hash": tx_hash.lower(),
            "tx_pos": tx_pos,
            "value": value,
            "height": height,
            "address": utxo.get("address") or address,
            "script": script,
            "previous_transaction_verified": verified,
        })
    return normalized


def normalize_history(history: Any) -> list[dict[str, Any]]:
    if not isinstance(history, (list, tuple)):
        raise ClientDataError("Client returned malformed transaction history")
    normalized = []
    for index, transaction in enumerate(history):
        if not isinstance(transaction, Mapping):
            raise ClientDataError(
                f"Client returned malformed history entry {index}"
            )
        tx_hash = _first_present(transaction, "tx_hash", "txid")
        height = transaction.get("height", transaction.get("blockheight"))
        if not isinstance(tx_hash, str) or not tx_hash:
            raise ClientDataError(
                f"Client returned history entry {index} without a transaction ID"
            )
        if height is not None and (
            isinstance(height, bool) or not isinstance(height, int)
        ):
            raise ClientDataError(
                f"Client returned an invalid history height at entry {index}"
            )
        normalized.append({"tx_hash": tx_hash.lower(), "height": height})
    return normalized


def normalize_transaction(data: Any, txid: str) -> dict[str, Any]:
    if isinstance(data, str):
        raw_hex = data
        height = None
        returned_txid = txid
    elif isinstance(data, Mapping):
        raw_hex = _first_present(data, "hex", "raw", "rawtx")
        height = data.get("height", data.get("blockheight"))
        returned_txid = _first_present(data, "tx_hash", "txid") or txid
    else:
        raise ClientDataError("Client returned a malformed transaction")
    if not isinstance(returned_txid, str) or returned_txid.casefold() != txid.casefold():
        raise ClientDataError(
            "Client returned a transaction ID different from the requested ID"
        )
    if raw_hex is not None and not isinstance(raw_hex, str):
        raise ClientDataError("Client returned invalid raw transaction data")
    if height is not None and (
        isinstance(height, bool) or not isinstance(height, int)
    ):
        raise ClientDataError("Client returned an invalid transaction height")
    return {
        "tx_hash": returned_txid.lower(),
        "hex": raw_hex,
        "height": height,
        "data": data,
    }


class ClientAPIMixin:
    """Compatibility-preserving aliases shared by all async network clients."""

    async def get_utxos(self, address: str) -> list[dict[str, Any]]:
        return normalize_utxos(await self.get_listunspent(address), address)

    async def get_fee(
        self,
        *,
        blocks: int | None = None,
        transaction=None,
    ) -> dict[str, Any]:
        if (blocks is None) == (transaction is None):
            raise ValueError("Provide exactly one of blocks or transaction")
        if transaction is not None:
            raise ClientCapabilityError(
                f"{getattr(self, 'protocol', 'bitcore')} does not calculate "
                "transaction-specific fees"
            )
        if isinstance(blocks, bool) or not isinstance(blocks, int) or blocks <= 0:
            raise ValueError("blocks must be a positive integer")
        value = await self.estimate_fee(blocks)
        if value is None:
            raise ClientCapabilityError(
                f"{getattr(self, 'protocol', 'client')} did not return a fee estimate"
            )
        return {
            "kind": "rate",
            "value": value,
            "unit": "coin_per_kilobyte",
            "blocks": blocks,
        }
