"""Bitcoin-family Ledger keystore with explicit BTC/LTC coin parameters."""

from __future__ import annotations

import copy
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ecdsa import SECP256k1, BadSignatureError, VerifyingKey, util
from ecdsa.der import UnexpectedDER

from .... import crypto
from ....coin_loader import CoinConfig
from ....keystore import KeyStore
from ...base import HardwareKeyStore
from ..device import LedgerDevice
from ..exceptions import (
    LedgerCommunicationError,
    LedgerProtocolError,
    UnsupportedCoinError,
)
from .app import BitcoinFamilyLedgerApp, _parse_path

if TYPE_CHECKING:
    from .btc import BtcChangeOutput


_PATH_SHAPE = re.compile(r"^m/44'/([0-9]+)'/([0-9]+)'/[01]/[0-9]+$")


@dataclass(frozen=True)
class _SigningContext:
    tx: object
    inputs: list
    outputs: list
    previous_raw: tuple[bytes, ...]
    paths: tuple[str, ...]
    public_keys: tuple[bytes, ...]
    fingerprint: bytes
    account_path: str
    account_xpub: str
    wallet: object


class BitcoinFamilyLedgerKeyStore(KeyStore, HardwareKeyStore):
    """A public-key-only keystore for the BTC/LTC Ledger application family."""

    HW_TYPE = "ledger_bitcoin"

    def __init__(
        self,
        data: dict,
        *,
        coin: CoinConfig,
        device: LedgerDevice | None = None,
        app=None,
    ):
        if not isinstance(coin, CoinConfig):
            raise TypeError("coin must be a CoinConfig")
        if coin.ID not in ("btc", "ltc"):
            raise UnsupportedCoinError(
                f"The Bitcoin-family Ledger keystore cannot load coin {coin.ID!r}"
            )
        expected_type = {"btc": 0, "ltc": 2}[coin.ID]
        if coin.BIP44_COIN_TYPE != expected_type:
            raise UnsupportedCoinError(
                f"{coin.SYMBOL} has an unexpected BIP44 coin type"
            )
        KeyStore.__init__(self, coin)
        account_index = data.get("account_index", 0)
        if (
            isinstance(account_index, bool)
            or not isinstance(account_index, int)
            or not 0 <= account_index <= 100
        ):
            raise ValueError("Ledger account_index must be between 0 and 100")
        self.account_index = account_index
        self._app = app or (
            BitcoinFamilyLedgerApp(device, coin) if device is not None else None
        )

    @classmethod
    def from_device(
        cls,
        device: LedgerDevice,
        *,
        coin: CoinConfig,
        account_index: int = 0,
    ) -> "BitcoinFamilyLedgerKeyStore":
        return cls({"account_index": account_index}, coin=coin, device=device)

    def dump(self) -> dict:
        return {
            "type": "hardware",
            "hw_type": self.HW_TYPE,
            "account_index": self.account_index,
        }

    def bind_device(self, device: LedgerDevice) -> None:
        self._app = BitcoinFamilyLedgerApp(device, self.coin)

    def close(self) -> None:
        if self._app is not None:
            self._app.close()
        self._app = None

    def derive_pubkey(self, for_change: int, n: int) -> str:
        path = self._path(for_change, n)
        return self._require_app().derive_public_key(path).public_key.hex()

    def derive_address(self, for_change: int, n: int) -> str:
        public_key = bytes.fromhex(self.derive_pubkey(for_change, n))
        return crypto.public_key_to_p2pkh(public_key, self.coin)

    def sign_transaction(
        self,
        tx,
        password=None,
        *,
        previous_transactions: Sequence[bytes | str],
        derivation_paths: Sequence[str],
        output_derivations: Sequence["BtcChangeOutput"] = (),
    ) -> tuple[str, ...]:
        del password
        if not isinstance(output_derivations, Sequence):
            raise TypeError("output_derivations must be a sequence")
        if self.coin.ID == "btc":
            from .btc import sign_btc_transaction

            return sign_btc_transaction(
                self,
                tx,
                previous_transactions=previous_transactions,
                derivation_paths=derivation_paths,
                output_derivations=output_derivations,
            )
        if output_derivations:
            raise ValueError("Output derivations are supported only for BTC change")
        from .ltc import sign_ltc_transaction

        return sign_ltc_transaction(
            self,
            tx,
            previous_transactions=previous_transactions,
            derivation_paths=derivation_paths,
        )

    def _prepare_signing_context(
        self,
        tx,
        *,
        previous_transactions: Sequence[bytes | str],
        derivation_paths: Sequence[str],
        max_address_index: int | None,
    ) -> _SigningContext:
        from ....transaction import Transaction

        app = self._require_app()
        if not isinstance(tx, Transaction):
            raise TypeError("Ledger signing requires a ZyCoin Transaction")
        if tx.coin.ID != self.coin.ID:
            raise UnsupportedCoinError(
                "Transaction CoinConfig does not match the Ledger keystore"
            )
        if tx.overwintered or tx.version not in (1, 2):
            raise ValueError("Bitcoin-family Ledger supports only legacy v1/v2 transactions")

        inputs = tx.inputs()
        outputs = tx.outputs()
        if not inputs or not outputs:
            raise ValueError("Bitcoin-family Ledger transactions require inputs and outputs")
        if len(derivation_paths) != len(inputs):
            raise ValueError("Provide exactly one derivation path per input")
        if len(previous_transactions) != len(inputs):
            raise ValueError("Provide exactly one previous transaction per input")

        previous_raw = tuple(_raw_bytes(item) for item in previous_transactions)
        paths = tuple(derivation_paths)
        public_keys = []
        account_paths = set()
        outpoints = set()
        amount_limit = {
            "btc": 2_100_000_000_000_000,
            "ltc": 8_400_000_000_000_000,
        }[self.coin.ID]

        for index, (txin, path, previous) in enumerate(
            zip(inputs, paths, previous_raw)
        ):
            components = _parse_path(path, self.coin)
            path_match = _PATH_SHAPE.fullmatch(path)
            if path_match is None or int(path_match.group(2)) != self.account_index:
                raise ValueError("Every input path must use the active Ledger account")
            address_index = components[-1]
            if (
                max_address_index is not None
                and address_index >= max_address_index
            ):
                raise ValueError(
                    f"Bitcoin default-wallet address indices must be below "
                    f"{max_address_index:,}"
                )
            account_paths.add(path.rsplit("/", 2)[0])
            if txin.get("type") != "p2pkh" or txin.get("num_sig") != 1:
                raise ValueError("Ledger supports only single-signature P2PKH inputs")
            if txin.get("signatures") != [None]:
                raise ValueError("Ledger signing requires unsigned P2PKH inputs")
            outpoint = (txin.get("prevout_hash"), txin.get("prevout_n"))
            if outpoint in outpoints:
                raise ValueError("Transaction contains a duplicate input outpoint")
            outpoints.add(outpoint)
            input_value = txin.get("value")
            if (
                isinstance(input_value, bool)
                or not isinstance(input_value, int)
                or not 0 <= input_value <= amount_limit
            ):
                raise ValueError(f"Input {index} amount is outside the coin monetary range")

            derived = app.derive_public_key(path).public_key
            if not isinstance(derived, bytes) or len(derived) != 33:
                raise LedgerProtocolError("Ledger returned a malformed public key")
            candidate_input = dict(txin)
            if txin.get("pubkeys") is not None:
                candidate_input["pubkeys"] = list(txin["pubkeys"])
            if txin.get("x_pubkeys") is not None:
                candidate_input["x_pubkeys"] = list(txin["x_pubkeys"])
            candidate_pubkeys, _ = Transaction.get_sorted_pubkeys(
                candidate_input,
                self.coin,
            )
            if len(candidate_pubkeys) != 1 or bytes.fromhex(candidate_pubkeys[0]) != derived:
                raise ValueError(
                    f"Input {index} public key does not match its device derivation path"
                )
            expected_address = crypto.public_key_to_p2pkh(derived, self.coin)
            if txin.get("address") != expected_address:
                raise ValueError(
                    f"Input {index} address does not match its device derivation path"
                )

            previous_tx = Transaction(previous.hex(), coin=self.coin)
            if previous_tx.txid() != txin.get("prevout_hash"):
                raise ValueError(f"Input {index} previous transaction ID mismatch")
            previous_outputs = previous_tx.outputs()
            output_index = txin.get("prevout_n")
            if (
                isinstance(output_index, bool)
                or not isinstance(output_index, int)
                or not 0 <= output_index < len(previous_outputs)
            ):
                raise ValueError(f"Input {index} previous output index is invalid")
            output_type, previous_address, previous_value = previous_outputs[output_index]
            if output_type != crypto.TYPE_ADDRESS or previous_address != expected_address:
                raise ValueError(f"Input {index} previous output is not the derived P2PKH")
            if previous_value != txin.get("value"):
                raise ValueError(f"Input {index} previous output amount mismatch")
            if _p2pkh_prefix(previous_address, self.coin) != self.coin.ADDRTYPE_P2PKH:
                raise ValueError(f"Input {index} previous output is not P2PKH")
            public_keys.append(derived)

        if len(account_paths) != 1:
            raise ValueError("All inputs must use the same BIP44 account")

        for output_type, destination, amount in outputs:
            if (
                output_type != crypto.TYPE_ADDRESS
                or isinstance(amount, bool)
                or not isinstance(amount, int)
                or not 0 <= amount <= amount_limit
            ):
                raise ValueError("Ledger supports only non-negative legacy address outputs")
            if _p2pkh_prefix(destination, self.coin) != self.coin.ADDRTYPE_P2PKH:
                raise ValueError("Ledger supports only P2PKH outputs")

        if sum(txin["value"] for txin in inputs) > amount_limit:
            raise ValueError("Transaction inputs exceed the coin monetary range")
        fee = tx.get_fee()
        if not 0 <= fee <= amount_limit:
            raise ValueError("Transaction outputs exceed its validated inputs")

        fingerprint = app.get_master_fingerprint()
        if not isinstance(fingerprint, bytes) or len(fingerprint) != 4:
            raise LedgerProtocolError("Ledger returned an invalid master fingerprint")
        account_path = f"m/44'/{self.coin.BIP44_COIN_TYPE}'/{self.account_index}'"
        account_xpub = app.get_extended_pubkey(account_path)
        if not isinstance(account_xpub, str) or not account_xpub:
            raise LedgerProtocolError("Ledger returned an invalid account xpub")
        wallet = app.create_wallet_policy(
            self.account_index,
            fingerprint,
            account_xpub,
        )
        return _SigningContext(
            tx=tx,
            inputs=inputs,
            outputs=outputs,
            previous_raw=previous_raw,
            paths=paths,
            public_keys=tuple(public_keys),
            fingerprint=fingerprint,
            account_path=account_path,
            account_xpub=account_xpub,
            wallet=wallet,
        )

    def _serialize_unsigned_transaction(self, context: _SigningContext) -> bytes:
        unsigned_tx = self._clone_transaction(context)
        for txin in unsigned_tx.inputs():
            txin["type"] = "unknown"
            txin["scriptSig"] = ""
        return bytes.fromhex(unsigned_tx.serialize())

    def _clone_transaction(self, context: _SigningContext):
        from ....transaction import Transaction

        tx = context.tx
        clone = Transaction.from_io(
            copy.deepcopy(context.inputs),
            copy.deepcopy(context.outputs),
            tx.locktime,
            coin=tx.coin,
        )
        clone.version = tx.version
        clone.overwintered = tx.overwintered
        clone.versionGroupId = tx.versionGroupId
        clone.expiryHeight = tx.expiryHeight
        return clone

    def _complete_signing(
        self,
        context: _SigningContext,
        psbt: bytes,
    ) -> tuple[str, ...]:
        tx = context.tx
        inputs = context.inputs
        public_keys = context.public_keys
        signed_tx = self._clone_transaction(context)
        digests = [
            crypto.Hash(bytes.fromhex(signed_tx.serialize_preimage(index)))
            for index in range(len(inputs))
        ]
        app = self._require_app()
        partial_signatures = app.sign_psbt(psbt, context.wallet)
        signatures = _validate_partial_signatures(
            partial_signatures,
            public_keys,
            digests,
        )

        signed_inputs = signed_tx.inputs()
        for txin, public_key, signature in zip(
            signed_inputs,
            public_keys,
            signatures,
        ):
            txin["pubkeys"] = [public_key.hex()]
            txin["signatures"][0] = signature.hex()
        signed_tx.raw = signed_tx.serialize()
        if not signed_tx.is_complete():
            raise LedgerProtocolError("Ledger signatures did not complete the transaction")
        for txin, public_key, signature in zip(inputs, public_keys, signatures):
            txin["pubkeys"] = [public_key.hex()]
            txin["signatures"][0] = signature.hex()
        tx.raw = signed_tx.raw
        return tuple(signature.hex() for signature in signatures)

    def is_watching_only(self):
        return False

    def ready_to_sign(self):
        return self._app is not None and self._app.device.is_open

    def can_sign(self, tx):
        return (
            self.ready_to_sign()
            and getattr(getattr(tx, "coin", None), "ID", None) == self.coin.ID
        )

    def _path(self, for_change: int, n: int) -> str:
        if isinstance(for_change, bool) or for_change not in (0, 1):
            raise ValueError("for_change must be 0 (receive) or 1 (internal)")
        if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= 0x7FFFFFFF:
            raise ValueError("address index must be an unhardened BIP32 index")
        return (
            f"m/44'/{self.coin.BIP44_COIN_TYPE}'/{self.account_index}'/"
            f"{for_change}/{n}"
        )

    def _require_app(self) -> BitcoinFamilyLedgerApp:
        if self._app is None or not self._app.device.is_open:
            raise LedgerCommunicationError(
                "Connect and verify the matching Bitcoin-family Ledger application first"
            )
        return self._app


def _raw_bytes(value: bytes | str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("previous transaction must be valid hexadecimal") from exc
    raise TypeError("previous transaction must be bytes or hexadecimal text")


def _p2pkh_prefix(address: str, coin: CoinConfig) -> bytes:
    addrtype, _ = crypto.b58_address_to_hash160(address, coin)
    return addrtype


def _validate_partial_signatures(
    partial_signatures,
    public_keys: Sequence[bytes],
    digests: Sequence[bytes],
) -> tuple[bytes, ...]:
    if not isinstance(partial_signatures, Sequence):
        raise LedgerProtocolError("Ledger returned an invalid signature collection")
    if len(partial_signatures) != len(public_keys):
        raise LedgerProtocolError("Ledger returned an incomplete signature set")
    result: list[bytes | None] = [None] * len(public_keys)
    order = SECP256k1.order
    for input_index, partial in partial_signatures:
        if (
            isinstance(input_index, bool)
            or not isinstance(input_index, int)
            or not 0 <= input_index < len(public_keys)
            or result[input_index] is not None
        ):
            raise LedgerProtocolError("Ledger returned a duplicate or invalid input index")
        if not isinstance(getattr(partial, "pubkey", None), bytes):
            raise LedgerProtocolError("Ledger returned a malformed signature public key")
        if partial.pubkey != public_keys[input_index]:
            raise LedgerProtocolError("Ledger signature public key does not match the input")
        signature = getattr(partial, "signature", None)
        if not isinstance(signature, bytes) or not 9 <= len(signature) <= 73:
            raise LedgerProtocolError("Ledger returned an invalid DER signature length")
        if signature[-1] != 0x01:
            raise LedgerProtocolError("Ledger signature does not append SIGHASH_ALL")
        der_signature = signature[:-1]
        try:
            r, s = util.sigdecode_der(der_signature, order)
        except (UnexpectedDER, ValueError) as exc:
            raise LedgerProtocolError("Ledger returned malformed DER signature data") from exc
        if util.sigencode_der(r, s, order) != der_signature or s > order // 2:
            raise LedgerProtocolError("Ledger signature is not canonical low-S DER")
        try:
            valid = VerifyingKey.from_string(
                public_keys[input_index],
                curve=SECP256k1,
            ).verify_digest(
                der_signature,
                digests[input_index],
                sigdecode=util.sigdecode_der,
            )
        except (BadSignatureError, UnexpectedDER, ValueError) as exc:
            raise LedgerProtocolError(
                f"Ledger signature for input {input_index} failed verification"
            ) from exc
        if not valid:
            raise LedgerProtocolError(
                f"Ledger signature for input {input_index} failed verification"
            )
        result[input_index] = signature
    if any(signature is None for signature in result):
        raise LedgerProtocolError("Ledger returned an incomplete signature set")
    return tuple(result)
