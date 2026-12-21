"""BTCZ-specific Ledger app, signing protocol, and keystore."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from ecdsa import SECP256k1, BadSignatureError, VerifyingKey, util
from ecdsa.der import UnexpectedDER

from .... import crypto
from ....coin_loader import CoinConfig
from ....keystore import KeyStore
from ...base import APDUTransport, HardwareKeyStore
from ..device import LedgerDevice
from ..exceptions import (
    AppNotOpenError,
    LedgerCommunicationError,
    LedgerProtocolError,
    LedgerStatusError,
    SessionCleanupError,
    UnsupportedCoinError,
    UserRejectedError,
)
from .app import (
    DerivedPublicKey,
    ZcashFamilyApp,
    compress_zcash_public_key,
    parse_zcash_bip44_path,
    parse_zcash_public_key_response,
)
from .keystore import ZcashFamilyKeyStoreMixin

BTCZ_CLA = 0xE0
INS_GET_PUBLIC_KEY = 0x40
INS_BEGIN = 0x5A
INS_TRANSACTION_CHUNK = 0x5B
INS_INPUT = 0x5C
INS_PREVIOUS_TRANSACTION_CHUNK = 0x5D
INS_REVIEW_AND_SIGN = 0x5E
INS_CANCEL = 0x5F
SW_OK = 0x9000
SW_WRONG_LENGTH = 0x6700
SW_BAD_STATE = 0xB007
SW_DENY = 0x6985
MAX_TRANSACTION_BYTES = 213
MAX_PREVIOUS_TRANSACTION_BYTES = 376
MAX_SESSION_BYTES = 965
MAX_INPUTS = 2
MAX_OUTPUTS = 3
MAX_ACCOUNT_INDEX = 100
MAX_APDU_CHUNK_BYTES = 255
SIGHASH_ALL = 0x01


class BtczLedgerApp(ZcashFamilyApp):
    """BTCZ adapter for the dedicated BTCZ APDU extension."""

    allow_compressed_public_key_response = False
    application_error_message = (
        "The connected Ledger application is not the expected Zcash "
        "application carrying the BTCZ extension"
    )

    def __init__(self, device: LedgerDevice, coin: CoinConfig):
        if not isinstance(coin, CoinConfig) or coin.ID != "btcz":
            raise ValueError("BTCZ Ledger adapter requires the BTCZ CoinConfig")
        if coin.BIP44_COIN_TYPE != 177:
            raise ValueError("BTCZ configuration must use BIP44 coin type 177")
        super().__init__(device, coin)

        # A zero-length BEGIN is rejected before allocation. The status word
        # distinguishes the BTCZ handler from apps that do not implement it.
        status, _ = device.exchange(BTCZ_CLA, INS_BEGIN, 0, 0, b"")
        if status == SW_WRONG_LENGTH or status == SW_BAD_STATE:
            return
        if status == 0x6D00:
            raise AppNotOpenError(
                "The open Zcash application does not expose the BTCZ APDU extension"
            )
        raise LedgerStatusError(
            status,
            "The application did not respond as the BTCZ APDU extension requires",
        )

    @classmethod
    def from_transport(
        cls,
        transport: APDUTransport,
        coin: CoinConfig,
    ) -> "BtczLedgerApp":
        return cls(LedgerDevice(transport), coin=coin)

    def _require_public_key_success(self, status: int) -> None:
        _require_success(status)

    def sign_transaction(
        self,
        transaction: bytes,
        input_paths: Sequence[str],
        previous_transactions: Sequence[bytes],
        expected_public_keys: Sequence[bytes],
        expected_digests: Sequence[bytes],
        *,
        account_index: int,
        output_count: int,
    ) -> tuple[bytes, ...]:
        _validate_signing_request(
            transaction,
            input_paths,
            previous_transactions,
            expected_public_keys,
            expected_digests,
            account_index,
            output_count,
        )
        paths = [_parse_path(path) for path in input_paths]
        for _, path_account, _, _ in paths:
            if path_account != account_index:
                raise ValueError("Every input path must use the active BTCZ account")

        begin = (
            bytes((1,))
            + account_index.to_bytes(4, "big")
            + len(transaction).to_bytes(2, "big")
            + bytes((len(input_paths),))
        )
        session_started = False
        review_sent = False
        try:
            self._send(BTCZ_CLA, INS_BEGIN, 0, 0, begin)
            session_started = True
            self._upload(INS_TRANSACTION_CHUNK, transaction)
            for input_index, (path, previous) in enumerate(
                zip(paths, previous_transactions)
            ):
                components, _, _, _ = path
                metadata = (
                    bytes((len(components),))
                    + b"".join(component.to_bytes(4, "big") for component in components)
                    + len(previous).to_bytes(2, "big")
                )
                self._send(
                    BTCZ_CLA,
                    INS_INPUT,
                    0,
                    input_index,
                    metadata,
                )
                self._upload(INS_PREVIOUS_TRANSACTION_CHUNK, previous)

            status, response = self.device.exchange(
                BTCZ_CLA,
                INS_REVIEW_AND_SIGN,
                0,
                0,
                b"",
            )
            review_sent = True
            session_started = False  # The device clears the review/sign session on every result.
            if status == SW_DENY:
                raise UserRejectedError(status)
            _require_success(status)
            return _verify_signature_response(
                response,
                expected_public_keys,
                expected_digests,
            )
        except UserRejectedError:
            raise
        except Exception as operation_error:
            if session_started and not review_sent:
                try:
                    self.cancel()
                except Exception as cleanup_error:
                    raise SessionCleanupError(
                        operation_error,
                        cleanup_error,
                    ) from operation_error
            raise

    def cancel(self) -> None:
        status, _ = self.device.exchange(BTCZ_CLA, INS_CANCEL, 0, 0, b"")
        if status not in (SW_OK, SW_BAD_STATE):
            _require_success(status)

    def _send(self, cla: int, ins: int, p1: int, p2: int, data: bytes) -> bytes:
        status, response = self.device.exchange(cla, ins, p1, p2, data)
        _require_success(status)
        return response

    def _upload(self, ins: int, payload: bytes) -> None:
        chunks = [
            payload[offset : offset + MAX_APDU_CHUNK_BYTES]
            for offset in range(0, len(payload), MAX_APDU_CHUNK_BYTES)
        ]
        if not chunks:
            raise ValueError("Transaction uploads cannot be empty")
        for index, chunk in enumerate(chunks):
            if index > 255:
                raise ValueError("Transaction upload exceeds the APDU chunk index range")
            if index == 0:
                p1 = 0x00
            elif index == len(chunks) - 1:
                p1 = 0x01
            else:
                p1 = 0x80
            self._send(BTCZ_CLA, ins, p1, index, chunk)


def _validate_signing_request(
    transaction: bytes,
    input_paths: Sequence[str],
    previous_transactions: Sequence[bytes],
    expected_public_keys: Sequence[bytes],
    expected_digests: Sequence[bytes],
    account_index: int,
    output_count: int,
) -> None:
    if not isinstance(transaction, bytes):
        raise TypeError("transaction must be raw bytes")
    if not 1 <= len(transaction) <= MAX_TRANSACTION_BYTES:
        raise ValueError(f"BTCZ transaction must be 1..{MAX_TRANSACTION_BYTES} bytes")
    if not 1 <= len(input_paths) <= MAX_INPUTS:
        raise ValueError(f"BTCZ transaction input count must be 1..{MAX_INPUTS}")
    if not (
        len(input_paths)
        == len(previous_transactions)
        == len(expected_public_keys)
        == len(expected_digests)
    ):
        raise ValueError("Each BTCZ input requires a path, previous transaction, key, and digest")
    if not 1 <= output_count <= MAX_OUTPUTS:
        raise ValueError(f"BTCZ transaction output count must be 1..{MAX_OUTPUTS}")
    if isinstance(account_index, bool) or not isinstance(account_index, int):
        raise TypeError("account_index must be an integer")
    if not 0 <= account_index <= MAX_ACCOUNT_INDEX:
        raise ValueError(f"BTCZ account index must be 0..{MAX_ACCOUNT_INDEX}")
    total_bytes = len(transaction)
    for previous in previous_transactions:
        if not isinstance(previous, bytes):
            raise TypeError("previous transactions must be raw bytes")
        if not 1 <= len(previous) <= MAX_PREVIOUS_TRANSACTION_BYTES:
            raise ValueError(
                f"Each BTCZ previous transaction must be 1.."
                f"{MAX_PREVIOUS_TRANSACTION_BYTES} bytes"
            )
        total_bytes += len(previous)
    if total_bytes > MAX_SESSION_BYTES:
        raise ValueError(f"Combined BTCZ transaction data exceeds {MAX_SESSION_BYTES} bytes")
    for public_key in expected_public_keys:
        if not isinstance(public_key, bytes) or len(public_key) != 33:
            raise ValueError("Expected BTCZ signing public keys must be compressed 33-byte keys")
    for digest in expected_digests:
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise ValueError("Expected BTCZ signing digests must be 32 bytes")
    for path in input_paths:
        _parse_path(path)


def _parse_path(path: str) -> tuple[tuple[int, ...], int, int, int]:
    return parse_zcash_bip44_path(path, 177, "BTCZ")


def _require_success(status: int) -> None:
    if status == SW_OK:
        return
    if status == 0x6D00:
        raise AppNotOpenError("The required Ledger application is not open")
    if status == SW_DENY:
        raise UserRejectedError(status)
    raise LedgerStatusError(status)


def _parse_public_key_response(response: bytes) -> tuple[bytes, str, bytes]:
    return parse_zcash_public_key_response(response, allow_compressed=False)


def _compressed_public_key(public_key: bytes) -> bytes:
    return compress_zcash_public_key(public_key)


def _verify_signature_response(
    response: bytes,
    public_keys: Sequence[bytes],
    digests: Sequence[bytes],
) -> tuple[bytes, ...]:
    if not response:
        raise LedgerProtocolError("Ledger signature response is empty")
    signature_count = response[0]
    if signature_count != len(public_keys):
        raise LedgerProtocolError("Ledger returned an incomplete signature set")
    cursor = 1
    signatures = []
    order = SECP256k1.order
    for expected_index, (public_key, digest) in enumerate(zip(public_keys, digests)):
        if cursor + 2 > len(response):
            raise LedgerProtocolError("Truncated Ledger signature response")
        input_index = response[cursor]
        signature_length = response[cursor + 1]
        cursor += 2
        end = cursor + signature_length
        if input_index != expected_index:
            raise LedgerProtocolError("Ledger signatures are not in input order")
        if signature_length < 9 or signature_length > 73 or end > len(response):
            raise LedgerProtocolError("Ledger returned an invalid DER signature length")
        signature = response[cursor:end]
        cursor = end
        if signature[-1] != SIGHASH_ALL:
            raise LedgerProtocolError("Ledger signature does not append SIGHASH_ALL")
        der_signature = signature[:-1]
        try:
            r, s = util.sigdecode_der(der_signature, order)
        except (UnexpectedDER, ValueError) as exc:
            raise LedgerProtocolError("Ledger returned malformed DER signature data") from exc
        if util.sigencode_der(r, s, order) != der_signature:
            raise LedgerProtocolError("Ledger signature is not canonical DER")
        if s > order // 2:
            raise LedgerProtocolError("Ledger signature is not low-S normalized")
        try:
            verifying_key = VerifyingKey.from_string(
                public_key,
                curve=SECP256k1,
            )
            valid = verifying_key.verify_digest(
                der_signature,
                digest,
                sigdecode=util.sigdecode_der,
            )
        except (BadSignatureError, UnexpectedDER, ValueError) as exc:
            raise LedgerProtocolError(
                f"Ledger signature for input {expected_index} failed verification"
            ) from exc
        if not valid:
            raise LedgerProtocolError(
                f"Ledger signature for input {expected_index} failed verification"
            )
        signatures.append(signature)
    if cursor != len(response):
        raise LedgerProtocolError("Unexpected trailing bytes in Ledger signature response")
    return tuple(signatures)


def btcz_zip243_digest(transaction, input_index: int) -> bytes:
    """Compute the BTCZ ZIP-243/Canopy SIGHASH_ALL digest for one input."""
    if transaction.coin.ID != "btcz" or transaction.coin.BRANCH_ID != 0xE9FF75A6:
        raise ValueError("BTCZ digest requires the BTCZ mainnet CoinConfig")
    if not 0 <= input_index < len(transaction.inputs()):
        raise IndexError("BTCZ signing input index is outside the transaction")
    preimage = bytes.fromhex(transaction.serialize_preimage(input_index))
    personalization = b"ZcashSigHash" + transaction.coin.BRANCH_ID.to_bytes(4, "little")
    if len(personalization) != 16:
        raise ValueError("BTCZ BLAKE2b personalization must be exactly 16 bytes")
    return hashlib.blake2b(
        preimage,
        digest_size=32,
        person=personalization,
    ).digest()


def raw_bytes(value: bytes | str) -> bytes:
    """Normalize caller-provided previous transaction data without guessing formats."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        if len(value) % 2:
            raise ValueError("hex-encoded transaction must have an even number of characters")
        try:
            return bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("transaction must be valid hexadecimal") from exc
    raise TypeError("transaction data must be bytes or hexadecimal text")


class BtczLedgerKeyStore(ZcashFamilyKeyStoreMixin, KeyStore, HardwareKeyStore):
    """BTCZ-only keystore using its dedicated Ledger APDU extension."""

    HW_TYPE = "ledger_btcz"
    APP_CLASS = BtczLedgerApp

    def __init__(
        self,
        data: dict,
        *,
        coin: CoinConfig,
        device: LedgerDevice | None = None,
    ):
        self.validate_coin(coin, "btcz")
        KeyStore.__init__(self, coin)
        self.account_index = self.validate_account_index(data, "BTCZ")
        self._app = BtczLedgerApp(device, coin) if device is not None else None

    @classmethod
    def from_device(
        cls,
        device: LedgerDevice,
        *,
        coin: CoinConfig,
        account_index: int = 0,
    ) -> "BtczLedgerKeyStore":
        return cls(
            {"account_index": account_index},
            coin=coin,
            device=device,
        )

    def sign_transaction(
        self,
        tx,
        password=None,
        *,
        previous_transactions: Sequence[bytes | str],
        derivation_paths: Sequence[str],
    ) -> tuple[str, ...]:
        """Sign supported P2PKH inputs and attach only verified signatures to tx."""
        del password  # Hardware keys are unlocked and authorized on-device.
        from ....transaction import Transaction

        app = self._require_app()
        if not isinstance(tx, Transaction):
            raise TypeError("Ledger signing requires a ZyCoin Transaction")
        if tx.coin.ID != self.coin.ID or tx.coin.BIP44_COIN_TYPE != 177:
            raise UnsupportedCoinError("Transaction CoinConfig does not match BTCZ Ledger")
        if not tx.overwintered or tx.version != 4:
            raise ValueError("BTCZ Ledger signing supports only Overwintered v4")
        if tx.versionGroupId != self.coin.VERSION_GROUP_ID:
            raise ValueError("BTCZ transaction version-group ID is not configured BTCZ v4")
        if tx.valueBalance != 0 or tx.shieldedSpends or tx.shieldedOutputs or tx.joinSplits:
            raise ValueError("BTCZ Ledger signing does not support shielded transaction data")

        inputs = tx.inputs()
        outputs = tx.outputs()
        if not 1 <= len(inputs) <= 2:
            raise ValueError("BTCZ Ledger signing supports 1 or 2 inputs")
        if not 1 <= len(outputs) <= 3:
            raise ValueError("BTCZ Ledger signing supports 1 to 3 outputs")
        if len(derivation_paths) != len(inputs):
            raise ValueError("Provide exactly one BIP44 derivation path per BTCZ input")
        if len(previous_transactions) != len(inputs):
            raise ValueError("Provide exactly one previous transaction per BTCZ input")

        prepared_previous = [raw_bytes(raw) for raw in previous_transactions]
        prepared_paths = list(derivation_paths)
        public_keys = []
        digests = []

        for index, (txin, path, previous_raw) in enumerate(
            zip(inputs, prepared_paths, prepared_previous)
        ):
            path_account = _parse_path(path)[1]
            if path_account != self.account_index:
                raise ValueError("Every BTCZ input path must use this keystore account")
            if txin.get("type") != "p2pkh" or txin.get("num_sig") != 1:
                raise ValueError("Ledger BTCZ supports only single-signature P2PKH inputs")
            signatures = txin.get("signatures")
            if not isinstance(signatures, list) or signatures != [None]:
                raise ValueError("BTCZ Ledger signing requires one unsigned signature slot")
            if not isinstance(txin.get("value"), int) or txin["value"] < 0:
                raise ValueError(f"BTCZ input {index} is missing a valid previous-output value")

            derived = app.derive_public_key(path)
            candidate_pubkeys, _ = Transaction.get_sorted_pubkeys(txin, self.coin)
            if len(candidate_pubkeys) != 1:
                raise ValueError(f"BTCZ input {index} must have exactly one public key")
            if bytes.fromhex(candidate_pubkeys[0]) != derived.public_key:
                raise ValueError(
                    f"BTCZ input {index} public key does not match its device derivation path"
                )
            if txin.get("address") != derived.address:
                raise ValueError(
                    f"BTCZ input {index} address does not match its device derivation path"
                )

            previous_tx = Transaction(previous_raw.hex(), coin=self.coin)
            if previous_tx.txid() != txin.get("prevout_hash"):
                raise ValueError(f"BTCZ input {index} previous transaction ID mismatch")
            previous_outputs = previous_tx.outputs()
            output_index = txin.get("prevout_n")
            if (
                isinstance(output_index, bool)
                or not isinstance(output_index, int)
                or not 0 <= output_index < len(previous_outputs)
            ):
                raise ValueError(f"BTCZ input {index} previous output index is invalid")
            output_type, previous_address, previous_value = previous_outputs[output_index]
            if output_type != crypto.TYPE_ADDRESS or previous_address != derived.address:
                raise ValueError(
                    f"BTCZ input {index} previous output is not the path-derived P2PKH address"
                )
            if (
                crypto.b58_address_to_hash160(previous_address, self.coin)[0]
                != self.coin.ADDRTYPE_P2PKH
            ):
                raise ValueError(f"BTCZ input {index} previous output is not P2PKH")
            if previous_value != txin["value"]:
                raise ValueError(f"BTCZ input {index} previous output amount mismatch")

            public_keys.append(derived.public_key)
            digests.append(btcz_zip243_digest(tx, index))

        for output_type, destination, amount in outputs:
            if output_type != crypto.TYPE_ADDRESS or amount < 0:
                raise ValueError("BTCZ Ledger signing supports only non-negative address outputs")
            addrtype, _ = crypto.b58_address_to_hash160(destination, self.coin)
            if addrtype != self.coin.ADDRTYPE_P2PKH:
                raise ValueError("BTCZ Ledger signing supports only P2PKH outputs")

        raw_transaction = _serialize_unsigned_btcz_transaction(tx)
        if len(raw_transaction) > 213:
            raise ValueError("BTCZ spending transaction exceeds the 213-byte device limit")

        signatures = app.sign_transaction(
            raw_transaction,
            prepared_paths,
            prepared_previous,
            public_keys,
            digests,
            account_index=self.account_index,
            output_count=len(outputs),
        )
        for txin, public_key, signature in zip(inputs, public_keys, signatures):
            txin["pubkeys"] = [public_key.hex()]
            txin["signatures"][0] = signature.hex()
        tx.raw = tx.serialize()
        if not tx.is_complete():
            raise LedgerCommunicationError(
                "Ledger returned all signatures but ZyCoin transaction assembly is incomplete"
            )
        return tuple(signature.hex() for signature in signatures)

    def is_watching_only(self):
        return False

    def _require_app(self) -> BtczLedgerApp:
        if self._app is None or not self._app.device.is_open:
            raise LedgerCommunicationError(
                "Connect and verify a Ledger Zcash app with the BTCZ extension first"
            )
        return self._app


def _serialize_unsigned_btcz_transaction(tx) -> bytes:
    """Serialize the exact BTCZ v4 wire transaction with empty input scripts."""
    from copy import deepcopy
    from ....transaction import Transaction

    input_copies = deepcopy(tx.inputs())
    for txin in input_copies:
        txin["type"] = "unknown"
        txin["scriptSig"] = ""
    unsigned = Transaction.from_io(
        input_copies,
        list(tx.outputs()),
        locktime=tx.locktime,
        coin=tx.coin,
    )
    unsigned.version = tx.version
    unsigned.overwintered = tx.overwintered
    unsigned.versionGroupId = tx.versionGroupId
    unsigned.expiryHeight = tx.expiryHeight
    unsigned.valueBalance = tx.valueBalance
    return bytes.fromhex(unsigned.serialize())


ZcashFamilyLedgerApp = BtczLedgerApp
ZcashFamilyLedgerKeyStore = BtczLedgerKeyStore

__all__ = [
    "BTCZ_CLA",
    "BtczLedgerApp",
    "BtczLedgerKeyStore",
    "DerivedPublicKey",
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
    "ZcashFamilyLedgerApp",
    "ZcashFamilyLedgerKeyStore",
    "btcz_zip243_digest",
    "raw_bytes",
]
