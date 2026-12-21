"""ZEC-specific Ledger app, signing protocol, and keystore."""

from __future__ import annotations

import re
from collections.abc import Sequence
from copy import deepcopy
from dataclasses import dataclass

from ecdsa import BadSignatureError, SECP256k1, VerifyingKey, util
from ecdsa.der import UnexpectedDER

from .... import crypto
from ....coin_loader import CoinConfig
from ....keystore import KeyStore
from ....transaction import Transaction
from ...base import HardwareKeyStore, ZEC_SUPPORTED_BRANCH_IDS
from ..device import LedgerDevice
from ..exceptions import (
    LedgerCommunicationError,
    LedgerProtocolError,
    UnsupportedCoinError,
)
from .app import (
    ZcashFamilyApp,
    compress_zcash_public_key,
    parse_zcash_bip44_path,
    parse_zcash_public_key_response,
)
from .keystore import ZcashFamilyKeyStoreMixin

ZEC_CLA = 0xE0
ZEC_INS_GET_PUBLIC_KEY = 0x40
ZEC_SAPLING_VERSION_GROUP_ID = 0x892F2085
ZEC_SIGHASH_ALL = 0x01
ZEC_BIP44_PATH = re.compile(
    r"^m/44'/133'/([0-9]+)'/([01])/([0-9]+)$"
)
ZEC_MAX_ACCOUNT_INDEX = 100
ZEC_INS_BEGIN = 0x60
ZEC_INS_TRANSACTION_CHUNK = 0x61
ZEC_INS_INPUT = 0x62
ZEC_INS_PREVIOUS_TRANSACTION_CHUNK = 0x63
ZEC_INS_REVIEW_AND_SIGN = 0x64
ZEC_INS_CANCEL = 0x65
ZEC_MAX_TRANSACTION_BYTES = 512
ZEC_MAX_PREVIOUS_TRANSACTION_BYTES = 1024
ZEC_MAX_SESSION_BYTES = 8192
ZEC_MAX_INPUTS = 8
ZEC_MAX_OUTPUTS = 8
ZEC_MAX_APDU_CHUNK_BYTES = 255


@dataclass(frozen=True)
class ZecDerivedPublicKey:
    path: str
    public_key: bytes
    address: str
    chain_code: bytes


@dataclass(frozen=True)
class ZecSigningProfile:
    coin_type: int
    version: int
    version_group_id: int
    branch_id: int
    sighash_type: int
    account_index: int


@dataclass(frozen=True)
class ZecSigningRequest:
    profile: ZecSigningProfile
    unsigned_transaction: bytes
    input_paths: tuple[str, ...]
    previous_transactions: tuple[bytes, ...]
    public_keys: tuple[bytes, ...]
    digests: tuple[bytes, ...]
    output_count: int


@dataclass(frozen=True)
class ZecSignature:
    input_index: int
    public_key: bytes
    der: bytes
    sighash_type: int


class ZecLedgerSigningBackend:
    """Dedicated ZEC 0x60-0x65 APDU client; never routes through BTCZ."""

    def __init__(self, device: LedgerDevice):
        self.device = device

    def sign(self, request: "ZecSigningRequest") -> bytes:
        validate_zec_signing_request(request)
        if len(request.unsigned_transaction) > ZEC_MAX_TRANSACTION_BYTES:
            raise ValueError("ZEC transaction exceeds the firmware size limit")
        if not 1 <= len(request.input_paths) <= ZEC_MAX_INPUTS:
            raise ValueError("ZEC input count is outside the firmware limit")
        if not 1 <= request.output_count <= ZEC_MAX_OUTPUTS:
            raise ValueError("ZEC output count is outside the firmware limit")

        total = len(request.unsigned_transaction)
        for previous in request.previous_transactions:
            if len(previous) > ZEC_MAX_PREVIOUS_TRANSACTION_BYTES:
                raise ValueError("ZEC previous transaction exceeds the firmware limit")
            total += len(previous)
        if total > ZEC_MAX_SESSION_BYTES:
            raise ValueError("ZEC signing session exceeds the firmware size limit")

        begin = (
            bytes((1,))
            + request.profile.account_index.to_bytes(4, "big")
            + request.profile.branch_id.to_bytes(4, "big")
            + len(request.unsigned_transaction).to_bytes(2, "big")
            + bytes((len(request.input_paths),))
            + bytes((request.output_count,))
        )
        if len(begin) != 13:
            raise LedgerProtocolError("Malformed ZEC BEGIN payload")

        self._exchange(ZEC_INS_BEGIN, begin)
        self._upload(ZEC_INS_TRANSACTION_CHUNK, request.unsigned_transaction)
        for input_index, (path, previous) in enumerate(
            zip(request.input_paths, request.previous_transactions)
        ):
            components, _, _, _ = parse_zec_bip44_path(path)
            metadata = (
                bytes((5,))
                + b"".join(component.to_bytes(4, "big") for component in components)
                + len(previous).to_bytes(2, "big")
            )
            if len(metadata) != 23:
                raise LedgerProtocolError("Malformed ZEC input metadata")
            self._exchange(ZEC_INS_INPUT, metadata, p2=input_index)
            self._upload(ZEC_INS_PREVIOUS_TRANSACTION_CHUNK, previous)

        status, response = self.device.exchange(
            ZEC_CLA,
            ZEC_INS_REVIEW_AND_SIGN,
            0,
            0,
            b"",
        )
        if status == 0x6985:
            from ..exceptions import UserRejectedError
            raise UserRejectedError(status)
        if status != 0x9000:
            from ..exceptions import LedgerStatusError
            raise LedgerStatusError(status)
        return response

    def cancel(self) -> None:
        status, _ = self.device.exchange(ZEC_CLA, ZEC_INS_CANCEL, 0, 0, b"")
        if status not in (0x9000, 0xB007):
            from ..exceptions import LedgerStatusError
            raise LedgerStatusError(status)

    def _exchange(
        self,
        ins: int,
        data: bytes,
        *,
        p1: int = 0,
        p2: int = 0,
    ) -> bytes:
        status, response = self.device.exchange(ZEC_CLA, ins, p1, p2, data)
        if status != 0x9000:
            from ..exceptions import LedgerStatusError
            raise LedgerStatusError(status)
        return response

    def _upload(self, ins: int, payload: bytes) -> None:
        if not payload:
            raise ValueError("ZEC transaction uploads cannot be empty")
        chunks = [
            payload[offset:offset + ZEC_MAX_APDU_CHUNK_BYTES]
            for offset in range(0, len(payload), ZEC_MAX_APDU_CHUNK_BYTES)
        ]
        for index, chunk in enumerate(chunks):
            if len(chunks) == 1:
                p1 = 0
            elif index == 0:
                p1 = 0
            elif index == len(chunks) - 1:
                p1 = 1
            else:
                p1 = 0x80
            self._exchange(ins, chunk, p1=p1, p2=index)


class ZecLedgerApp(ZcashFamilyApp):
    """ZEC public-key/profile adapter; no ZEC firmware APDU is assumed."""

    application_error_message = "The connected Ledger application is not Zcash"

    def __init__(
        self,
        device: LedgerDevice | None,
        coin: CoinConfig,
        *,
        signing_backend=None,
    ):
        if not isinstance(coin, CoinConfig):
            raise TypeError("coin must be a CoinConfig")
        if coin.ID != "zec" or coin.BIP44_COIN_TYPE != 133:
            raise UnsupportedCoinError(
                "ZEC Ledger adapter requires ZEC coin type 133"
            )
        super().__init__(device, coin)
        self.signing_backend = (
            signing_backend
            if signing_backend is not None
            else (ZecLedgerSigningBackend(device) if device is not None else None)
        )

    @classmethod
    def from_transport(cls, transport, coin: CoinConfig, *, signing_backend=None):
        from ..device import LedgerDevice

        return cls(
            LedgerDevice(transport),
            coin,
            signing_backend=signing_backend,
        )

    def derive_public_key(self, path: str) -> ZecDerivedPublicKey:
        parse_zec_bip44_path(path)
        if self.device is None:
            raise UnsupportedCoinError(
                "ZEC Ledger public-key derivation requires a bound device"
            )
        derived = super().derive_public_key(path)
        return ZecDerivedPublicKey(
            path=path,
            public_key=derived.public_key,
            address=derived.address,
            chain_code=derived.chain_code,
        )

    def sign_transaction(
        self,
        request: ZecSigningRequest,
    ) -> tuple[ZecSignature, ...]:
        validate_zec_signing_request(request)
        if self.signing_backend is None:
            raise UnsupportedCoinError(
                "ZEC Ledger firmware signing APDU support is not verified"
            )
        response = self.signing_backend.sign(request)
        return verify_zec_signature_response(response, request)


def parse_zec_bip44_path(path: str) -> tuple[tuple[int, ...], int, int, int]:
    return parse_zcash_bip44_path(path, 133, "ZEC")


def parse_zec_public_key_response(
    response: bytes,
) -> tuple[bytes, str, bytes]:
    return parse_zcash_public_key_response(response)


def compressed_public_key(public_key: bytes) -> bytes:
    return compress_zcash_public_key(public_key)


def validate_zec_signing_request(request: ZecSigningRequest) -> None:
    if not isinstance(request, ZecSigningRequest):
        raise TypeError("ZEC signing request must be ZecSigningRequest")
    profile = request.profile
    if not isinstance(profile, ZecSigningProfile):
        raise TypeError("ZEC signing profile must be ZecSigningProfile")
    if profile.coin_type != 133:
        raise ValueError("ZEC signing profile must use coin type 133")
    if profile.version != 4 or not 0 <= profile.version <= 0x7FFFFFFF:
        raise ValueError("ZEC Ledger signing supports only transaction v4")
    if profile.version_group_id != ZEC_SAPLING_VERSION_GROUP_ID:
        raise ValueError("ZEC Ledger signing requires Sapling version group 0x892F2085")
    if (
        isinstance(profile.branch_id, bool)
        or not isinstance(profile.branch_id, int)
        or not 0 <= profile.branch_id <= 0xFFFFFFFF
    ):
        raise ValueError("ZEC signing branch ID must be an explicit 32-bit integer")
    if profile.branch_id not in ZEC_SUPPORTED_BRANCH_IDS:
        raise ValueError("ZEC Ledger signing does not support this consensus branch ID")
    if profile.sighash_type != ZEC_SIGHASH_ALL:
        raise ValueError("ZEC Ledger signing supports only SIGHASH_ALL")
    if isinstance(profile.account_index, bool) or not isinstance(profile.account_index, int):
        raise TypeError("ZEC account index must be an integer")
    if not 0 <= profile.account_index <= ZEC_MAX_ACCOUNT_INDEX:
        raise ValueError("ZEC account index is out of range")
    if not isinstance(request.unsigned_transaction, bytes):
        raise TypeError("ZEC unsigned transaction must be bytes")
    if not request.input_paths:
        raise ValueError("ZEC signing requires at least one input")
    counts = (
        len(request.input_paths),
        len(request.previous_transactions),
        len(request.public_keys),
        len(request.digests),
    )
    if len(set(counts)) != 1:
        raise ValueError(
            "ZEC signing requires one path, previous transaction, key, "
            "and digest per input"
        )
    if not isinstance(request.output_count, int) or request.output_count < 1:
        raise ValueError("ZEC signing requires at least one output")
    for path in request.input_paths:
        _, account, _, _ = parse_zec_bip44_path(path)
        if account != profile.account_index:
            raise ValueError("ZEC input path account does not match the signing profile")
    for public_key in request.public_keys:
        if not isinstance(public_key, bytes) or len(public_key) != 33:
            raise ValueError("ZEC signing public keys must be compressed")
    for digest in request.digests:
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise ValueError("ZEC signing digests must be 32 bytes")


def verify_zec_signature_response(
    response,
    request: ZecSigningRequest,
) -> tuple[ZecSignature, ...]:
    validate_zec_signing_request(request)
    if not isinstance(response, bytes):
        raise LedgerProtocolError("ZEC Ledger signature response must be bytes")
    if not response:
        raise LedgerProtocolError("ZEC Ledger signature response is empty")
    count = response[0]
    if count != len(request.public_keys):
        raise LedgerProtocolError("ZEC Ledger returned an incomplete signature set")
    cursor = 1
    signatures = []
    order = SECP256k1.order
    for index, (public_key, digest) in enumerate(
        zip(request.public_keys, request.digests)
    ):
        if cursor + 2 > len(response):
            raise LedgerProtocolError("Truncated ZEC Ledger signature response")
        input_index = response[cursor]
        signature_length = response[cursor + 1]
        cursor += 2
        end = cursor + signature_length
        if input_index != index:
            raise LedgerProtocolError("ZEC Ledger signatures are not in input order")
        if signature_length < 9 or end > len(response):
            raise LedgerProtocolError("Invalid ZEC Ledger DER signature length")
        encoded = response[cursor:end]
        cursor = end
        if not encoded or encoded[-1] != ZEC_SIGHASH_ALL:
            raise LedgerProtocolError("ZEC Ledger signature is not SIGHASH_ALL")
        der = encoded[:-1]
        try:
            r, s = util.sigdecode_der(der, order)
        except (UnexpectedDER, ValueError) as exc:
            raise LedgerProtocolError("ZEC Ledger returned malformed DER") from exc
        if util.sigencode_der(r, s, order) != der:
            raise LedgerProtocolError("ZEC Ledger DER signature is not canonical")
        if s > order // 2:
            raise LedgerProtocolError("ZEC Ledger signature is not low-S")
        try:
            verifying_key = VerifyingKey.from_string(public_key, curve=SECP256k1)
            valid = verifying_key.verify_digest(
                der,
                digest,
                sigdecode=util.sigdecode_der,
            )
        except (BadSignatureError, UnexpectedDER, ValueError) as exc:
            raise LedgerProtocolError(
                f"ZEC Ledger signature for input {index} failed verification"
            ) from exc
        if not valid:
            raise LedgerProtocolError(
                f"ZEC Ledger signature for input {index} failed verification"
            )
        signatures.append(
            ZecSignature(index, public_key, der, ZEC_SIGHASH_ALL)
        )
    if cursor != len(response):
        raise LedgerProtocolError("Unexpected trailing ZEC Ledger signature bytes")
    return tuple(signatures)


class ZecLedgerKeyStore(ZcashFamilyKeyStoreMixin, KeyStore, HardwareKeyStore):
    HW_TYPE = "ledger_zec"
    APP_CLASS = ZecLedgerApp

    def __init__(
        self,
        data: dict,
        *,
        coin: CoinConfig,
        app: ZecLedgerApp | None = None,
        device=None,
    ):
        self.validate_coin(coin, "zec")
        KeyStore.__init__(self, coin)
        self.account_index = self.validate_account_index(data, "ZEC")
        if app is not None:
            self._app = app
        elif device is not None:
            self._app = ZecLedgerApp(device, coin)
        else:
            self._app = None

    @classmethod
    def from_device(
        cls,
        device,
        *,
        coin: CoinConfig,
        account_index: int = 0,
    ) -> "ZecLedgerKeyStore":
        return cls(
            {"account_index": account_index},
            coin=coin,
            device=device,
        )

    def bind_app(self, app: ZecLedgerApp) -> None:
        if not isinstance(app, ZecLedgerApp):
            raise TypeError("ZEC Ledger app must be ZecLedgerApp")
        self._app = app

    def sign_transaction(
        self,
        tx,
        password=None,
        *,
        previous_transactions: Sequence[bytes | str],
        derivation_paths: Sequence[str],
        branch_id: int,
    ) -> tuple[str, ...]:
        del password
        app = self._require_app()
        if not isinstance(tx, Transaction):
            raise TypeError("ZEC Ledger signing requires a ZyCoin Transaction")
        if tx.coin.ID != "zec" or tx.coin.BIP44_COIN_TYPE != 133:
            raise UnsupportedCoinError(
                "Transaction CoinConfig does not match ZEC Ledger"
            )
        validate_zec_v4_transaction(tx)
        if (
            isinstance(branch_id, bool)
            or not isinstance(branch_id, int)
            or not 0 <= branch_id <= 0xFFFFFFFF
        ):
            raise ValueError(
                "ZEC Ledger signing requires an explicit 32-bit branch ID"
            )
        if branch_id not in ZEC_SUPPORTED_BRANCH_IDS:
            raise ValueError(
                "ZEC Ledger signing does not support this consensus branch ID"
            )
        if not previous_transactions or not derivation_paths:
            raise ValueError(
                "ZEC Ledger signing requires previous transactions and derivation paths"
            )
        inputs = tx.inputs()
        outputs = tx.outputs()
        if len(previous_transactions) != len(inputs):
            raise ValueError("Provide exactly one previous transaction per ZEC input")
        if len(derivation_paths) != len(inputs):
            raise ValueError("Provide exactly one BIP44 derivation path per ZEC input")

        public_keys = []
        digests = []
        prepared_previous = []
        prepared_paths = list(derivation_paths)

        for index, (txin, path, previous_raw) in enumerate(
            zip(inputs, prepared_paths, previous_transactions)
        ):
            _, account, _, _ = parse_zec_bip44_path(path)
            if account != self.account_index:
                raise ValueError("Every ZEC input path must use this keystore account")
            if txin.get("type") != "p2pkh" or txin.get("num_sig") != 1:
                raise ValueError("ZEC Ledger supports only single-signature P2PKH inputs")
            if txin.get("signatures") != [None]:
                raise ValueError("ZEC Ledger signing requires an unsigned input")

            previous = raw_previous_transaction(previous_raw)
            prepared_previous.append(previous)
            previous_tx = Transaction(previous.hex(), coin=self.coin)
            previous_txid = previous_tx.txid()
            if previous_txid is None:
                raise ValueError("Previous ZEC transaction cannot be identified")
            if previous_txid != txin.get("prevout_hash"):
                raise ValueError(
                    f"ZEC input {index} previous transaction ID mismatch"
                )
            previous_outputs = previous_tx.outputs()
            output_index = txin.get("prevout_n")
            if (
                isinstance(output_index, bool)
                or not isinstance(output_index, int)
                or not 0 <= output_index < len(previous_outputs)
            ):
                raise ValueError(
                    f"ZEC input {index} previous output index is invalid"
                )
            output_type, previous_address, previous_value = previous_outputs[
                output_index
            ]
            if output_type != crypto.TYPE_ADDRESS:
                raise ValueError(
                    f"ZEC input {index} previous output is not P2PKH"
                )
            address_type, _ = crypto.b58_address_to_hash160(
                previous_address,
                self.coin,
            )
            if address_type != self.coin.ADDRTYPE_P2PKH:
                raise ValueError(
                    f"ZEC input {index} previous output is not ZEC P2PKH"
                )
            if previous_value != txin.get("value"):
                raise ValueError(
                    f"ZEC input {index} previous output amount mismatch"
                )

            derived = app.derive_public_key(path)
            if txin.get("address") != derived.address:
                raise ValueError(
                    f"ZEC input {index} address does not match the derivation path"
                )
            if previous_address != derived.address:
                raise ValueError(
                    f"ZEC input {index} previous output does not belong "
                    "to the derivation path"
                )
            candidate_pubkeys, _ = Transaction.get_sorted_pubkeys(txin, self.coin)
            if len(candidate_pubkeys) != 1:
                raise ValueError(
                    f"ZEC input {index} must have exactly one public key"
                )
            if bytes.fromhex(candidate_pubkeys[0]) != derived.public_key:
                raise ValueError(
                    f"ZEC input {index} public key does not match the derived key"
                )

            public_keys.append(derived.public_key)
            digests.append(tx.signature_hash(index, branch_id=branch_id))

        for output_type, destination, amount in outputs:
            if output_type != crypto.TYPE_ADDRESS or amount < 0:
                raise ValueError("ZEC Ledger supports only P2PKH address outputs")
            address_type, _ = crypto.b58_address_to_hash160(destination, self.coin)
            if address_type != self.coin.ADDRTYPE_P2PKH:
                raise ValueError("ZEC Ledger supports only ZEC P2PKH outputs")

        profile = ZecSigningProfile(
            coin_type=133,
            version=4,
            version_group_id=ZEC_SAPLING_VERSION_GROUP_ID,
            branch_id=branch_id,
            sighash_type=ZEC_SIGHASH_ALL,
            account_index=self.account_index,
        )
        unsigned_transaction = serialize_unsigned_zec_transaction(tx)
        request = ZecSigningRequest(
            profile=profile,
            unsigned_transaction=unsigned_transaction,
            input_paths=tuple(prepared_paths),
            previous_transactions=tuple(prepared_previous),
            public_keys=tuple(public_keys),
            digests=tuple(digests),
            output_count=len(outputs),
        )
        signatures = app.sign_transaction(request)

        for txin, signature in zip(inputs, signatures):
            txin["pubkeys"] = [signature.public_key.hex()]
            txin["signatures"][0] = (
                signature.der.hex() + f"{signature.sighash_type:02x}"
            )
        tx.raw = tx.serialize()
        if not tx.is_complete():
            raise LedgerCommunicationError(
                "ZEC Ledger returned signatures but transaction assembly is incomplete"
            )
        return tuple(
            signature.der.hex() + f"{signature.sighash_type:02x}"
            for signature in signatures
        )

    def is_watching_only(self) -> bool:
        return False

    def _require_app(self) -> ZecLedgerApp:
        if self._app is None:
            raise LedgerCommunicationError(
                "Connect and identify a ZEC Ledger application first"
            )
        device = getattr(self._app, "device", None)
        if device is not None and not getattr(device, "is_open", False):
            raise LedgerCommunicationError("ZEC Ledger device is closed")
        if not hasattr(self._app, "derive_public_key"):
            raise LedgerCommunicationError("ZEC Ledger app is unavailable")
        return self._app


def validate_zec_address_index(for_change: int, n: int) -> None:
    if isinstance(for_change, bool) or for_change not in (0, 1):
        raise ValueError("for_change must be 0 (receive) or 1 (internal)")
    if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= 0x7FFFFFFF:
        raise ValueError("ZEC address index must be unhardened and fit 31 bits")


def validate_zec_v4_transaction(tx: Transaction) -> None:
    if tx.raw is not None:
        tx.deserialize()
    if (
        tx.version != 4
        or tx.overwintered is not True
        or tx.versionGroupId != ZEC_SAPLING_VERSION_GROUP_ID
    ):
        raise ValueError(
            "ZEC Ledger signing only supports Overwintered v4 Sapling transactions"
        )
    if (
        tx.valueBalance != 0
        or tx.shieldedSpends
        or tx.shieldedOutputs
        or tx.joinSplits
    ):
        raise ValueError("ZEC Ledger signing does not support shielded components")
    if not tx.inputs() or not tx.outputs():
        raise ValueError("ZEC Ledger signing requires inputs and outputs")


def raw_previous_transaction(value: bytes | str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        if len(value) % 2:
            raise ValueError("ZEC previous transaction hex must have even length")
        try:
            return bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("ZEC previous transaction is not valid hex") from exc
    raise TypeError("ZEC previous transaction must be bytes or hexadecimal text")


def serialize_unsigned_zec_transaction(tx: Transaction) -> bytes:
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
    unsigned.version = 4
    unsigned.overwintered = True
    unsigned.versionGroupId = ZEC_SAPLING_VERSION_GROUP_ID
    unsigned.expiryHeight = tx.expiryHeight
    unsigned.valueBalance = 0
    return bytes.fromhex(unsigned.serialize())


__all__ = [
    "ZEC_BIP44_PATH",
    "ZEC_CLA",
    "ZEC_INS_BEGIN",
    "ZEC_INS_CANCEL",
    "ZEC_INS_GET_PUBLIC_KEY",
    "ZEC_INS_INPUT",
    "ZEC_INS_PREVIOUS_TRANSACTION_CHUNK",
    "ZEC_INS_REVIEW_AND_SIGN",
    "ZEC_INS_TRANSACTION_CHUNK",
    "ZEC_MAX_ACCOUNT_INDEX",
    "ZEC_MAX_APDU_CHUNK_BYTES",
    "ZEC_MAX_INPUTS",
    "ZEC_MAX_OUTPUTS",
    "ZEC_MAX_PREVIOUS_TRANSACTION_BYTES",
    "ZEC_MAX_SESSION_BYTES",
    "ZEC_MAX_TRANSACTION_BYTES",
    "ZEC_SAPLING_VERSION_GROUP_ID",
    "ZEC_SIGHASH_ALL",
    "ZEC_SUPPORTED_BRANCH_IDS",
    "ZecDerivedPublicKey",
    "ZecLedgerApp",
    "ZecLedgerKeyStore",
    "ZecLedgerSigningBackend",
    "ZecSignature",
    "ZecSigningProfile",
    "ZecSigningRequest",
    "compressed_public_key",
    "parse_zec_bip44_path",
    "parse_zec_public_key_response",
    "raw_previous_transaction",
    "serialize_unsigned_zec_transaction",
    "validate_zec_address_index",
    "validate_zec_signing_request",
    "validate_zec_v4_transaction",
    "verify_zec_signature_response",
]
