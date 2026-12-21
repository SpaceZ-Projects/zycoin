"""BTC-specific Ledger signing profile and verified change metadata."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .... import crypto
from ..exceptions import LedgerProtocolError
from .app import _parse_path, build_psbt
from .keystore import BitcoinFamilyLedgerKeyStore, _SigningContext


MAX_DEFAULT_WALLET_DERIVATION_INDEX = 50_000


@dataclass(frozen=True)
class BtcChangeOutput:
    """Caller-supplied, transaction-indexed derivation claim for BTC change."""

    output_index: int
    derivation_path: str
    master_fingerprint: bytes
    account_xpub: str


def sign_btc_transaction(
    keystore: BitcoinFamilyLedgerKeyStore,
    tx,
    *,
    previous_transactions: Sequence[bytes | str],
    derivation_paths: Sequence[str],
    output_derivations: Sequence[BtcChangeOutput],
) -> tuple[str, ...]:
    context = keystore._prepare_signing_context(
        tx,
        previous_transactions=previous_transactions,
        derivation_paths=derivation_paths,
        max_address_index=MAX_DEFAULT_WALLET_DERIVATION_INDEX,
    )
    output_maps = _build_change_output_maps(keystore, context, output_derivations)
    unsigned_transaction = keystore._serialize_unsigned_transaction(context)
    psbt = build_psbt(
        unsigned_transaction,
        context.previous_raw,
        context.public_keys,
        context.fingerprint,
        context.paths,
        output_maps=output_maps,
    )
    return keystore._complete_signing(context, psbt)


def _build_change_output_maps(
    keystore: BitcoinFamilyLedgerKeyStore,
    context: _SigningContext,
    output_derivations: Sequence[BtcChangeOutput],
) -> list[list[tuple[bytes, bytes]]]:
    if not isinstance(output_derivations, Sequence):
        raise TypeError("output_derivations must be a sequence")

    output_maps: list[list[tuple[bytes, bytes]]] = [
        [] for _ in context.outputs
    ]
    claimed_outputs = set()
    app = keystore._require_app()
    if output_derivations:
        _, account_depth, _, account_child, _, _ = crypto.deserialize_xpub(
            context.account_xpub,
            coin=keystore.coin,
        )
        expected_account_child = 0x80000000 | keystore.account_index
        if (
            account_depth != 3
            or int.from_bytes(account_child, "big") != expected_account_child
        ):
            raise LedgerProtocolError(
                "Ledger account xpub does not match the active BIP44 account"
            )

    for derivation in output_derivations:
        if not isinstance(derivation, BtcChangeOutput):
            raise TypeError("Each BTC output derivation must be a BtcChangeOutput")
        output_index = derivation.output_index
        if (
            isinstance(output_index, bool)
            or not isinstance(output_index, int)
            or not 0 <= output_index < len(context.outputs)
        ):
            raise ValueError("BTC change output index is outside the transaction")
        if output_index in claimed_outputs:
            raise ValueError("A BTC output cannot have duplicate change derivations")
        claimed_outputs.add(output_index)

        if (
            not isinstance(derivation.master_fingerprint, bytes)
            or derivation.master_fingerprint != context.fingerprint
        ):
            raise ValueError("BTC change derivation fingerprint does not match the device")
        if (
            not isinstance(derivation.account_xpub, str)
            or derivation.account_xpub != context.account_xpub
        ):
            raise ValueError("BTC change derivation account xpub does not match the device")

        components = _parse_path(derivation.derivation_path, keystore.coin)
        address_index = components[-1]
        if address_index >= MAX_DEFAULT_WALLET_DERIVATION_INDEX:
            raise ValueError(
                "Bitcoin default-wallet address indices must be below 50,000"
            )
        expected_path = f"{context.account_path}/1/{address_index}"
        if derivation.derivation_path != expected_path:
            raise ValueError(
                "BTC change derivation must use the active account's internal chain"
            )

        output_type, destination, _ = context.outputs[output_index]
        if output_type != crypto.TYPE_ADDRESS:
            raise ValueError("BTC change output must be a legacy P2PKH address")

        device_public_key = app.derive_public_key(
            derivation.derivation_path
        ).public_key
        if not isinstance(device_public_key, bytes) or len(device_public_key) != 33:
            raise LedgerProtocolError("Ledger returned a malformed BTC change public key")

        account_child_xpub = crypto.bip32_public_derivation(
            context.account_xpub,
            context.account_path,
            derivation.derivation_path,
            coin=keystore.coin,
        )
        account_public_key = crypto.deserialize_xpub(
            account_child_xpub,
            coin=keystore.coin,
        )[-1]
        if account_public_key != device_public_key:
            raise LedgerProtocolError(
                "BTC change key does not derive from the active account xpub"
            )

        output_script = bytes.fromhex(crypto.address_to_script(destination, keystore.coin))
        derived_script = (
            b"\x76\xa9\x14"
            + crypto.hash_160(device_public_key)
            + b"\x88\xac"
        )
        if output_script != derived_script:
            raise ValueError(
                f"BTC output {output_index} does not match its change derivation"
            )

        derivation_value = context.fingerprint + b"".join(
            component.to_bytes(4, "little") for component in components
        )
        output_maps[output_index].append(
            (b"\x02" + device_public_key, derivation_value)
        )

    return output_maps
