"""Litecoin-specific Ledger signing path."""

from __future__ import annotations

from collections.abc import Sequence

from .app import build_psbt
from .keystore import BitcoinFamilyLedgerKeyStore


def sign_ltc_transaction(
    keystore: BitcoinFamilyLedgerKeyStore,
    tx,
    *,
    previous_transactions: Sequence[bytes | str],
    derivation_paths: Sequence[str],
) -> tuple[str, ...]:
    context = keystore._prepare_signing_context(
        tx,
        previous_transactions=previous_transactions,
        derivation_paths=derivation_paths,
        max_address_index=None,
    )
    unsigned_transaction = keystore._serialize_unsigned_transaction(context)
    psbt = build_psbt(
        unsigned_transaction,
        context.previous_raw,
        context.public_keys,
        context.fingerprint,
        context.paths,
    )
    return keystore._complete_signing(context, psbt)
