"""Offline software signing for a verified legacy P2PKH previous output.

Broadcasting is opt-in and requires a live Electrum server and an unspent UTXO.
This example does not use or demonstrate Ledger signing.
"""

import argparse
import asyncio
import os

from zycoin import crypto
from zycoin.coin_loader import get_coin
from zycoin.manager import ClientManager
from zycoin.transaction import Transaction


SOFTWARE_SIGNING_COINS = {"btc", "btcz", "ltc"}


def build_signed_transaction():
    coin = get_coin(os.environ.get("ZYCOIN_COIN", "btcz"))
    if coin.ID not in SOFTWARE_SIGNING_COINS:
        raise ValueError(
            "This example supports BTC, BTCZ, and LTC only; ZEC signing "
            "requires its branch-ID-aware transaction flow"
        )

    private_key = bytes.fromhex(os.environ["ZYCOIN_PRIVATE_KEY_HEX"])
    if len(private_key) != 32:
        raise ValueError("ZYCOIN_PRIVATE_KEY_HEX must contain 32 bytes")

    public_key = crypto.public_key_from_private_key(private_key, compressed=True)
    source_address = crypto.public_key_to_p2pkh(
        bytes.fromhex(public_key),
        coin,
    )
    destination = os.environ["ZYCOIN_DESTINATION"]
    if not crypto.is_address(destination, coin):
        raise ValueError("Destination is not a valid address for this coin")
    destination_type, _ = crypto.b58_address_to_hash160(destination, coin)
    if destination_type != coin.ADDRTYPE_P2PKH:
        raise ValueError("This example accepts P2PKH destinations only")

    previous_raw = os.environ["ZYCOIN_PREVIOUS_TRANSACTION_HEX"]
    if not previous_raw.strip():
        raise ValueError("ZYCOIN_PREVIOUS_TRANSACTION_HEX must not be empty")
    try:
        bytes.fromhex(previous_raw)
    except ValueError as exc:
        raise ValueError("Previous transaction must be hexadecimal") from exc
    previous_tx = Transaction(previous_raw, coin=coin)
    previous_txid = previous_tx.txid()
    if previous_txid is None:
        raise ValueError("Previous transaction is incomplete or invalid")

    prevout_index = int(os.environ["ZYCOIN_PREVOUT_INDEX"])
    previous_outputs = previous_tx.outputs()
    if not 0 <= prevout_index < len(previous_outputs):
        raise ValueError("ZYCOIN_PREVOUT_INDEX is outside the previous transaction")
    output_type, output_address, input_value = previous_outputs[prevout_index]
    if output_type != crypto.TYPE_ADDRESS or output_address != source_address:
        raise ValueError("Previous output is not a P2PKH output owned by this key")

    output_value = int(os.environ["ZYCOIN_OUTPUT_SMALLEST_UNITS"])
    if not 0 < output_value < input_value:
        raise ValueError("Output must be positive and less than the input value")

    txin = {
        "type": "p2pkh",
        "num_sig": 1,
        "x_pubkeys": [public_key],
        "pubkeys": [public_key],
        "signatures": [None],
        "address": source_address,
        "prevout_hash": previous_txid,
        "prevout_n": prevout_index,
        "sequence": 0xFFFFFFFE,
        "value": input_value,
    }
    transaction = Transaction.from_io(
        [txin],
        [(crypto.TYPE_ADDRESS, destination, output_value)],
        coin=coin,
    )
    transaction.sign({public_key: (private_key, True)})
    return (
        coin,
        transaction,
        source_address,
        previous_txid,
        prevout_index,
        input_value,
    )


async def broadcast(
    coin,
    source_address,
    previous_txid,
    prevout_index,
    input_value,
    raw_hex,
):
    manager = ClientManager()
    manager.add(coin.ID, protocol="ssl")
    try:
        await manager.connect(coin.ID)
        utxos = await manager.get_utxos(coin.ID, source_address)
        if not any(
            utxo["tx_hash"].casefold() == previous_txid.casefold()
            and utxo["tx_pos"] == prevout_index
            and utxo["value"] == input_value
            for utxo in utxos
        ):
            raise ValueError(
                "The configured server did not report this UTXO as unspent"
            )
        print("broadcast result:", await manager.broadcast(coin.ID, raw_hex))
    finally:
        await manager.disconnect_all()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--broadcast",
        action="store_true",
        help="check the UTXO with Electrum, then broadcast (live network required)",
    )
    args = parser.parse_args()

    (
        coin,
        transaction,
        source_address,
        previous_txid,
        prevout_index,
        input_value,
    ) = build_signed_transaction()
    raw_hex = transaction.serialize()
    print("coin:", coin.ID)
    print("fee (smallest units):", transaction.get_fee(), coin.SYMBOL)
    print("txid:", transaction.txid())
    print("raw transaction:", raw_hex)

    if args.broadcast:
        asyncio.run(
            broadcast(
                coin,
                source_address,
                previous_txid,
                prevout_index,
                input_value,
                raw_hex,
            )
        )


if __name__ == "__main__":
    main()
