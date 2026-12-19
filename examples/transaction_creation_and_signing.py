"""Create a transparent P2PKH transaction; broadcasting is opt-in and live."""

import argparse
import asyncio
import os

from zycoin import crypto
from zycoin.coin_loader import get_coin
from zycoin.clients import ElectrumClient
from zycoin.transaction import Transaction


def build_signed_transaction():
    coin = get_coin(os.environ.get("ZYCOIN_COIN", "btcz"))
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

    prevout_hash = os.environ["ZYCOIN_PREVOUT_TXID"]
    if len(prevout_hash) != 64:
        raise ValueError("ZYCOIN_PREVOUT_TXID must contain 32-byte txid hex")
    bytes.fromhex(prevout_hash)
    prevout_index = int(os.environ["ZYCOIN_PREVOUT_INDEX"])
    input_value = int(os.environ["ZYCOIN_INPUT_SATOSHIS"])
    output_value = int(os.environ["ZYCOIN_OUTPUT_SATOSHIS"])
    if not 0 < output_value < input_value:
        raise ValueError("Output must be positive and less than the input value")

    txin = {
        "type": "p2pkh",
        "num_sig": 1,
        "x_pubkeys": [public_key],
        "pubkeys": [public_key],
        "signatures": [None],
        "address": source_address,
        "prevout_hash": prevout_hash,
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
    return coin, transaction


async def broadcast(coin, raw_hex):
    client = ElectrumClient(coin, protocol="ssl")
    try:
        print("broadcast result:", await client.broadcast(raw_hex))
    finally:
        await client.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--broadcast",
        action="store_true",
        help="broadcast the signed transaction (live network and real UTXO required)",
    )
    args = parser.parse_args()

    coin, transaction = build_signed_transaction()
    raw_hex = transaction.serialize()
    print("coin:", coin.ID)
    print("fee (input minus output):", transaction.get_fee(), "satoshis")
    print("txid:", transaction.txid())
    print("raw transaction:", raw_hex)

    if args.broadcast:
        asyncio.run(broadcast(coin, raw_hex))


if __name__ == "__main__":
    main()
