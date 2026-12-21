"""Live network required: monitor a user-provided mainnet address until stopped."""

import argparse
import asyncio

from zycoin.manager import ClientManager


async def main(coin, address):
    manager = ClientManager()
    manager.add_event_listener(
        "status",
        lambda event: print("status:", event["status"]),
    )
    manager.add_event_listener(
        "block",
        lambda event: print("block:", event["block"]),
    )
    manager.add_event_listener(
        "transaction",
        lambda event: print("transaction:", event["transaction"]),
    )
    manager.add(coin)

    try:
        await manager.connect(coin)
        await manager.subscribe_headers(coin)
        await manager.subscribe_address(coin, address)
        await asyncio.Event().wait()
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("coin", help="coin ID, for example btcz or kmd")
    parser.add_argument("address", help="address for that coin's mainnet")
    arguments = parser.parse_args()
    try:
        asyncio.run(main(arguments.coin, arguments.address))
    except KeyboardInterrupt:
        print("Stopped.")
