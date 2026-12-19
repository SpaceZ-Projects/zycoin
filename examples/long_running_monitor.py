"""Live network required: monitor a user-provided mainnet address until stopped."""

import argparse
import asyncio

from zycoin.manager import ClientManager


async def main(coin, address):
    manager = ClientManager()
    manager.on_status = lambda event: print("status:", event)
    manager.on_block_events = lambda event: print("block:", event)
    manager.on_address_events = lambda event: print("transaction:", event)
    manager.add(coin)

    try:
        client = await manager.connect(coin)
        await client.subscribe_headers()
        await client.subscribe_address(address)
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
