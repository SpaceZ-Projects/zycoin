"""Live network required: monitor a user-provided ZEC mainnet address."""

import argparse
import asyncio

from zycoin.manager import ClientManager


async def main(address):
    manager = ClientManager()
    manager.add("zec")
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

    try:
        await manager.connect("zec")
        print("balance:", await manager.get_balance("zec", address))
        await manager.subscribe_address("zec", address)
        await manager.subscribe_headers("zec")
        await asyncio.Event().wait()
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("address", help="transparent ZEC mainnet address")
    arguments = parser.parse_args()
    try:
        asyncio.run(main(arguments.address))
    except KeyboardInterrupt:
        pass
