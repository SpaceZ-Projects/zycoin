"""Live network required: set ZYCOIN_ADDRESS to a valid BTCZ mainnet address."""

import asyncio
import os

from zycoin.manager import ClientManager


async def main():
    address = os.environ.get("ZYCOIN_ADDRESS")
    if not address:
        raise SystemExit("Set ZYCOIN_ADDRESS before running this example.")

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
    manager.add("btcz")

    try:
        await manager.connect("btcz")
        await manager.subscribe_headers("btcz")
        await manager.subscribe_address("btcz", address)
        await asyncio.Event().wait()
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("Stopped.")
