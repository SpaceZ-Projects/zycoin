"""Live network required: set ZYCOIN_ADDRESS to a valid BTCZ mainnet address."""

import asyncio
import os

from zycoin.manager import ClientManager


async def main():
    address = os.environ.get("ZYCOIN_ADDRESS")
    if not address:
        raise SystemExit("Set ZYCOIN_ADDRESS before running this example.")

    manager = ClientManager()
    manager.on_status = lambda event: print("status:", event)
    manager.on_block_events = lambda event: print("block:", event)
    manager.on_address_events = lambda event: print("transaction:", event)
    manager.add("btcz")

    try:
        client = await manager.connect("btcz")
        await client.subscribe_headers()
        await client.subscribe_address(address)
        await asyncio.Event().wait()
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("Stopped.")
