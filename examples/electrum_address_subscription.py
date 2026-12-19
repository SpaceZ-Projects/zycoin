"""Live network required: set ZYCOIN_ADDRESS to a valid BTCZ mainnet address."""

import asyncio
import os

from zycoin.coin_loader import get_coin
from zycoin.clients import ElectrumClient


async def on_status(status):
    print("status:", status)


async def on_address(event):
    print("address update:", event)


async def main():
    address = os.environ.get("ZYCOIN_ADDRESS")
    if not address:
        raise SystemExit("Set ZYCOIN_ADDRESS before running this example.")

    client = ElectrumClient(get_coin("btcz"), protocol="ssl")
    client.on_status = on_status
    client.on_address_events = on_address

    try:
        await client.connect()
        await client.subscribe_address(address)
        await asyncio.Event().wait()
    finally:
        await client.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("Stopped.")
