"""Live network required: set ZYCOIN_ADDRESS to a valid BTCZ mainnet address."""

import asyncio
import os

from zycoin.coin_loader import get_coin
from zycoin.clients import BitcoreClient


async def main():
    address = os.environ.get("ZYCOIN_ADDRESS")
    if not address:
        raise SystemExit("Set ZYCOIN_ADDRESS before running this example.")

    client = BitcoreClient(get_coin("btcz"), transport="auto")
    client.on_status = lambda status: print("status:", status)
    try:
        await client.connect()
        print("balance:", await client.get_balance(address))
        print("history:", await client.get_history(address, limit=5))
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
