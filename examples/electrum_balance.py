"""Live network required: set ZYCOIN_ADDRESS to a valid LTC mainnet address."""

import asyncio
import os

from zycoin.coin_loader import get_coin
from zycoin.clients import ElectrumClient


async def main():
    address = os.environ.get("ZYCOIN_ADDRESS")
    if not address:
        raise SystemExit("Set ZYCOIN_ADDRESS before running this example.")

    coin = get_coin(os.environ.get("ZYCOIN_COIN", "ltc"))
    client = ElectrumClient(coin, protocol="ssl")
    try:
        await client.connect()
        print(await client.get_balance(address))
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
