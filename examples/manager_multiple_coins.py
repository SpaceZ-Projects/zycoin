"""Live network required: register several coins and inspect their clients."""

import asyncio

from zycoin.manager import ClientManager


async def main():
    manager = ClientManager()
    manager.add("btcz")
    manager.add("kmd")
    manager.add("ltc", "electrum")
    manager.add("zer", protocol="bitcore")

    try:
        await manager.connect_all()
        for coin_id in manager.clients:
            print(
                coin_id,
                manager.get_protocol(coin_id),
                manager.is_connected(coin_id),
            )
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("Stopped.")
