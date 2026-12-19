"""Live network required: connect to a configured BTCZ Electrum server."""

import asyncio

from zycoin.manager import ClientManager


async def main():
    manager = ClientManager()
    manager.on_status = lambda event: print("status:", event)
    manager.add("btcz")

    try:
        client = await manager.connect("btcz")
        print("active protocol:", manager.get_protocol("btcz"))
        print("server version:", await client.server_version())
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("Stopped.")
