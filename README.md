# ZyCoin

ZyCoin is an asynchronous Python library for querying and monitoring supported
mainnet coins through Electrum and Bitcore-compatible services. It also provides
coin-aware address, key, keystore, and transparent transaction helpers.

## Install

```bash
python -m pip install zycoin
```

For development from a checkout:

```bash
python -m pip install -e .
```

Python 3.10 or newer is required.
The bundled mainnet coins are BTCZ, FLUX, ZER, ZERC, KMD, and LTC.

## Quick start

```python
import asyncio
from zycoin.manager import ClientManager


async def main():
    manager = ClientManager()
    manager.on_status = lambda event: print("status:", event)
    manager.add("btcz")  # Uses the configured Electrum transports first.
    try:
        client = await manager.connect("btcz")
        print(await client.server_version())
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    asyncio.run(main())
```

This example needs a reachable public Electrum server. For local, network-free
examples and complete guides, see the [documentation index](docs/index.md).

## Documentation

- [Getting started](docs/getting-started.md)
- [Supported coins](docs/supported-coins.md)
- [ClientManager](docs/client-manager.md)
- [Electrum client](docs/electrum.md)
- [Bitcore client](docs/bitcore.md)
- [Events and callbacks](docs/events.md)
- [Cryptography and addresses](docs/cryptography.md)
- [Keystores and BIP44](docs/keystore.md)
- [Transactions](docs/transactions.md)
- [Coin configuration](docs/coin-configuration.md)
- [Errors and troubleshooting](docs/troubleshooting.md)
- [Runnable examples](examples/)

## License

MIT. See [LICENSE](LICENSE).
