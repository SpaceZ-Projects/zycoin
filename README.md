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
The bundled mainnet coins are BTC, BTCZ, FLUX, KMD, LTC, ZER, and ZERC.
Bitcoin support is limited to legacy Base58 addresses and non-witness P2PKH
transactions; SegWit and Taproot are not supported.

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
examples and complete guides, see the [documentation index](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/index.md).

## Documentation

- [Getting started](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/getting-started.md)
- [Supported coins](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/supported-coins.md)
- [ClientManager](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/client-manager.md)
- [Electrum client](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/electrum.md)
- [Bitcore client](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/bitcore.md)
- [Events and callbacks](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/events.md)
- [Cryptography and addresses](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/cryptography.md)
- [Keystores and BIP44](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/keystore.md)
- [Ledger hardware support](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/ledger-hardware.md)
- [Transactions](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/transactions.md)
- [Coin configuration](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/coin-configuration.md)
- [Errors and troubleshooting](https://github.com/SpaceZ-Projects/zycoin/blob/main/docs/troubleshooting.md)
- [Runnable examples](https://github.com/SpaceZ-Projects/zycoin/blob/main/examples/)

## License

MIT. See [LICENSE](https://github.com/SpaceZ-Projects/zycoin/blob/main/LICENSE).
