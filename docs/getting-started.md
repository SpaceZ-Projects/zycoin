# Getting started

## What ZyCoin provides

ZyCoin is an asynchronous Python client library for the supported mainnet
coins. It includes Electrum JSON-RPC and Bitcore/Insight-style clients, a
multi-coin `ClientManager`, coin-specific address and key utilities, keystore
helpers, and transparent transaction serialization/signing.

## Requirements and installation

- Python **3.10 or newer** (`setup.py` declares `python_requires=">=3.10"`).
- Installing the package installs the declared crypto, HTTP, WebSocket, and
  gRPC dependencies. Ledger support is optional and requires the
  `zycoin[hardware]` extra; see [Ledger hardware support](ledger-hardware.md).

Install the published package:

```bash
python -m pip install zycoin
```

Install a source checkout in editable mode:

```bash
git clone <repository-url>
cd zycoin-v2
python -m pip install -e .
```

The package metadata is in `setup.py`; JSON coin definitions and word lists are
included as package data.

## First connection

This network-dependent example registers BTCZ, connects with the manager's
configured Electrum preference/fallback order, and closes resources even if a
request fails.

```python
import asyncio
from zycoin.manager import ClientManager


async def main():
    manager = ClientManager()
    manager.add("btcz")
    try:
        client = await manager.connect("btcz")
        print("Using:", manager.get_protocol("btcz"))
        print("Server:", await client.server_version())
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
```

Run it from the repository root after installing the package:

```bash
python examples/basic_connection.py
```

You need network access and a reachable configured Electrum server. ZyCoin
selects a reachable configured server and tries configured transports in order.

## Choosing a coin

Use the lowercase configuration ID or its case-insensitive spelling:

```python
from zycoin.coin_loader import get_coin

coin = get_coin("kmd")
assert coin is get_coin("KMD")
print(coin.NAME, coin.SYMBOL)
```

`get_coin` accepts configuration IDs, not display names or symbols. See
[supported coins](supported-coins.md) for transports and
[coin configuration](coin-configuration.md) for the authoritative metadata.

## Running examples

Examples that contact services are marked **Live network required** in their
docstrings. They use environment variables or command-line arguments for
addresses and private inputs; set only values you control. The local examples
do not contact blockchain services. Do not use sample/test keys for funds.

## Next steps

- Read [ClientManager](client-manager.md) for managing multiple coin clients.
- Read [events and callbacks](events.md) before building a monitor.
- Read [keystores and BIP44](keystore.md) and
  [transactions](transactions.md) before handling wallet material.
