# ZyCoin documentation

Welcome to ZyCoin. The guides describe the implementation shipped by the
package; configuration and method availability can vary by coin and service.
Wallet, address, and transaction parameters are mainnet-specific. ZEC also
supports explicitly selected testnet Lightwalletd connectivity only.

## Contents

1. [Getting started](getting-started.md)
2. [Supported coins and transports](supported-coins.md)
3. [ClientManager API](client-manager.md)
4. [Electrum client](electrum.md)
5. [Bitcore client](bitcore.md)
6. [Lightwalletd client](lightwalletd.md)
7. [Events and callbacks](events.md)
8. [Cryptography and addresses](cryptography.md)
9. [Keystores and BIP44](keystore.md)
10. [Ledger hardware support](ledger-hardware.md)
11. [Transactions](transactions.md)
12. [Coin configuration](coin-configuration.md)
13. [Errors and troubleshooting](troubleshooting.md)
14. [Runnable examples](../examples/)

## Architecture and package structure

The installable package is named `zycoin`; its source is maintained under
`src/`:

```text
src/
  clients/       Electrum, Bitcore, Lightwalletd, shared API and events
  coins/         packaged per-coin JSON configuration
  hardware/      capability registry, device transport and Ledger adapters
  crypto.py      coin-aware address, key and script helpers
  keystore.py    software keystores and derivation helpers
  manager.py     ClientManager protocol selection and normalized API
  transaction.py transparent transaction parsing, serialization and signing
```

`ClientManager` selects and manages network clients; it is separate from
software keystores, low-level transaction handling, and optional Ledger
adapters. BTC/LTC use the Bitcoin-family Ledger implementation. BTCZ/ZEC use
separate Zcash-family APDU adapters. See [supported coins](supported-coins.md)
and [Ledger hardware support](ledger-hardware.md) for exact capability limits.

## Key implementation facts

- The installed package is imported as `zycoin`; examples assume it is installed.
- Coin metadata is loaded from the packaged JSON files under `src/coins/`.
- Pass a `CoinConfig` explicitly when using cryptographic and transaction
  helpers for a coin other than BTCZ.
- Client operations are asynchronous. Close clients with `await client.close()`
  or use `ClientManager.disconnect_all()` in a `finally` block.
- The package exposes low-level building blocks rather than a complete wallet
  application. Transaction fee selection and UTXO selection are application
  responsibilities.
- Lightwalletd is used for ZEC; ZEC testnet endpoints are connectivity-only
  and do not provide testnet wallet/signing support.

## Example files

See the [examples directory](../examples/). The connection, subscription, and
broadcast examples require live network services. Address/key utilities and
coin configuration validation run locally.
