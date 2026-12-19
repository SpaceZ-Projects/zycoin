# ZyCoin documentation

Welcome to ZyCoin. The guides describe the implementation shipped by the
package; configuration and method availability can vary by coin and service.
ZyCoin currently supports **mainnet only**.

## Contents

1. [Getting started](getting-started.md)
2. [Supported coins and transports](supported-coins.md)
3. [ClientManager API](client-manager.md)
4. [Electrum client](electrum.md)
5. [Bitcore client](bitcore.md)
6. [Events and callbacks](events.md)
7. [Cryptography and addresses](cryptography.md)
8. [Keystores and BIP44](keystore.md)
9. [Transactions](transactions.md)
10. [Coin configuration](coin-configuration.md)
11. [Errors and troubleshooting](troubleshooting.md)
12. [Runnable examples](../examples/)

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

## Example files

See the [examples directory](../examples/). The connection, subscription, and
broadcast examples require live network services. Address/key utilities and
coin configuration validation run locally.
