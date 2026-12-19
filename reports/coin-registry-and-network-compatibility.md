# Coin registry and network compatibility

The registry dynamically loads coin definitions from `src/coins/*.json`.
ZyCoin 2.0 configurations contain transparent address serialization, BIP-44
derivation, Electrum and Bitcore client settings, and optional transparent
transaction-signing parameters. The schema rejects retired Sapling and
Lightwalletd configuration sections rather than silently accepting them.

There are eight coin definitions and nine configured networks in this
checkout. Their client availability and verification status vary. A configured
network or endpoint is not evidence that its parameters or service behavior
have been independently verified.

The regression tests validate registry discovery, transparent-only config
shape, verified BIP-44 configuration, wallet record handling, Electrum/Bitcore
manager selection, and ZIP-243 transparent transaction signing. See the
[user guide](../docs/USER_GUIDE.md#coin-and-network-configuration) for usage.
