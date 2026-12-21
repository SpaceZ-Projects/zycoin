# Coin configuration

Coin metadata is loaded from JSON files under `src/coins/` (or the installed
package's corresponding `coins/` directory). The files are the only maintained
source for names, symbols, prefixes, transports, endpoints, BIP44 indexes, and
transaction metadata.

## API

```python
from zycoin.coin_loader import COINS, CoinConfig, get_coin, load_coins

coin = get_coin("KMD")
assert isinstance(coin, CoinConfig)
print(coin.DEFAULT_PORTS)
print(tuple(COINS))
```

- `load_coins(directory=None)` discovers JSON files and returns an immutable
  mapping indexed by lowercase ID. Without a directory argument, it resolves
  the package-relative `coins/` path, not the current working directory.
- `get_coin(coin_id)` resolves an ID case-insensitively from the bundled
  registry; unknown IDs raise `ValueError`.
- `COINS` is the package registry. `CoinConfig` is a frozen dataclass; its
  nested port/header mappings are read-only and `SERVERS` is a tuple.
- Loading a custom directory returns a separate mapping; it does not mutate
  `COINS` or make custom IDs available to `get_coin()`/`ClientManager`.

## Required JSON fields

The loader requires all core fields; missing and unknown fields are rejected.
`LIGHTWALLETD_SERVERS` and `LIGHTWALLETD_TESTNET_SERVERS` are optional
transport fields.

| Field | JSON representation |
|---|---|
| `ID`, `NAME`, `SYMBOL` | Strings; IDs normalize to lowercase. |
| `BIP44_COIN_TYPE`, `WIF_PREFIX`, `BRANCH_ID`, `TX_VERSION` | Non-boolean integers in the supported ranges. |
| `ADDRTYPE_P2PKH`, `ADDRTYPE_P2SH` | Even-length hexadecimal strings (one or two bytes). |
| `DEFAULT_PORTS` | Non-empty object; any supported subset of string port keys `t`, `s`, `w`. |
| `SERVERS` | Array of unique host strings; empty is allowed. |
| `EXPLORER`, `BITCORE_API` | Absolute HTTP(S) URL strings; `BITCORE_API` may be `""` when none is verified. |
| `BITCORE_SOCKET_PATH` | Absolute path beginning and ending with `/`. |
| `XPUB_HEADERS`, `XPRV_HEADERS` | Non-empty objects of unique 32-bit integer headers. |
| `OVERWINTERED` | Boolean. |
| `VERSION_GROUP_ID` | Integer when Overwintered, otherwise `null`. |
| `LIGHTWALLETD_SERVERS` | Optional array of unique `{host, port, tls}` records; ports are integers and TLS is boolean. |
| `LIGHTWALLETD_TESTNET_SERVERS` | Optional separate array of unique `{host, port, tls}` testnet endpoints; it does not define testnet coin or wallet parameters. |

Coin metadata and address/transaction parameters remain mainnet-only; the
schema has no testnet derivation or transaction profile. ZEC alone has a
separate `LIGHTWALLETD_TESTNET_SERVERS` list for explicitly selected,
connectivity-only testing. `TESTNET` flags and network-profile abstractions
remain invalid. Values are validated for structure and type, not for consensus
correctness or live service availability.

Litecoin's JSON lists only verified TCP/SSL ports shared by all selected
servers. Litecoin Core defines a Bech32 HRP (`ltc`), but `CoinConfig` does not
store it because the current address helpers implement Base58Check only. LTC's
`BRANCH_ID` is zero and unused because its transaction format is not
Overwintered.

Bitcoin's JSON uses mainnet P2PKH/P2SH prefixes `00`/`05`, WIF prefix `128`,
standard `xpub`/`xprv` headers, and BIP44 coin type `0`. The configured
Electrum hosts share SSL port `50002`; the current schema cannot represent
different ports per host, so candidates on ports `52002` and `60002` are
omitted. BTC's `BRANCH_ID` is zero and unused for its non-Overwintered
transaction format.

ZERC uses BIP44 coin type `1333`. ZEC has a separate mainnet configuration with
BIP44 coin type `133` and transparent Lightwalletd endpoints. The ZEC
`BRANCH_ID` is not stable configuration: consensus selects it by block height,
so signing uses the connected server's active branch ID only for the next block
and refuses a scheduled upgrade boundary.

Lightwalletd is gRPC and must not be encoded in `DEFAULT_PORTS` or `SERVERS`,
which represent Electrum. ZEC uses separate `LIGHTWALLETD_SERVERS` and
`LIGHTWALLETD_TESTNET_SERVERS` lists; each entry contains `host`, integer
`port`, and boolean `tls`. `ClientManager.add("zec")` selects mainnet, while
testnet requires explicit `network="testnet"` and can only fail over to
testnet endpoints.

## Adding a coin

1. Verify mainnet address/P2SH/WIF prefixes, extended-key headers, BIP44 index,
   transaction version/group/branch rules, and any chain-specific signing
   behavior against authoritative sources and known vectors.
2. Verify each Electrum host and each listed transport independently. Omit
   unsupported transport keys. Do not infer an Electrum WebSocket port from
   a Bitcore Socket.IO endpoint.
3. Configure `BITCORE_API` only after verifying the routes and event protocol
   expected by `BitcoreClient`; otherwise set it to `""`.
4. Add one strict JSON file and run the test suite, crypto/transaction vectors,
   and package build/install checks.
5. Add application support tests before advertising the new coin.

Adding a JSON file makes the loader aware of metadata; it does not prove that
the runtime supports that chain's protocol, key format, or transaction rules.

See the [example](../examples/custom_coin_configuration.py) for loading and
validating a separate directory without modifying the global registry.
