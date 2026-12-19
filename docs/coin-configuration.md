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

The loader requires all fields; missing and unknown fields are rejected.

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

The JSON schema does not include testnet or network profiles. Values are
validated for structure and type, not for consensus correctness or live service
availability.

Litecoin's JSON lists only verified TCP/SSL ports shared by all selected
servers. Litecoin Core defines a Bech32 HRP (`ltc`), but `CoinConfig` does not
store it because the current address helpers implement Base58Check only. LTC's
`BRANCH_ID` is zero and unused because its transaction format is not
Overwintered.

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
