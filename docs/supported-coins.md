# Supported coins

The JSON files linked below are the authoritative configuration source. Tables
summarize the current bundled values; consult the JSON again before depending on
a server or endpoint because availability can change.

Coin metadata and wallet parameters are **mainnet-only**. ZEC additionally
lists separate testnet Lightwalletd endpoints for connectivity testing only;
they do not enable testnet address, key, or transaction operations. Address
and key operations require the selected `CoinConfig`; address validation alone
does not establish that a chain supports every transaction feature.

| ID | Name / symbol | BIP44 coin type | Electrum servers and ports | Lightwalletd mainnet TLS endpoints | Lightwalletd testnet TLS endpoints | Bitcore API |
|---|---|---:|---|---|---|---|
| `btc` | Bitcoin / BTC | 0 | `mainnet-0.foundation.xyz`, `electrum.tjader.xyz`, `electrum.direwolfm14.com`; SSL 50002 only | Not configured | Not configured | Not configured |
| `btcz` | BitcoinZ / BTCZ | 177 | `electrum1.btcz.rocks`, `electrum2.btcz.rocks`, `electrum4.btcz.rocks`; TCP 50001, SSL 50002, WebSocket TLS 50004 | Not configured | Not configured | `https://explorer.btcz.rocks/api/` |
| `flux` | Flux / FLUX | 19167 | `electrumx.runonflux.io`, `electrumx2.runonflux.io`; TCP 50001, SSL 50002, WebSocket TLS 50004 | Not configured | Not configured | `https://explorer.runonflux.io/api/` |
| `zer` | Zero / ZER | 323 | No Electrum hosts configured | Not configured | Not configured | `https://insight.zerocurrency.io/insight-api-zero/` |
| `zerc` | ZeroClassic / ZERC | 1333 | No Electrum hosts configured | Not configured | Not configured | `https://insight.zeroclassic.org/api/` |
| `zec` | Zcash / ZEC | 133 | No Electrum hosts configured | `lwd.zcashexplorer.app:9067`, `zec-node.cakewallet.com:443`, `zec.rocks:443`, `na.zec.rocks:443`, `eu.zec.rocks:443`, `eu.zec.stardust.rest:443`, `us.zec.stardust.rest:443` | `zcash.mysideoftheweb.com:19067`, `testnet.zec.rocks:443` | Not configured |
| `kmd` | Komodo / KMD | 141 | `electrum1.cipig.net`, `electrum2.cipig.net`; TCP 10001, SSL 20001; no Electrum WebSocket port | Not configured | Not configured | `https://kmdexplorer.gleec.com/insight-api-komodo/` |
| `ltc` | Litecoin / LTC | 2 | `electrum.ltc.xurious.com`, `backup.electrum-ltc.org`, `ltc.aftrek.org`; TCP 50001, SSL 50002; no Electrum WebSocket port | Not configured | Not configured | Not configured |

Configuration files:

- [BTC](../src/coins/btc.json)
- [BTCZ](../src/coins/btcz.json)
- [FLUX](../src/coins/flux.json)
- [ZER](../src/coins/zer.json)
- [ZERC](../src/coins/zerc.json)
- [ZEC](../src/coins/zec.json)
- [KMD](../src/coins/kmd.json)
- [LTC](../src/coins/ltc.json)

## Ledger capability summary

These are constrained adapter profiles, not blanket support for every
transaction format of a coin. `SUPPORTED` reflects emulator validation; it
does not claim physical-device, USB/HID, live-network, or broadcast testing.
See [Ledger hardware support](ledger-hardware.md) for app identity, target
coverage, adapter details, and validation reports.

| Coin | Status | Validated profile |
|---|---|---|
| BTC | SUPPORTED | Bitcoin mainnet, BIP44 `0`, legacy non-witness single-signature P2PKH v1/v2, `SIGHASH_ALL`, Bitcoin app 2.4.2 or newer. |
| LTC | SUPPORTED | Litecoin mainnet, BIP44 `2`, legacy non-witness single-signature P2PKH v1/v2, complete verified previous transactions, `SIGHASH_ALL`, Litecoin app 2.4.15 or newer. |
| BTCZ | SUPPORTED | BitcoinZ mainnet, BIP44 `177`, transparent v4 P2PKH, `SIGHASH_ALL`, dedicated BTCZ APDU extension in the Zcash app. |
| ZEC | SUPPORTED | Zcash mainnet, BIP44 `133`, transparent Sapling v4 P2PKH, ZIP-243, `SIGHASH_ALL`, explicitly supported consensus branch IDs, dedicated ZEC APDU extension. |
| FLUX, ZER, ZERC, KMD | UNSUPPORTED | No compatible verified Ledger signing implementation is registered. |

Ledger signing does not include BTC/LTC SegWit, P2SH, Taproot, multisig, or
other transaction profiles; LTC also excludes MWEB. BTCZ and ZEC shielded
signing is not supported. ZEC v5/v6 transactions and unsupported branch IDs
are rejected. These limitations are independent of whether the software
address helpers can encode a corresponding address.

## ZEC transparent support

ZEC uses the Lightwalletd gRPC client for transparent address balances, UTXO
retrieval and verification, legacy transaction history/retrieval, and v4
transaction broadcast. Signing is restricted to v4 transparent P2PKH and
requires the dynamic branch ID for the server-reported next block. ZIP-317
fees require `GetStandardFee`; no Bitcoin-style per-kilobyte fee is used.
Server availability is not verified by the bundled candidate list.

ZEC v5+ transaction signing, v5 txid verification, and shielded operations
are unsupported. The Ledger adapter supports only the transparent v4 P2PKH
profile listed above. The client fails closed if a reported UTXO's previous
transaction uses an unsupported v5+ format.

ZEC testnet connectivity must be selected explicitly with
`ClientManager.add("zec", network="testnet")`. The server's `chainName` must
be `test`; mainnet/testnet mismatch is rejected and failover cannot cross
networks. Testnet wallet operations and signing are unavailable.

## Compatibility notes

- The address prefixes, WIF prefixes, extended-key headers, BIP44 index, and
  transaction format are coin-specific JSON metadata.
- BTC uses standard mainnet Base58Check P2PKH (`0x00`) and P2SH (`0x05`)
  addresses, WIF prefix `0x80`, and BIP44 coin type `0`. Its current wallet
  scope is legacy non-witness P2PKH transaction serialization and signing;
  SegWit, Bech32, Taproot, and witness transactions are not supported.
- BTC uses Electrum SSL on port 50002. Its selected hosts share this port; the
  existing schema has one coin-wide port per transport, so endpoints on
  different SSL ports were not added. No TCP or WebSocket transport is
  configured for BTC.
- BTCZ, FLUX, ZER, ZERC, and KMD use the configured transparent transaction
  format in `Transaction`. KMD is configured for the current Sapling-era v4
  transparent format. Shielded note construction/spending is not a supported
  wallet operation.
- ZEC's transparent v4 encoding uses the Sapling ZIP-243 digest and remains
  distinct from v5 ZIP-244 transaction IDs and signature digests. The bundled
  client and transaction model reject v5+ for signing and fail closed when
  previous-transaction integrity cannot be established.
- ZER and ZERC have configured Bitcore APIs but no Electrum server list.
- KMD has Electrum TCP and SSL only. Do not infer an Electrum WebSocket port
  from the Bitcore Socket.IO path.
- LTC is configured for Electrum TCP/SSL only. The selected hosts all share
  ports 50001/50002 because this schema maps each transport to one coin-wide
  port; monitor entries using other ports were omitted.
- LTC supports legacy Base58 P2PKH addresses with prefix `0x30` and P2SH
  addresses using `0x32`. Litecoin Core also defines legacy P2SH prefix
  `0x05`, which the single-prefix `CoinConfig` cannot represent. The verified
  Bech32 HRP is `ltc`, but the address helpers do not implement Bech32, SegWit,
  or MWEB (`ltcmweb`) addresses.
- LTC uses legacy transaction serialization (configured default version 2)
  and standard legacy P2PKH signing. The Ledger adapter is limited to
  non-witness P2PKH transaction versions 1 and 2, verified previous
  transactions, and `SIGHASH_ALL`; witness/SegWit and MWEB transactions are
  not implemented. Litecoin has no Overwinter branch ID; the required
  `BRANCH_ID` field is zero and unused for LTC. Configured P2SH address
  prefixes do not imply P2SH Ledger-signing support.
- The KMD explorer's REST API is distinct from its Explorer page URL. API and
  real-time subscription support can vary; see [Bitcore](bitcore.md).
- BIP44 coin type is not itself a complete wallet derivation. Use the
  [keystore guide](keystore.md) and pass a coin config explicitly.

## Client choices

`ClientManager.add(coin)` uses the transports present in that coin's JSON. ZEC
uses Lightwalletd directly; it does not fall back to Electrum or Bitcore. For
other coins, when a Bitcore API exists, it can participate in fallback. Use
`ClientManager.add(coin, "bitcore")` to start with Bitcore, or specify an
Electrum manager protocol (`"tcp"`, `"ssl"`, or `"wss"`) to put it first.
`"wss"` is only meaningful for coins with a `w` port and Electrum hosts.

See [ClientManager](client-manager.md), [Electrum](electrum.md), and
[Bitcore](bitcore.md) for lifecycle and method details.
