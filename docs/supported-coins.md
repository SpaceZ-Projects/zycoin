# Supported coins

The JSON files linked below are the authoritative configuration source. Tables
summarize the current bundled values; consult the JSON again before depending on
a server or endpoint because availability can change.

All entries are **mainnet-only**. Address and key operations require the
selected `CoinConfig`; address validation alone does not establish that a chain
supports every transaction feature.

| ID | Name / symbol | BIP44 coin type | Electrum servers and configured ports | Bitcore API |
|---|---|---:|---|---|
| `btcz` | BitcoinZ / BTCZ | 177 | `electrum1.btcz.rocks`, `electrum2.btcz.rocks`, `electrum4.btcz.rocks`; TCP 50001, SSL 50002, WebSocket TLS 50004 | `https://explorer.btcz.rocks/api/` |
| `flux` | Flux / FLUX | 19167 | `electrumx.runonflux.io`, `electrumx2.runonflux.io`; TCP 50001, SSL 50002, WebSocket TLS 50004 | `https://explorer.runonflux.io/api/` |
| `zer` | Zero / ZER | 323 | No Electrum hosts configured | `https://insight.zerocurrency.io/insight-api-zero/` |
| `zerc` | ZeroClassic / ZERC | 133 | No Electrum hosts configured | `https://insight.zeroclassic.org/api/` |
| `kmd` | Komodo / KMD | 141 | `electrum1.cipig.net`, `electrum2.cipig.net`; TCP 10001, SSL 20001; no Electrum WebSocket port | `https://kmdexplorer.gleec.com/insight-api-komodo/` |
| `ltc` | Litecoin / LTC | 2 | `electrum.ltc.xurious.com`, `backup.electrum-ltc.org`, `ltc.aftrek.org`; TCP 50001, SSL 50002; no Electrum WebSocket port | Not configured |

Configuration files:

- [BTCZ](../src/coins/btcz.json)
- [FLUX](../src/coins/flux.json)
- [ZER](../src/coins/zer.json)
- [ZERC](../src/coins/zerc.json)
- [KMD](../src/coins/kmd.json)

## Compatibility notes

- The address prefixes, WIF prefixes, extended-key headers, BIP44 index, and
  transaction format are coin-specific JSON metadata.
- BTCZ, FLUX, ZER, ZERC, and KMD use the configured transparent transaction
  format in `Transaction`. KMD is configured for the current Sapling-era v4
  transparent format. Shielded note construction/spending is not a supported
  wallet operation.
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
  and standard legacy P2PKH signing. Witness/SegWit transaction handling and
  MWEB transactions are not implemented. Litecoin has no Overwinter branch ID;
  the required `BRANCH_ID` field is zero and unused for LTC.
- The KMD explorer's REST API is distinct from its Explorer page URL. API and
  real-time subscription support can vary; see [Bitcore](bitcore.md).
- BIP44 coin type is not itself a complete wallet derivation. Use the
  [keystore guide](keystore.md) and pass a coin config explicitly.

## Client choices

`ClientManager.add(coin)` uses the transports present in that coin's JSON. When
a Bitcore API exists, it can participate in fallback. Use
`ClientManager.add(coin, "bitcore")` to start with Bitcore, or specify an
Electrum manager protocol (`"tcp"`, `"ssl"`, or `"wss"`) to put it first.
`"wss"` is only meaningful for coins with a `w` port and Electrum hosts.

See [ClientManager](client-manager.md), [Electrum](electrum.md), and
[Bitcore](bitcore.md) for lifecycle and method details.
