# Cryptography and address utilities

The helpers are in `zycoin.crypto`. Unless a function is explicitly called
with a `CoinConfig`, it uses `DEFAULT_COIN` (BTCZ). Pass `get_coin(...)` for
every non-BTCZ operation; address prefixes can differ in both value and byte
length.

## Address helpers

| Helper | Use |
|---|---|
| `is_address(address, coin=DEFAULT_COIN)` | Return whether the Base58Check address has this coin's P2PKH or P2SH prefix. |
| `b58_address_to_hash160(address, coin=DEFAULT_COIN)` | Return `(prefix_bytes, hash160_bytes)`. |
| `address_to_script(address, coin=DEFAULT_COIN)` | Convert a supported transparent address into its output script hex. |
| `address_to_scripthash(address, coin=DEFAULT_COIN)` | Electrum script hash (SHA-256 of the script, byte-reversed, hex encoded). |
| `public_key_to_p2pkh(public_key, coin=DEFAULT_COIN)` | Derive a P2PKH address from serialized public-key bytes. |
| `hash160_to_p2pkh(hash160, coin=DEFAULT_COIN)` / `hash160_to_p2sh(...)` | Encode a 20-byte hash with the selected address prefix. |
| `script_to_address(script_hex, coin=DEFAULT_COIN)` | Decode a supported output script into a transparent address. |

These are Base58Check transparent-address helpers. They do not provide Bech32
or shielded address support.

For Bitcoin, ZyCoin recognizes standard mainnet P2PKH prefix `0x00` and P2SH
prefix `0x05`, and uses WIF prefix `0x80`. The current address helpers are
Base58Check-only; Bech32, SegWit, and Taproot address formats are not
implemented.

For Litecoin, ZyCoin recognizes P2PKH prefix `0x30` and the configured P2SH
prefix `0x32`. Litecoin Core also has a `0x05` P2SH version, but the current
single-prefix coin model does not recognize it. Litecoin's official Bech32 HRP
is `ltc`; the library does not encode or decode Bech32/SegWit addresses or
MWEB addresses (`ltcmweb`).

## Private and public keys

| Helper | Behavior |
|---|---|
| `public_key_from_private_key(secret_bytes, compressed)` | Serialize the secp256k1 public key as hex. |
| `serialize_privkey(secret, compressed, txin_type, internal_use=False, coin=...)` | Encode WIF using the coin's prefix. Normal exported values include a script-type prefix such as `p2pkh:`. |
| `deserialize_privkey(wif, coin=...)` | Return `(txin_type, secret_bytes, compressed)`. Accepts the library's prefixed form or a standard WIF string. |
| `is_xpub(text, coin=...)` / `is_xprv(text, coin=...)` | Validate an extended key against that coin's configured headers. |
| `serialize_xpub(...)`, `serialize_xprv(...)`, `deserialize_xpub(...)`, `deserialize_xprv(...)` | Work with extended keys and configured header mappings. |
| `bip32_root(seed_bytes, xtype, coin=...)` | Return `(xprv, xpub)` for the BIP32 root. |
| `bip32_private_derivation(xprv, branch, sequence, coin=...)` | Derive and return `(xprv, xpub)` for a path. |
| `bip32_public_derivation(xpub, branch, sequence, coin=...)` | Derive an extended public key. Hardened derivation is not possible from an xpub. |
| `xpub_from_xprv(xprv, coin=...)` | Derive an xpub from an xprv. |
| `pubkey_to_address(txin_type, pubkey, coin=...)` | Supports `"p2pkh"`; other script types raise `NotImplementedError`. |

There are also lower-level Base58Check, hash, byte/hex, compact-integer, script
push, AES, and password-encoding helpers in `zycoin.crypto`. They are primitives,
not a high-level wallet API. Do not use the password/AES helpers as a general
purpose encryption design.

## Local key example

This makes a **throwaway** key in memory; it is not a wallet backup and must not
be used for funds. It requires no network connection.

```python
from ecdsa import SECP256k1, SigningKey
from zycoin import crypto
from zycoin.coin_loader import get_coin

coin = get_coin("kmd")
secret = SigningKey.generate(curve=SECP256k1).to_string()
public_key = bytes.fromhex(crypto.public_key_from_private_key(secret, True))
address = crypto.public_key_to_p2pkh(public_key, coin)
wif = crypto.serialize_privkey(secret, True, "p2pkh", coin=coin)

assert crypto.is_address(address, coin)
txin_type, decoded_secret, compressed = crypto.deserialize_privkey(wif, coin)
assert (txin_type, decoded_secret, compressed) == ("p2pkh", secret, True)

# Avoid printing or storing a generated secret/WIF.
print("KMD address:", address)
```

`crypto.verify_message(address, signature_bytes, message_bytes)` and
`EC_KEY.sign_message(...)` use a hardcoded BTCZ signed-message magic value.
They are not coin-parameterized; do not use them to claim message-signature
compatibility for other coins.

For wallet derivation and encrypted keystore storage, see
[Keystores and BIP44](keystore.md). For raw transactions, see
[Transactions](transactions.md).
