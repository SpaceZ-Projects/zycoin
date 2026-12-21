# Keystores and BIP44

Keystore helpers live in `zycoin.keystore`. Pass a `CoinConfig` to constructors
and helper functions when using any coin other than BTCZ. ZyCoin supports
mainnet configurations only.

## BIP44

`bip44_derivation(account_id, coin, bip43_purpose=44)` returns
`m/<purpose>'/<coin type>'/<account>'`. For example:

```python
from zycoin.coin_loader import get_coin
from zycoin.keystore import bip44_derivation

print(bip44_derivation(0, get_coin("ltc")))  # m/44'/2'/0'
print(bip44_derivation(0, get_coin("btc")))  # m/44'/0'/0'
```

The selected coin is required. `from_bip39_seed(mnemonic, passphrase,
derivation, coin=...)` derives the path you supply; it does not choose an
account path automatically. `xtype_from_derivation` currently rejects BIP49
and BIP84 purposes; use the standard P2PKH-compatible BIP44 purpose supported
by the implementation.

## BIP39 wallet example

Set `ZYCOIN_BIP39_MNEMONIC` and optionally `ZYCOIN_BIP39_PASSPHRASE` in your
environment. Never put a real seed in source control, a command line, or logs.
This local example does not connect to a network.

```python
import os
from zycoin import crypto
from zycoin.coin_loader import get_coin
from zycoin.keystore import (
    bip39_is_checksum_valid,
    bip44_derivation,
    from_bip39_seed,
)

coin = get_coin("ltc")
mnemonic = os.environ["ZYCOIN_BIP39_MNEMONIC"]
valid_checksum, valid_words = bip39_is_checksum_valid(mnemonic)
if not (valid_checksum and valid_words):
    raise ValueError("The supplied BIP39 phrase is invalid")

path = bip44_derivation(0, coin)
keystore = from_bip39_seed(
    mnemonic,
    os.environ.get("ZYCOIN_BIP39_PASSPHRASE", ""),
    path,
    coin=coin,
)
receive_pubkey = keystore.derive_pubkey(for_change=0, n=0)
receive_address = crypto.public_key_to_p2pkh(
    bytes.fromhex(receive_pubkey),
    coin,
)
print("Derivation:", path + "/0/0")
print("Receive address:", receive_address)
```

`bip39_is_checksum_valid` returns `(checksum_valid, wordlist_valid)` and uses
the bundled English word list. Keep the mnemonic and xprv secret.

## Electrum-style mnemonic seeds

`Mnemonic()` loads the English word list by default. Its `make_seed()` method
creates an Electrum-style seed; `seed_type()` classifies it. This is distinct
from BIP39. `from_seed(seed, passphrase, is_p2sh, coin=...)` consumes this
library's seed formats and builds an Electrum-style BIP32 keystore; it does not
automatically apply the BIP44 account path above.

## Keystore API

- `Imported_KeyStore(data, coin=...)`: imported WIF keys. Use
  `import_privkey(wif, password)` and `get_private_key(pubkey, password)`.
- `BIP32_KeyStore(data, coin=...)`: deterministic BIP32 keys. Useful methods
  include `derive_pubkey(for_change, n)`, `get_master_public_key()`,
  `get_private_key(sequence, password)`, `dump()`, and password-management
  methods.
- `Old_KeyStore(data, coin=...)`: legacy Electrum seed/master-public-key
  format. This legacy path is BTCZ-defaulted by `from_old_mpk`; use the
  explicitly coin-aware BIP32 path for other coin formats.
- `load_keystore(storage, name, coin=...)`: load the stored keystore record
  using its `"type"` discriminator.
- `from_private_key_list(text, coin=...)`, `from_xpub(xpub, coin=...)`,
  `from_xprv(xprv, coin=...)`, and `from_master_key(text, coin=...)` are
  convenience constructors.

`dump()` can contain a seed or private extended key. Treat its return value as
secret wallet data; do not print it or commit it.

For address and WIF conversion, see [Cryptography](cryptography.md). For
transaction signing, see [Transactions](transactions.md).

Ledger keystores are a separate optional hardware API under
`zycoin.hardware.ledger`; they derive public keys and request device signing
without loading private keys into the host. Supported app/coin/profile
combinations are listed in [Ledger hardware support](ledger-hardware.md).
