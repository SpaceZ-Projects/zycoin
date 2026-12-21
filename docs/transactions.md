# Transactions

`zycoin.transaction.Transaction` is a low-level transparent transaction
parser, serializer, and signer. It does not choose UTXOs, recipients, fees,
change addresses, or a consensus upgrade height. Pass the selected coin in the
constructor, `from_io`, `deserialize`, and any static helper that accepts
`coin`.

The class does not fetch UTXOs or prove that a supplied input is unspent. Before
signing, verify each outpoint against its complete previous transaction,
confirm the referenced output's value and script/address, validate ownership,
and check that the outpoint remains unspent using an appropriate source.
`Transaction.get_fee()` only subtracts output value from input value; it does
not decide whether a fee is adequate or safe.

## Create and sign

The runnable [transaction example](../examples/transaction_creation_and_signing.py)
is a software-signing example for BTC, BTCZ, and LTC legacy P2PKH. It reads a
private key, complete previous transaction, output index, destination, and
amount from environment variables. It verifies the previous transaction ID
and selected P2PKH output against the key-derived address before signing. Its
optional broadcast path additionally checks that the configured Electrum
server reports the outpoint as unspent. This is not a Ledger example or a
complete wallet policy; do not use it as a production transaction builder.

For a P2PKH input, `Transaction.from_io()` expects fields such as:

- `"type": "p2pkh"`, `"num_sig": 1`
- `"x_pubkeys"` and `"pubkeys"` lists containing serialized public key hex
- `"signatures": [None]`
- `"address"`, `"prevout_hash"` (display-order transaction ID),
  `"prevout_n"`, `"sequence"`, and `"value"` in the coin's smallest unit

Outputs are `(output_type, destination, amount)` tuples. `TYPE_ADDRESS` is
defined in `zycoin.crypto`.

```python
from zycoin import crypto
from zycoin.coin_loader import get_coin
from zycoin.transaction import Transaction

coin = get_coin("ltc")
# Populate inputs only after verifying their previous transactions and outputs.
tx = Transaction.from_io(inputs, outputs, coin=coin)
tx.sign({public_key_hex: (private_key_bytes, True)})
raw_hex = tx.serialize()
txid = tx.txid()
```

The code above is a construction outline, not sufficient UTXO validation.
`txid()` returns `None` until all inputs are complete. Use `ClientManager` or
the selected direct client to broadcast a signed transaction through its
configured protocol; ZEC uses Lightwalletd rather than Electrum or Bitcore.

## Ledger profiles

Ledger signing is narrower than the low-level transaction model. The exact
registered profiles are also listed in [supported coins](supported-coins.md).

| Coin | Ledger transaction requirements |
|---|---|
| BTC | Bitcoin mainnet, BIP44 coin type `0`, legacy non-witness single-signature P2PKH v1/v2, `SIGHASH_ALL`, compatible Bitcoin app. |
| LTC | Litecoin mainnet, BIP44 coin type `2`, legacy non-witness single-signature P2PKH v1/v2, complete verified non-witness previous transactions, `SIGHASH_ALL`, official Litecoin app 2.4.15 or newer. |
| BTCZ | BitcoinZ mainnet, BIP44 coin type `177`, transparent v4 P2PKH, `SIGHASH_ALL`, matching Zcash app with BTCZ APDU extension. |
| ZEC | Zcash mainnet, BIP44 coin type `133`, transparent Sapling v4 P2PKH, ZIP-243, explicit supported branch ID, `SIGHASH_ALL`, matching Zcash app with ZEC APDU extension. |

BTC/LTC Ledger adapters reject witness/SegWit, P2SH, Taproot, multisig, and
other unlisted profiles; LTC also excludes MWEB. BTCZ/ZEC shielded signing is
not implemented. ZEC v5/v6 transactions and unsupported branch IDs are
rejected. Emulator validation does not establish physical-device, USB/HID,
live-network, or broadcast compatibility. See [Ledger hardware support](ledger-hardware.md).

ZEC's `ZecLedgerKeyStore.sign_transaction()` requires an explicit `branch_id`
for the intended inclusion height. The network client obtains the branch for
the server-reported next block and refuses a scheduled upgrade boundary or
inconsistent server heights. Do not copy BTCZ's configured branch ID into ZEC.
ZIP-317 fees use the Lightwalletd fee interface and are not Bitcoin-style
per-kilobyte rates.

## Coin-specific serialization

`CoinConfig` determines legacy versus Overwintered transaction headers,
version, version-group ID, and other coin parameters. Do not alter these fields
to imitate another chain. See the JSON files in [`src/coins/`](../src/coins/)
and [coin configuration](coin-configuration.md).

Litecoin uses non-Overwintered legacy serialization, configured default
version 2, and no branch-ID signing. Bitcoin uses non-Overwintered legacy
serialization as well. The BTCZ and ZEC v4 formats are Overwintered; ZEC
signature hashing uses ZIP-243 and a consensus branch ID selected for the
intended inclusion height. ZEC's legacy transaction parser does not provide
ZIP-244 v5+ transaction-ID verification.

The public methods include `Transaction(raw, coin=...)`,
`Transaction.from_io(inputs, outputs, locktime=0, coin=...)`, `update`,
`deserialize`, `inputs`, `outputs`, `serialize(estimate_size=False)`,
`sign(keypairs)`, `update_signatures(raw)`, `is_complete`, `is_final`,
`txid`, `as_dict`, `add_inputs`, `add_outputs`, `get_fee`, `input_value`,
`output_value`, `get_outputs`, `get_output_addresses`, and `has_address`.
The module also provides `deserialize(raw, coin=...)`,
`get_address_from_output_script(script_bytes, coin=...)`, and script parsing
helpers.

## Limitations

- UTXO selection, ownership policy, change selection, and fee-rate policy are
  application responsibilities.
- `Transaction.estimated_size()` and methods that serialize with
  `estimate_size=True` have an implementation issue for incomplete
  transactions; do not rely on them for fee selection.
- `get_outputs()` converts public-key outputs using the transaction's selected
  coin configuration.
- Transparent transaction handling does not mean shielded Sapling note
  creation or spending is implemented.
