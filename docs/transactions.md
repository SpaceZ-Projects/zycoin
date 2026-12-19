# Transactions

`zycoin.transaction.Transaction` is a low-level transparent transaction
serializer and signer. It does not choose UTXOs, recipients, fees, or change
addresses for you. Supply the selected coin in the constructor, `from_io`,
`deserialize`, and any static helper that accepts `coin`.

## Create and sign

The complete example is [`transaction_creation_and_signing.py`](../examples/transaction_creation_and_signing.py).
It takes a private key, real previous output, recipient, and amount from
environment variables. The previous output must actually belong to the key;
never broadcast a template with placeholder inputs.

Each input is a dictionary containing fields required by its input type. For a
P2PKH input, use:

- `"type": "p2pkh"`, `"num_sig": 1`
- `"x_pubkeys"` and `"pubkeys"` lists containing the serialized public key hex
- `"signatures": [None]`
- `"address"`, `"prevout_hash"` (32-byte transaction hash hex),
  `"prevout_n"`, `"sequence"`, and `"value"` in satoshis

Outputs are `(output_type, destination, amount_satoshis)` tuples. The
`TYPE_ADDRESS` output type is defined in `zycoin.crypto`.

```python
from zycoin import crypto
from zycoin.coin_loader import get_coin
from zycoin.transaction import Transaction

coin = get_coin("btcz")
# Construct the input and outputs from verified UTXO/key data.
tx = Transaction.from_io(inputs, outputs, coin=coin)
tx.sign({public_key_hex: (private_key_bytes, True)})
raw_hex = tx.serialize()
txid = tx.txid()
```

The public methods include `Transaction(raw, coin=...)`,
`Transaction.from_io(inputs, outputs, locktime=0, coin=...)`, `update`,
`deserialize`, `inputs`, `outputs`, `serialize(estimate_size=False)`,
`sign(keypairs)`, `update_signatures(raw)`, `is_complete`, `is_final`,
`txid`, `as_dict`, `add_inputs`, `add_outputs`, `get_fee`, `input_value`,
`output_value`, `get_outputs`, `get_output_addresses`, and `has_address`.
The module also provides `deserialize(raw, coin=...)`,
`get_address_from_output_script(script_bytes, coin=...)`, and script parsing
helpers.

`get_fee()` returns input value minus output value; it does not calculate an
appropriate fee. `txid()` returns `None` until the transaction is complete.
Broadcast only a signed transaction with real inputs and outputs, using
`await electrum_client.broadcast(raw_hex)` or
`await bitcore_client.broadcast(raw_hex)`.

## Chain-specific metadata

The `CoinConfig` selects legacy versus Overwintered transaction headers,
version, version-group ID, and the branch ID used for signatures. Do not
manually change these fields to imitate another chain. See the JSON files in
[`src/coins/`](../src/coins/) and
[supported coins](supported-coins.md).

Litecoin is configured as a non-Overwintered transaction with default version
2 and no branch-ID signing. The tested implementation path serializes and
signs legacy P2PKH inputs with the standard legacy SIGHASH_ALL algorithm.
Litecoin Core also supports SegWit witness transactions and MWEB extensions;
ZyCoin does not serialize/sign those formats, so this is not full Litecoin
transaction-format coverage.

## Limitations

- No automatic coin selection, change output, fee calculation, or signing
  policy is provided.
- `Transaction.estimated_size()` and methods that serialize with
  `estimate_size=True` have an implementation issue for incomplete transactions;
  do not rely on them for fee selection.
- `get_outputs()` converts public-key outputs using the default BTCZ config.
  Prefer address outputs and pass the correct coin when converting scripts.
- Transparent transaction handling does not mean shielded Sapling note creation
  or spending is implemented.
