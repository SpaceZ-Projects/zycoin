# Transparent transaction construction and signing

ZyCoin exposes `TransatcionInput`, `TransatcionOutput`,
`UnsignedTransaction`, `SignedTransaction`,
`create_unsigned_transaction`, `sign_transaction`,
`verify_transaction_signatures`, and `zip243_signature_hash`.

The supported signing configurations are BTCZ, FLUX, ZCL, and ZER mainnet
P2PKH with an Overwintered version-4 transaction, ZIP-243, each network's
configured consensus branch ID and maximum money, compressed BIP-44 keys, and
`SIGHASH_ALL`. Their transaction, upgrade, signature-hash, and amount
parameters are linked to upstream source files in each coin definition.
Construction and signing fail closed when the requested network lacks
verified signing, derivation, or address parameters. Other coin/network
signing combinations are explicitly unsupported.

The retained upstream ZIP-243 reference fixture covers ten signature-hash
cases. Synthetic transaction tests cover construction, signing, verification,
and tamper rejection. No independent complete signed-transaction vector or
live wallet comparison is claimed.

The builder does not select UTXOs, estimate fees, generate change, create
shielded bundles, or broadcast transactions. The caller must verify UTXO data,
calculate fees, and protect signed raw transactions.

See the [user guide](../docs/USER_GUIDE.md#transparent-transaction-construction-and-signing)
and [`tests/fixtures/zip243_reference.json`](../tests/fixtures/zip243_reference.json).
