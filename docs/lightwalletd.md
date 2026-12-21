# Lightwalletd client

ZEC uses the asynchronous `grpc.aio` client registered by
`ClientManager.add("zec")`. Mainnet remains the default. Mainnet endpoints are
configured separately from Electrum in `LIGHTWALLETD_SERVERS`; the host list
is a set of TLS candidates, not a live availability guarantee.

On connection, ZyCoin requires `chainName == "main"` and
`taddrSupport == true`. The client exposes asynchronous methods for latest
block, transparent balance, UTXOs (unary and streaming), transparent address
history, transaction retrieval, fee handling, and transaction broadcasting.
Header and address notifications are supported through Lightwalletd streams;
address matching is performed client-side rather than by a server-side
per-address push subscription.

`GetTaddressBalance` supplies one aggregate zatoshi value, so the normalized
balance leaves `confirmed` and `unconfirmed` as `None` rather than guessing a
split. Before `get_listunspent()` returns a spendable record, it fetches the
previous transaction and checks its txid, output index, amount, script, and
address. Raw streaming UTXOs are marked unverified and must not be used for
signing.

ZEC signing and broadcast are limited to transparent P2PKH v4 transactions
using ZIP-243. The client obtains the current branch ID from `GetLightdInfo`
for the next block and refuses a scheduled upgrade boundary or inconsistent
server heights. The bundled `BRANCH_ID` snapshot is not used as a fallback.
`GetStandardFee` supplies ZIP-317's marginal fee; transparent v4 transaction
fees use ZIP-317 logical-action sizing. If the RPC is `UNIMPLEMENTED`, a fee
is unavailable and the client does not substitute a Bitcoin per-kilobyte fee.

Before broadcasting, the client fetches each previous transaction and verifies
the referenced output, P2PKH ownership, SIGHASH_ALL encoding, and ZIP-243
signature. Transactions whose verified inputs are less than their outputs are
rejected.

Shielded transaction construction/signing and v5+ signing are unsupported.
The current transaction parser cannot compute ZIP-244 txids, so UTXOs whose
previous transaction uses v5+ fail closed during verification. The configured
servers are not contacted by the automated test suite.

## Address and header event subscriptions

`subscribe_headers()` enables block events. `subscribe_address(address)`
validates a mainnet transparent address and enables client-side transaction
filtering against the Lightwalletd mempool and compact-block streams. Subscribe
through `ClientManager` to keep the event API protocol-independent:

```python
import asyncio
from zycoin.manager import ClientManager


async def main():
    manager = ClientManager()
    manager.add_event_listener(
        "transaction",
        lambda event: print("ZEC transaction:", event["transaction"]),
    )
    manager.add_event_listener(
        "block",
        lambda event: print("ZEC block:", event["block"]),
    )
    manager.add("zec")
    try:
        await manager.connect("zec")
        await manager.subscribe_address("zec", "YOUR_ZEC_MAINNET_T_ADDRESS")
        await manager.subscribe_headers("zec")
        await asyncio.Event().wait()
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    asyncio.run(main())
```

The `transaction` event identifies the matching address and txid and indicates
whether it was confirmed; mempool events may include raw transaction hex.
Header events include block metadata. These notifications are not a substitute
for querying and validating a UTXO before signing.
`unsubscribe_address()` and `unsubscribe_headers()` stop their respective
subscriptions without closing other active subscriptions.

The protobuf definitions are pinned to Lightwallet Protocol commit
`d55cc63862997b30783f5c668c4de3225c0119d9`; generation tooling is pinned in
`depends/requirements-lightwalletd-codegen.txt`.

## Testnet connectivity

The ZEC JSON keeps testnet endpoints in the separate
`LIGHTWALLETD_TESTNET_SERVERS` list:

- `zcash.mysideoftheweb.com:19067` (TLS)
- `testnet.zec.rocks:443` (TLS)

The Hosh directory identifies both as testnet servers (`chainName == "test"`).
TLS handshakes to both configured endpoints succeeded during validation on
2026-12-20; this does not establish continued availability. Register the
network explicitly:

```python
manager.add("zec", network="testnet")
```

The client validates the reported chain before accepting a connection and
fails over only within the selected network's endpoint list. A mainnet client
rejects testnet servers, and a testnet client rejects mainnet servers. One
ZEC network may be registered per `ClientManager` at a time.

Testnet support is connectivity-only. Mainnet address, WIF, BIP44 and
transaction parameters are not reused: testnet address validation, balance,
UTXO, history, transaction, fee, broadcast, and signing operations raise
`ClientCapabilityError` until dedicated testnet wallet parameters and behavior
are implemented. No Tor endpoints or testnet hardware support are included.

See [ClientManager](client-manager.md),
[coin configuration](coin-configuration.md), and
[supported coins](supported-coins.md).
