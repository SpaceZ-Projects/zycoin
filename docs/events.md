# Events, callbacks, and notifications

Both clients expose `on_status`, `on_block_events`, and `on_address_events`
callback attributes. Set a synchronous function or an `async def` function.
Direct client callbacks receive the client's data; manager callbacks are
coin-scoped and normalized as described below.

## Direct client callback shapes

| Callback | Argument |
|---|---|
| `on_status` | A string such as `"connecting"`, `"connected"`, `"reconnecting"`, or `"disconnected"`. |
| `on_block_events` | `{"block": {"hash": "<block hash>"}}`. |
| `on_address_events` | `{"tx": {"address": "<address>", "txid": "<transaction id>"}}` for Electrum mempool notifications; Bitcore forwards the service's address transaction object under `"tx"`. |

Electrum header subscriptions provide an initial height/hex result and later
header notifications. An address script-hash update triggers a mempool lookup
and emits transaction IDs found there. Bitcore subscribes to block events and
`bitcoind/addresstxid` address events.

## Manager callbacks

The manager wraps status events as:

```python
{"coin": "btcz", "status": "connected"}
```

Block events are delivered as `{"block": {"hash": "...", "coin": "btcz"}}`.
Address events are delivered as `{"tx": {"txid": "...", "coin": "btcz", ...}}`.
Each coin has independent status state.

The manager deduplicates status transitions and keeps a bounded in-memory
notification cache (10,000 identities). Block identity is the block hash;
transaction identity is the transaction ID and address, scoped by coin. The
cache is process-local, not persistent delivery deduplication. Direct client
callbacks do not use the manager's deduplication cache.

Callback exceptions are logged and do not crash the manager's reader loop.
Keep handlers short; for slow work, enqueue the event with
`asyncio.Queue.put_nowait()` and process it in a separate task.

## Working monitor pattern

**Live network required.** Enter an address for the coin you choose.

```python
import asyncio
from zycoin.manager import ClientManager


async def main():
    manager = ClientManager()
    manager.on_status = lambda event: print("status:", event)
    manager.on_block_events = lambda event: print("block:", event)
    manager.on_address_events = lambda event: print("address:", event)
    client = manager.add("btcz")

    try:
        client = await manager.connect("btcz")
        await client.subscribe_headers()
        await client.subscribe_address("YOUR_BTCZ_MAINNET_ADDRESS")
        await asyncio.Event().wait()
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
```

Synchronous callbacks are invoked on the event loop; do not perform blocking
I/O in them. Asynchronous callbacks are awaited. Manager status callback
arguments are dictionaries, unlike the direct clients' status strings.

For client-specific subscribe/unsubscribe methods, see
[Electrum](electrum.md) and [Bitcore](bitcore.md).
