# Events, callbacks, and notifications

Electrum, Bitcore, Lightwalletd, and `ClientManager` support asynchronous
status and notification handling. Callbacks may be synchronous or `async def`;
callback exceptions are logged and do not terminate the client reader loop.

## Normalized manager events

Use `add_event_listener()` for a common event envelope across protocols:

```python
manager.add_event_listener("status", lambda event: print("status:", event))
manager.add_event_listener("block", lambda event: print("block:", event["block"]))
manager.add_event_listener(
    "transaction",
    lambda event: print("transaction:", event["transaction"]),
)
```

Event types are `"status"`, `"block"`, and `"transaction"`. Events include
`coin`, `network`, `event_type`, `timestamp`, and `metadata`, plus a payload
field appropriate to the type:

- `status`: `status`, such as `"connecting"`, `"connected"`, or
  `"disconnected"`.
- `block`: `block`, with the notification's block metadata.
- `transaction`: `transaction`, with fields such as `txid`, address,
  confirmation state, and height when known.

The manager deduplicates events in a bounded in-memory cache (10,000
identities). This is not persistent delivery deduplication. Listener callbacks
run on the event loop; enqueue slow work rather than blocking it.

## Legacy callback attributes

The callback attributes `on_status`, `on_block_events`, and
`on_address_events` remain available for compatibility. Direct client
callbacks and manager callbacks retain their older, smaller payload shapes:

| Callback | Direct client argument | Manager argument |
|---|---|---|
| `on_status` | Status string | `{"coin": "...", "status": "connected"}` |
| `on_block_events` | `{"block": {"hash": "..."}}` (hash may be absent for some protocols) | `{"block": {"hash": "...", "coin": "..."}}` |
| `on_address_events` | `{"tx": {"address": "...", "txid": "..."}}` or protocol transaction data | `{"tx": {"txid": "...", "coin": "...", ...}}` |

Use normalized event listeners for new code. Manager callback exceptions are
logged; the manager's event cache and notification cache are process-local.

## Subscriptions

Subscribe using `ClientManager` so unsupported protocol operations raise
`ClientCapabilityError` rather than silently doing nothing:

```python
await manager.subscribe_headers("btcz")
await manager.subscribe_address("btcz", "YOUR_BTCZ_MAINNET_ADDRESS")
```

Electrum and Bitcore use their service subscription mechanisms. Lightwalletd
uses block and mempool streams, then filters transparent transactions against
subscribed addresses client-side; it is not a server-side per-address push
subscription. Notifications are advisory and do not validate that an output
is still unspent.

See [Lightwalletd](lightwalletd.md), [Electrum](electrum.md), and
[Bitcore](bitcore.md) for protocol-specific behavior.

## Long-running monitor

**Live network required.** Provide an address valid for the selected mainnet
coin. ZEC uses Lightwalletd; other coin protocol availability depends on the
coin configuration.

```python
import argparse
import asyncio
from zycoin.manager import ClientManager


async def main(coin, address):
    manager = ClientManager()
    manager.add_event_listener("status", lambda event: print("status:", event))
    manager.add_event_listener("block", lambda event: print("block:", event))
    manager.add_event_listener(
        "transaction",
        lambda event: print("transaction:", event["transaction"]),
    )
    manager.add(coin)

    try:
        await manager.connect(coin)
        await manager.subscribe_headers(coin)
        await manager.subscribe_address(coin, address)
        await asyncio.Event().wait()
    finally:
        await manager.disconnect_all()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("coin", help="coin ID, for example btcz or zec")
    parser.add_argument("address", help="mainnet address for that coin")
    args = parser.parse_args()
    try:
        asyncio.run(main(args.coin, args.address))
    except KeyboardInterrupt:
        pass
```
