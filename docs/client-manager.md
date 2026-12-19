# ClientManager

`zycoin.manager.ClientManager` stores one active client per coin ID. It routes
status and notification callbacks, serializes connection/protocol changes per
coin, and tries configured alternatives when a connection attempt fails.
Register each coin once; a later `add` for the same ID returns the existing
client rather than creating a second one.

## Public API

| Member | Behavior |
|---|---|
| `ClientManager()` | Create an empty manager. |
| `add(coin, protocol=None)` | Resolve a packaged coin and register/return its initial client. `protocol` can be `None`, `"bitcore"`, `"tcp"`, `"ssl"`, or `"wss"`. |
| `get(coin)` / `manager[coin]` | Return the registered client; raises `ValueError` if the coin is not registered. |
| `get_protocol(coin)` | Return `"bitcore"` or the active Electrum protocol. |
| `connect(coin)` | Connect using configured fallback order and return the active client. |
| `connect_all()` | Attempt all registered connections concurrently; individual failures are logged, not raised to the caller. |
| `switch(coin)` | Try an alternative configured protocol, then close the old client after a successful switch. Raises `ConnectionError` if no alternative succeeds. |
| `reconnect(coin)` | Reconnect the active client, falling back through configured protocols if reconnect fails. |
| `disconnect(coin)` | Close one client; it remains registered. |
| `disconnect_all()` | Close all clients; raises `RuntimeError` if one or more closes fail. |
| `is_connected(coin=None)` | With a coin, report that client's state; without one, return whether any registered client is connected. |
| `coin in manager` | Check whether a known coin is registered. |
| `len(manager)` | Number of registered coins. |

Public callback attributes are `on_status`, `on_block_events`, and
`on_address_events`; see [events](events.md). The manager also exposes its
`clients`, `coin_configs`, and `protocols` dictionaries for inspection. Prefer
the methods above for lifecycle changes.

## Connect and clean up one coin

```python
import asyncio
from zycoin.manager import ClientManager


async def main():
    manager = ClientManager()
    manager.add("btcz", protocol="ssl")
    try:
        client = await manager.connect("btcz")
        print(manager.get_protocol("btcz"))
        print(await client.get_balance("YOUR_MAINNET_ADDRESS"))
    finally:
        await manager.disconnect("btcz")


asyncio.run(main())
```

The sample requires a live service and a valid BTCZ mainnet address.
`connect()` returns the active client because the successful transport may
differ from the initially registered one.

## Multiple coins

```python
manager.add("btcz")
manager.add("kmd")
manager.add("zer", protocol="bitcore")
await manager.connect_all()

for coin_id in manager.clients:
    print(coin_id, manager.get_protocol(coin_id), manager.is_connected(coin_id))
```

All registered clients are attempted; `connect_all()` logs and continues after
individual connection errors. Check `is_connected` or handle callback status
before relying on each service. Close the manager in a `finally` block.

## Protocol order and switching

- With `protocol=None`, Electrum transports present in JSON are tried before
  Bitcore, if configured.
- An explicit Electrum protocol is placed first; other configured choices may
  follow as fallbacks.
- `protocol="bitcore"` starts with Bitcore and can fall back to configured
  Electrum protocols.
- `switch(coin)` does not accept a target protocol. It tries alternatives to
  the currently active protocol.
- Manager methods take the coin each time; there is no mutable global selected
  coin.

An unrecognized coin or a coin that has no usable configured client raises
`ValueError`. If all connection protocols fail, `connect()` raises
`ConnectionError` chained from the last failure. An explicit but unsupported
Electrum transport also raises `ValueError`.
