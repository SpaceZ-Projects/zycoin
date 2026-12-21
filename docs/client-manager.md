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
| `add(coin, protocol=None, *, network="mainnet")` | Resolve a packaged coin and register/return its initial client. `protocol` can be `None`, `"lightwalletd"`, `"bitcore"`, `"tcp"`, `"ssl"`, or `"wss"`. ZEC testnet requires the explicit `network="testnet"` option. |
| `get(coin)` / `manager[coin]` | Return the registered client; raises `ValueError` if the coin is not registered. |
| `get_protocol(coin)` | Return `"lightwalletd"`, `"bitcore"`, or the active Electrum protocol. |
| `connect(coin)` | Connect using configured fallback order and return the active client. |
| `connect_all()` | Attempt all registered connections concurrently; individual failures are logged, not raised to the caller. |
| `switch(coin)` | Try an alternative configured protocol, then close the old client after a successful switch. Raises `ConnectionError` if no alternative succeeds. |
| `reconnect(coin)` | Reconnect the active client, falling back through configured protocols if reconnect fails. |
| `close(coin)` / `disconnect(coin)` | Close one client; it remains registered. |
| `disconnect_all()` | Close all clients; raises `RuntimeError` if one or more closes fail. |
| `is_connected(coin=None)` | With a coin, report that client's state; without one, return whether any registered client is connected. |
| `subscribe_address(coin, address)` / `unsubscribe_address(coin, address)` | Subscribe/unsubscribe to address notifications where the active client supports them; otherwise raises `ClientCapabilityError`. |
| `subscribe_headers(coin)` / `unsubscribe_headers(coin)` | Subscribe/unsubscribe to block/header notifications where supported; otherwise raises `ClientCapabilityError`. |
| `add_event_listener(type, callback)` / `remove_event_listener(type, callback)` | Register/remove a listener for `"status"`, `"block"`, or `"transaction"` manager events. |
| `coin in manager` | Check whether a known coin is registered. |
| `len(manager)` | Number of registered coins. |

Public callback attributes are `on_status`, `on_block_events`, and
`on_address_events`; the event-listener API provides normalized status,
block, and transaction events. See [events](events.md). The manager also exposes its
`clients`, `coin_configs`, and `protocols` dictionaries for inspection. Prefer
the methods above for lifecycle changes.

## Protocol-independent wallet API

The manager forwards these asynchronous methods without exposing the active
protocol:

| Method | Normalized result |
|---|---|
| `get_balance(coin, address)` | `confirmed`, `unconfirmed`, and `total`, each in the coin's smallest unit; unavailable splits remain `None`. |
| `get_utxos(coin, address)` | List with `tx_hash`, `tx_pos`, `value`, `height`, `address`, `script`, and `previous_transaction_verified`. Unknown metadata is `None`; unverified inputs remain `False`. |
| `get_history(coin, address)` | List of `tx_hash` and `height` entries; an unknown height remains `None`. |
| `get_transaction(coin, txid)` | `tx_hash`, optional raw `hex`, optional `height`, and original protocol `data`. |
| `broadcast(coin, raw_transaction)` | The protocol's transaction ID result. |
| `get_fee(coin, *, blocks=None, transaction=None)` | Rate estimate or transaction total, in the tagged shape described below. |

Fee queries require exactly one argument. Electrum accepts `blocks` and returns
`{"kind": "rate", "value": ..., "unit": "coin_per_kilobyte", "blocks": n}`.
Lightwalletd accepts a complete ZEC v4 `transaction` and returns a ZIP-317
transaction total in atomic units. Bitcore does not expose fee estimation and
raises `ClientCapabilityError`; the manager does not substitute a guessed
value. `ClientCapabilityError` also reports unavailable testnet wallet
operations. Malformed protocol responses raise `ClientDataError`.

The direct client methods remain available for protocol-specific operations
and preserve their legacy return forms. The normalized facade above is the
recommended API for wallet code.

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
- ZEC selects its separately configured Lightwalletd gRPC client automatically;
  it does not fall back to Electrum or Bitcore. It supports client-filtered
  transparent address notifications and block events from Lightwalletd streams.
  `protocol="lightwalletd"` can also be requested explicitly.
- ZEC remains mainnet by default. For connectivity-only testnet work, register
  it with `manager.add("zec", network="testnet")`. Network selection is
  explicit and cannot be changed while that coin is registered; testnet
  connection failover uses only the testnet endpoint list.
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
