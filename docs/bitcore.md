# Bitcore-compatible client

`zycoin.clients.BitcoreClient` uses a coin's configured `BITCORE_API` for
Insight-style HTTP queries and Socket.IO/Engine.IO events. Its constructor is
`BitcoreClient(coin, timeout=10, transport="auto")`, where `coin` is a
`CoinConfig` and `transport` is `"auto"`, `"websocket"`, or `"polling"`.

HTTP calls use a managed `aiohttp` session in native Python. Streaming
subscriptions use Socket.IO over WebSocket where possible, or Engine.IO
long-polling.

## Lifecycle and health

Public lifecycle members are `connect()`, `ensure_connected()`, `reconnect()`,
`close()`, and `is_connected()`. Public state includes `coin`, `base_url`,
`url`, `timeout`, `transport`, and `height`.

- `"auto"` tries WebSocket and falls back to HTTP polling after a WebSocket
  failure. If the server rejects WebSocket with HTTP 400, the rejection is
  treated as a transport incompatibility, logged once, and polling is used.
  An HTTP API failure still marks the service disconnected.
- `"polling"` skips the WebSocket attempt and opens Engine.IO polling.
- `"websocket"` requires WebSocket; a rejected WebSocket raises rather than
  falling back.
- HTTP query methods can make requests independently of the event-stream
  connection. `connect()` is needed for subscriptions and connection status.

The Bitcore `on_status` callback receives a status string. Network errors and
HTTP error responses are raised by requests and logged; polling retries after
temporary stream loss. Call `await close()` to stop tasks and close HTTP,
polling, and WebSocket resources.

## Supported methods

| Method | Behavior |
|---|---|
| `get(endpoint)` / `post(endpoint, data=None)` | Perform an HTTP JSON request under the configured API mount. |
| `subscribe_headers()` / `unsubscribe_headers()` | Subscribe/unsubscribe to block synchronization and inventory events. |
| `subscribe_address(address)` / `unsubscribe_address(address)` | Subscribe/unsubscribe to address transaction events. |
| `get_balance(address)` | Return `{"confirmed": ..., "unconfirmed": ...}` in the coin's smallest unit. |
| `get_history(address, limit=10)` | Return normalized `tx_hash` and `height` entries. |
| `get_listunspent(address)` | Return normalized `tx_hash`, `tx_pos`, and `value` entries. |
| `get_mempool(address)` | Fetch the service mempool and filter transactions involving the address. |
| `get_transaction(txid, verbose=True)` | Fetch the Insight transaction object; `verbose` is retained for API compatibility. |
| `broadcast(tx_hex)` | POST a raw transaction and return the response `txid`. |
| `server_version(client_name="Bitcore Wallet", protocol_version="1.0")` | Return a two-item list containing the supplied client and protocol version strings; it is not a remote negotiation. |
| `ping()` | Send an Engine.IO heartbeat when a WebSocket is active. |

`estimate_fee`, `get_fee_histogram`, `get_relay_fee`, and
`get_donation_address` exist but raise `ClientCapabilityError` on this client.
Use Electrum for fee estimation. The shared `get_utxos(address)` API is also
available; for protocol-independent normalized results, use
[ClientManager](client-manager.md).

## Example

**Live network required.** The address must match the selected coin.

```python
import asyncio
from zycoin.coin_loader import get_coin
from zycoin.clients import BitcoreClient


async def main():
    client = BitcoreClient(get_coin("btcz"), transport="auto")
    client.on_status = lambda status: print("status:", status)
    try:
        await client.connect()
        print(await client.get_balance("YOUR_BTCZ_MAINNET_ADDRESS"))
        print(await client.get_history("YOUR_BTCZ_MAINNET_ADDRESS", limit=5))
    finally:
        await client.close()


asyncio.run(main())
```

An HTTP 400 WebSocket rejection does not by itself mean the service is
unavailable. The HTTP API and polling transport must also be failing before
the client reports a service outage. For callback data and manager-level
deduplication, see [events](events.md).
