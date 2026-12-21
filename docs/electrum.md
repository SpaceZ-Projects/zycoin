# Electrum client

`zycoin.clients.ElectrumClient` implements Electrum JSON-RPC over TCP, SSL,
WebSocket, and secure WebSocket transports. Direct construction takes a
`CoinConfig`; every RPC method can connect lazily, while an explicit
`await client.connect()` makes the connection step visible.

## Construction and lifecycle

```python
from zycoin.coin_loader import get_coin
from zycoin.clients import ElectrumClient

client = ElectrumClient(get_coin("btcz"), protocol="ssl", timeout=30)
```

`protocol` is `"tcp"`, `"ssl"`, `"ws"`, or `"wss"`. If omitted, native Python
defaults to SSL and browser/Pyodide defaults to secure WebSocket. The client
uses the chosen coin's `SERVERS` and corresponding `DEFAULT_PORTS`, probes
configured servers, and tries the reachable targets. An absent port raises
`ValueError`; the client does not invent one.

Public lifecycle members:

- `connect()` / `ensure_connected()`
- `reconnect()`
- `close()`
- `is_connected()`
- `build_target(host)` (connection target for the selected protocol)
- `coin`, `protocol`, `timeout`, and `height`

Always close the client in `finally`. `close()` cancels reader/keepalive and
notification tasks, fails pending requests, and permits a later reconnect.
Stored subscriptions are restored when reconnecting.

## RPC operations

Every listed method is asynchronous:

| Method | Result / behavior |
|---|---|
| `send(method, params=None, timeout=None)` | Send a JSON-RPC request; useful for server methods not wrapped below. |
| `subscribe_headers()` | Subscribe to headers and return the initial header result. |
| `unsubscribe_headers()` | Request header unsubscription. |
| `subscribe_address(address)` / `unsubscribe_address(address)` | Subscribe/unsubscribe using the coin-aware script hash. |
| `get_balance(address)` | Server balance mapping in the coin's smallest unit. |
| `get_history(address)` | Electrum transaction history list. |
| `get_listunspent(address)` | Electrum UTXO list. |
| `get_mempool(address)` | Unconfirmed transaction list for the address. |
| `get_transaction(txid, verbose=True)` | Raw or verbose server transaction result. |
| `broadcast(tx_hex)` | Broadcast raw signed transaction hex. |
| `estimate_fee(blocks)` | Server fee estimate; support depends on the server. |
| `get_fee_histogram()` | Server mempool fee histogram; support depends on the server. |
| `get_relay_fee()` | Server relay fee. |
| `get_donation_address()` | Server donation address, if implemented. |
| `server_version(client_name="ZyCoin", protocol_version="1.1.3")` | Negotiate and return server version information. |
| `ping()` | Send an Electrum ping. |

RPC responses and unsupported-method errors come from the connected server;
the client does not fabricate successful values.

Electrum also implements the shared `get_utxos(address)` and
`get_fee(blocks=...)` aliases. Wallet code that needs identical result
structures across protocols should use the normalized
[ClientManager API](client-manager.md); direct client methods retain Electrum's
server response types.

## TCP and SSL example

**Live network required.** Use an address belonging to the configured coin.

```python
import asyncio
from zycoin.coin_loader import get_coin
from zycoin.clients import ElectrumClient


async def main():
    client = ElectrumClient(get_coin("kmd"), protocol="ssl")
    try:
        await client.connect()
        print(await client.get_balance("YOUR_KMD_MAINNET_ADDRESS"))
    finally:
        await client.close()


asyncio.run(main())
```

KMD currently has TCP port 10001 and SSL port 20001 configured. LTC uses TCP
50001 and SSL 50002. Neither coin has an Electrum WebSocket port. BTCZ and FLUX
have configured TCP, SSL, and WebSocket TLS ports; ZER and ZERC have no
Electrum server hosts in their JSON files.

BTC currently uses SSL on port 50002 only. Its configured hostnames are
selected from the user-supplied Bitcoin Electrum directory; hosts requiring
different per-server ports are not representable by the current coin-wide
port configuration.

## Errors and notifications

Connection and request failures raise exceptions such as `ConnectionError`,
`TimeoutError`, or server-side RPC exceptions. A disconnected transport fails
pending requests and clears its connected state. The `on_status` callback gets
a status string; `on_block_events` and `on_address_events` receive dictionaries.
See [events](events.md) for data shapes and handlers.
