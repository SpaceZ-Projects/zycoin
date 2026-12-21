# Errors and troubleshooting

## Electrum connection errors

- Confirm the coin has server hosts and the selected transport key in its JSON.
  ZER and ZERC currently have no Electrum hosts configured.
- An unconfigured transport raises `ValueError`; the client intentionally does
  not substitute a guessed port.
- SSL certificate or handshake errors are surfaced as connection failures.
  Try a configured TCP transport only if that coin lists a TCP port.
- A server may not implement optional methods such as fee histogram or donation
  address. The RPC exception is returned rather than converted to a fake value.
- `ClientManager.connect()` tries configured alternatives and raises a
  `ConnectionError` if all fail. `connect_all()` logs individual failures;
  check each `manager.is_connected(coin)` afterward.

## Bitcore WebSocket and polling

In `"auto"` mode, a WebSocket HTTP 400 rejection is treated as an expected
transport incompatibility. ZyCoin logs the fallback once and uses Engine.IO
polling. This alone does not mark the service unavailable. Genuine HTTP API
failures remain visible and set the service status to disconnected. Select
`transport="websocket"` only when you want WebSocket failure to be fatal.

## Invalid address, WIF, or extended key

Most crypto helpers default to BTCZ. Pass `coin=get_coin("...")` or the
`CoinConfig` positional argument for other coins. A valid Base58Check string
for one coin can still have the wrong prefix for another.

Litecoin address support is limited to Base58Check P2PKH (`0x30`) and
configured P2SH (`0x32`). Litecoin's alternative `0x05` P2SH prefix,
Bech32/SegWit addresses (`ltc1...`), and MWEB addresses are not supported.

Bitcoin address support is limited to Base58Check P2PKH (`0x00`) and P2SH
(`0x05`). Bech32/SegWit and Taproot addresses are not supported.

## Transaction issues

- Supply the matching coin to every constructor/helper that accepts it.
- Inputs need real outpoint hashes/indexes, values in the coin's smallest
  unit, public keys,
  signatures, script type, and address fields.
- The library does not select UTXOs, compute fees, create change, or guarantee a
  transaction is valid for a network upgrade.
- Fee estimators are client/server features: Electrum forwards server methods;
  Bitcore raises `ClientCapabilityError` for fee estimation rather than guessing.
- `Transaction.estimated_size()` is currently unreliable for incomplete
  transactions; do not use it as an automatic fee source.
- Only transparent transactions are supported by the wallet workflow; shielded
  note construction/spending is not documented as supported.
- Low-level `Transaction.sign()` does not fetch or verify a previous
  transaction or prove an outpoint is unspent. Verify the referenced output
  and ownership before signing; Ledger signing also enforces its narrower
  per-coin profiles in [Ledger hardware support](ledger-hardware.md).

## Async shutdown and callbacks

Use `try/finally` and await `close()` or `disconnect_all()`. Callbacks may be
synchronous or asynchronous; avoid blocking the event loop. Callback exceptions
are logged. Manager notification deduplication is bounded and in-memory only.

## Reporting issues

Include the coin ID, client type/transport, method, exception text, and whether
the failure is reproducible with a controlled/mocked server. Never include a
seed, private key, WIF, password, or unredacted wallet dump.
