import asyncio
import json
import unittest
from unittest.mock import AsyncMock, patch

from src import crypto
from src.clients import ElectrumClient
from src.coin_loader import get_coin
from src.keystore import (
    Mnemonic,
    bip39_to_seed,
    bip44_derivation,
    from_bip39_seed,
    from_seed,
)
from src.manager import ClientManager
from src.transaction import Transaction


LTC_PRIVATE_KEY_ONE = (1).to_bytes(32, "big")
LTC_PUBLIC_KEY_ONE = (
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)
LTC_P2PKH_KEY_ONE = "LVuDpNCSSj6pQ7t9Pv6d6sUkLKoqDEVUnJ"
LTC_P2SH_HASH160_KEY_ONE = "MJaRnao1s62a2zAKSkmG582KbLKianqb7v"
LTC_WIF_KEY_ONE = (
    "p2pkh:T33ydQRKp4FCW5LCLLUB7deioUMoveiwekdwUwyfRDeGZm76aUjV"
)

LITECOIN_GENESIS_TRANSACTION = (
    "01000000010000000000000000000000000000000000000000000000000000000000000000"
    "ffffffff4804ffff001d0104404e592054696d65732030352f4f63742f3230313120537465"
    "7665204a6f62732c204170706c65e280997320566973696f6e6172792c2044696573206174"
    "203536ffffffff0100f2052a010000004341040184710fa689ad5023690c80f3a49c8f13"
    "f8d45b8c857fbcbc8bc4a8e4d3eb4b10f4d4604fa08dce601aaf0f470216fe1b51850b4"
    "acf21b179c45070ac7b03a9ac00000000"
)
LITECOIN_SIGNED_TRANSACTION = (
    "02000000011111111111111111111111111111111111111111111111111111111111111111"
    "010000006a47304402201fa6f6694e2e23d33e2f873117fde7dcc8ec37c1b71052e555b8"
    "e07279e1da1702206b3d8712321fbadbb99e6d73102b00c3ec066b0151d7286872923cb7"
    "d0a5c24501210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16"
    "f81798feffffff01905f0100000000001976a914751e76e8199196d454941c45d1b3a323"
    "f1433bd688ac00000000"
)


class LitecoinCryptoAndKeystoreTests(unittest.TestCase):
    def test_litecoin_configuration_and_case_insensitive_lookup(self):
        coin = get_coin("LTC")
        self.assertIs(coin, get_coin("ltc"))
        self.assertEqual(coin.BIP44_COIN_TYPE, 2)
        self.assertEqual(coin.WIF_PREFIX, 0xB0)
        self.assertEqual(coin.ADDRTYPE_P2PKH, b"\x30")
        self.assertEqual(coin.ADDRTYPE_P2SH, b"\x32")
        self.assertEqual(dict(coin.XPUB_HEADERS), {"standard": 0x0488B21E})
        self.assertEqual(dict(coin.XPRV_HEADERS), {"standard": 0x0488ADE4})
        self.assertEqual(coin.DEFAULT_PORTS, {"t": "50001", "s": "50002"})
        self.assertEqual(
            coin.SERVERS,
            (
                "electrum.ltc.xurious.com",
                "backup.electrum-ltc.org",
                "ltc.aftrek.org",
            ),
        )
        self.assertEqual(coin.BRANCH_ID, 0)
        self.assertEqual(coin.TX_VERSION, 2)
        self.assertFalse(coin.OVERWINTERED)
        self.assertIsNone(coin.VERSION_GROUP_ID)
        self.assertEqual(coin.BITCORE_API, "")

    def test_independent_litecoin_address_wif_and_extended_key_vectors(self):
        coin = get_coin("ltc")
        pubkey = bytes.fromhex(
            crypto.public_key_from_private_key(LTC_PRIVATE_KEY_ONE, True)
        )
        self.assertEqual(pubkey.hex(), LTC_PUBLIC_KEY_ONE)

        address = crypto.public_key_to_p2pkh(pubkey, coin)
        self.assertEqual(address, LTC_P2PKH_KEY_ONE)
        self.assertTrue(crypto.is_address(address, coin))
        self.assertFalse(crypto.is_address(address, get_coin("btcz")))
        self.assertEqual(
            crypto.b58_address_to_hash160(address, coin),
            (
                b"\x30",
                bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6"),
            ),
        )
        self.assertEqual(
            crypto.address_to_script(address, coin),
            "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac",
        )

        p2sh_address = crypto.hash160_to_p2sh(
            bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6"),
            coin,
        )
        self.assertEqual(p2sh_address, LTC_P2SH_HASH160_KEY_ONE)
        self.assertTrue(crypto.is_address(p2sh_address, coin))
        self.assertEqual(
            crypto.b58_address_to_hash160(p2sh_address, coin)[0],
            b"\x32",
        )
        legacy_p2sh = crypto.hash160_to_b58_address(
            bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6"),
            b"\x05",
        )
        self.assertFalse(crypto.is_address(legacy_p2sh, coin))
        self.assertFalse(crypto.is_address("ltc1qqqqqqqqqqqq", coin))

        wif = crypto.serialize_privkey(
            LTC_PRIVATE_KEY_ONE,
            compressed=True,
            txin_type="p2pkh",
            coin=coin,
        )
        self.assertEqual(wif, LTC_WIF_KEY_ONE)
        self.assertEqual(
            crypto.deserialize_privkey(wif, coin),
            ("p2pkh", LTC_PRIVATE_KEY_ONE, True),
        )
        with self.assertRaises(Exception):
            crypto.deserialize_privkey(wif, get_coin("btcz"))

        seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        xprv, xpub = crypto.bip32_root(seed, "standard", coin=coin)
        self.assertEqual(
            xpub,
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        )
        self.assertEqual(
            xprv,
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        )
        self.assertTrue(crypto.is_xpub(xpub, coin))
        self.assertTrue(crypto.is_xprv(xprv, coin))
        self.assertEqual(crypto.deserialize_xpub(xpub, coin=coin)[0], "standard")
        self.assertEqual(crypto.deserialize_xprv(xprv, coin=coin)[0], "standard")

    def test_litecoin_bip44_bip39_and_interleaved_keystores(self):
        coin = get_coin("ltc")
        mnemonic = (
            "abandon abandon abandon abandon abandon abandon "
            "abandon abandon abandon abandon abandon about"
        )
        self.assertEqual(
            bip39_to_seed(mnemonic, "TREZOR").hex(),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
            "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        )
        path = bip44_derivation(0, coin)
        self.assertEqual(path, "m/44'/2'/0'")

        litecoin_store = from_bip39_seed(mnemonic, "TREZOR", path, coin=coin)
        self.assertIs(litecoin_store.coin, coin)
        public_key = litecoin_store.derive_pubkey(for_change=0, n=0)
        self.assertEqual(
            public_key,
            "0245f9f5d05997a2ca612cfdf7ba1f2fcf0563b0ace7ec22065075119715c92085",
        )
        address = crypto.public_key_to_p2pkh(bytes.fromhex(public_key), coin)
        self.assertEqual(address, "LNvjPfEHsEC5sTTQiHF8xmLUWEct3n42xZ")

        btcz = get_coin("btcz")
        btc_path = bip44_derivation(0, btcz)
        btcz_store = from_bip39_seed(mnemonic, "TREZOR", btc_path, coin=btcz)
        btcz_address = crypto.public_key_to_p2pkh(
            bytes.fromhex(btcz_store.derive_pubkey(0, 0)),
            btcz,
        )
        repeated_litecoin_store = from_bip39_seed(
            mnemonic,
            "TREZOR",
            bip44_derivation(0, coin),
            coin=coin,
        )
        repeated_litecoin_address = crypto.public_key_to_p2pkh(
            bytes.fromhex(repeated_litecoin_store.derive_pubkey(0, 0)),
            coin,
        )
        self.assertNotEqual(address, btcz_address)
        self.assertEqual(address, repeated_litecoin_address)

        electrum_seed = Mnemonic().make_seed()
        electrum_store = from_seed(
            electrum_seed,
            "",
            False,
            coin=coin,
        )
        self.assertIs(electrum_store.coin, coin)
        self.assertEqual(len(electrum_store.derive_pubkey(0, 0)), 66)


class LitecoinTransactionTests(unittest.TestCase):
    def test_mainnet_genesis_transaction_round_trips_and_has_known_txid(self):
        coin = get_coin("ltc")
        transaction = Transaction(LITECOIN_GENESIS_TRANSACTION, coin=coin)
        self.assertEqual(transaction.serialize(), LITECOIN_GENESIS_TRANSACTION)
        self.assertEqual(transaction.version, 1)
        self.assertFalse(transaction.overwintered)
        self.assertEqual(
            transaction.txid(),
            "97ddfbbae6be97fd6cdf3e7ca13232a3afff2353e29badfab7f73011edd4ced9",
        )

    def test_litecoin_legacy_p2pkh_transaction_serialization_and_sighash(self):
        coin = get_coin("ltc")
        address = LTC_P2PKH_KEY_ONE
        transaction = Transaction.from_io(
            [{
                "type": "p2pkh",
                "num_sig": 1,
                "x_pubkeys": [LTC_PUBLIC_KEY_ONE],
                "pubkeys": [LTC_PUBLIC_KEY_ONE],
                "signatures": [None],
                "address": address,
                "prevout_hash": "11" * 32,
                "prevout_n": 1,
                "sequence": 0xFFFFFFFE,
                "value": 100000,
            }],
            [(crypto.TYPE_ADDRESS, address, 90000)],
            coin=coin,
        )
        transaction.sign({LTC_PUBLIC_KEY_ONE: (LTC_PRIVATE_KEY_ONE, True)})
        self.assertTrue(transaction.is_complete())
        self.assertFalse(transaction.overwintered)
        self.assertEqual(transaction.version, 2)
        self.assertEqual(transaction.get_fee(), 10000)
        self.assertEqual(transaction.serialize(), LITECOIN_SIGNED_TRANSACTION)
        self.assertEqual(
            transaction.txid(),
            "985f396497be45240a8f04717593dbba28a6dff4a5bbe8a8ac43f74b93084448",
        )


class LitecoinElectrumTests(unittest.IsolatedAsyncioTestCase):
    class LocalElectrumServer:
        def __init__(self):
            self.methods = []
            self.script_hash = None
            self.writer = None

        async def handler(self, reader, writer):
            self.writer = writer
            try:
                while line := await reader.readline():
                    request = json.loads(line)
                    method = request["method"]
                    params = request["params"]
                    self.methods.append((method, params))
                    if method == "server.version":
                        result = ["local-electrum", "1.4"]
                    elif method == "blockchain.scripthash.get_balance":
                        result = {"confirmed": 12345, "unconfirmed": 7}
                    elif method == "blockchain.scripthash.get_history":
                        result = [{"tx_hash": "ab" * 32, "height": 42}]
                    elif method == "blockchain.scripthash.subscribe":
                        self.script_hash = params[0]
                        result = "initial-status"
                    elif method == "blockchain.scripthash.get_mempool":
                        result = [{"tx_hash": "cd" * 32, "height": 0}]
                    elif method == "blockchain.scripthash.unsubscribe":
                        result = True
                    elif method == "blockchain.transaction.broadcast":
                        result = "test-txid"
                    elif method == "server.ping":
                        result = None
                    else:
                        raise AssertionError(f"Unexpected Electrum method: {method}")
                    writer.write(json.dumps({
                        "jsonrpc": "2.0",
                        "id": request["id"],
                        "result": result,
                    }).encode() + b"\n")
                    await writer.drain()
            except (asyncio.CancelledError, ConnectionError):
                raise
            finally:
                writer.close()
                await writer.wait_closed()

        async def notify_address(self):
            self.writer.write(json.dumps({
                "jsonrpc": "2.0",
                "method": "blockchain.scripthash.subscribe",
                "params": [self.script_hash, "changed"],
            }).encode() + b"\n")
            await self.writer.drain()

    async def test_manager_tcp_queries_subscription_notification_and_cleanup(self):
        server_model = self.LocalElectrumServer()
        server = await asyncio.start_server(
            server_model.handler,
            "127.0.0.1",
            0,
        )
        port = server.sockets[0].getsockname()[1]
        manager = ClientManager()
        events = []
        notified = asyncio.Event()

        def on_address_event(event):
            events.append(event)
            notified.set()

        manager.on_address_events = on_address_event
        client = manager.add("ltc", "electrum")

        async def local_target():
            return [("127.0.0.1", port)]

        client._rank_server_targets = local_target
        try:
            connected = await manager.connect("LTC")
            self.assertIs(connected, client)
            self.assertIs(client.coin, get_coin("ltc"))
            self.assertEqual(manager.get_protocol("ltc"), "tcp")
            self.assertEqual(
                await client.server_version(),
                ["local-electrum", "1.4"],
            )
            self.assertEqual(
                await client.get_balance(LTC_P2PKH_KEY_ONE),
                {"confirmed": 12345, "unconfirmed": 7},
            )
            self.assertEqual(
                await client.get_history(LTC_P2PKH_KEY_ONE),
                [{"tx_hash": "ab" * 32, "height": 42}],
            )
            self.assertEqual(
                await client.broadcast(LITECOIN_SIGNED_TRANSACTION),
                "test-txid",
            )
            self.assertEqual(
                await client.subscribe_address(LTC_P2PKH_KEY_ONE),
                "initial-status",
            )
            self.assertEqual(
                server_model.script_hash,
                crypto.address_to_scripthash(
                    LTC_P2PKH_KEY_ONE,
                    get_coin("ltc"),
                ),
            )

            await server_model.notify_address()
            await asyncio.wait_for(notified.wait(), timeout=1)
            self.assertEqual(
                events,
                [{
                    "tx": {
                        "address": LTC_P2PKH_KEY_ONE,
                        "txid": "cd" * 32,
                        "coin": "ltc",
                    }
                }],
            )
            self.assertTrue(manager.is_connected("ltc"))
        finally:
            await manager.disconnect_all()
            server.close()
            await server.wait_closed()

        self.assertFalse(manager.is_connected("ltc"))
        self.assertIn(
            ("blockchain.transaction.broadcast", [
                LITECOIN_SIGNED_TRANSACTION
            ]),
            server_model.methods,
        )
        self.assertIn(
            ("blockchain.scripthash.get_history", [
                crypto.address_to_scripthash(
                    LTC_P2PKH_KEY_ONE,
                    get_coin("ltc"),
                )
            ]),
            server_model.methods,
        )

    async def test_litecoin_connection_fails_over_between_configured_hosts(self):
        manager = ClientManager()
        client = manager.add("ltc", "electrum")
        targets = [
            ("first-ltc.test", 50001),
            ("second-ltc.test", 50001),
        ]
        attempts = []

        async def rank_targets():
            return targets

        async def connect_tcp():
            attempts.append(client.base_url)
            if len(attempts) == 1:
                raise ConnectionError("controlled first-host failure")

        client._rank_server_targets = rank_targets
        client._connect_tcp = connect_tcp
        try:
            connected = await manager.connect("ltc")
            self.assertIs(connected, client)
            self.assertEqual(attempts, targets)
            self.assertTrue(manager.is_connected("ltc"))
        finally:
            await manager.disconnect_all()

    async def test_tcp_ssl_ports_and_ssl_connection_setup(self):
        coin = get_coin("ltc")
        tcp = ElectrumClient(coin, protocol="tcp")
        ssl_client = ElectrumClient(coin, protocol="ssl")
        host = "ltc.aftrek.org"
        self.assertEqual(tcp.build_target(host), (host, 50001))
        self.assertEqual(ssl_client.build_target(host), (host, 50002))
        with self.assertRaisesRegex(ValueError, "no configured port"):
            ElectrumClient(coin, protocol="wss").build_target(host)

        manager = ClientManager()
        managed = manager.add("ltc", "electrum")
        self.assertIsInstance(managed, ElectrumClient)
        self.assertEqual(manager.protocols["ltc"], ["tcp", "ssl"])
        self.assertIs(manager.add("LTC", "electrum"), managed)
        await manager.disconnect_all()

        reader = asyncio.StreamReader()

        class FakeWriter:
            def close(self):
                pass

            async def wait_closed(self):
                pass

        ssl_client._rank_server_targets = AsyncMock(
            return_value=[(host, 50002)]
        )
        with patch(
            "src.clients.electrum.asyncio.open_connection",
            new_callable=AsyncMock,
            return_value=(reader, FakeWriter()),
        ) as open_connection:
            await ssl_client.connect()
            self.assertEqual(
                open_connection.await_args.args,
                (host, 50002),
            )
            self.assertIsNotNone(open_connection.await_args.kwargs["ssl"])
            await ssl_client.close()


if __name__ == "__main__":
    unittest.main()
