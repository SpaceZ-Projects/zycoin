import asyncio
import unittest
from unittest.mock import AsyncMock, call

from src.clients import BitcoreClient, ElectrumClient
from src.coin_loader import get_coin
from src.manager import ClientManager


class ClientManagerReliabilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_coin_selection_and_client_configuration_are_independent(self):
        manager = ClientManager()
        expectations = {
            "btcz": (ElectrumClient, "tcp"),
            "flux": (ElectrumClient, "tcp"),
            "zer": (BitcoreClient, "bitcore"),
            "zerc": (BitcoreClient, "bitcore"),
        }

        for coin_id, (client_type, protocol) in expectations.items():
            with self.subTest(coin=coin_id):
                client = manager.add(coin_id)
                self.assertIsInstance(client, client_type)
                self.assertIs(client.coin, get_coin(coin_id))
                self.assertEqual(manager.get_protocol(coin_id), protocol)
                self.assertIs(manager.add(coin_id.upper()), client)

        await manager.disconnect_all()
        self.assertFalse(manager.is_connected())

    async def test_status_and_notification_deduplication_is_coin_scoped(self):
        manager = ClientManager()
        statuses = []
        block_events = []
        address_events = []
        manager.on_status = statuses.append
        manager.on_block_events = block_events.append
        manager.on_address_events = address_events.append

        await manager._on_status("btcz", "disconnected")
        await manager._on_status("btcz", "disconnected")
        await manager._on_status("zer", "disconnected")
        await manager._on_status("btcz", "connected")
        self.assertEqual(
            [(item["coin"], item["status"]) for item in statuses],
            [
                ("btcz", "disconnected"),
                ("zer", "disconnected"),
                ("btcz", "connected"),
            ],
        )

        block = {"block": {"hash": "ab" * 32}}
        await manager._on_notification("btcz", block)
        await manager._on_notification("btcz", block)
        await manager._on_notification("zer", block)
        self.assertEqual(len(block_events), 2)
        self.assertEqual(
            {event["block"]["coin"] for event in block_events},
            {"btcz", "zer"},
        )

        transaction = {"tx": {"txid": "cd" * 32, "address": "address-1"}}
        await manager._on_notification("btcz", transaction)
        await manager._on_notification("btcz", transaction)
        await manager._on_notification(
            "btcz",
            {"tx": {"txid": "cd" * 32, "address": "address-2"}},
        )
        self.assertEqual(len(address_events), 2)

    async def test_reconnect_uses_client_reconnect_and_ignores_stale_status(self):
        manager = ClientManager()
        client = manager.add("zer")
        client.reconnect = AsyncMock()
        client.close = AsyncMock()
        await manager.reconnect("zer")
        client.reconnect.assert_awaited_once()
        client.close.assert_not_awaited()

        statuses = []
        manager.on_status = statuses.append
        replacement = manager._create_client(
            "zer",
            get_coin("zer"),
            "bitcore",
        )
        manager.clients["zer"] = replacement
        await manager._route_status("zer", client, "disconnected")
        self.assertEqual(statuses, [])


class ElectrumReliabilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_concurrent_connect_and_close_clean_pending_requests(self):
        client = ElectrumClient(get_coin("btcz"), protocol="tcp")
        attempts = 0

        async def rank_targets():
            return [("electrum.test", 50001)]

        async def connect_tcp():
            nonlocal attempts
            attempts += 1
            await asyncio.sleep(0)

        client._rank_server_targets = rank_targets
        client._connect_tcp = connect_tcp
        await asyncio.gather(client.connect(), client.connect())
        self.assertEqual(attempts, 1)
        self.assertTrue(client._connected.is_set())

        pending = asyncio.get_running_loop().create_future()
        client._pending[42] = pending
        await client.close()
        self.assertFalse(client._connected.is_set())
        self.assertNotIn(42, client._pending)
        with self.assertRaises(ConnectionError):
            await pending
        self.assertIsNone(client.reader_task)
        self.assertIsNone(client._keepalive_task)

    async def test_reconnect_recreates_transport_without_leaking_old_tasks(self):
        client = ElectrumClient(get_coin("btcz"), protocol="tcp")
        connect_count = 0

        async def rank_targets():
            return [("electrum.test", 50001)]

        async def connect_tcp():
            nonlocal connect_count
            connect_count += 1

        client._rank_server_targets = rank_targets
        client._connect_tcp = connect_tcp
        await client.connect()
        first_keepalive = client._keepalive_task
        await client.reconnect()
        self.assertEqual(connect_count, 2)
        self.assertTrue(first_keepalive.done())
        self.assertTrue(client._connected.is_set())
        await client.close()

    async def test_reconnect_restores_subscriptions_without_reentering_connect_lock(self):
        client = ElectrumClient(get_coin("btcz"), protocol="tcp")
        client._rank_server_targets = AsyncMock(
            return_value=[("electrum.test", 50001)]
        )
        client._connect_tcp = AsyncMock()
        client._send_connected = AsyncMock(return_value="subscription")
        client._headers_subscribed = True
        client._subscribed_addresses["script-hash"] = "address"

        await asyncio.wait_for(client.connect(), timeout=1)

        self.assertEqual(
            client._send_connected.await_args_list,
            [
                call("blockchain.headers.subscribe"),
                call(
                    "blockchain.scripthash.subscribe",
                    ["script-hash"],
                ),
            ],
        )
        await client.close()

    async def test_failed_server_attempt_fails_over_and_pending_request_is_cleaned(self):
        client = ElectrumClient(get_coin("btcz"), protocol="tcp")
        connection_attempts = []
        statuses = []
        client.on_status = statuses.append

        async def rank_targets():
            return [
                ("electrum-1.test", 50001),
                ("electrum-2.test", 50001),
            ]

        async def connect_tcp():
            connection_attempts.append(client.base_url)
            if len(connection_attempts) == 1:
                raise ConnectionError("first host refused connection")

        client._rank_server_targets = rank_targets
        client._connect_tcp = connect_tcp
        await client.connect()
        self.assertEqual(len(connection_attempts), 2)
        self.assertTrue(client.is_connected())
        self.assertEqual(statuses, ["connecting", "connected"])

        client.writer = type(
            "Writer",
            (),
            {
                "write": lambda self, request: None,
                "drain": AsyncMock(),
                "close": lambda self: None,
                "wait_closed": AsyncMock(),
            },
        )()
        request = asyncio.create_task(client.send("server.ping", timeout=0.01))
        with self.assertRaises(asyncio.TimeoutError):
            await request
        self.assertEqual(client._pending, {})
        await client.close()


class BitcoreReliabilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_http_400_uses_polling_once_without_outage_transition(self):
        client = BitcoreClient(get_coin("zer"))
        statuses = []
        client.on_status = statuses.append
        client._connect_native = AsyncMock(
            side_effect=RuntimeError(
                "server rejected WebSocket connection: HTTP 400"
            )
        )

        polling_requests = []

        async def polling_request(method, sid=None, packet=None):
            polling_requests.append((method, sid, packet))
            if method == "GET" and sid is None:
                payload = '0{"sid":"poll-sid"}'
                return f"{len(payload)}:{payload}".encode()
            if method == "GET":
                await asyncio.Event().wait()
            return b"ok"

        client._polling_request = polling_request
        with self.assertLogs("src.clients.bitcore", level="WARNING") as logs:
            await client.connect()
            self.assertTrue(client.is_connected())
            self.assertEqual(client._active_transport, "polling")
            self.assertNotIn("disconnected", statuses)
            await client.close()
            await client.connect()

        self.assertEqual(client._connect_native.await_count, 1)
        self.assertEqual(
            len([request for request in polling_requests if request[0] == "GET" and request[1] is None]),
            2,
        )
        self.assertEqual(
            [message for message in logs.output if "HTTP 400" in message],
            [
                "WARNING:src.clients.bitcore:Bitcore WebSocket was rejected "
                "with HTTP 400; using HTTP polling for this client"
            ],
        )
        self.assertEqual(statuses.count("disconnected"), 1)
        self.assertEqual(client._active_transport, "polling")
        await client.close()

    async def test_polling_reader_is_unique_and_shutdown_cancels_it(self):
        client = BitcoreClient(get_coin("zer"), transport="polling")
        client._establish_polling_session = AsyncMock()
        running = asyncio.Event()

        async def polling_reader():
            running.set()
            await asyncio.Event().wait()

        client._read_polling = polling_reader
        await client._connect_polling()
        first_reader = client._reader_task
        await running.wait()
        await client._connect_polling()
        self.assertIs(client._reader_task, first_reader)
        await client.close()
        self.assertTrue(first_reader.done())
        self.assertIsNone(client._reader_task)

    async def test_http_api_failure_is_visible_and_updates_health(self):
        client = BitcoreClient(get_coin("zer"))
        statuses = []
        client.on_status = statuses.append
        client._status = "connected"
        client._connected.set()

        class Response:
            status = 503

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def text(self):
                if self.status >= 400:
                    return "service unavailable"
                return '{"info":{"blocks":123}}'

            async def json(self):
                return {"info": {"blocks": 123}}

        class Session:
            response = Response()

            def request(self, *args, **kwargs):
                return self.response

        client._get_http_session = lambda: Session()
        with self.assertRaisesRegex(RuntimeError, "HTTP 503"):
            await client._request("GET", "status")
        self.assertEqual(statuses, ["disconnected"])
        self.assertFalse(client.is_connected())

        client._connected.set()
        await client._notify_transport_connected()
        self.assertEqual(statuses, ["disconnected"])
        self.assertFalse(client.is_connected())

        client._get_http_session().response.status = 200
        result = await client._request("GET", "status")
        self.assertEqual(result["info"]["blocks"], 123)
        self.assertEqual(statuses, ["disconnected", "connected"])
        self.assertTrue(client.is_connected())

    async def test_repeated_client_status_values_publish_once(self):
        client = BitcoreClient(get_coin("zer"))
        statuses = []
        client.on_status = statuses.append
        for status in ("connecting", "connected", "connected", "disconnected", "disconnected", "connected"):
            await client._notify_status(status)
        self.assertEqual(
            statuses,
            ["connecting", "connected", "disconnected", "connected"],
        )


if __name__ == "__main__":
    unittest.main()
