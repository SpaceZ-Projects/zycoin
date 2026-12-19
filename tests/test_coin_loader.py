import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

from src.coin_loader import COINS, DEFAULT_COIN, CoinConfig, get_coin, load_coins


ROOT = Path(__file__).resolve().parents[1]

EXPECTED = {
    "btcz": {
        "NAME": "BitcoinZ",
        "SYMBOL": "BTCZ",
        "BIP44_COIN_TYPE": 177,
        "WIF_PREFIX": 0x80,
        "ADDRTYPE_P2PKH": bytes.fromhex("1CB8"),
        "ADDRTYPE_P2SH": bytes.fromhex("1CBD"),
        "DEFAULT_PORTS": {"t": "50001", "s": "50002", "w": "50004"},
        "SERVERS": (
            "electrum1.btcz.rocks",
            "electrum2.btcz.rocks",
            "electrum4.btcz.rocks",
        ),
        "EXPLORER": "https://explorer.btcz.rocks",
        "BITCORE_API": "https://explorer.btcz.rocks/api/",
        "BITCORE_SOCKET_PATH": "/socket.io/",
        "XPUB_HEADERS": {"standard": 0x0488B21E},
        "XPRV_HEADERS": {"standard": 0x0488ADE4},
        "BRANCH_ID": 0xE9FF75A6,
        "TX_VERSION": 4,
        "OVERWINTERED": True,
        "VERSION_GROUP_ID": 0x892F2085,
    },
    "flux": {
        "NAME": "Flux",
        "SYMBOL": "FLUX",
        "BIP44_COIN_TYPE": 19167,
        "WIF_PREFIX": 0x80,
        "ADDRTYPE_P2PKH": bytes.fromhex("1CB8"),
        "ADDRTYPE_P2SH": bytes.fromhex("1CBD"),
        "DEFAULT_PORTS": {"t": "50001", "s": "50002", "w": "50004"},
        "SERVERS": ("electrumx.runonflux.io", "electrumx2.runonflux.io"),
        "EXPLORER": "https://explorer.runonflux.io",
        "BITCORE_API": "https://explorer.runonflux.io/api/",
        "BITCORE_SOCKET_PATH": "/socket.io/",
        "XPUB_HEADERS": {"standard": 0x0488B21E},
        "XPRV_HEADERS": {"standard": 0x0488ADE4},
        "BRANCH_ID": 0x76B809BB,
        "TX_VERSION": 4,
        "OVERWINTERED": True,
        "VERSION_GROUP_ID": 0x892F2085,
    },
    "zer": {
        "NAME": "Zero",
        "SYMBOL": "ZER",
        "BIP44_COIN_TYPE": 323,
        "WIF_PREFIX": 0x80,
        "ADDRTYPE_P2PKH": bytes.fromhex("1CB8"),
        "ADDRTYPE_P2SH": bytes.fromhex("1CBD"),
        "DEFAULT_PORTS": {"t": "50001", "s": "50002", "w": "50004"},
        "SERVERS": (),
        "EXPLORER": "https://insight.zerocurrency.io",
        "BITCORE_API": "https://insight.zerocurrency.io/insight-api-zero/",
        "BITCORE_SOCKET_PATH": "/socket.io/",
        "XPUB_HEADERS": {"standard": 0x0488B21E},
        "XPRV_HEADERS": {"standard": 0x0488ADE4},
        "BRANCH_ID": 0x7361707A,
        "TX_VERSION": 4,
        "OVERWINTERED": True,
        "VERSION_GROUP_ID": 0x892F2085,
    },
    "zerc": {
        "NAME": "ZeroClassic",
        "SYMBOL": "ZERC",
        "BIP44_COIN_TYPE": 133,
        "WIF_PREFIX": 0x80,
        "ADDRTYPE_P2PKH": bytes.fromhex("1CB8"),
        "ADDRTYPE_P2SH": bytes.fromhex("1CBD"),
        "DEFAULT_PORTS": {"t": "50001", "s": "50002", "w": "50004"},
        "SERVERS": (),
        "EXPLORER": "https://insight.zeroclassic.org",
        "BITCORE_API": "https://insight.zeroclassic.org/api/",
        "BITCORE_SOCKET_PATH": "/socket.io/",
        "XPUB_HEADERS": {"standard": 0x0488B21E},
        "XPRV_HEADERS": {"standard": 0x0488ADE4},
        "BRANCH_ID": 0x7A737763,
        "TX_VERSION": 4,
        "OVERWINTERED": True,
        "VERSION_GROUP_ID": 0x892F2085,
    },
    "kmd": {
        "NAME": "Komodo",
        "SYMBOL": "KMD",
        "BIP44_COIN_TYPE": 141,
        "WIF_PREFIX": 0xBC,
        "ADDRTYPE_P2PKH": bytes.fromhex("3C"),
        "ADDRTYPE_P2SH": bytes.fromhex("55"),
        "DEFAULT_PORTS": {"t": "10001", "s": "20001"},
        "SERVERS": ("electrum1.cipig.net", "electrum2.cipig.net"),
        "EXPLORER": "https://kmdexplorer.gleec.com",
        "BITCORE_API": "https://kmdexplorer.gleec.com/insight-api-komodo/",
        "BITCORE_SOCKET_PATH": "/socket.io/",
        "XPUB_HEADERS": {"standard": 0x0488B21E},
        "XPRV_HEADERS": {"standard": 0x0488ADE4},
        "BRANCH_ID": 0x76B809BB,
        "TX_VERSION": 4,
        "OVERWINTERED": True,
        "VERSION_GROUP_ID": 0x892F2085,
    },
    "ltc": {
        "NAME": "Litecoin",
        "SYMBOL": "LTC",
        "BIP44_COIN_TYPE": 2,
        "WIF_PREFIX": 0xB0,
        "ADDRTYPE_P2PKH": bytes.fromhex("30"),
        "ADDRTYPE_P2SH": bytes.fromhex("32"),
        "DEFAULT_PORTS": {"t": "50001", "s": "50002"},
        "SERVERS": (
            "electrum.ltc.xurious.com",
            "backup.electrum-ltc.org",
            "ltc.aftrek.org",
        ),
        "EXPLORER": "https://litecoinspace.org/",
        "BITCORE_API": "",
        "BITCORE_SOCKET_PATH": "/socket.io/",
        "XPUB_HEADERS": {"standard": 0x0488B21E},
        "XPRV_HEADERS": {"standard": 0x0488ADE4},
        "BRANCH_ID": 0,
        "TX_VERSION": 2,
        "OVERWINTERED": False,
        "VERSION_GROUP_ID": None,
    },
}


class CoinLoaderTests(unittest.TestCase):
    def test_all_coin_fields_match_original_mainnet_values(self):
        self.assertEqual(set(COINS), set(EXPECTED))
        for coin_id, fields in EXPECTED.items():
            with self.subTest(coin=coin_id):
                coin = COINS[coin_id]
                self.assertIsInstance(coin, CoinConfig)
                self.assertEqual(coin.ID, coin_id)
                for field, expected in fields.items():
                    actual = getattr(coin, field)
                    if field in {"DEFAULT_PORTS", "XPUB_HEADERS", "XPRV_HEADERS"}:
                        actual = dict(actual)
                    self.assertEqual(actual, expected)

    def test_explorer_and_api_urls_are_separate_values(self):
        for coin_id, expected in EXPECTED.items():
            with self.subTest(coin=coin_id):
                config = get_coin(coin_id)
                self.assertEqual(config.EXPLORER, expected["EXPLORER"])
                self.assertEqual(config.BITCORE_API, expected["BITCORE_API"])
                self.assertNotEqual(config.EXPLORER, config.BITCORE_API)

    def test_types_mainnet_only_and_package_relative_discovery(self):
        original_directory = os.getcwd()
        with tempfile.TemporaryDirectory() as working_directory:
            try:
                os.chdir(working_directory)
                self.assertEqual(set(load_coins()), set(EXPECTED))
            finally:
                os.chdir(original_directory)

        for config in COINS.values():
            self.assertIsInstance(config.ADDRTYPE_P2PKH, bytes)
            self.assertIsInstance(config.ADDRTYPE_P2SH, bytes)
            self.assertIsInstance(config.WIF_PREFIX, int)
            self.assertIsInstance(config.BRANCH_ID, int)
            self.assertTrue(all(isinstance(port, str) for port in config.DEFAULT_PORTS.values()))
            self.assertTrue(all(isinstance(host, str) for host in config.SERVERS))
            raw = json.loads(
                (ROOT / "src" / "coins" / f"{config.ID}.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertFalse(
                any("testnet" in key.casefold() or "profile" in key.casefold() for key in raw)
            )
            self.assertNotIn("TESTNET", raw)

    def test_registry_and_nested_values_are_immutable(self):
        with self.assertRaises(TypeError):
            COINS["other"] = DEFAULT_COIN
        with self.assertRaises(TypeError):
            DEFAULT_COIN.DEFAULT_PORTS["t"] = "1"
        with self.assertRaises(TypeError):
            DEFAULT_COIN.XPUB_HEADERS["standard"] = 1
        with self.assertRaises(AttributeError):
            DEFAULT_COIN.NAME = "Changed"
        self.assertIsInstance(DEFAULT_COIN.SERVERS, tuple)

    def _write_configs(self, entries):
        temporary = tempfile.TemporaryDirectory()
        directory = Path(temporary.name)
        for filename, data in entries:
            (directory / filename).write_text(
                json.dumps(data),
                encoding="utf-8",
            )
        return temporary, directory

    def _btcz_json(self):
        return json.loads(
            (ROOT / "src" / "coins" / "btcz.json").read_text(encoding="utf-8")
        )

    def test_invalid_missing_unknown_and_malformed_configs_are_rejected(self):
        valid = self._btcz_json()
        invalid_configs = []

        missing = copy.deepcopy(valid)
        del missing["BRANCH_ID"]
        invalid_configs.append(missing)

        unknown = copy.deepcopy(valid)
        unknown["TESTNET"] = True
        invalid_configs.append(unknown)

        invalid_value = copy.deepcopy(valid)
        invalid_value["ADDRTYPE_P2PKH"] = "not-hex"
        invalid_configs.append(invalid_value)

        invalid_ports = copy.deepcopy(valid)
        invalid_ports["DEFAULT_PORTS"]["t"] = 50001
        invalid_configs.append(invalid_ports)

        for data in invalid_configs:
            with self.subTest(config=data):
                temporary, directory = self._write_configs([("coin.json", data)])
                try:
                    with self.assertRaises(ValueError):
                        load_coins(directory)
                finally:
                    temporary.cleanup()

        temporary = tempfile.TemporaryDirectory()
        try:
            (Path(temporary.name) / "broken.json").write_text(
                '{"ID":',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_coins(temporary.name)
        finally:
            temporary.cleanup()

    def test_duplicate_ids_and_case_insensitive_symbols_are_rejected(self):
        first = self._btcz_json()
        duplicate_id = copy.deepcopy(first)
        duplicate_id["SYMBOL"] = "OTHER"
        temporary, directory = self._write_configs([
            ("one.json", first),
            ("two.json", duplicate_id),
        ])
        try:
            with self.assertRaisesRegex(ValueError, "duplicate coin ID"):
                load_coins(directory)
        finally:
            temporary.cleanup()

        second = copy.deepcopy(first)
        second["ID"] = "other"
        second["SYMBOL"] = first["SYMBOL"].lower()
        temporary, directory = self._write_configs([
            ("one.json", first),
            ("two.json", second),
        ])
        try:
            with self.assertRaisesRegex(ValueError, "duplicate coin symbol"):
                load_coins(directory)
        finally:
            temporary.cleanup()

    def test_bip44_derivation_uses_each_explicit_coin_configuration(self):
        from src.keystore import bip44_derivation

        expected = {
            "btcz": "m/44'/177'/7'",
            "flux": "m/44'/19167'/7'",
            "zer": "m/44'/323'/7'",
            "zerc": "m/44'/133'/7'",
            "kmd": "m/44'/141'/7'",
            "ltc": "m/44'/2'/7'",
        }

        for coin_id, derivation in expected.items():
            with self.subTest(coin=coin_id):
                self.assertEqual(
                    bip44_derivation(7, get_coin(coin_id)),
                    derivation,
                )

        for coin_id in (
            "zer", "btcz", "zerc", "flux", "kmd", "ltc", "btcz", "zer"
        ):
            self.assertEqual(
                bip44_derivation(2, get_coin(coin_id)).split("/")[2],
                f"{get_coin(coin_id).BIP44_COIN_TYPE}'",
            )
        self.assertEqual(
            bip44_derivation(7, get_coin("flux"), bip43_purpose=49),
            "m/49'/19167'/7'",
        )
        with self.assertRaises(TypeError):
            bip44_derivation(7, 177)

    def test_bip44_coin_type_is_required_and_must_be_nonnegative_integer(self):
        valid = self._btcz_json()
        invalid_values = (True, False, -1, 1.5, "177", None)
        for value in invalid_values:
            with self.subTest(value=value):
                invalid = copy.deepcopy(valid)
                invalid["BIP44_COIN_TYPE"] = value
                temporary, directory = self._write_configs(
                    [("coin.json", invalid)]
                )
                try:
                    with self.assertRaises(ValueError):
                        load_coins(directory)
                finally:
                    temporary.cleanup()

        missing = copy.deepcopy(valid)
        del missing["BIP44_COIN_TYPE"]
        temporary, directory = self._write_configs(
            [("coin.json", missing)]
        )
        try:
            with self.assertRaisesRegex(ValueError, "BIP44_COIN_TYPE"):
                load_coins(directory)
        finally:
            temporary.cleanup()

    def test_runtime_modules_do_not_use_removed_global_coin_selection(self):
        runtime_sources = list((ROOT / "src").rglob("*.py"))
        for source in runtime_sources:
            text = source.read_text(encoding="utf-8")
            with self.subTest(source=source.name):
                self.assertNotIn("constants.net", text)
                self.assertNotIn("constants.COINS", text)
                self.assertNotIn("constants.set_coin", text)
                self.assertNotIn("set_as_network", text)
        self.assertFalse((ROOT / "src" / "constants.py").exists())

    def test_crypto_compatibility_vectors_and_explicit_coin(self):
        from src import crypto
        from src.transaction import Transaction, get_address_from_output_script

        secret = bytes.fromhex("01" * 32)
        public_key = bytes.fromhex(
            crypto.public_key_from_private_key(secret, compressed=True)
        )
        self.assertEqual(
            crypto.public_key_to_p2pkh(public_key, get_coin("btcz")),
            "t1Uy2cPMA3p5WDggEA1b32PwaaB2nfDssvp",
        )
        wif = crypto.serialize_privkey(
            secret,
            compressed=True,
            txin_type="p2pkh",
            coin=get_coin("btcz"),
        )
        self.assertEqual(
            wif,
            "p2pkh:KwFfNUhSDaASSAwtG7ssQM1uVX8RgX5GHWnnLfhfiQDigjioWXHH",
        )
        self.assertEqual(
            crypto.deserialize_privkey(wif, get_coin("btcz")),
            ("p2pkh", secret, True),
        )
        xprv, xpub = crypto.bip32_root(
            bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
            "standard",
            coin=get_coin("btcz"),
        )
        self.assertEqual(
            xpub,
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        )
        self.assertEqual(crypto.deserialize_xprv(xprv, coin=get_coin("btcz"))[0], "standard")
        script = crypto.address_to_script(
            "t1Uy2cPMA3p5WDggEA1b32PwaaB2nfDssvp",
            get_coin("zer"),
        )
        self.assertEqual(
            get_address_from_output_script(
                bytes.fromhex(script),
                coin=get_coin("zer"),
            )[1],
            "t1Uy2cPMA3p5WDggEA1b32PwaaB2nfDssvp",
        )
        self.assertEqual(Transaction(None, coin=get_coin("zer")).coin.ID, "zer")

    def test_kmd_address_wif_and_extended_key_vectors(self):
        from src import crypto
        from src.keystore import (
            Imported_KeyStore,
            from_private_key_list,
            get_private_keys,
            is_private_key_list,
        )

        coin = get_coin("kmd")
        self.assertIs(get_coin("KMD"), coin)
        secret = bytes.fromhex("01" * 32)
        pubkey = bytes.fromhex(
            crypto.public_key_from_private_key(secret, compressed=True)
        )
        address = crypto.public_key_to_p2pkh(pubkey, coin)
        self.assertEqual(address, "RLNcgZpJgK6Uh3zXgkm2z7As5nJJVt6HXr")
        self.assertTrue(crypto.is_address(address, coin))
        self.assertFalse(crypto.is_address(address, get_coin("btcz")))
        addrtype, hash160 = crypto.b58_address_to_hash160(address, coin)
        self.assertEqual(addrtype, bytes.fromhex("3C"))
        self.assertEqual(
            crypto.hash160_to_p2pkh(hash160, coin),
            address,
        )
        known_address = "RUu4W36ujrLRxA19jtH5uNH4rFdwESRXWj"
        self.assertEqual(
            crypto.b58_address_to_hash160(known_address, coin),
            (
                bytes.fromhex("3C"),
                bytes.fromhex("d7330a14041c69c7412a5461b6ca022c774afb7d"),
            ),
        )

        wif = crypto.serialize_privkey(
            secret,
            compressed=True,
            txin_type="p2pkh",
            coin=coin,
        )
        self.assertEqual(
            wif,
            "p2pkh:Up3VgAKQio8guDjySfZTAnh8RbBZmdLt42AbuvVMB7SRabip7y9r",
        )
        self.assertEqual(
            crypto.deserialize_privkey(wif, coin),
            ("p2pkh", secret, True),
        )
        standard_wif = wif.split(":", 1)[1]
        self.assertEqual(
            crypto.deserialize_privkey(standard_wif, coin),
            ("p2pkh", secret, True),
        )
        self.assertEqual(get_private_keys(standard_wif, coin), [standard_wif])
        self.assertTrue(is_private_key_list(standard_wif, coin))
        self.assertIsNone(get_private_keys(standard_wif, get_coin("btcz")))
        imported_store = from_private_key_list(standard_wif, coin)
        self.assertIs(imported_store.coin, coin)
        store = Imported_KeyStore({}, coin=coin)
        txin_type, imported_pubkey = store.import_privkey(wif, None)
        self.assertEqual(txin_type, "p2pkh")
        self.assertEqual(
            store.get_private_key(imported_pubkey, None),
            (secret, True),
        )

        _, xpub = crypto.bip32_root(
            bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
            "standard",
            coin=coin,
        )
        self.assertEqual(
            xpub,
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        )
        self.assertEqual(crypto.deserialize_xpub(xpub, coin=coin)[0], "standard")

    def test_kmd_sapling_transaction_serialization_and_signing(self):
        from src import crypto
        from src.transaction import Transaction

        coin = get_coin("kmd")
        secret = bytes.fromhex("01" * 32)
        pubkey = crypto.public_key_from_private_key(secret, compressed=True)
        address = crypto.public_key_to_p2pkh(bytes.fromhex(pubkey), coin)
        tx = Transaction.from_io(
            [{
                "type": "p2pkh",
                "num_sig": 1,
                "x_pubkeys": [pubkey],
                "pubkeys": [pubkey],
                "signatures": [None],
                "address": address,
                "prevout_hash": "11" * 32,
                "prevout_n": 0,
                "sequence": 0xFFFFFFFE,
                "value": 100000,
            }],
            [(crypto.TYPE_ADDRESS, address, 90000)],
            coin=coin,
        )
        unsigned = tx.serialize()
        self.assertTrue(unsigned.startswith("04000080"))
        self.assertTrue(tx.overwintered)
        tx.sign({pubkey: (secret, True)})
        self.assertTrue(tx.is_complete())
        self.assertTrue(tx.serialize().startswith("04000080"))
        self.assertEqual(
            tx._inputs[0]["signatures"][0],
            "3045022100ec9a7446102dccb55d42b243904866fb52d2e1a64d1e7e477f02a7c5020bfdbf02200b11fd31ad2bea3c442b3589d8606afd7d1551fd909fe6a3bc813909fd9064c701",
        )
        self.assertEqual(
            tx.serialize(),
            "0400008085202f89011111111111111111111111111111111111111111111111111111111111111111000000006b483045022100ec9a7446102dccb55d42b243904866fb52d2e1a64d1e7e477f02a7c5020bfdbf02200b11fd31ad2bea3c442b3589d8606afd7d1551fd909fe6a3bc813909fd9064c70121031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078ffeffffff01905f0100000000001976a91479b000887626b294a914501a4cd226b58b23598388ac00000000000000000000000000000000000000",
        )
        self.assertEqual(
            Transaction(tx.serialize(), coin=coin).serialize(),
            tx.serialize(),
        )

    def test_kmd_electrum_ports_and_manager_protocol_selection(self):
        import asyncio

        from src.clients import ElectrumClient
        from src.manager import ClientManager

        async def verify_clients():
            coin = get_coin("kmd")
            tcp = ElectrumClient(coin, protocol="tcp")
            ssl = ElectrumClient(coin, protocol="ssl")
            self.assertEqual(
                tcp.build_target("electrum1.cipig.net"),
                ("electrum1.cipig.net", 10001),
            )
            self.assertEqual(
                ssl.build_target("electrum2.cipig.net"),
                ("electrum2.cipig.net", 20001),
            )
            with self.assertRaisesRegex(ValueError, "no configured port"):
                ElectrumClient(coin, protocol="wss").build_target(
                    "electrum1.cipig.net"
                )

            manager = ClientManager()
            client = manager.add("kmd", "electrum")
            self.assertIsInstance(client, ElectrumClient)
            self.assertIs(client.coin, coin)
            self.assertEqual(
                manager.protocols["kmd"],
                ["tcp", "ssl", "bitcore"],
            )

        asyncio.run(verify_clients())

    def test_manager_binds_each_client_to_its_own_coin_configuration(self):
        import asyncio

        from src.manager import ClientManager

        async def create_clients():
            manager = ClientManager()
            electrum_client = manager.add("btcz")
            bitcore_client = manager.add("zer")
            self.assertIs(electrum_client.coin, get_coin("btcz"))
            self.assertIs(bitcore_client.coin, get_coin("zer"))
            self.assertIs(manager.coin_configs["btcz"], get_coin("btcz"))
            self.assertIs(manager.coin_configs["zer"], get_coin("zer"))
            self.assertFalse(hasattr(manager, "set_network"))

        asyncio.run(create_clients())

    def test_overwinter_signatures_use_the_selected_coin_branch_id(self):
        from src import crypto
        from src.transaction import Transaction

        secret = bytes.fromhex("01" * 32)
        public_key = crypto.public_key_from_private_key(secret, compressed=True)
        expected_signatures = {
            "btcz": (
                "3045022100fd1a598f0529acd242e75a5421bb047b71cbab37ee14f064ad743e1e11d5c9c0022000c661247d4a5ec75450da615a78696c439c1a3e1577548b75dd0c17c174ff1e01"
            ),
            "zer": (
                "3045022100f763c7d1de5ce52f9c73ce430cbbd84f6b05a4d0d2887e33088a36999fc571cf022006cf926df060316c48d1bdb77d5c15f89f0f5b2dc10ebf238b627fc639d0437101"
            ),
        }

        for coin_id, expected_signature in expected_signatures.items():
            coin = get_coin(coin_id)
            transaction = Transaction(None, coin=coin)
            transaction._inputs = [{
                "type": "p2pkh",
                "num_sig": 1,
                "x_pubkeys": [public_key],
                "pubkeys": [public_key],
                "signatures": [None],
                "address": crypto.public_key_to_p2pkh(
                    bytes.fromhex(public_key),
                    coin,
                ),
                "prevout_hash": "11" * 32,
                "prevout_n": 0,
                "sequence": 0xFFFFFFFE,
                "value": 100000,
            }]
            transaction._outputs = []
            transaction.sign({public_key: (secret, True)})
            self.assertEqual(
                transaction._inputs[0]["signatures"][0],
                expected_signature,
            )


if __name__ == "__main__":
    unittest.main()
