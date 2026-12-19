"""Local-only demonstration using a disposable random key (never for funds)."""

import os

from ecdsa import SECP256k1, SigningKey
from zycoin import crypto
from zycoin.coin_loader import get_coin


def main():
    coin = get_coin("ltc")
    private_key = SigningKey.generate(curve=SECP256k1).to_string()
    public_key = bytes.fromhex(
        crypto.public_key_from_private_key(private_key, compressed=True)
    )
    address = crypto.public_key_to_p2pkh(public_key, coin)
    wif = crypto.serialize_privkey(
        private_key,
        compressed=True,
        txin_type="p2pkh",
        coin=coin,
    )
    txin_type, decoded_key, compressed = crypto.deserialize_privkey(wif, coin)

    # An unrelated random seed only demonstrates BIP32 serialization.
    _, xpub = crypto.bip32_root(os.urandom(32), "standard", coin=coin)
    print("address:", address)
    print("valid for LTC:", crypto.is_address(address, coin))
    print("WIF round trip:", (txin_type, decoded_key == private_key, compressed))
    print("xpub valid:", crypto.is_xpub(xpub, coin))
    # Do not print or persist the generated private key, WIF, or xprv.


if __name__ == "__main__":
    main()
