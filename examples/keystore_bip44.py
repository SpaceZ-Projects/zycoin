"""Local-only derivation; set a disposable/test BIP39 phrase in the environment."""

import os

from zycoin import crypto
from zycoin.coin_loader import get_coin
from zycoin.keystore import (
    bip39_is_checksum_valid,
    bip44_derivation,
    from_bip39_seed,
)


def main():
    mnemonic = os.environ.get("ZYCOIN_BIP39_MNEMONIC")
    if not mnemonic:
        raise SystemExit("Set ZYCOIN_BIP39_MNEMONIC before running this example.")

    valid_checksum, valid_words = bip39_is_checksum_valid(mnemonic)
    if not (valid_checksum and valid_words):
        raise ValueError("The supplied BIP39 phrase is invalid")

    coin = get_coin(os.environ.get("ZYCOIN_COIN", "ltc"))
    derivation = bip44_derivation(0, coin)
    keystore = from_bip39_seed(
        mnemonic,
        os.environ.get("ZYCOIN_BIP39_PASSPHRASE", ""),
        derivation,
        coin=coin,
    )
    pubkey = keystore.derive_pubkey(for_change=0, n=0)
    address = crypto.public_key_to_p2pkh(bytes.fromhex(pubkey), coin)
    print("path:", derivation + "/0/0")
    print("address:", address)
    # Do not print or persist the mnemonic, xprv, or keystore dump.


if __name__ == "__main__":
    main()
