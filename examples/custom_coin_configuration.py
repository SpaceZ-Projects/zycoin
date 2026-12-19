"""Local-only schema demonstration; the temporary clone is not a real coin."""

import json
import tempfile
from importlib.resources import files
from pathlib import Path

from zycoin.coin_loader import get_coin, load_coins


def main():
    source = files("zycoin").joinpath("coins/btcz.json")
    data = json.loads(source.read_text(encoding="utf-8"))
    data["ID"] = "validation-demo"
    data["NAME"] = "Validation-only example"
    data["SYMBOL"] = "DEMO"
    data["SERVERS"] = []
    data["BITCORE_API"] = ""

    with tempfile.TemporaryDirectory() as temporary_directory:
        config_path = Path(temporary_directory) / "demo.json"
        config_path.write_text(json.dumps(data), encoding="utf-8")
        separate_registry = load_coins(temporary_directory)
        print(separate_registry["validation-demo"])

    # The separately loaded registry does not mutate the bundled registry.
    print("bundled default remains:", get_coin("btcz").ID)
    print(
        "Do not connect to or derive funds with the temporary BTCZ-derived "
        "metadata; replace every protocol parameter with independently verified values."
    )


if __name__ == "__main__":
    main()
