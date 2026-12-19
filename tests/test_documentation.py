import ast
import re
import unittest
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = {
    "basic_connection.py",
    "manager_multiple_coins.py",
    "electrum_balance.py",
    "electrum_address_subscription.py",
    "bitcore_client.py",
    "status_and_notifications.py",
    "address_and_key_utilities.py",
    "keystore_bip44.py",
    "transaction_creation_and_signing.py",
    "custom_coin_configuration.py",
    "long_running_monitor.py",
}


class DocumentationTests(unittest.TestCase):
    def test_all_documented_examples_exist_and_parse(self):
        examples_dir = ROOT / "examples"
        self.assertTrue(
            EXAMPLES.issubset({path.name for path in examples_dir.glob("*.py")})
        )
        for path in sorted(examples_dir.glob("*.py")):
            with self.subTest(example=path.name):
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    def test_local_markdown_links_resolve(self):
        markdown_files = [ROOT / "README.md"]
        markdown_files.extend(sorted((ROOT / "docs").glob("*.md")))
        link_pattern = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")

        for markdown_path in markdown_files:
            text = markdown_path.read_text(encoding="utf-8")
            for target in link_pattern.findall(text):
                target = target.strip().strip("<>")
                parsed = urlsplit(target)
                if parsed.scheme or target.startswith("#"):
                    continue
                relative_path = parsed.path.split("#", 1)[0]
                if not relative_path:
                    continue
                resolved = (markdown_path.parent / relative_path).resolve()
                with self.subTest(document=markdown_path.name, target=target):
                    self.assertTrue(resolved.exists(), f"Missing link target: {target}")


if __name__ == "__main__":
    unittest.main()
