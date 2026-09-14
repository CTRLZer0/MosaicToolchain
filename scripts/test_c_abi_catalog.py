import json
import pathlib
import tempfile
import unittest

from c_abi_catalog import CABIRecord, decode, encode
from generate_c_abi_catalog import load_builtin_contracts, load_recipes


class CAbiCatalogTests(unittest.TestCase):
    def test_round_trip_is_deterministic_and_escaped(self) -> None:
        records = [
            CABIRecord("F", "libSystem", "_probe", "int (const char *)",
                       "integer", ("pointer",), False, "unspecified", "probe-recipe"),
            CABIRecord("D", "UIKit", "_ProbeKey", "const char\t*", ownership="n/a"),
        ]
        text = encode(list(reversed(records)))
        self.assertEqual(decode(text), sorted(records))
        self.assertIn(r"const char\t*", text)
        self.assertEqual(encode(decode(text)), text)

    def test_conflicting_duplicate_is_rejected(self) -> None:
        first = CABIRecord("F", "libSystem", "_probe", "int (void)", "integer")
        second = CABIRecord("F", "libSystem", "_probe", "void (void)", "void")
        with self.assertRaisesRegex(ValueError, "conflicting C ABI records"):
            encode([first, second])

    def test_builtin_contract_registry_matches_recipe_registry(self) -> None:
        builtins = load_builtin_contracts()
        recipes = load_recipes()
        for name in ("__memcpy_chk", "__memset_chk", "__udivdi3", "__divdi3"):
            self.assertIn(name, builtins)
            self.assertEqual(builtins[name]["recipe"], recipes[name])
        self.assertEqual(builtins["__memcpy_chk"]["parameterABI"],
                         ["pointer", "pointer", "integer", "integer"])
        self.assertEqual(builtins["__udivdi3"]["returnABI"], "integer")

    def test_registry_validation_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "builtins.json"
            path.write_text(json.dumps({
                "schemaVersion": 1,
                "targetFamily": "arm64-apple-ios",
                "contracts": {},
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "wrong ABI family"):
                load_builtin_contracts(path)


if __name__ == "__main__":
    unittest.main()
