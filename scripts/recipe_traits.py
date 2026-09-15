#!/usr/bin/env python3
"""Portable semantic traits for Dependency Engine bridge recipes."""
from __future__ import annotations
import json
import pathlib
from dataclasses import dataclass, replace

DEFAULT_PATH = pathlib.Path(__file__).resolve().parents[1] / "data/recipe_traits.json"
_ALLOWED_PORTABILITY = {"global", "posix", "apple", "library", "itanium-cxx", "clang-blocks", "target"}
_ALLOWED_STATE = {"stateless", "guest-memory", "process", "resource", "external"}
_ALLOWED_ABI = {"scalar", "varargs", "callback", "aggregate", "opaque"}

@dataclass(frozen=True)
class RecipeTraits:
    domain: str
    portability: str
    state: str
    abi_sensitivity: str
    deterministic: bool

    @property
    def semantic_portable(self) -> bool:
        return self.portability == "global"

    @property
    def requires_adapter_review(self) -> bool:
        return self.abi_sensitivity != "scalar" or self.state in {"resource", "external"}

class RecipeTraitRegistry:
    def __init__(self, defaults: RecipeTraits, prefixes: dict[str, dict], exact: dict[str, dict]):
        self.defaults = defaults
        self.prefixes = dict(sorted(prefixes.items(), key=lambda item: len(item[0]), reverse=True))
        self.exact = exact

    @staticmethod
    def _merge(base: RecipeTraits, patch: dict) -> RecipeTraits:
        values = {
            "domain": patch.get("domain", base.domain),
            "portability": patch.get("portability", base.portability),
            "state": patch.get("state", base.state),
            "abi_sensitivity": patch.get("abiSensitivity", base.abi_sensitivity),
            "deterministic": patch.get("deterministic", base.deterministic),
        }
        if not values["domain"] or values["portability"] not in _ALLOWED_PORTABILITY or values["state"] not in _ALLOWED_STATE or values["abi_sensitivity"] not in _ALLOWED_ABI or not isinstance(values["deterministic"], bool):
            raise ValueError("recipe trait registry contains an invalid trait")
        return RecipeTraits(**values)

    def traits_for(self, recipe: str) -> RecipeTraits:
        value = self.defaults
        for prefix, patch in self.prefixes.items():
            if recipe.startswith(prefix):
                value = self._merge(value, patch)
                break
        if recipe in self.exact:
            value = self._merge(value, self.exact[recipe])
        return value


def load_recipe_traits(path: pathlib.Path = DEFAULT_PATH) -> RecipeTraitRegistry:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        raise ValueError("recipe trait registry has an unsupported schema")
    defaults = payload.get("defaults")
    prefixes = payload.get("prefixRules")
    exact = payload.get("exactRules")
    if not isinstance(defaults, dict) or not isinstance(prefixes, dict) or not isinstance(exact, dict):
        raise ValueError("recipe trait registry is malformed")
    base = RecipeTraits("unknown", "target", "external", "opaque", False)
    resolved = RecipeTraitRegistry._merge(base, defaults)
    return RecipeTraitRegistry(resolved, prefixes, exact)
