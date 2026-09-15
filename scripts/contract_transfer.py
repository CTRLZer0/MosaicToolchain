#!/usr/bin/env python3
"""Plan safe reuse of learned C ABI/semantic contracts across targets."""
from __future__ import annotations
import argparse
import collections
import json
import pathlib
from dataclasses import asdict, dataclass

from c_abi_catalog import CABIRecord, decode
from recipe_traits import RecipeTraits, load_recipe_traits
from target_abi import abi_transfer, classify_target

_POSIX = {'ios', 'macos', 'android', 'linux'}
_APPLE = {'ios', 'macos'}
_ITANIUM = {'ios', 'macos', 'android', 'linux'}

@dataclass(frozen=True)
class TransferDecision:
    symbol: str
    provider: str
    recipe: str
    domain: str
    abi_transfer: str
    action: str
    reason: str


def semantic_available(traits: RecipeTraits, source_platform: str,
                       destination_platform: str, same_provider: bool) -> bool:
    if traits.portability == 'global': return True
    if traits.portability == 'posix': return source_platform in _POSIX and destination_platform in _POSIX
    if traits.portability == 'apple': return source_platform in _APPLE and destination_platform in _APPLE
    if traits.portability == 'itanium-cxx': return source_platform in _ITANIUM and destination_platform in _ITANIUM
    if traits.portability == 'clang-blocks': return source_platform in _APPLE and destination_platform in _APPLE
    if traits.portability == 'library': return same_provider
    return source_platform == destination_platform


def risky_shape(record: CABIRecord, traits: RecipeTraits) -> bool:
    return (record.variadic or traits.abi_sensitivity in {'varargs', 'callback', 'aggregate', 'opaque'} or
            'aggregate' in record.parameter_abi or record.return_abi == 'aggregate')


def _decide(record: CABIRecord, source, destination, registry,
            destination_provider: str | None = None) -> TransferDecision:
    traits = registry.traits_for(record.recipe) if record.recipe else None
    if record.kind != 'F' or not record.recipe or traits is None:
        return TransferDecision(record.symbol, record.provider, record.recipe, 'unknown', 'none',
                                'manual-review', 'record has no executable semantic recipe')
    same_provider = destination_provider is None or destination_provider == record.provider
    semantic = semantic_available(traits, source.platform, destination.platform, same_provider)
    transfer = abi_transfer(source, destination, risky_shape(record, traits))
    if not semantic:
        action, reason = 'manual-review', 'recipe semantics are not portable to the destination platform'
    elif transfer == 'exact-abi' and not traits.requires_adapter_review:
        action, reason = 'reuse-contract', 'semantic recipe and calling convention are directly reusable'
    elif transfer in {'exact-abi', 'scalar-call-shape'} and traits.abi_sensitivity == 'scalar':
        action, reason = 'reuse-recipe-adapter', 'semantics transfer; regenerate only target marshalling/provider adapter'
    elif transfer in {'exact-abi', 'scalar-call-shape'}:
        action, reason = 'regenerate-marshaller', 'semantics transfer but ABI-sensitive state/callback/aggregate handling needs target lowering'
    else:
        action, reason = 'semantic-template', 'reuse verified behavior while re-authoring the destination ABI contract'
    return TransferDecision(record.symbol, record.provider, record.recipe, traits.domain,
                            transfer, action, reason)


def decide(record: CABIRecord, source_target: str, destination_target: str,
           destination_provider: str | None = None) -> TransferDecision:
    return _decide(record, classify_target(source_target), classify_target(destination_target),
                   load_recipe_traits(), destination_provider)


def plan(records: list[CABIRecord], source_target: str, destination_target: str) -> dict[str, object]:
    source = classify_target(source_target)
    destination = classify_target(destination_target)
    registry = load_recipe_traits()
    decisions = [_decide(record, source, destination, registry) for record in records]
    counts = collections.Counter(item.action for item in decisions)
    domains = collections.Counter(item.domain for item in decisions if item.domain != 'unknown')
    return {
        'schemaVersion': 1,
        'sourceTarget': source_target,
        'destinationTarget': destination_target,
        'sourceABI': asdict(source),
        'destinationABI': asdict(destination),
        'counts': dict(sorted(counts.items())),
        'domains': dict(sorted(domains.items())),
        'decisions': [asdict(item) for item in decisions],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('catalog', type=pathlib.Path)
    parser.add_argument('--source-target', required=True)
    parser.add_argument('--target', required=True)
    parser.add_argument('-o', '--output', type=pathlib.Path)
    args = parser.parse_args()
    records = decode(args.catalog.read_text(encoding='utf-8'))
    result = plan(records, args.source_target, args.target)
    text = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.output: args.output.write_text(text, encoding='utf-8')
    else: print(text, end='')
    return 0

if __name__ == '__main__': raise SystemExit(main())
