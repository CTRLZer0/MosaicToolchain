#!/usr/bin/env python3
"""Shared target/ABI classification for portable Dependency Engine tooling."""
from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class TargetABI:
    triple: str
    platform: str
    family: str
    pointer_bits: int


def classify_target(triple: str) -> TargetABI:
    lower = triple.lower()
    arch = lower.split('-', 1)[0]
    if 'apple-ios' in lower:
        platform = 'ios'
    elif 'apple-macos' in lower or 'apple-darwin' in lower:
        platform = 'macos'
    elif 'android' in lower:
        platform = 'android'
    elif 'windows' in lower or 'msvc' in lower or 'mingw' in lower:
        platform = 'windows'
    elif 'linux' in lower:
        platform = 'linux'
    else:
        platform = 'unknown'

    if arch.startswith(('armv7', 'thumbv7')):
        return TargetABI(triple, platform,
                         'darwin-aapcs32' if platform in {'ios', 'macos'} else 'aapcs32', 32)
    if arch in {'arm64', 'arm64e', 'aarch64'}:
        family = ('darwin-aapcs64' if platform in {'ios', 'macos'} else
                  'windows-arm64' if platform == 'windows' else 'aapcs64')
        return TargetABI(triple, platform, family, 64)
    if arch in {'i386', 'i486', 'i586', 'i686', 'x86'}:
        return TargetABI(triple, platform,
                         'windows-x86' if platform == 'windows' else 'sysv-x86', 32)
    if arch in {'x86_64', 'amd64'}:
        return TargetABI(triple, platform,
                         'windows-x86_64' if platform == 'windows' else 'sysv-x86_64', 64)
    if arch.startswith('riscv64'):
        return TargetABI(triple, platform, 'riscv64', 64)
    return TargetABI(triple, platform, 'unknown', 0)


def target_family(triple: str) -> str:
    target = classify_target(triple)
    if target.platform == 'ios':
        return 'armv7-apple-ios' if target.family == 'darwin-aapcs32' else 'arm64-apple-ios'
    if target.platform == 'macos': return 'apple-macos'
    if target.platform in {'android', 'linux', 'windows'}: return target.platform
    return triple


def abi_transfer(source: TargetABI, destination: TargetABI, risky_shape: bool) -> str:
    if source.family == 'unknown' or destination.family == 'unknown': return 'none'
    if source.family == destination.family: return 'exact-abi'
    if risky_shape or source.pointer_bits != destination.pointer_bits: return 'semantic-only'
    arm32 = {'darwin-aapcs32', 'aapcs32'}
    arm64 = {'darwin-aapcs64', 'aapcs64', 'windows-arm64'}
    if ({source.family, destination.family} <= arm32 or
            {source.family, destination.family} <= arm64):
        return 'scalar-call-shape'
    return 'semantic-only'
