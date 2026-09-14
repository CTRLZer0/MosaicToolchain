"""Canonical Objective-C ABI catalog codec used by Mosaic authoring tools."""

from __future__ import annotations

from dataclasses import dataclass
import pathlib

HEADER = "MOSAIC-OBJC-ABI\t1"
MAX_RECORDS = 16_384
MAX_BYTES = 4 * 1024 * 1024
MAX_CLASS_LENGTH = 256
MAX_SELECTOR_LENGTH = 1_024
MAX_ENCODING_LENGTH = 4_096


@dataclass(frozen=True, order=True)
class ABIRecord:
    class_method: bool
    class_name: str
    selector: str
    encoding: str


def escape_field(value: str) -> str:
    return (value.replace("\\", "\\\\")
            .replace("\t", "\\t")
            .replace("\n", "\\n")
            .replace("\r", "\\r"))


def _validate(record: ABIRecord) -> None:
    if not record.class_name or not record.selector or not record.encoding:
        raise ValueError("Objective-C ABI catalog record is incomplete")
    if len(record.class_name) > MAX_CLASS_LENGTH:
        raise ValueError("Objective-C ABI class name exceeds safety limit")
    if len(record.selector) > MAX_SELECTOR_LENGTH:
        raise ValueError("Objective-C ABI selector exceeds safety limit")
    if len(record.encoding) > MAX_ENCODING_LENGTH:
        raise ValueError("Objective-C ABI encoding exceeds safety limit")


def encode(records: list[ABIRecord]) -> str:
    unique: dict[tuple[bool, str, str], ABIRecord] = {}
    for record in records:
        _validate(record)
        key = (record.class_method, record.class_name, record.selector)
        previous = unique.get(key)
        if previous is not None and previous.encoding != record.encoding:
            raise ValueError(
                f"conflicting Objective-C ABI encodings for {record.class_name} {record.selector}")
        unique[key] = record
    if len(unique) > MAX_RECORDS:
        raise ValueError("Objective-C ABI catalog exceeds record safety limit")

    lines = [HEADER]
    for record in sorted(unique.values()):
        kind = "C" if record.class_method else "I"
        lines.append("\t".join((kind, escape_field(record.class_name),
                                escape_field(record.selector), escape_field(record.encoding))))
    text = "\n".join(lines) + "\n"
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Objective-C ABI catalog exceeds byte safety limit")
    return text


def write(path: pathlib.Path, records: list[ABIRecord]) -> None:
    text = encode(records)
    path.write_text(text, encoding="utf-8")
