"""Canonical C/data ABI catalog codec for Mosaic authoring."""

from __future__ import annotations

from dataclasses import dataclass
import pathlib

HEADER = "MOSAIC-C-ABI\t1"
MAX_RECORDS = 65_536
MAX_BYTES = 8 * 1024 * 1024
MAX_FIELD = 8 * 1024


@dataclass(frozen=True, order=True)
class CABIRecord:
    kind: str  # "F" function, "D" data
    provider: str
    symbol: str
    type: str
    return_abi: str = ""
    parameter_abi: tuple[str, ...] = ()
    variadic: bool = False
    ownership: str = ""
    recipe: str = ""


def escape(value: str) -> str:
    return (value.replace("\\", "\\\\")
            .replace("\t", "\\t")
            .replace("\n", "\\n")
            .replace("\r", "\\r"))


def unescape(value: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(value):
        if value[index] != "\\":
            out.append(value[index])
            index += 1
            continue
        index += 1
        if index >= len(value):
            raise ValueError("C ABI field ends with an escape")
        code = value[index]
        mapping = {"t": "\t", "n": "\n", "r": "\r", "\\": "\\"}
        if code not in mapping:
            raise ValueError(f"unsupported C ABI escape: \\{code}")
        out.append(mapping[code])
        index += 1
    return "".join(out)


def _validate(record: CABIRecord) -> None:
    if record.kind not in {"F", "D"}:
        raise ValueError("C ABI record kind is invalid")
    for value in (record.provider, record.symbol, record.type, record.return_abi,
                  *record.parameter_abi, record.ownership, record.recipe):
        if len(value) > MAX_FIELD:
            raise ValueError("C ABI record field exceeds safety limit")
    if not record.symbol or not record.type:
        raise ValueError("C ABI record is incomplete")
    if record.kind == "D" and (record.return_abi or record.parameter_abi or record.variadic):
        raise ValueError("C ABI data record contains function metadata")


def encode(records: list[CABIRecord]) -> str:
    unique: dict[tuple[str, str, str], CABIRecord] = {}
    for record in records:
        _validate(record)
        key = (record.kind, record.provider, record.symbol)
        previous = unique.get(key)
        if previous is not None and previous != record:
            raise ValueError(f"conflicting C ABI records for {record.symbol}")
        unique[key] = record
    if len(unique) > MAX_RECORDS:
        raise ValueError("C ABI catalog exceeds record safety limit")

    lines = [HEADER]
    for record in sorted(unique.values()):
        params = ",".join(record.parameter_abi)
        lines.append("\t".join(escape(value) for value in (
            record.kind, record.provider, record.symbol, record.type,
            record.return_abi, params, "1" if record.variadic else "0",
            record.ownership, record.recipe,
        )))
    text = "\n".join(lines) + "\n"
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("C ABI catalog exceeds byte safety limit")
    return text


def decode(text: str) -> list[CABIRecord]:
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("C ABI catalog exceeds byte safety limit")
    lines = text.splitlines()
    if not lines or lines[0] != HEADER:
        raise ValueError("C ABI catalog has an unsupported header")
    records: list[CABIRecord] = []
    for line in lines[1:]:
        if not line:
            continue
        fields = line.split("\t")
        if len(fields) != 9:
            raise ValueError("C ABI catalog record field count is invalid")
        kind, provider, symbol, type_name, return_abi, params, variadic, ownership, recipe = (
            unescape(value) for value in fields)
        if variadic not in {"0", "1"}:
            raise ValueError("C ABI catalog variadic flag is invalid")
        record = CABIRecord(
            kind, provider, symbol, type_name, return_abi,
            tuple(value for value in params.split(",") if value),
            variadic == "1", ownership, recipe,
        )
        _validate(record)
        records.append(record)
    if len(records) > MAX_RECORDS:
        raise ValueError("C ABI catalog exceeds record safety limit")
    # Re-encode to enforce duplicate/conflict rules transactionally.
    encode(records)
    return records


def write(path: pathlib.Path, records: list[CABIRecord]) -> None:
    path.write_text(encode(records), encoding="utf-8")
