"""Resolve exact ARM32 Objective-C method encodings from an Apple SDK using Clang."""

from __future__ import annotations

from dataclasses import dataclass
import json
import pathlib
import re
import subprocess
from typing import Iterable

from objc_abi_catalog import ABIRecord

IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
LLVM_STRING_RE = re.compile(
    r'^(?P<ref>@OBJC_METH_VAR_(?:NAME|TYPE)_[A-Za-z0-9_.]*) = .* c"(?P<value>(?:\\.|[^"\\])*)"',
    re.MULTILINE,
)
METHOD_LIST_RE = re.compile(
    r'^@"_OBJC_\$_(?P<kind>CLASS|INSTANCE)_METHODS_(?P<probe>[A-Za-z0-9_]+)" = (?P<body>.*)$',
    re.MULTILINE,
)
METHOD_ENTRY_RE = re.compile(
    r"%struct\._objc_method \{ ptr (?P<name>@OBJC_METH_VAR_NAME_[A-Za-z0-9_.]*), "
    r"ptr (?P<type>@OBJC_METH_VAR_TYPE_[A-Za-z0-9_.]*),"
)


@dataclass(frozen=True)
class MethodDecl:
    selector: str
    class_method: bool
    return_spelled: str
    return_desugared: str
    parameter_spelled: tuple[str, ...]
    parameter_desugared: tuple[str, ...]
    variadic: bool = False

    def signature_key(self) -> tuple[object, ...]:
        return (self.class_method, self.selector, self.return_desugared,
                self.parameter_desugared, self.variadic)


@dataclass
class ClassDecl:
    name: str
    superclass: str | None
    methods: dict[tuple[bool, str], MethodDecl]
    type_parameters: tuple[str, ...] = ()


def _json_objects(text: str) -> Iterable[dict[str, object]]:
    decoder = json.JSONDecoder()
    cursor = 0
    while cursor < len(text):
        while cursor < len(text) and text[cursor].isspace():
            cursor += 1
        if cursor >= len(text):
            break
        value, cursor = decoder.raw_decode(text, cursor)
        if isinstance(value, dict):
            yield value


def _type_pair(value: object) -> tuple[str, str]:
    if not isinstance(value, dict):
        raise ValueError("Clang AST Objective-C type is missing")
    spelled = str(value.get("qualType", "")).strip()
    desugared = str(value.get("desugaredQualType", spelled)).strip()
    if not spelled or not desugared:
        raise ValueError("Clang AST Objective-C type is empty")
    return spelled, desugared


def _method(node: dict[str, object]) -> MethodDecl:
    selector = str(node.get("name", ""))
    if not selector:
        raise ValueError("Clang AST Objective-C method has no selector")
    return_spelled, return_desugared = _type_pair(node.get("returnType"))
    spelled: list[str] = []
    desugared: list[str] = []
    for child in node.get("inner", []):
        if not isinstance(child, dict) or child.get("kind") != "ParmVarDecl":
            continue
        item_spelled, item_desugared = _type_pair(child.get("type"))
        spelled.append(item_spelled)
        desugared.append(item_desugared)
    if selector.count(":") != len(spelled):
        raise ValueError(f"selector/parameter mismatch for {selector}")
    return MethodDecl(
        selector=selector,
        class_method=not bool(node.get("instance", False)),
        return_spelled=return_spelled,
        return_desugared=return_desugared,
        parameter_spelled=tuple(spelled),
        parameter_desugared=tuple(desugared),
        variadic=bool(node.get("variadic", False)),
    )


def parse_class_ast(text: str, class_name: str) -> ClassDecl | None:
    methods: dict[tuple[bool, str], MethodDecl] = {}
    superclass: str | None = None
    type_parameters: set[str] = set()
    found = False
    for node in _json_objects(text):
        kind = node.get("kind")
        owns_methods = False
        if kind == "ObjCInterfaceDecl" and node.get("name") == class_name:
            found = True
            owns_methods = True
            super_node = node.get("super")
            if isinstance(super_node, dict) and super_node.get("name"):
                superclass = str(super_node["name"])
        elif kind == "ObjCCategoryDecl":
            interface = node.get("interface")
            if isinstance(interface, dict) and interface.get("name") == class_name:
                found = True
                owns_methods = True
        if not owns_methods:
            continue
        for child in node.get("inner", []):
            if not isinstance(child, dict):
                continue
            if child.get("kind") == "ObjCTypeParamDecl" and child.get("name"):
                type_parameters.add(str(child["name"]))
                continue
            if child.get("kind") != "ObjCMethodDecl":
                continue
            method = _method(child)
            key = (method.class_method, method.selector)
            previous = methods.get(key)
            if previous is not None and previous.signature_key() != method.signature_key():
                raise ValueError(f"conflicting SDK declarations for {class_name} {method.selector}")
            methods[key] = method
    return ClassDecl(class_name, superclass, methods, tuple(sorted(type_parameters))) if found else None


def _decode_llvm_string(value: str) -> str:
    output = bytearray()
    cursor = 0
    while cursor < len(value):
        if value[cursor] != "\\":
            output.extend(value[cursor].encode("utf-8"))
            cursor += 1
            continue
        if (cursor + 2 < len(value) and
                all(ch in "0123456789abcdefABCDEF"
                    for ch in value[cursor + 1:cursor + 3])):
            output.append(int(value[cursor + 1:cursor + 3], 16))
            cursor += 3
            continue
        if cursor + 1 >= len(value):
            raise ValueError("LLVM Objective-C metadata string ends with an escape")
        output.extend(value[cursor + 1].encode("utf-8"))
        cursor += 2
    if output.endswith(b"\0"):
        output.pop()
    return output.decode("utf-8")


def parse_llvm_encodings(text: str, probe_classes: dict[str, str]) -> list[ABIRecord]:
    strings = {match.group("ref"): _decode_llvm_string(match.group("value"))
               for match in LLVM_STRING_RE.finditer(text)}
    records: list[ABIRecord] = []
    for method_list in METHOD_LIST_RE.finditer(text):
        probe = method_list.group("probe")
        class_name = probe_classes.get(probe)
        if class_name is None:
            continue
        class_method = method_list.group("kind") == "CLASS"
        for entry in METHOD_ENTRY_RE.finditer(method_list.group("body")):
            selector = strings.get(entry.group("name"))
            encoding = strings.get(entry.group("type"))
            if selector is None or encoding is None:
                raise ValueError("LLVM Objective-C method list references unknown metadata string")
            records.append(ABIRecord(class_method, class_name, selector, encoding))
    return records


def _replace_type_parameters(value: str, parameters: tuple[str, ...]) -> str:
    for parameter in parameters:
        value = re.sub(rf"\b{re.escape(parameter)}\b", "id", value)
    return value


def _method_source(method: MethodDecl, *, desugared: bool,
                   type_parameters: tuple[str, ...]) -> str:
    result_type = method.return_desugared if desugared else method.return_spelled
    parameters = method.parameter_desugared if desugared else method.parameter_spelled
    result_type = _replace_type_parameters(result_type, type_parameters)
    parameters = tuple(_replace_type_parameters(value, type_parameters) for value in parameters)
    kind = "+" if method.class_method else "-"
    if not parameters:
        declaration = f"{kind} ({result_type}){method.selector}"
    else:
        parts = method.selector.split(":")[:-1]
        declaration = kind + f" ({result_type})"
        declaration += " ".join(
            f"{part}:({parameter})p{index}"
            for index, (part, parameter) in enumerate(zip(parts, parameters, strict=True))
        )
        if method.variadic:
            declaration += ", ..."
    return declaration + " { __builtin_trap(); __builtin_unreachable(); }"


def render_probe(
    headers: list[pathlib.Path],
    classes: list[tuple[str, dict[tuple[bool, str], MethodDecl], tuple[str, ...]]],
    *, desugared: bool,
) -> tuple[str, dict[str, str]]:
    lines = [f'#import "{header}"' for header in headers]
    probes: dict[str, str] = {}
    for index, (class_name, methods, type_parameters) in enumerate(classes):
        probe = f"MosaicABIProbe_{index:04d}"
        probes[probe] = class_name
        lines.extend(("", f"@interface {probe} : {class_name}", "@end",
                      f"@implementation {probe}"))
        for method in sorted(methods.values(), key=lambda value: (value.class_method, value.selector)):
            lines.append(_method_source(method, desugared=desugared,
                                        type_parameters=type_parameters))
        lines.append("@end")
    return "\n".join(lines) + "\n", probes


class ClangARM32Oracle:
    def __init__(self, sdk: pathlib.Path, headers: list[pathlib.Path],
                 target: str = "armv7-apple-ios10.0") -> None:
        self.sdk = sdk
        self.headers = sorted(dict.fromkeys(headers))
        self.target = target
        self._classes: dict[str, ClassDecl | None] = {}
        self._source_prefix = "".join(f'#import "{header}"\n' for header in self.headers)

    def _clang(self, arguments: list[str], source: str,
               timeout: int = 120) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["xcrun", "clang", "-target", self.target, "-isysroot", str(self.sdk),
             *arguments], input=source, text=True, capture_output=True, timeout=timeout,
        )

    def class_decl(self, class_name: str) -> ClassDecl | None:
        if class_name in self._classes:
            return self._classes[class_name]
        if not IDENTIFIER_RE.fullmatch(class_name):
            raise ValueError(f"invalid Objective-C class name: {class_name}")
        process = self._clang([
            "-fsyntax-only", "-fblocks", "-x", "objective-c", "-",
            "-Xclang", "-ast-dump=json", "-Xclang", "-ast-dump-filter",
            "-Xclang", class_name,
        ], self._source_prefix)
        if process.returncode != 0:
            raise RuntimeError(f"Clang AST query failed for {class_name}: {process.stderr.strip()}")
        declaration = parse_class_ast(process.stdout, class_name)
        self._classes[class_name] = declaration
        return declaration

    def effective_class(self, class_name: str) -> ClassDecl | None:
        visiting: set[str] = set()

        def collect(name: str) -> ClassDecl | None:
            if name in visiting:
                raise ValueError(f"Objective-C SDK superclass cycle at {name}")
            declaration = self.class_decl(name)
            if declaration is None:
                return None
            visiting.add(name)
            methods: dict[tuple[bool, str], MethodDecl] = {}
            parameters: set[str] = set(declaration.type_parameters)
            if declaration.superclass:
                parent = collect(declaration.superclass)
                if parent is not None:
                    methods.update(parent.methods)
                    parameters.update(parent.type_parameters)
            methods.update(declaration.methods)
            visiting.remove(name)
            return ClassDecl(name, declaration.superclass, methods, tuple(sorted(parameters)))

        return collect(class_name)

    def effective_methods(self, class_name: str) -> dict[tuple[bool, str], MethodDecl] | None:
        declaration = self.effective_class(class_name)
        return None if declaration is None else declaration.methods

    def _compile(
        self,
        classes: list[tuple[str, dict[tuple[bool, str], MethodDecl], tuple[str, ...]]],
        *, desugared: bool,
    ) -> tuple[list[ABIRecord] | None, str]:
        source, probes = render_probe(self.headers, classes, desugared=desugared)
        process = self._clang([
            "-fobjc-arc", "-fblocks", "-Wno-deprecated-declarations",
            "-Wno-unguarded-availability-new", "-Wno-nullability-completeness",
            "-S", "-emit-llvm", "-x", "objective-c", "-", "-o", "-",
        ], source)
        if process.returncode != 0:
            return None, process.stderr.strip()
        records = parse_llvm_encodings(process.stdout, probes)
        expected = sum(len(methods) for _, methods, _ in classes)
        if len(records) != expected:
            raise ValueError(f"Clang emitted {len(records)} Objective-C methods, expected {expected}")
        return records, ""

    def encode_classes(self, class_names: list[str]) -> tuple[list[ABIRecord], list[str], list[str]]:
        resolved: list[tuple[str, dict[tuple[bool, str], MethodDecl], tuple[str, ...]]] = []
        unresolved_classes: list[str] = []
        for class_name in sorted(dict.fromkeys(class_names)):
            declaration = self.effective_class(class_name)
            if declaration is None:
                unresolved_classes.append(class_name)
                continue
            resolved.append((class_name, declaration.methods, declaration.type_parameters))

        records: list[ABIRecord] = []
        unresolved_methods: list[str] = []

        def compile_methods(
            class_name: str, methods: dict[tuple[bool, str], MethodDecl],
            type_parameters: tuple[str, ...],
        ) -> None:
            entry = (class_name, methods, type_parameters)
            for desugared in (False, True):
                encoded, _ = self._compile([entry], desugared=desugared)
                if encoded is not None:
                    records.extend(encoded)
                    return
            if len(methods) > 1:
                items = sorted(methods.items())
                midpoint = len(items) // 2
                compile_methods(class_name, dict(items[:midpoint]), type_parameters)
                compile_methods(class_name, dict(items[midpoint:]), type_parameters)
                return
            if methods:
                (class_method, selector), _ = next(iter(methods.items()))
                unresolved_methods.append(
                    f"{class_name} {'+' if class_method else '-'}{selector}")

        def compile_group(
            group: list[tuple[str, dict[tuple[bool, str], MethodDecl], tuple[str, ...]]]
        ) -> None:
            if not group:
                return
            encoded, _ = self._compile(group, desugared=False)
            if encoded is not None:
                records.extend(encoded)
                return
            if len(group) > 1:
                midpoint = len(group) // 2
                compile_group(group[:midpoint])
                compile_group(group[midpoint:])
                return
            compile_methods(*group[0])

        compile_group(resolved)
        return records, sorted(set(unresolved_classes)), sorted(set(unresolved_methods))
