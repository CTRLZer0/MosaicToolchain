#!/usr/bin/env python3
"""Pure contracts for the Clang ARM32 Objective-C ABI oracle."""

import json
import pathlib
import unittest

import objc_abi_oracle as oracle


def method(selector: str, parameter: str | None = None, *, instance: bool = True):
    node = {
        "kind": "ObjCMethodDecl", "name": selector, "instance": instance,
        "returnType": {"qualType": "NSString *", "desugaredQualType": "NSString *"},
        "inner": [],
    }
    if parameter is not None:
        node["inner"].append({
            "kind": "ParmVarDecl", "name": "value",
            "type": {"qualType": parameter, "desugaredQualType": "unsigned int"},
        })
    return node


class StaticOracle(oracle.ClangARM32Oracle):
    def __init__(self, declarations):
        self.declarations = declarations

    def class_decl(self, class_name):
        return self.declarations.get(class_name)


class OracleTests(unittest.TestCase):
    def test_ast_merges_interface_and_category_methods(self):
        interface = {
            "kind": "ObjCInterfaceDecl", "name": "NSString",
            "super": {"name": "NSObject"},
            "inner": [method("length")],
        }
        category = {
            "kind": "ObjCCategoryDecl", "name": "Extras",
            "interface": {"name": "NSString"},
            "inner": [method("substringFromIndex:", "NSUInteger")],
        }
        parsed = oracle.parse_class_ast(json.dumps(interface) + "\n" + json.dumps(category),
                                        "NSString")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.superclass, "NSObject")
        self.assertEqual(set(parsed.methods), {(False, "length"),
                                                (False, "substringFromIndex:")})
        self.assertEqual(parsed.methods[(False, "substringFromIndex:")].parameter_desugared,
                         ("unsigned int",))

    def test_effective_methods_preserve_subclass_override(self):
        base_method = oracle.MethodDecl("value", False, "id", "id", (), ())
        child_method = oracle.MethodDecl("value", False, "NSString *", "NSString *", (), ())
        declarations = {
            "Base": oracle.ClassDecl("Base", None, {(False, "value"): base_method}),
            "Child": oracle.ClassDecl("Child", "Base", {(False, "value"): child_method}),
        }
        methods = StaticOracle(declarations).effective_methods("Child")
        self.assertIsNotNone(methods)
        assert methods is not None
        self.assertEqual(methods[(False, "value")].return_desugared, "NSString *")

    def test_llvm_parser_reads_exact_arm32_method_encoding(self):
        llvm = r'''@OBJC_METH_VAR_NAME_ = private unnamed_addr constant [20 x i8] c"substringFromIndex:\00"
@OBJC_METH_VAR_TYPE_ = private unnamed_addr constant [10 x i8] c"@12@0:4I8\00"
@"_OBJC_$_INSTANCE_METHODS_MosaicABIProbe_0000" = internal global { i32, i32, [1 x %struct._objc_method] } { i32 12, i32 1, [1 x %struct._objc_method] [%struct._objc_method { ptr @OBJC_METH_VAR_NAME_, ptr @OBJC_METH_VAR_TYPE_, ptr @"\01-[MosaicABIProbe_0000 substringFromIndex:]" }] }, section "__DATA,__objc_const", align 4
'''
        records = oracle.parse_llvm_encodings(llvm, {"MosaicABIProbe_0000": "NSString"})
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].class_name, "NSString")
        self.assertEqual(records[0].selector, "substringFromIndex:")
        self.assertEqual(records[0].encoding, "@12@0:4I8")
        self.assertFalse(records[0].class_method)

    def test_probe_source_keeps_typedef_spelling_before_fallback(self):
        declaration = oracle.MethodDecl(
            "substringFromIndex:", False, "NSString *", "NSString *",
            ("NSUInteger",), ("unsigned int",))
        source, probes = oracle.render_probe(
            [pathlib.Path("/SDK/Foundation.h")],
            [("NSString", {(False, declaration.selector): declaration}, ())],
            desugared=False)
        self.assertIn("@interface MosaicABIProbe_0000 : NSString", source)
        self.assertIn("(NSUInteger)p0", source)
        self.assertEqual(probes, {"MosaicABIProbe_0000": "NSString"})


if __name__ == "__main__":
    unittest.main()
