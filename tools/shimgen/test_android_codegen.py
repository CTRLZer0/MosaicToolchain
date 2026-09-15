#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("android_codegen.py")
SPEC = importlib.util.spec_from_file_location("mosaic_android_codegen", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
android_codegen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(android_codegen)


class AndroidCodegenTests(unittest.TestCase):
    def test_generates_compile_oriented_interpolator_semantics(self) -> None:
        source = android_codegen.generate({
            "schemaVersion": 1,
            "methods": [
                {
                    "class": "Landroid/view/animation/DecelerateInterpolator;",
                    "name": "<init>",
                    "prototype": "()V",
                    "recipe": "constructor",
                },
                {
                    "class": "Landroid/view/animation/DecelerateInterpolator;",
                    "name": "getInterpolation",
                    "prototype": "(F)F",
                    "recipe": "interpolator",
                    "kind": "decelerate",
                    "defaultFactor": 1.0,
                },
            ],
        })
        self.assertIn("dispatchGeneratedAndroidFrameworkSemantics", source)
        self.assertIn("float factor = 1.0f;", source)
        self.assertIn("std::pow", source)
        self.assertNotIn("1f;", source)

    def test_generates_java_round_semantics(self) -> None:
        source = android_codegen.generate({
            "schemaVersion": 1,
            "methods": [
                {
                    "class": "Ljava/lang/Math;",
                    "name": "round",
                    "prototype": "(D)J",
                    "recipe": "static-math",
                    "kind": "round-double",
                },
                {
                    "class": "Ljava/lang/Math;",
                    "name": "round",
                    "prototype": "(F)I",
                    "recipe": "static-math",
                    "kind": "round-float",
                },
            ],
        })
        self.assertIn("std::isnan(value)", source)
        self.assertIn("std::floor(value + 0.5)", source)
        self.assertIn("DexValueKind::Wide64", source)
        self.assertIn("numeric_limits<int64_t>", source)

    def test_generates_typed_object_property_validation(self) -> None:
        source = android_codegen.generate({
            "schemaVersion": 1,
            "methods": [{
                "class": "Landroid/graphics/drawable/Drawable;",
                "name": "setColorFilter",
                "prototype": "(Landroid/graphics/ColorFilter;)V",
                "recipe": "property-set",
                "kind": "object",
                "field": "colorFilter",
                "objectType": "Landroid/graphics/ColorFilter;",
            }],
        })
        self.assertIn('isDescriptorAssignableFrom("Landroid/graphics/ColorFilter;"', source)
        self.assertIn("generated object property received incompatible value", source)

    def test_rejects_invalid_object_property_type(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid objectType"):
            android_codegen.generate({
                "schemaVersion": 1,
                "methods": [{
                    "class": "Landroid/view/View;", "name": "setTag",
                    "prototype": "(Ljava/lang/Object;)V", "recipe": "property-set",
                    "kind": "object", "field": "tag", "objectType": "bad",
                }],
            })

    def test_generates_static_enum_fields(self) -> None:
        source = android_codegen.generate({
            "schemaVersion": 1,
            "methods": [],
            "staticFields": [{
                "class": "Landroid/widget/ImageView$ScaleType;",
                "name": "MATRIX",
                "type": "Landroid/widget/ImageView$ScaleType;",
                "recipe": "enum-object",
                "ordinal": 0,
            }],
        })
        self.assertIn("readGeneratedAndroidStaticField", source)
        self.assertIn('state->stringValue = "MATRIX"', source)
        self.assertIn("state->intValue = 0", source)

    def test_rejects_unknown_recipe(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported recipe"):
            android_codegen.generate({
                "schemaVersion": 1,
                "methods": [{
                    "class": "Landroid/view/View;",
                    "name": "mystery",
                    "prototype": "()V",
                    "recipe": "guess",
                }],
            })

    def test_rejects_duplicate_signature(self) -> None:
        method = {
            "class": "Landroid/view/animation/LinearInterpolator;",
            "name": "<init>",
            "prototype": "()V",
            "recipe": "constructor",
        }
        with self.assertRaisesRegex(ValueError, "duplicate"):
            android_codegen.generate({"schemaVersion": 1, "methods": [method, dict(method)]})


if __name__ == "__main__":
    unittest.main()
