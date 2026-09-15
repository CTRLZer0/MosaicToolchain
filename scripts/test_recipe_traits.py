import unittest
from recipe_traits import load_recipe_traits
from generate_c_abi_catalog import load_recipes

class RecipeTraitTests(unittest.TestCase):
    def test_all_registered_recipes_resolve(self):
        registry = load_recipe_traits()
        for recipe in set(load_recipes().values()):
            traits = registry.traits_for(recipe)
            self.assertTrue(traits.domain)

    def test_portability_and_adapter_risk_are_separate(self):
        registry = load_recipe_traits()
        copy = registry.traits_for("guest-memory-copy")
        self.assertTrue(copy.semantic_portable)
        self.assertFalse(copy.requires_adapter_review)
        checked = registry.traits_for("guest-memory-copy-checked")
        self.assertTrue(checked.semantic_portable)
        thread = registry.traits_for("pthread-create")
        self.assertFalse(thread.semantic_portable)
        self.assertEqual(thread.abi_sensitivity, "callback")
        self.assertTrue(thread.requires_adapter_review)

    def test_exact_rules_refine_prefix_rules(self):
        registry = load_recipe_traits()
        token = registry.traits_for("guest-string-tokenize")
        self.assertEqual(token.domain, "string")
        self.assertEqual(token.state, "process")

if __name__ == "__main__": unittest.main()
