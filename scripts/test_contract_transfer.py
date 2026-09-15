import unittest
from c_abi_catalog import CABIRecord
from contract_transfer import decide, plan

class ContractTransferTests(unittest.TestCase):
    def test_global_scalar_recipe_reuses_arm_call_shape(self):
        record=CABIRecord('F','libSystem','_memcpy','void *(void *, const void *, unsigned long)',
                          'pointer',('pointer','pointer','integer'),False,'unspecified','guest-memory-copy')
        item=decide(record,'armv7-apple-ios10.0','armv7-linux-androideabi24')
        self.assertEqual(item.abi_transfer,'scalar-call-shape')
        self.assertEqual(item.action,'reuse-recipe-adapter')

    def test_varargs_keeps_semantics_but_reauthors_abi(self):
        record=CABIRecord('F','libSystem','_printf','int (const char *, ...)','integer',('pointer',),True,
                          'unspecified','printf-stdout')
        item=decide(record,'arm64-apple-ios17.0','aarch64-linux-android24')
        self.assertEqual(item.abi_transfer,'semantic-only')
        self.assertEqual(item.action,'semantic-template')

    def test_apple_only_recipe_does_not_escape_apple(self):
        record=CABIRecord('F','CoreGraphics','_CGRectInset','CGRect (CGRect, CGFloat, CGFloat)',
                          'aggregate',('aggregate','float','float'),False,'unspecified','cgrect-inset')
        item=decide(record,'arm64-apple-ios17.0','aarch64-linux-android24')
        self.assertEqual(item.action,'manual-review')

    def test_plan_reports_actions(self):
        records=[CABIRecord('F','libSystem','_strlen','unsigned long (const char *)','integer',('pointer',),False,
                            'unspecified','guest-string-length')]
        output=plan(records,'arm64-apple-ios17.0','aarch64-linux-android24')
        self.assertEqual(output['counts']['reuse-recipe-adapter'],1)

if __name__ == '__main__': unittest.main()
