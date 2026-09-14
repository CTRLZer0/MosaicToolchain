#include <mosaic/dependency/ObjCABICatalog.h>

#include <cassert>
#include <filesystem>
#include <fstream>
#include <string>

using mosaic::dependency::ObjCABICatalog;
using mosaic::dependency::ObjCABIRecord;

namespace {

ObjCABIRecord record(bool classMethod, std::string className,
                     std::string selector, std::string encoding) {
  return ObjCABIRecord{classMethod, std::move(className), std::move(selector),
                       std::move(encoding)};
}

} // namespace

int main() {
  ObjCABICatalog catalog;
  const std::string text = "MOSAIC-OBJC-ABI\t1\n"
                           "I\tNSString\tsubstringFromIndex:\t@12@0:4I8\n"
                           "C\tUIFont\tsystemFontOfSize:\t@12@0:4f8\n"
                           "I\tEscaped\tset\\tValue:\tv12@0:4@8\n";
  assert(catalog.loadText(text));
  assert(catalog.size() == 3U);
  const auto substring =
      catalog.lookup("NSString", "substringFromIndex:", false);
  assert(substring.has_value());
  assert(substring->encoding == "@12@0:4I8");
  const auto font = catalog.lookup("UIFont", "systemFontOfSize:", true);
  assert(font.has_value());
  assert(font->encoding == "@12@0:4f8");
  assert(catalog.lookup("UIFont", "systemFontOfSize:", false) == std::nullopt);
  const auto escaped = catalog.lookup("Escaped", "set\tValue:", false);
  assert(escaped.has_value());

  std::string encoded;
  assert(catalog.encode(encoded));
  ObjCABICatalog roundTrip;
  assert(roundTrip.loadText(encoded));
  assert(roundTrip.records() == catalog.records());

  ObjCABICatalog duplicate;
  assert(duplicate.add(
      record(false, "NSString", "substringFromIndex:", "@12@0:4I8")));
  assert(catalog.merge(duplicate));
  assert(catalog.size() == 3U);

  ObjCABICatalog conflicting;
  assert(conflicting.add(
      record(false, "NSString", "substringFromIndex:", "@8@0:4")));
  const auto conflict = catalog.merge(conflicting);
  assert(!conflict);
  assert(catalog.lookup("NSString", "substringFromIndex:", false)->encoding ==
         "@12@0:4I8");
  ObjCABICatalog malformed;
  assert(!malformed.loadText("MOSAIC-OBJC-ABI\t2\n"));
  assert(!malformed.loadText("MOSAIC-OBJC-ABI\t1\nI\tOnly\tthree\n"));
  assert(!malformed.loadText("MOSAIC-OBJC-ABI\t1\nI\tA\tbad\\x\t@8@0:4\n"));

  ObjCABICatalog legacy;
  assert(legacy.loadText("I\tNSObject\tdescription\t@8@0:4\n", true));
  assert(legacy.lookup("NSObject", "description", false).has_value());

  const auto temp = std::filesystem::temp_directory_path() /
                    "mosaic-abi-catalog-test.mosaicabi";
  {
    std::ofstream stream(temp, std::ios::binary | std::ios::trunc);
    stream << encoded;
  }
  ObjCABICatalog fromFile;
  assert(fromFile.loadFile(temp));
  assert(fromFile.records() == catalog.records());
  std::error_code ignored;
  std::filesystem::remove(temp, ignored);
  return 0;
}
