#include <mosaic/dependency/SupportCatalog.h>

#include <algorithm>
#include <cassert>
#include <filesystem>
#include <fstream>

namespace md = mosaic::dependency;

int main() {
    const auto root = std::filesystem::temp_directory_path() / "mosaic-support-catalog-test";
    std::filesystem::create_directories(root);
    const auto plain = root / "plain.txt";
    { std::ofstream out(plain); out << "# comment\n_memcpy\n _strlen \n_memcpy\n"; }
    std::vector<std::string> symbols;
    assert(md::loadSupportedSymbols(plain, symbols));
    assert((symbols == std::vector<std::string>{"_memcpy", "_strlen"}));

    const auto cabi = root / "runtime.mosaicabi";
    { std::ofstream out(cabi); out << "MOSAIC-C-ABI\t1\n"
        << "F\tlibSystem\t_memchr\tvoid *(const void *, int, unsigned long)\tpointer\tpointer,integer,integer\t0\tunspecified\tguest-memory-find-byte\n"
        << "F\tlibSystem\t_unimplemented\tint (void)\tinteger\t\t0\tunspecified\t\n"; }
    assert(md::loadSupportedSymbols(cabi, symbols));
    assert((symbols == std::vector<std::string>{"_memchr"}));
    std::error_code error; std::filesystem::remove_all(root, error);
    return 0;
}
