#include <mosaic/dependency/ObjCABICatalog.h>

#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <string_view>

namespace md = mosaic::dependency;

namespace {

void usage() {
  std::cerr << "usage: mosaic-abi inspect [--json] <catalog>\n"
               "       mosaic-abi query [--class-method] <catalog> <class> "
               "<selector>\n"
               "       mosaic-abi merge -o <output> <catalog> [catalog ...]\n";
}

bool load(std::string_view path, md::ObjCABICatalog &catalog) {
  const auto status = catalog.loadFile(std::string(path));
  if (status)
    return true;
  std::cerr << "mosaic-abi: " << status.message << '\n';
  return false;
}

int inspect(int argc, char **argv) {
  bool json = false;
  const char *path = nullptr;
  for (int index = 2; index < argc; ++index) {
    if (std::string_view(argv[index]) == "--json" && !json)
      json = true;
    else if (path == nullptr)
      path = argv[index];
    else {
      usage();
      return 2;
    }
  }
  if (path == nullptr) {
    usage();
    return 2;
  }
  md::ObjCABICatalog catalog;
  if (!load(path, catalog))
    return 1;

  std::set<std::string> classes;
  std::size_t classMethods = 0;
  for (const auto &record : catalog.records()) {
    classes.insert(record.className);
    if (record.classMethod)
      ++classMethods;
  }
  if (json) {
    std::cout << "{\"records\":" << catalog.size()
              << ",\"classes\":" << classes.size()
              << ",\"classMethods\":" << classMethods
              << ",\"instanceMethods\":" << (catalog.size() - classMethods)
              << "}\n";
  } else {
    std::cout << "records=" << catalog.size() << " classes=" << classes.size()
              << " class-methods=" << classMethods
              << " instance-methods=" << (catalog.size() - classMethods)
              << '\n';
  }
  return 0;
}

int query(int argc, char **argv) {
  bool classMethod = false;
  const char *path = nullptr;
  const char *className = nullptr;
  const char *selector = nullptr;
  for (int index = 2; index < argc; ++index) {
    if (std::string_view(argv[index]) == "--class-method" && !classMethod) {
      classMethod = true;
    } else if (path == nullptr) {
      path = argv[index];
    } else if (className == nullptr) {
      className = argv[index];
    } else if (selector == nullptr) {
      selector = argv[index];
    } else {
      usage();
      return 2;
    }
  }
  if (path == nullptr || className == nullptr || selector == nullptr) {
    usage();
    return 2;
  }
  md::ObjCABICatalog catalog;
  if (!load(path, catalog))
    return 1;
  const auto record = catalog.lookup(className, selector, classMethod);
  if (!record.has_value())
    return 3;
  std::cout << record->encoding << '\n';
  return 0;
}

int merge(int argc, char **argv) {
  const char *output = nullptr;
  md::ObjCABICatalog merged;
  bool haveInput = false;
  for (int index = 2; index < argc; ++index) {
    if (std::string_view(argv[index]) == "-o" && output == nullptr &&
        index + 1 < argc) {
      output = argv[++index];
      continue;
    }
    md::ObjCABICatalog catalog;
    if (!load(argv[index], catalog))
      return 1;
    const auto status = merged.merge(catalog);
    if (!status) {
      std::cerr << "mosaic-abi: " << status.message << '\n';
      return 1;
    }
    haveInput = true;
  }
  if (output == nullptr || !haveInput) {
    usage();
    return 2;
  }
  std::string text;
  const auto status = merged.encode(text);
  if (!status) {
    std::cerr << "mosaic-abi: " << status.message << '\n';
    return 1;
  }
  std::ofstream stream(output, std::ios::binary | std::ios::trunc);
  stream.write(text.data(), static_cast<std::streamsize>(text.size()));
  if (!stream) {
    std::cerr << "mosaic-abi: unable to write output catalog\n";
    return 1;
  }
  return 0;
}
} // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    usage();
    return 2;
  }
  const std::string_view command(argv[1]);
  if (command == "inspect")
    return inspect(argc, argv);
  if (command == "query")
    return query(argc, argv);
  if (command == "merge")
    return merge(argc, argv);
  usage();
  return 2;
}
