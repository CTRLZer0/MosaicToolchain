#include <mosaic/dependency/Engine.h>

#include <iostream>
#include <string_view>

namespace md = mosaic::dependency;

int main(int argc, char** argv) {
    auto engine = md::makeDefaultEngine();
    if (argc == 2 && std::string_view(argv[1]) == "backends") {
        for (const auto& id : engine.backendIDs()) std::cout << id << '\n';
        return 0;
    }
    if (argc != 3 || std::string_view(argv[1]) != "inspect") {
        std::cerr << "usage: mosaic-deps inspect <artifact>\n"
                     "       mosaic-deps backends\n";
        return 2;
    }
    md::InspectionReport report;
    auto status = engine.inspect({argv[2]}, report);
    if (!status) {
        std::cerr << "mosaic-deps: " << status.message << '\n';
        return 1;
    }
    std::cout << "backend=" << report.backend << " images=" << report.images.size() << '\n';
    for (const auto& image : report.images) {
        std::cout << image.path.string()
                  << " format=" << md::binaryFormatName(image.target.format)
                  << " platform=" << md::platformName(image.target.platform)
                  << " arch=" << md::architectureName(image.target.architecture)
                  << " dependencies=" << image.dependencies.size()
                  << " imports=" << image.imports.size()
                  << " exports=" << image.exports.size() << '\n';
    }
    return 0;
}
