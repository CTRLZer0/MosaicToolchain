#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <vector>

#include <mosaic/core/Status.h>

namespace mosaic::dependency::android_detail {

struct DexReference {
    std::string name;
    std::uint32_t count = 1;
};

struct DexReferenceEdge {
    std::string from;
    std::string to;
    bool call = false;
    bool dynamicDispatch = false;
    std::uint32_t count = 1;
};

struct DexTypeRelation {
    std::string type;
    std::string supertype;
    bool interfaceRelation = false;
};

struct DexInspection {
    std::vector<std::string> definedClasses;
    std::vector<std::string> definedMethods;
    std::vector<DexReference> referencedClasses;
    std::vector<DexReference> referencedMethods;
    std::vector<DexReference> referencedFields;
    std::vector<DexReferenceEdge> referenceEdges;
    std::vector<DexTypeRelation> typeRelations;
    std::vector<std::string> instantiatedTypes;
};

core::Status inspectDex(std::span<const std::byte> bytes, DexInspection& out);

}  // namespace mosaic::dependency::android_detail
