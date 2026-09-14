cmake_minimum_required(VERSION 3.20)
project(MosaicToolchain VERSION 0.1.0 LANGUAGES CXX)

option(MOSAIC_TOOLCHAIN_BUILD_TESTS "Build portable engine tests" ON)

add_library(mosaic_dependency_engine
    src/core/src/Status.cpp
    src/dependency/src/Engine.cpp
    src/dependency/src/ObjCABICatalog.cpp
    src/dependency/src/HeaderProbeBackend.cpp
    src/dependency/src/MachOBackend.cpp
    src/dependency/src/macho/DyldBindDecoder.cpp
    src/dependency/src/macho/ExportTrie.cpp
    src/dependency/src/macho/MachOFile.cpp
    src/dependency/src/macho/MachOParser.cpp
)
add_library(Mosaic::DependencyEngine ALIAS mosaic_dependency_engine)
target_compile_features(mosaic_dependency_engine PUBLIC cxx_std_20)
target_include_directories(mosaic_dependency_engine PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/core/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/dependency/include>
    $<INSTALL_INTERFACE:include>
)

add_executable(mosaic_deps tools/mosaic-deps/main.cpp)
set_target_properties(mosaic_deps PROPERTIES OUTPUT_NAME mosaic-deps)
target_link_libraries(mosaic_deps PRIVATE Mosaic::DependencyEngine)

add_executable(mosaic_abi tools/mosaic-abi/main.cpp)
set_target_properties(mosaic_abi PROPERTIES OUTPUT_NAME mosaic-abi)
target_link_libraries(mosaic_abi PRIVATE Mosaic::DependencyEngine)

if(MOSAIC_TOOLCHAIN_BUILD_TESTS)
    enable_testing()
    add_executable(mosaic_dependency_engine_test tests/dependency/engine_test.cpp)
    target_link_libraries(mosaic_dependency_engine_test PRIVATE Mosaic::DependencyEngine)
    add_test(NAME dependency.engine COMMAND mosaic_dependency_engine_test)

    add_executable(mosaic_dependency_macho_test tests/dependency/macho_backend_test.cpp)
    target_link_libraries(mosaic_dependency_macho_test PRIVATE Mosaic::DependencyEngine)
    add_test(NAME dependency.macho COMMAND mosaic_dependency_macho_test)

    add_executable(mosaic_dependency_objc_abi_test tests/dependency/objc_abi_catalog_test.cpp)
    target_link_libraries(mosaic_dependency_objc_abi_test PRIVATE Mosaic::DependencyEngine)
    add_test(NAME dependency.objc-abi COMMAND mosaic_dependency_objc_abi_test)
endif()
