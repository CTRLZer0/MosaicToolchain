if(TARGET mosaic_dependency_engine)
    return()
endif()

find_package(ZLIB REQUIRED)

set(_mosaic_dependency_sources
    src/Model.cpp
    src/Analysis.cpp
    src/Projection.cpp
    src/ContentFingerprint.cpp
    src/SummaryCache.cpp
    src/SupportCatalog.cpp
    src/Engine.cpp
    src/ObjCABICatalog.cpp
    src/HeaderProbeBackend.cpp
    src/AndroidBackend.cpp
    src/MachOBackend.cpp
    src/android/ZipArchive.cpp
    src/android/ElfImage.cpp
    src/android/DexImage.cpp
    src/macho/CallsiteAnalyzer.cpp
    src/macho/DyldBindDecoder.cpp
    src/macho/ExportTrie.cpp
    src/macho/MachOFile.cpp
    src/macho/MachOParser.cpp)

add_library(mosaic_dependency_engine STATIC ${_mosaic_dependency_sources})
add_library(Mosaic::DependencyEngine ALIAS mosaic_dependency_engine)
target_compile_features(mosaic_dependency_engine PUBLIC cxx_std_20)
target_include_directories(mosaic_dependency_engine PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:include>)

if(TARGET mosaic::core)
    target_link_libraries(mosaic_dependency_engine PUBLIC mosaic::core PRIVATE ZLIB::ZLIB)
else()
    target_sources(mosaic_dependency_engine PRIVATE ../core/src/Status.cpp)
    target_include_directories(mosaic_dependency_engine PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/../core/include>)
    target_link_libraries(mosaic_dependency_engine PRIVATE ZLIB::ZLIB)
endif()

if(COMMAND mosaic_enable_warnings)
    mosaic_enable_warnings(mosaic_dependency_engine)
endif()
