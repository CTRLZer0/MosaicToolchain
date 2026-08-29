add_executable(mosaic_compat main.cpp)
set_target_properties(mosaic_compat PROPERTIES OUTPUT_NAME mosaic-compat)
target_link_libraries(mosaic_compat PRIVATE mosaic::compatibility)
mosaic_enable_warnings(mosaic_compat)
