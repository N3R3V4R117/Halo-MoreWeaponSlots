set(TARGET MoreWeaponSlots)
set(UE4SS_IMPORT_LIB "${CMAKE_CURRENT_BINARY_DIR}/UE4SS.lib")

add_custom_command(
    OUTPUT "${UE4SS_IMPORT_LIB}"
    COMMAND lib.exe /nologo /machine:x64
            "/def:${CMAKE_CURRENT_SOURCE_DIR}/ue4ss.def"
            "/out:${UE4SS_IMPORT_LIB}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/ue4ss.def"
    VERBATIM
)
add_custom_target(UE4SSImportLibrary DEPENDS "${UE4SS_IMPORT_LIB}")

add_library(${TARGET} SHARED main.cpp)
add_dependencies(${TARGET} UE4SSImportLibrary)
target_compile_features(${TARGET} PRIVATE cxx_std_20)
target_compile_definitions(${TARGET} PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(${TARGET} PRIVATE "${UE4SS_IMPORT_LIB}" minhook)

set_target_properties(${TARGET} PROPERTIES
    OUTPUT_NAME "MoreWeaponSlots"
    PREFIX ""
)
