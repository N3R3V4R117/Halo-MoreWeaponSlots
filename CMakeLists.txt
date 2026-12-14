cmake_minimum_required(VERSION 3.22)

project(HaloMoreWeaponSlots LANGUAGES C CXX)

if(NOT MSVC)
    message(FATAL_ERROR "This mod must be built with MSVC for ABI compatibility with UE4SS")
endif()

include(FetchContent)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(MINHOOK_BUILD_TESTS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    minhook
    GIT_REPOSITORY https://github.com/TsudaKageyu/minhook.git
    GIT_TAG c3fcafdc10146beb5919319d0683e44e3c30d537
)
FetchContent_MakeAvailable(minhook)

add_subdirectory(src)
