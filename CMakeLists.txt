cmake_minimum_required(VERSION 3.16)

project(windivert_win7_proxy
    LANGUAGES C
)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT WIN32)
    message(FATAL_ERROR "This project targets Windows (x86_64 MinGW-w64 or MXE toolchain). Use -DCMAKE_SYSTEM_NAME=Windows")
endif()

add_library(WinDivert SHARED
    src/windivert_proxy.c
    src/windivert_proxy.def
)

set_target_properties(WinDivert PROPERTIES
    PREFIX ""
    OUTPUT_NAME "WinDivert"
    SUFFIX ".dll"
)

target_compile_options(WinDivert PRIVATE
    -O2
    -Wall
    -Wextra
    -fno-stack-protector
    -fno-asynchronous-unwind-tables
)

target_link_options(WinDivert PRIVATE
    -nostdlib
    -s
    -Wl,--disable-dynamicbase
    -Wl,-e,DllMain
)

target_link_libraries(WinDivert PRIVATE
    kernel32
)
