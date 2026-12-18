cmake_minimum_required(VERSION 3.20)
project(antivirus LANGUAGES CXX ASM_NASM) # C++ и ассемблер NASM

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Все .exe и .dll складываем в одну папку: программа ищет DLL рядом с собой
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# 1. Библиотека avcore.dll: только ассемблер и список экспорта
add_library(avcore SHARED avcore.asm variant.asm avcore.def)
set_target_properties(avcore PROPERTIES PREFIX "" LINKER_LANGUAGE CXX)

# 2. Консольная программа antivirus.exe
add_executable(antivirus main.cpp)
target_link_libraries(antivirus PRIVATE avcore)

# 3. Проверочная программа avtest.exe (готовая, её не изменяем)
add_executable(avtest avtest.cpp)
target_link_libraries(avtest PRIVATE avcore)

# Библиотеки C++ встраиваем в .exe, чтобы программа запускалась на любом ПК
if(MINGW)
    target_link_options(antivirus PRIVATE -static)
    target_link_options(avtest PRIVATE -static)
endif()
