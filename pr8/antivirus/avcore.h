// avcore.h — функции библиотеки avcore.dll (написаны на ассемблере)
#pragma once
#include <cstdint>

extern "C" {

// Ищет сигнатуру в буфере.
// Возвращает смещение первого вхождения или -1, если его нет.
__declspec(dllimport) int64_t av_find(const uint8_t* buf, uint64_t len,
                                      const uint8_t* sig, uint64_t siglen);

// Ищет сигнатуру в файле.
// Возвращает смещение, -1 (не найдена) или -2 (файл не удалось прочитать).
__declspec(dllimport) int64_t av_scan_file(const wchar_t* path,
                                           const uint8_t* sig, uint64_t siglen);

// Функция индивидуального варианта (файл variant.asm).
__declspec(dllimport) int64_t av_extra(const uint8_t* buf, uint64_t len,
                                       const uint8_t* sig, uint64_t siglen);

}
