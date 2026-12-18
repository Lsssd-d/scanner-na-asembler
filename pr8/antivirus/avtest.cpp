// avtest.cpp — автоматическая проверка библиотеки avcore.dll
#include <windows.h>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include "avcore.h"
#include "signature.h"

namespace fs = std::filesystem;

std::vector<uint8_t> parseHex(const std::string& text) {
    std::vector<uint8_t> bytes;
    std::istringstream in(text);
    int val;
    while (in >> std::hex >> val)
        bytes.push_back(static_cast<uint8_t>(val));
    return bytes;
}

fs::path exeDir() {
    wchar_t buf[MAX_PATH];
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return fs::path(buf).parent_path();
}

void writeFile(const fs::path& p, const std::vector<uint8_t>& data) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), data.size());
}

int passed = 0, total = 0;

void check(const std::string& name, int64_t actual, int64_t expected) {
    ++total;
    if (actual == expected) {
        std::cout << "[ OK ] " << name << "\n";
        ++passed;
    } else {
        std::cout << "[FAIL] " << name << ": получено " << actual
                  << ", ожидалось " << expected << "\n";
    }
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    auto sig = parseHex(SIG_HEX);
    size_t m = sig.size();

    fs::path dir = exeDir() / "testdata";
    std::error_code ec;
    fs::remove_all(dir, ec);
    std::cout << "Тестовые файлы: " << dir.u8string() << "\n\n";

    // --- 1. Тесты av_find ---
    std::cout << "--- av_find ---\n";
    check("сигнатура в начале", av_find(sig.data(), m, sig.data(), m), 0);

    std::vector<uint8_t> atEnd(20, 0x11);
    std::copy(sig.begin(), sig.end(), atEnd.end() - m);
    check("сигнатура в конце", av_find(atEnd.data(), atEnd.size(), sig.data(), m), 20 - m);

    std::vector<uint8_t> empty;
    check("пустой буфер", av_find(empty.data(), 0, sig.data(), m), -1);
    check("пустая сигнатура", av_find(sig.data(), m, empty.data(), 0), -1);
    check("буфер короче сигнатуры", av_find(sig.data(), m - 1, sig.data(), m), -1);

    // --- 2. Подготовка файлов testdata ---
    writeFile(dir / "clean.txt", std::vector<uint8_t>(100, 'A'));
    writeFile(dir / "empty.bin", {});

    std::vector<uint8_t> partial(sig.begin(), sig.end() - 1);
    writeFile(dir / "partial.bin", partial);
    writeFile(dir / "exact.bin", sig);

    std::vector<uint8_t> infected(5100 + m, 0x22);
    std::copy(sig.begin(), sig.end(), infected.begin() + 5000);
    writeFile(dir / "infected.bin", infected);

    std::vector<uint8_t> tricky = { sig[0], sig[1], sig[2], 0x99 };
    tricky.insert(tricky.end(), sig.begin(), sig.end());
    writeFile(dir / "tricky.bin", tricky);

    std::vector<uint8_t> border(1048576 + 100, 0x33);
    std::copy(sig.begin(), sig.end(), border.begin() + 1048573);
    writeFile(dir / "border.bin", border);

    std::vector<uint8_t> subFile(50, 0x44);
    std::copy(sig.begin(), sig.end(), subFile.begin() + 10);
    writeFile(dir / L"sub" / L"отчёт.bin", subFile);

    // Файл variant.bin для Таблицы 8.9 (вариант 1: первое вхождение на 16, всего 3)
    std::vector<uint8_t> varData(80, 0x00);
    std::copy(sig.begin(), sig.end(), varData.begin() + 16);
    std::copy(sig.begin(), sig.end(), varData.begin() + 30);
    std::copy(sig.begin(), sig.end(), varData.begin() + 60);
    writeFile(dir / "variant.bin", varData);

    // --- 3. Тесты av_scan_file ---
    std::cout << "\n--- av_scan_file ---\n";
    check("clean.txt", av_scan_file((dir / "clean.txt").c_str(), sig.data(), m), -1);
    check("empty.bin", av_scan_file((dir / "empty.bin").c_str(), sig.data(), m), -1);
    check("partial.bin", av_scan_file((dir / "partial.bin").c_str(), sig.data(), m), -1);
    check("exact.bin", av_scan_file((dir / "exact.bin").c_str(), sig.data(), m), 0);
    check("infected.bin", av_scan_file((dir / "infected.bin").c_str(), sig.data(), m), 5000);
    check("tricky.bin", av_scan_file((dir / "tricky.bin").c_str(), sig.data(), m), 4);
    check("border.bin", av_scan_file((dir / "border.bin").c_str(), sig.data(), m), 1048573);
    check("sub\\отчёт.bin", av_scan_file((dir / L"sub" / L"отчёт.bin").c_str(), sig.data(), m), 10);
    check("variant.bin", av_scan_file((dir / "variant.bin").c_str(), sig.data(), m), 16);
    check("несуществующий файл", av_scan_file((dir / "no_such_file.bin").c_str(), sig.data(), m), -2);

    // --- 4. Тесты av_extra (Вариант 1: число вхождений) ---
    std::cout << "\n--- av_extra (Вариант 1) ---\n";
    check("extra: нет вхождений", av_extra(atEnd.data(), 5, sig.data(), m), 0);
    check("extra: пустой буфер", av_extra(empty.data(), 0, sig.data(), m), 0);
    check("extra: 1 вхождение", av_extra(sig.data(), m, sig.data(), m), 1);

    // Проверка перекрытия из методички: в "aaaaa" сигнатура "aa" встречается 4 раза
    std::vector<uint8_t> ovBuf(5, 'a');
    std::vector<uint8_t> ovSig(2, 'a');
    check("extra: перекрытия (aaaaa / aa = 4)", av_extra(ovBuf.data(), ovBuf.size(), ovSig.data(), ovSig.size()), 4);
    check("extra: variant.bin (3 вхождения)", av_extra(varData.data(), varData.size(), sig.data(), m), 3);

    std::cout << "\nПройдено проверок: " << passed << " из " << total
              << (passed == total ? " — ВСЁ ВЕРНО\n" : " — ЕСТЬ ОШИБКИ\n");
    return passed == total ? 0 : 1;
}
