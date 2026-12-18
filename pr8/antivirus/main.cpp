// main.cpp — консольный антивирус: меню, обход папок, действия с угрозами
#include <windows.h>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>
#include "avcore.h"
#include "signature.h"

namespace fs = std::filesystem;

// ---------- Общие данные ----------
std::vector<uint8_t> signature;     // байты сигнатуры
fs::path quarantineDir;             // папка карантина
int checkedCount, threatCount, errorCount;

// ---------- Вспомогательные функции ----------

// "DE AD BE" -> { 0xDE, 0xAD, 0xBE }
std::vector<uint8_t> parseHex(const std::string& text) {
    std::vector<uint8_t> bytes;
    std::istringstream in(text);
    int value;
    while (in >> std::hex >> value)
        bytes.push_back(static_cast<uint8_t>(value));
    return bytes;
}

// Путь в виде строки UTF-8 для вывода на экран
std::string toText(const fs::path& path) {
    try {
        return path.u8string();
    } catch (const std::exception&) {
        return "(имя нельзя показать)";
    }
}

// Папка, в которой лежит antivirus.exe
fs::path programDir() {
    wchar_t buffer[MAX_PATH];
    GetModuleFileNameW(nullptr, buffer, MAX_PATH);
    return fs::path(buffer).parent_path();
}

std::string readLine(const std::string& prompt) {
    std::cout << prompt << std::flush;
    std::string line;
    if (!std::getline(std::cin, line))
        std::exit(0);               // ввод закрыт — завершаем программу
    return line;
}

// Спрашивает, пока не введут целое число от min до max
int askNumber(const std::string& prompt, int min, int max) {
    while (true) {
        std::istringstream in(readLine(prompt));
        int value;
        if (in >> value && value >= min && value <= max)
            return value;
        std::cout << "Введите число от " << min << " до " << max << ".\n";
    }
}

// Путь к папке: строка не в кодировке UTF-8 вызывает исключение
fs::path askFolder() {
    try {
        return fs::path(readLine("Путь к папке: "));
    } catch (const std::exception&) {
        std::cout << "Введите путь из латинских букв.\n";
        return {};
    }
}

// Вызывает функцию варианта для первых 1 МиБ файла
int64_t callExtra(const fs::path& file) {
    std::vector<uint8_t> data(1024 * 1024);
    std::ifstream in(file, std::ios::binary);
    in.read(reinterpret_cast<char*>(data.data()), data.size());
    return av_extra(data.data(), static_cast<uint64_t>(in.gcount()),
                    signature.data(), signature.size());
}

// ---------- Действия с найденным файлом ----------

bool moveToQuarantine(const fs::path& file) {
    std::error_code ec;
    fs::create_directories(quarantineDir, ec);

    // Подбираем свободное имя: 1_virus.exe.quar, 2_virus.exe.quar, ...
    fs::path target;
    int number = 1;
    do {
        target = quarantineDir / (std::to_wstring(number) + L"_" +
                                  file.filename().wstring() + L".quar");
        ++number;
    } while (fs::exists(target, ec));

    // Флаг разрешает перенос между дисками (с флешки на C:)
    if (!MoveFileExW(file.c_str(), target.c_str(), MOVEFILE_COPY_ALLOWED))
        return false;

    // Запоминаем, откуда взят файл
    std::ofstream list(quarantineDir / "list.txt", std::ios::app);
    list << toText(target.filename()) << " <- " << toText(file) << '\n';
    return true;
}

void handleThreat(const fs::path& file, int64_t offset) {
    std::error_code ec;
    auto fileSize = fs::file_size(file, ec);

    std::cout << "\n[УГРОЗА] " << toText(file)
              << "\n    смещение сигнатуры: " << offset
              << "\n    функция варианта: " << callExtra(file)
              << "\n    размер файла: " << fileSize << " байт\n"
              << "  1 — переместить в карантин\n"
              << "  2 — удалить\n"
              << "  3 — оставить как есть\n";
    int action = askNumber("Действие: ", 1, 3);

    if (action == 3) {
        std::cout << "Файл оставлен без изменений.\n";
        return;
    }
    bool ok = (action == 1) ? moveToQuarantine(file)
                            : DeleteFileW(file.c_str()) != 0;
    DWORD error = GetLastError();
    if (!ok)
        std::cout << "Не получилось, код ошибки Windows: " << error << '\n';
    else if (action == 1)
        std::cout << "Файл перемещён в карантин.\n";
    else
        std::cout << "Файл удалён.\n";
}

// ---------- Сканирование ----------

void scanFile(const fs::path& file) {
    ++checkedCount;
    if (checkedCount % 1000 == 0)
        std::cout << "Проверено файлов: " << checkedCount << "...\n";

    int64_t result = av_scan_file(file.c_str(), signature.data(),
                                  signature.size());
    if (result == -2) {
        ++errorCount;               // файл занят или нет прав
    } else if (result >= 0) {
        ++threatCount;
        handleThreat(file, result);
    }
}

void scanFolder(const fs::path& folder) {
    std::error_code ec;
    if (fs::equivalent(folder, quarantineDir, ec))
        return;                     // карантин не проверяем

    fs::directory_iterator it(folder, ec);
    while (!ec && it != end(it)) {
        fs::path path = it->path();
        DWORD attr = GetFileAttributesW(path.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES)
            ++errorCount;
        else if (!(attr & FILE_ATTRIBUTE_DIRECTORY))
            scanFile(path);
        else if (!(attr & FILE_ATTRIBUTE_REPARSE_POINT))
            scanFolder(path);           // обычная папка, а не ссылка на другую
        it.increment(ec);
    }
    if (ec)
        ++errorCount;               // папку не удалось прочитать
}

void startScan(const fs::path& folder) {
    std::error_code ec;
    if (!fs::is_directory(folder, ec)) {
        std::cout << "Папка не найдена: " << toText(folder) << '\n';
        return;
    }
    checkedCount = threatCount = errorCount = 0;
    std::cout << "Сканирование: " << toText(folder) << '\n';
    scanFolder(folder);
    std::cout << "\nГотово. Проверено файлов: " << checkedCount
              << ", угроз: " << threatCount
              << ", ошибок доступа: " << errorCount << '\n';
}

// ---------- Меню ----------

// Показывает диски нужного типа и сканирует выбранный
void scanDrive(UINT type) {
    std::vector<fs::path> drives;
    for (wchar_t letter = L'A'; letter <= L'Z'; ++letter) {
        std::wstring root = std::wstring(1, letter) + L":\\";
        if (GetDriveTypeW(root.c_str()) == type)
            drives.push_back(root);
    }
    if (drives.empty()) {
        std::cout << "Подходящих дисков нет.\n";
        return;
    }
    for (size_t i = 0; i < drives.size(); ++i)
        std::cout << "  " << i + 1 << " — " << toText(drives[i]) << '\n';
    int choice = askNumber("Номер диска (0 — назад): ", 0,
                           static_cast<int>(drives.size()));
    if (choice != 0)
        startScan(drives[choice - 1]);
}

int main() {
    SetConsoleOutputCP(CP_UTF8);    // русский текст в консоли
    signature = parseHex(SIG_HEX);
    quarantineDir = programDir() / "quarantine";

    while (true) {
        std::cout << "\n=== Учебный антивирус, вариант " << VARIANT << " ===\n"
                  << "  1 — сканировать весь диск\n"
                  << "  2 — сканировать папку\n"
                  << "  3 — сканировать флешку\n"
                  << "  0 — выход\n";
        switch (askNumber("Выбор: ", 0, 3)) {
            case 1: scanDrive(DRIVE_FIXED); break;
            case 2: startScan(askFolder()); break;
            case 3: scanDrive(DRIVE_REMOVABLE); break;
            case 0: return 0;
        }
    }
}
