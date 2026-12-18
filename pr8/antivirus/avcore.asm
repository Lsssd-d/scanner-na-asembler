; avcore.asm — ядро антивируса: библиотека avcore.dll
; NASM, x86-64, соглашение о вызовах Windows x64
default rel                     ; адреса данных — относительно RIP

global DllMain, av_find, av_scan_file
extern CreateFileW, ReadFile, CloseHandle   ; функции Windows (kernel32.dll)

; Константы Windows API
GENERIC_READ        equ 0x80000000
FILE_SHARE_ALL      equ 7       ; чтение, запись и удаление другими
OPEN_EXISTING       equ 3
INVALID_HANDLE      equ -1

; Результаты av_scan_file
NOT_FOUND           equ -1
SCAN_ERROR          equ -2

; Размеры
BLOCK_SIZE          equ 1024*1024   ; читаем файл блоками по 1 МиБ
MAX_SIG             equ 256         ; наибольшая длина сигнатуры

section .bss
    alignb 16
file_buf:   resb MAX_SIG + BLOCK_SIZE   ; хвост прошлого блока + новый блок

section .text

; BOOL DllMain(HINSTANCE, DWORD reason, LPVOID)
; Windows вызывает её при загрузке и выгрузке DLL
DllMain:
    mov     eax, 1              ; TRUE — библиотека готова к работе
    ret

; int64_t av_find(const uint8_t* buf, uint64_t len,
;                 const uint8_t* sig, uint64_t siglen)
; rcx = buf, rdx = len, r8 = sig, r9 = siglen
av_find:
    test    r9, r9
    jz      .not_found          ; пустая сигнатура
    sub     rdx, r9             ; rdx = len - siglen, последняя позиция
    jb      .not_found          ; данных меньше, чем байтов в сигнатуре
    xor     eax, eax            ; rax = i = 0, начальная позиция

.outer:
    xor     r10d, r10d          ; r10 = j = 0, номер байта сигнатуры
.inner:
    mov     r11b, [rcx + r10]   ; r11b = buf[i + j]
    cmp     r11b, [r8 + r10]    ; сравниваем с sig[j]
    jne     .next
    inc     r10
    cmp     r10, r9
    jb      .inner              ; совпали ещё не все байты
    ret                         ; совпали все: rax = i

.next:
    inc     rcx                 ; сдвигаем окно на один байт
    inc     rax                 ; i++
    cmp     rax, rdx
    jbe     .outer              ; i <= len - siglen

.not_found:
    mov     rax, NOT_FOUND
    ret

; int64_t av_scan_file(const wchar_t* path, const uint8_t* sig, uint64_t siglen)
; rcx = path, rdx = sig, r8 = siglen
;
; rbx = дескриптор файла        r13 = длина хвоста прошлого блока
; rsi = sig                     r14 = смещение file_buf[0] от начала файла
; r12 = siglen                  r15 = сколько байтов сейчас в буфере
; rdi = адрес file_buf
av_scan_file:
    push    rbx                 ; сохраняем регистры вызывающей функции
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 64             ; 32 тень + 24 аргументы 5-7 + 8 переменная

    mov     rsi, rdx
    mov     r12, r8
    lea     rdi, [file_buf]
    xor     r13d, r13d
    xor     r14d, r14d

    mov     rax, SCAN_ERROR
    test    r12, r12
    jz      .exit               ; пустая сигнатура
    cmp     r12, MAX_SIG
    ja      .exit               ; сигнатура не поместится в буфер

    ; rbx = CreateFileW(path, GENERIC_READ, FILE_SHARE_ALL, 0,
    ;                   OPEN_EXISTING, 0, 0);   path уже в rcx
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_ALL
    xor     r9d, r9d
    mov     qword [rsp + 32], OPEN_EXISTING     ; 5-й аргумент
    mov     qword [rsp + 40], 0                 ; 6-й аргумент
    mov     qword [rsp + 48], 0                 ; 7-й аргумент
    call    CreateFileW
    mov     rbx, rax
    mov     rax, SCAN_ERROR
    cmp     rbx, INVALID_HANDLE
    je      .exit               ; файл не открылся — закрывать нечего

.read_block:
    ; ReadFile(rbx, file_buf + хвост, BLOCK_SIZE, &прочитано, 0)
    mov     rcx, rbx
    lea     rdx, [rdi + r13]    ; новый блок кладём сразу за хвостом
    mov     r8d, BLOCK_SIZE
    lea     r9, [rsp + 56]      ; адрес локальной переменной
    mov     qword [rsp + 32], 0 ; 5-й аргумент
    call    ReadFile
    test    eax, eax
    jz      .read_error         ; FALSE — ошибка чтения

    mov     eax, [rsp + 56]     ; eax = сколько байтов прочитано
    test    eax, eax
    jz      .end_of_file        ; 0 байтов — файл закончился
    lea     r15, [r13 + rax]    ; в буфере: хвост + новый блок

    ; rax = av_find(file_buf, r15, sig, siglen)
    mov     rcx, rdi
    mov     rdx, r15
    mov     r8, rsi
    mov     r9, r12
    call    av_find
    test    rax, rax
    jns     .found              ; rax >= 0 — сигнатура найдена

    ; Хвост: последние siglen-1 байтов (или всё, если данных меньше)
    lea     r13, [r12 - 1]
    cmp     r13, r15
    cmova   r13, r15            ; r13 = min(siglen - 1, r15)
    mov     rdx, r15
    sub     rdx, r13            ; rdx = где в буфере начинается хвост
    add     r14, rdx            ; новое смещение начала буфера в файле
    add     rdx, rdi            ; rdx = адрес начала хвоста
    xor     ecx, ecx
.copy_tail:
    cmp     rcx, r13
    jae     .read_block         ; хвост перенесён — читаем дальше
    mov     al, [rdx + rcx]
    mov     [rdi + rcx], al
    inc     rcx
    jmp     .copy_tail

.found:
    add     rax, r14            ; смещение в буфере -> смещение в файле
    mov     r12, rax
    jmp     .close
.end_of_file:
    mov     r12, NOT_FOUND
    jmp     .close
.read_error:
    mov     r12, SCAN_ERROR
.close:
    mov     rcx, rbx
    call    CloseHandle         ; закрываем файл при любом исходе
    mov     rax, r12

.exit:
    add     rsp, 64
    pop     r15                 ; восстанавливаем в обратном порядке
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
