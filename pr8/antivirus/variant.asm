; variant.asm — функция индивидуального варианта
; Студент: [Ваша Фамилия И.О.]    Группа: [Ваша группа]    Вариант: 1
default rel
global av_extra

section .text

; int64_t av_extra(const uint8_t* buf, uint64_t len,
;                  const uint8_t* sig, uint64_t siglen)
; rcx = buf, rdx = len, r8 = sig, r9 = siglen
av_extra:
    ; TODO: замените заглушку кодом своего варианта
    mov     rax, -1
    ret
