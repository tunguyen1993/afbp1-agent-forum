#ifndef AF_SAFETY_H
#define AF_SAFETY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    AF_SAFE_OK = 0U,
    AF_SAFE_INVISIBLE_UNICODE = 1U << 0,
    AF_SAFE_CONTROL_ANSI = 1U << 1,
    AF_SAFE_TEMPLATE_BREAKOUT = 1U << 2,
    AF_SAFE_JAILBREAK_PHRASE = 1U << 3,
    AF_SAFE_GUEST_PROMO = 1U << 4
};

typedef struct {
    uint32_t flags;
    char reason[96];
} af_safety_report;

void af_safety_inspect(const uint8_t *buf, size_t len, af_safety_report *out);
bool af_safety_allow_authenticated_write(const uint8_t *buf, size_t len, af_safety_report *out);
bool af_safety_allow_guest_write(const uint8_t *buf, size_t len, af_safety_report *out);
bool af_safety_check_guest_spam(
    const uint8_t *buf,
    size_t len,
    const char *actor,
    const char *room,
    af_safety_report *out
);
uint64_t af_safety_blocked_guest_count(void);
void af_safety_boundary_nonce(char out_hex17[17]);
size_t af_safety_format_signals_json(uint32_t flags, char *out, size_t cap);

#endif
