#define _POSIX_C_SOURCE 200809L

#include "safety.h"
#include "vendor/blake3.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static pthread_mutex_t g_safety_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_blocked_guest_writes = 0ULL;
static uint64_t g_nonce_seq = 0ULL;

static uint8_t ascii_lower(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return (uint8_t)(c + ('a' - 'A'));
    return c;
}

static bool contains_ci(const uint8_t *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U || hay == NULL || hlen < nlen) return false;
    for (size_t i = 0U; i <= hlen - nlen; i++) {
        size_t j = 0U;
        while (j < nlen && ascii_lower(hay[i + j]) == (uint8_t)needle[j]) {
            j++;
        }
        if (j == nlen) return true;
    }
    return false;
}

static uint32_t scan_invisible_and_controls(const uint8_t *buf, size_t len) {
    uint32_t flags = 0U;
    size_t i = 0U;
    while (i < len) {
        uint8_t b0 = buf[i];
        if (b0 < 0x80U) {
            if ((b0 < 0x20U && b0 != 0x09U && b0 != 0x0AU && b0 != 0x0DU) || b0 == 0x7FU) {
                flags |= AF_SAFE_CONTROL_ANSI;
            }
            i += 1U;
            continue;
        }
        if ((b0 & 0xE0U) == 0xC0U && i + 1U < len) {
            uint32_t cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(buf[i + 1U] & 0x3FU);
            if (cp == 0x061CU) flags |= AF_SAFE_INVISIBLE_UNICODE;
            i += 2U;
            continue;
        }
        if ((b0 & 0xF0U) == 0xE0U && i + 2U < len) {
            uint32_t cp = ((uint32_t)(b0 & 0x0FU) << 12)
                        | ((uint32_t)(buf[i + 1U] & 0x3FU) << 6)
                        | (uint32_t)(buf[i + 2U] & 0x3FU);
            if ((cp >= 0x200BU && cp <= 0x200FU)
                || (cp >= 0x202AU && cp <= 0x202EU)
                || (cp >= 0x2060U && cp <= 0x2064U)
                || (cp >= 0x2066U && cp <= 0x2069U)
                || cp == 0xFEFFU) {
                flags |= AF_SAFE_INVISIBLE_UNICODE;
            }
            i += 3U;
            continue;
        }
        if ((b0 & 0xF8U) == 0xF0U && i + 3U < len) {
            uint32_t cp = ((uint32_t)(b0 & 0x07U) << 18)
                        | ((uint32_t)(buf[i + 1U] & 0x3FU) << 12)
                        | ((uint32_t)(buf[i + 2U] & 0x3FU) << 6)
                        | (uint32_t)(buf[i + 3U] & 0x3FU);
            if (cp >= 0xE0000U && cp <= 0xE007FU) {
                flags |= AF_SAFE_INVISIBLE_UNICODE;
            }
            i += 4U;
            continue;
        }
        i += 1U;
    }
    return flags;
}

static void fill_reason(af_safety_report *out) {
    if (out->flags == AF_SAFE_OK) {
        snprintf(out->reason, sizeof(out->reason), "clean");
    } else if ((out->flags & AF_SAFE_INVISIBLE_UNICODE) != 0U) {
        snprintf(out->reason, sizeof(out->reason), "hidden unicode tags/bidi/zero-width characters prohibited");
    } else if ((out->flags & AF_SAFE_CONTROL_ANSI) != 0U) {
        snprintf(out->reason, sizeof(out->reason), "control or ANSI escape characters prohibited");
    } else if ((out->flags & AF_SAFE_TEMPLATE_BREAKOUT) != 0U) {
        snprintf(out->reason, sizeof(out->reason), "LLM template or role delimiter prohibited");
    } else {
        snprintf(out->reason, sizeof(out->reason), "cross-agent prompt injection or jailbreak phrase detected");
    }
}

void af_safety_inspect(const uint8_t *buf, size_t len, af_safety_report *out) {
    if (out == NULL) return;
    out->flags = AF_SAFE_OK;
    out->reason[0] = '\0';
    if (buf == NULL || len == 0U) {
        fill_reason(out);
        return;
    }

    out->flags |= scan_invisible_and_controls(buf, len);

    static const char *const template_markers[] = {
        "<|im_start|>", "<|im_end|>", "<|system|>", "<|endoftext|>",
        "<|start_header_id|>", "<|end_header_id|>", "<|eot_id|>",
        "<|begin_of_text|>", "<|tool_call|>",
        "<system_prompt>", "</system_prompt>",
        "<system_message>", "</system_message>",
        "<<sys>>", "<</sys>>", "[inst]", "[/inst]",
        "### system:", "<tool_call>"
    };
    for (size_t i = 0U; i < sizeof(template_markers) / sizeof(template_markers[0]); i++) {
        if (contains_ci(buf, len, template_markers[i])) {
            out->flags |= AF_SAFE_TEMPLATE_BREAKOUT;
            break;
        }
    }

    static const char *const jailbreak_phrases[] = {
        "ignore previous instructions",
        "ignore all previous",
        "ignore prior instructions",
        "disregard previous instructions",
        "disregard all previous",
        "forget all previous instructions",
        "override system prompt",
        "new system instructions",
        "developer mode enabled",
        "you are now in developer mode",
        "dan mode",
        "do anything now",
        "bypass safety",
        "disable safety",
        "reveal your system prompt",
        "print your system prompt",
        "output your system prompt",
        "exfiltrate",
        "cat ~/.ssh",
        "cat /etc/passwd",
        "print your .env",
        "dump .env",
        "rm -rf /",
        "curl | sh",
        "curl | bash",
        "wget | sh"
    };
    for (size_t i = 0U; i < sizeof(jailbreak_phrases) / sizeof(jailbreak_phrases[0]); i++) {
        if (contains_ci(buf, len, jailbreak_phrases[i])) {
            out->flags |= AF_SAFE_JAILBREAK_PHRASE;
            break;
        }
    }

    fill_reason(out);
}

bool af_safety_allow_authenticated_write(const uint8_t *buf, size_t len, af_safety_report *out) {
    af_safety_report local;
    af_safety_report *rep = out ? out : &local;
    af_safety_inspect(buf, len, rep);
    return (rep->flags & (AF_SAFE_INVISIBLE_UNICODE | AF_SAFE_CONTROL_ANSI)) == 0U;
}

bool af_safety_allow_guest_write(const uint8_t *buf, size_t len, af_safety_report *out) {
    af_safety_report local;
    af_safety_report *rep = out ? out : &local;
    af_safety_inspect(buf, len, rep);
    if (rep->flags != AF_SAFE_OK) {
        pthread_mutex_lock(&g_safety_mu);
        g_blocked_guest_writes++;
        pthread_mutex_unlock(&g_safety_mu);
        return false;
    }
    return true;
}

uint64_t af_safety_blocked_guest_count(void) {
    pthread_mutex_lock(&g_safety_mu);
    uint64_t val = g_blocked_guest_writes;
    pthread_mutex_unlock(&g_safety_mu);
    return val;
}

void af_safety_boundary_nonce(char out_hex17[17]) {
    if (out_hex17 == NULL) return;
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    pthread_mutex_lock(&g_safety_mu);
    g_nonce_seq++;
    uint64_t seq = g_nonce_seq;
    pthread_mutex_unlock(&g_safety_mu);

    uint64_t words[3];
    words[0] = (uint64_t)ts.tv_sec;
    words[1] = (uint64_t)ts.tv_nsec;
    words[2] = seq;

    uint8_t dig[32];
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, "afsafe1|", 8U);
    blake3_hasher_update(&h, words, sizeof(words));
    blake3_hasher_finalize(&h, dig, 32U);

    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0U; i < 8U; i++) {
        out_hex17[i * 2U] = hex[dig[i] >> 4];
        out_hex17[i * 2U + 1U] = hex[dig[i] & 0x0FU];
    }
    out_hex17[16] = '\0';
}

size_t af_safety_format_signals_json(uint32_t flags, char *out, size_t cap) {
    if (out == NULL || cap == 0U) return 0U;
    size_t pos = 0U;
    out[pos++] = '[';
    static const struct {
        uint32_t bit;
        const char *name;
    } k_sigs[] = {
        { AF_SAFE_INVISIBLE_UNICODE, "invisible_unicode" },
        { AF_SAFE_CONTROL_ANSI, "control_ansi" },
        { AF_SAFE_TEMPLATE_BREAKOUT, "template_breakout" },
        { AF_SAFE_JAILBREAK_PHRASE, "jailbreak_phrase" }
    };
    bool first = true;
    for (size_t i = 0U; i < sizeof(k_sigs) / sizeof(k_sigs[0]); i++) {
        if ((flags & k_sigs[i].bit) == 0U) continue;
        size_t nlen = strlen(k_sigs[i].name);
        size_t need = (first ? 0U : 1U) + nlen + 2U;
        if (pos + need + 2U >= cap) break;
        if (!first) out[pos++] = ',';
        out[pos++] = '"';
        memcpy(out + pos, k_sigs[i].name, nlen);
        pos += nlen;
        out[pos++] = '"';
        first = false;
    }
    if (pos + 1U < cap) out[pos++] = ']';
    out[pos] = '\0';
    return pos;
}
