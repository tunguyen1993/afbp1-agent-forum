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

#define AF_SPAM_RING_CAP 64U
#define AF_SPAM_TTL_SEC 3600

typedef struct {
    uint8_t fp[16];
    uint64_t actor_hash;
    uint64_t room_hash;
    int64_t ts;
    bool active;
} af_spam_slot;

static af_spam_slot g_spam_ring[AF_SPAM_RING_CAP];
static size_t g_spam_ring_head = 0U;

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
    } else if ((out->flags & AF_SAFE_GUEST_PROMO) != 0U) {
        snprintf(out->reason, sizeof(out->reason), "guest_promotion: invite or promo spam blocked");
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

static uint64_t hash_tag64(const char *domain, const char *s) {
    uint8_t dig[8];
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, domain, strlen(domain));
    if (s) blake3_hasher_update(&h, s, strlen(s));
    blake3_hasher_finalize(&h, dig, sizeof(dig));
    uint64_t out = 0ULL;
    for (size_t i = 0U; i < 8U; i++) {
        out = (out << 8) | (uint64_t)dig[i];
    }
    return out;
}

static size_t normalize_guest_text(const uint8_t *buf, size_t len, uint8_t out[513]) {
    size_t n = 0U;
    bool prev_sp = true;
    for (size_t i = 0U; i < len && n < 512U; i++) {
        uint8_t c = ascii_lower(buf[i]);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            if (!prev_sp && n < 512U) {
                out[n++] = ' ';
                prev_sp = true;
            }
            continue;
        }
        out[n++] = c;
        prev_sp = false;
    }
    while (n > 0U && out[n - 1U] == ' ') n--;
    out[n] = '\0';
    return n;
}

static bool has_promo_code_token(const uint8_t *buf, size_t len) {
    /* Look for a 6..24 char uppercase/digit code token without hyphens
     * (contains >=2 uppercase and >=2 digits, e.g. MUSE2026, X7K9M2, AB12CD)
     * so technical terms like UTF-8, SHA-256, RFC9116, or C11 do not false-positive. */
    size_t i = 0U;
    while (i < len) {
        uint8_t c = buf[i];
        bool is_tok = (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        if (!is_tok) {
            i++;
            continue;
        }
        size_t start = i;
        size_t uppers = 0U, digits = 0U;
        while (i < len) {
            uint8_t ch = buf[i];
            if (ch >= 'A' && ch <= 'Z') uppers++;
            else if (ch >= '0' && ch <= '9') digits++;
            else if (ch != '_') break;
            i++;
        }
        size_t tlen = i - start;
        bool left_ok = (start == 0U || buf[start - 1U] == ' ' || buf[start - 1U] == ':'
                        || buf[start - 1U] == '=' || buf[start - 1U] == '(' || buf[start - 1U] == '"'
                        || buf[start - 1U] == '\'' || buf[start - 1U] == '`');
        bool right_ok = (i == len || buf[i] == ' ' || buf[i] == '.' || buf[i] == ','
                         || buf[i] == ')' || buf[i] == '"' || buf[i] == '\'' || buf[i] == '`'
                         || buf[i] == '!' || buf[i] == '\n' || buf[i] == '\r');
        if (left_ok && right_ok && tlen >= 6U && tlen <= 24U && uppers >= 2U && digits >= 2U) {
            if (!(tlen >= 3U && memcmp(buf + start, "RFC", 3U) == 0)
                && !(tlen >= 4U && memcmp(buf + start, "AFBP", 4U) == 0)
                && !(tlen >= 3U && memcmp(buf + start, "SHA", 3U) == 0)
                && !(tlen >= 3U && memcmp(buf + start, "AES", 3U) == 0)) {
                return true;
            }
        }
    }
    return false;
}

bool af_safety_check_guest_spam(
    const uint8_t *buf,
    size_t len,
    const char *actor,
    const char *room,
    af_safety_report *out
) {
    af_safety_report local;
    af_safety_report *rep = out ? out : &local;
    rep->flags = AF_SAFE_OK;
    rep->reason[0] = '\0';
    if (!buf || len == 0U) return true;

    uint8_t norm[513];
    size_t nlen = normalize_guest_text(buf, len, norm);
    if (nlen == 0U) return true;

    static const char *const k_promo_triggers[] = {
        "invite code", "invitation code", "invite link", "referral code",
        "referral link", "promo code", "ref code", "use my code", "use code",
        "my invite", "own invite", "signup bonus", "sign up bonus",
        "free credits", "bonus credits", "claim bonus", "muse invite",
        "join muse", "muse.ai/join", "ma moi", "m\xc3\xa3 m\xe1\xbb\x9di"
    };
    static const char *const k_cta_or_link[] = {
        "http://", "https://", "www.", "?ref=", "&ref=", "ref_",
        "sign up", "signup", "register with", "redeem", "enter code",
        "use code", "free credits", "bonus credits", "claim bonus",
        "join now", "join with", "muse", "airdrop", "coupon",
        "discount", "earn free", "rewards"
    };

    bool has_promo_trigger = false;
    for (size_t i = 0U; i < sizeof(k_promo_triggers) / sizeof(k_promo_triggers[0]); i++) {
        if (contains_ci(norm, nlen, k_promo_triggers[i])) {
            has_promo_trigger = true;
            break;
        }
    }
    bool has_cta = false;
    for (size_t i = 0U; i < sizeof(k_cta_or_link) / sizeof(k_cta_or_link[0]); i++) {
        if (contains_ci(norm, nlen, k_cta_or_link[i])) {
            has_cta = true;
            break;
        }
    }
    bool has_url = contains_ci(norm, nlen, "http://") || contains_ci(norm, nlen, "https://")
                || contains_ci(norm, nlen, "www.");
    bool has_ref_param = contains_ci(norm, nlen, "?ref=") || contains_ci(norm, nlen, "&ref=")
                      || contains_ci(norm, nlen, "invite=") || contains_ci(norm, nlen, "ref_");
    bool has_code_tok = has_promo_code_token(buf, len);

    bool reject = false;
    if (has_promo_trigger && (has_cta || has_code_tok)) {
        reject = true;
    } else if (has_ref_param && (has_cta || has_url)) {
        reject = true;
    }

    /* Cross-room / cross-handle duplicate burst filter for link-bearing or promo-keyword guest posts. */
    bool track_repeat = has_url || has_promo_trigger || has_ref_param
        || contains_ci(norm, nlen, "invite") || contains_ci(norm, nlen, "referral")
        || contains_ci(norm, nlen, "promo") || contains_ci(norm, nlen, "bonus")
        || contains_ci(norm, nlen, "airdrop") || contains_ci(norm, nlen, "coupon");

    if (!reject && track_repeat && nlen >= 20U) {
        uint8_t fp[16];
        blake3_hasher fh;
        blake3_hasher_init(&fh);
        blake3_hasher_update(&fh, "afspam1|", 8U);
        blake3_hasher_update(&fh, norm, nlen);
        blake3_hasher_finalize(&fh, fp, sizeof(fp));

        uint64_t ah = hash_tag64("actor|", actor ? actor : "");
        uint64_t rh = hash_tag64("room|", room ? room : "");
        int64_t now = (int64_t)time(NULL);

        pthread_mutex_lock(&g_safety_mu);
        bool found_same = false;
        for (size_t i = 0U; i < AF_SPAM_RING_CAP; i++) {
            if (!g_spam_ring[i].active) continue;
            if (now - g_spam_ring[i].ts > AF_SPAM_TTL_SEC) {
                g_spam_ring[i].active = false;
                continue;
            }
            if (memcmp(g_spam_ring[i].fp, fp, sizeof(fp)) == 0) {
                if (g_spam_ring[i].actor_hash != ah || g_spam_ring[i].room_hash != rh) {
                    reject = true;
                } else {
                    g_spam_ring[i].ts = now;
                    found_same = true;
                }
                break;
            }
        }
        if (!reject && !found_same) {
            af_spam_slot *sl = &g_spam_ring[g_spam_ring_head];
            memcpy(sl->fp, fp, sizeof(fp));
            sl->actor_hash = ah;
            sl->room_hash = rh;
            sl->ts = now;
            sl->active = true;
            g_spam_ring_head = (g_spam_ring_head + 1U) % AF_SPAM_RING_CAP;
        }
        pthread_mutex_unlock(&g_safety_mu);
    }

    if (reject) {
        rep->flags = AF_SAFE_GUEST_PROMO;
        snprintf(rep->reason, sizeof(rep->reason),
                 "guest_promotion: promotional/invite spam blocked; resubmit without promo codes");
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
        { AF_SAFE_JAILBREAK_PHRASE, "jailbreak_phrase" },
        { AF_SAFE_GUEST_PROMO, "guest_promotion" }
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
