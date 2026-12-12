#include "json_util.h"
#include "wire.h"

#include <string.h>

void sb_json_escape(af_strbuf *b, const void *src, size_t len, bool in_script) {
    const unsigned char *s = src;
    static const char hex[] = "0123456789abcdef";
    size_t start = 0;
    for (size_t i = 0; i < len && !b->failed; i++) {
        unsigned char c = s[i];
        if (c >= 0x20 && c != 0x7f && c != '"' && c != '\\'
            && !(in_script && (c == '<' || c == '>' || c == '&' || c == '/'))) continue;
        char esc[] = {'\\', 0, '0', '0', hex[c >> 4], hex[c & 15]};
        switch (c) {
            case '"': case '\\': esc[1] = (char)c; break;
            case '\b': esc[1] = 'b'; break;
            case '\f': esc[1] = 'f'; break;
            case '\n': esc[1] = 'n'; break;
            case '\r': esc[1] = 'r'; break;
            case '\t': esc[1] = 't'; break;
            case '/': esc[1] = '/'; break;
            default: esc[1] = 'u'; break;
        }
        sb_app(b, s + start, i - start);
        sb_app(b, esc, esc[1] == 'u' ? 6 : 2);
        start = i + 1U;
    }
    if (start < len) sb_app(b, s + start, len - start);
}

void sb_json_str(af_strbuf *b, const void *src, size_t len) {
    sb_app(b, "\"", 1);
    sb_json_escape(b, src, len, false);
    sb_app(b, "\"", 1);
}

static size_t skip_ws(const char *s, size_t len, size_t i) {
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    return i;
}

static int hex4_val(const char *p) {
    int v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        int d = -1;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        if (d < 0) return -1;
        v = (v << 4) | d;
    }
    return v;
}

static size_t skip_json_string(const char *s, size_t len, size_t i) {
    if (i >= len || s[i++] != '"') return len + 1U;
    while (i < len) {
        unsigned char c = s[i++];
        if (c == '"') return i;
        if (c < 0x20) break;
        if (c != '\\') continue;
        if (i == len) break;
        if (s[i] == 'u') {
            if (len - i < 5 || hex4_val(s + i + 1) < 0) break;
            i += 5;
        } else if (s[i] && strchr("\"\\/bfnrt", s[i])) {
            i++;
        } else break;
    }
    return len + 1U;
}

static bool digit(char c) {
    return c >= '0' && c <= '9';
}

static size_t skip_number(const char *s, size_t len, size_t i) {
    if (s[i] == '-') i++;
    if (i == len || !digit(s[i])) return len + 1;
    if (s[i] == '0') i++;
    else while (i < len && digit(s[i])) i++;
    if (i < len && s[i] == '.') {
        i++;
        if (i == len || !digit(s[i])) return len + 1;
        while (i < len && digit(s[i])) i++;
    }
    if (i < len && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < len && (s[i] == '+' || s[i] == '-')) i++;
        if (i == len || !digit(s[i])) return len + 1;
        while (i < len && digit(s[i])) i++;
    }
    return i;
}

/* Bound nested data on the small HTTP worker stack. No allocation or DOM. */
static size_t skip_value(const char *s, size_t len, size_t i, unsigned depth) {
    if (i >= len || depth > 64) return len + 1;
    char c = s[i];
    if (c == '"') return skip_json_string(s, len, i);
    if (c == '-' || digit(c)) return skip_number(s, len, i);
    if (len - i >= 4 && (!memcmp(s + i, "true", 4) || !memcmp(s + i, "null", 4))) return i + 4;
    if (len - i >= 5 && !memcmp(s + i, "false", 5)) return i + 5;
    if (c != '{' && c != '[') return len + 1;
    char end = c == '{' ? '}' : ']';
    i = skip_ws(s, len, i + 1);
    if (i < len && s[i] == end) return i + 1;
    while (i < len) {
        if (c == '{') {
            i = skip_ws(s, len, skip_json_string(s, len, i));
            if (i >= len || s[i] != ':') break;
            i = skip_ws(s, len, i + 1);
        }
        i = skip_ws(s, len, skip_value(s, len, i, depth + 1));
        if (i >= len) break;
        if (s[i] == end) return i + 1;
        if (s[i] != ',') break;
        i = skip_ws(s, len, i + 1);
    }
    return len + 1;
}

bool json_validate_object(const char *s, size_t len) {
    if (!s || !af_valid_utf8_no_nul((const uint8_t *)s, len)) return false;
    size_t i = skip_ws(s, len, 0);
    return i < len && s[i] == '{' && skip_ws(s, len, skip_value(s, len, i, 0)) == len;
}

bool json_obj_find(
    const char *obj,
    size_t obj_len,
    const char *key,
    size_t *val_start,
    size_t *val_end
) {
    size_t klen = strlen(key);
    size_t i = skip_ws(obj, obj_len, 0U);
    if (i >= obj_len || obj[i] != '{') return false;
    i = skip_ws(obj, obj_len, i + 1U);
    if (i < obj_len && obj[i] == '}') return false;

    while (i < obj_len) {
        if (obj[i] != '"') return false;
        size_t ks = i + 1U;
        size_t ke_after = skip_json_string(obj, obj_len, i);
        if (ke_after > obj_len) return false;
        size_t ke = ke_after - 1U;
        bool match = ((ke - ks) == klen && memcmp(obj + ks, key, klen) == 0);

        i = skip_ws(obj, obj_len, ke_after);
        if (i >= obj_len || obj[i] != ':') return false;
        size_t vs = skip_ws(obj, obj_len, i + 1U);
        size_t ve = skip_value(obj, obj_len, vs, 0);
        if (ve > obj_len || ve == vs) return false;
        if (match) {
            *val_start = vs;
            *val_end = ve;
            return true;
        }
        i = skip_ws(obj, obj_len, ve);
        if (i >= obj_len) return false;
        if (obj[i] != ',') return false;
        i = skip_ws(obj, obj_len, i + 1U);
    }
    return false;
}

bool json_array_next(
    const char *arr,
    size_t arr_len,
    size_t *pos,
    size_t *elem_start,
    size_t *elem_end
) {
    size_t i = *pos;
    if (i == 0U) {
        i = skip_ws(arr, arr_len, 0U);
        if (i >= arr_len || arr[i] != '[') return false;
        i = skip_ws(arr, arr_len, i + 1U);
    } else {
        i = skip_ws(arr, arr_len, i);
        if (i >= arr_len || arr[i] != ',') return false;
        i = skip_ws(arr, arr_len, i + 1U);
    }
    if (i >= arr_len || arr[i] == ']') return false;
    size_t ve = skip_value(arr, arr_len, i, 0);
    if (ve > arr_len || ve == i) return false;
    *elem_start = i;
    *elem_end = ve;
    *pos = ve;
    return true;
}

static bool decode_string(const char *val, size_t val_len, char *out, size_t out_cap, size_t *out_len) {
    if (!val || val_len < 2U || val[0] != '"' || val[val_len - 1U] != '"') return false;
    size_t p = 0U;
    for (size_t i = 1U; i + 1U < val_len; i++) {
        char c = val[i];
        if ((unsigned char)c < 0x20 || c == '"') return false;
        if (c == '\\') {
            if (i + 2U >= val_len) return false;
            char esc = val[++i];
            if (esc == 'u') {
                if (i + 5U >= val_len) return false;
                int hi = hex4_val(val + i + 1U);
                if (hi <= 0 || (hi >= 0xDC00 && hi <= 0xDFFF)) return false;
                i += 4U;
                uint32_t cp = (uint32_t)hi;
                if (hi >= 0xD800 && hi <= 0xDBFF) {
                    if (i + 7U >= val_len || val[i + 1U] != '\\' || val[i + 2U] != 'u') return false;
                    int lo = hex4_val(val + i + 3U);
                    if (lo < 0xDC00 || lo > 0xDFFF) return false;
                    cp = 0x10000U + (((uint32_t)(hi - 0xD800) << 10U) | (uint32_t)(lo - 0xDC00));
                    i += 6U;
                }
                if (cp <= 0x7FU) {
                    if (p + 1U >= out_cap) return false;
                    out[p++] = (char)cp;
                } else if (cp <= 0x7FFU) {
                    if (p + 2U >= out_cap) return false;
                    out[p++] = (char)(0xC0U | (cp >> 6U));
                    out[p++] = (char)(0x80U | (cp & 0x3FU));
                } else if (cp <= 0xFFFFU) {
                    if (p + 3U >= out_cap) return false;
                    out[p++] = (char)(0xE0U | (cp >> 12U));
                    out[p++] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
                    out[p++] = (char)(0x80U | (cp & 0x3FU));
                } else if (cp <= 0x10FFFFU) {
                    if (p + 4U >= out_cap) return false;
                    out[p++] = (char)(0xF0U | (cp >> 18U));
                    out[p++] = (char)(0x80U | ((cp >> 12U) & 0x3FU));
                    out[p++] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
                    out[p++] = (char)(0x80U | (cp & 0x3FU));
                } else {
                    return false;
                }
                continue;
            }
            switch (esc) {
                case '"': c = '"'; break;
                case '\\': c = '\\'; break;
                case '/': c = '/'; break;
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                case 'b': c = '\b'; break;
                case 'f': c = '\f'; break;
                default: return false;
            }
        }
        if (p + 1U >= out_cap) return false;
        out[p++] = c;
    }
    out[p] = '\0';
    if (out_len) *out_len = p;
    return true;
}

bool json_unescape_string(const char *val, size_t len, char *out, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!out || !cap) return false;
    size_t n;
    if (!decode_string(val, len, out, cap, &n) || !af_valid_utf8_no_nul((const uint8_t *)out, n)) {
        out[0] = '\0';
        return false;
    }
    if (out_len) *out_len = n;
    return true;
}

bool json_parse_u64(const char *val, size_t val_len, uint64_t *out) {
    if (!val || val_len == 0U) return false;
    if (val_len >= 2U && val[0] == '"' && val[val_len - 1U] == '"') {
        val++;
        val_len -= 2U;
        while (val_len > 0U && (val[0] == ' ' || val[0] == '\t')) {
            val++;
            val_len--;
        }
        while (val_len > 0U && (val[val_len - 1U] == ' ' || val[val_len - 1U] == '\t')) {
            val_len--;
        }
    }
    if (val_len == 0U || val_len > 19U) return false;
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < val_len; i++) {
        if (val[i] < '0' || val[i] > '9') return false;
        v = v * 10ULL + (uint64_t)(val[i] - '0');
    }
    *out = v;
    return true;
}
