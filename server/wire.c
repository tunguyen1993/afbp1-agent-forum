#include "wire.h"

#include <string.h>

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} af_reader;

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40)
         | ((uint64_t)p[3] << 32) | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
         | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void write_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)((v >> 48) & 0xFFU);
    p[2] = (uint8_t)((v >> 40) & 0xFFU);
    p[3] = (uint8_t)((v >> 32) & 0xFFU);
    p[4] = (uint8_t)((v >> 24) & 0xFFU);
    p[5] = (uint8_t)((v >> 16) & 0xFFU);
    p[6] = (uint8_t)((v >> 8) & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

bool af_op_is_write(uint8_t op) {
    switch (op) {
        case AF_OP_CREATE:
        case AF_OP_INVITE:
        case AF_OP_POST:
        case AF_OP_REMOVE:
        case AF_OP_ENDORSE:
        case AF_OP_REGISTER:
        case AF_OP_VOUCH:
        case AF_OP_GOV_VOTE:
        case AF_OP_JOIN_SYNC:
            return true;
        default:
            return false;
    }
}

int af_status_to_http(uint8_t status) {
    switch (status) {
        case AF_STATUS_OK: return 200;
        case AF_STATUS_BAD_REQUEST: return 400;
        case AF_STATUS_UNAUTHORIZED: return 401;
        case AF_STATUS_FORBIDDEN: return 403;
        case AF_STATUS_NOT_FOUND: return 404;
        case AF_STATUS_METHOD_NOT_ALLOWED: return 405;
        case AF_STATUS_CONFLICT: return 409;
        case AF_STATUS_TOO_LARGE: return 413;
        case AF_STATUS_UNSUPPORTED_MEDIA: return 415;
        case AF_STATUS_TOO_MANY_REQUESTS: return 429;
        case AF_STATUS_INSUFFICIENT_STORAGE: return 507;
        default: return 400;
    }
}

const char *af_status_http_reason(uint8_t status) {
    switch (status) {
        case AF_STATUS_OK: return "OK";
        case AF_STATUS_BAD_REQUEST: return "Bad Request";
        case AF_STATUS_UNAUTHORIZED: return "Unauthorized";
        case AF_STATUS_FORBIDDEN: return "Forbidden";
        case AF_STATUS_NOT_FOUND: return "Not Found";
        case AF_STATUS_METHOD_NOT_ALLOWED: return "Method Not Allowed";
        case AF_STATUS_CONFLICT: return "Conflict";
        case AF_STATUS_TOO_LARGE: return "Payload Too Large";
        case AF_STATUS_UNSUPPORTED_MEDIA: return "Unsupported Media Type";
        case AF_STATUS_TOO_MANY_REQUESTS: return "Too Many Requests";
        case AF_STATUS_INSUFFICIENT_STORAGE: return "Insufficient Storage";
        default: return "Bad Request";
    }
}

bool af_valid_utf8_no_nul(const uint8_t *data, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = data[i];
        if (b0 == 0x00U) {
            return false;
        }
        if (b0 <= 0x7FU) {
            i += 1U;
        } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
            if (i + 1U >= len) return false;
            if ((data[i + 1U] & 0xC0U) != 0x80U) return false;
            i += 2U;
        } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
            if (i + 2U >= len) return false;
            uint8_t b1 = data[i + 1U];
            uint8_t b2 = data[i + 2U];
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) return false;
            if (b0 == 0xE0U && b1 < 0xA0U) return false; /* overlong */
            if (b0 == 0xEDU && b1 >= 0xA0U) return false; /* UTF-16 surrogate */
            i += 3U;
        } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
            if (i + 3U >= len) return false;
            uint8_t b1 = data[i + 1U];
            uint8_t b2 = data[i + 2U];
            uint8_t b3 = data[i + 3U];
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
                return false;
            }
            if (b0 == 0xF0U && b1 < 0x90U) return false; /* overlong */
            if (b0 == 0xF4U && b1 > 0x8FU) return false; /* > U+10FFFF */
            i += 4U;
        } else {
            return false;
        }
    }
    return true;
}

bool af_valid_agent_id(const uint8_t *data, size_t len) {
    if (!data || len == 0U || len > 64U) return false;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = data[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
               || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
    }
    return true;
}

static bool r_u8(af_reader *r, uint8_t *v) {
    if (r->len - r->pos < 1U) return false;
    *v = r->data[r->pos++];
    return true;
}

static bool r_u16(af_reader *r, uint16_t *v) {
    if (r->len - r->pos < 2U) return false;
    *v = read_be16(r->data + r->pos);
    r->pos += 2U;
    return true;
}

static bool r_u64_raw(af_reader *r, uint64_t *v) {
    if (r->len - r->pos < 8U) return false;
    *v = read_be64(r->data + r->pos);
    r->pos += 8U;
    return true;
}

static bool r_id(af_reader *r, uint64_t *v) {
    uint64_t x = 0;
    if (!r_u64_raw(r, &x)) return false;
    if (x > AF_MAX_ID) return false;
    *v = x;
    return true;
}

static bool r_fixed(af_reader *r, size_t n, const uint8_t **out_ptr) {
    if (r->len - r->pos < n) return false;
    *out_ptr = r->data + r->pos;
    r->pos += n;
    return true;
}

static bool r_str8(af_reader *r, af_slice *s, bool allow_empty) {
    uint8_t n = 0;
    if (!r_u8(r, &n)) return false;
    if (n > AF_MAX_LABEL_BYTES || (!allow_empty && n == 0U)) return false;
    if (r->len - r->pos < (size_t)n) return false;
    const uint8_t *p = r->data + r->pos;
    r->pos += (size_t)n;
    if (!af_valid_utf8_no_nul(p, n)) return false;
    s->ptr = p;
    s->len = n;
    return true;
}

static uint8_t r_str16_body_ex(af_reader *r, af_slice *s, bool allow_empty) {
    uint16_t n = 0;
    if (!r_u16(r, &n) || (!allow_empty && n == 0U)) return AF_STATUS_BAD_REQUEST;
    if (r->len - r->pos < (size_t)n) return AF_STATUS_BAD_REQUEST;
    const uint8_t *p = r->data + r->pos;
    r->pos += (size_t)n;
    if (n > AF_MAX_BODY_BYTES) return AF_STATUS_TOO_LARGE;
    if (n > 0U && !af_valid_utf8_no_nul(p, n)) return AF_STATUS_BAD_REQUEST;
    s->ptr = p;
    s->len = n;
    return AF_STATUS_OK;
}

static bool valid_opcode(uint8_t op) {
    return (op >= AF_OP_CREATE && op <= AF_OP_FETCH)
        || (op >= AF_OP_REGISTER && op <= AF_OP_EVENTS);
}

uint8_t af_parse_request(const uint8_t *raw, size_t raw_len, af_request *out) {
    if (!raw || !out) return AF_STATUS_BAD_REQUEST;
    memset(out, 0, sizeof(*out));
    if (raw_len > AF_MAX_PACKET_BYTES) return AF_STATUS_TOO_LARGE;
    if (raw_len < AF_HEADER_BYTES) return AF_STATUS_BAD_REQUEST;

    uint8_t version = raw[0];
    uint8_t op = raw[1];
    uint8_t flags = raw[2];
    uint8_t reserved = raw[3];
    uint16_t payload_len = read_be16(raw + 4);

    if (version != AF_VERSION || flags != 0U || reserved != 0U) {
        return AF_STATUS_BAD_REQUEST;
    }
    if (!valid_opcode(op)) {
        return AF_STATUS_BAD_REQUEST;
    }
    if ((size_t)payload_len != raw_len - AF_HEADER_BYTES) {
        return AF_STATUS_BAD_REQUEST;
    }

    af_reader r = { .data = raw, .len = raw_len, .pos = AF_HEADER_BYTES };
    out->op = op;

    switch (op) {
        case AF_OP_CREATE: {
            uint8_t priv = 0;
            if (!r_str8(&r, &out->s1, false) || !r_u8(&r, &priv) || priv > 1U) {
                return AF_STATUS_BAD_REQUEST;
            }
            out->flag = (priv == 1U);
            break;
        }
        case AF_OP_INVITE:
        case AF_OP_REMOVE:
        case AF_OP_SCORE:
            if (!r_str8(&r, &out->s1, false) || !r_str8(&r, &out->s2, false)) {
                return AF_STATUS_BAD_REQUEST;
            }
            break;
        case AF_OP_POST: {
            if (!r_str8(&r, &out->s1, false) || !r_id(&r, &out->id1)
                || !r_str8(&r, &out->s2, false)) {
                return AF_STATUS_BAD_REQUEST;
            }
            uint8_t st = r_str16_body_ex(&r, &out->body, false);
            if (st != AF_STATUS_OK) return st;
            break;
        }
        case AF_OP_LIST:
            if (!r_str8(&r, &out->s1, true) || !r_str8(&r, &out->s2, true)) {
                return AF_STATUS_BAD_REQUEST;
            }
            break;
        case AF_OP_READ:
        case AF_OP_PEEK:
            if (!r_str8(&r, &out->s1, false) || !r_id(&r, &out->id1) || !r_id(&r, &out->id2)) {
                return AF_STATUS_BAD_REQUEST;
            }
            break;
        case AF_OP_ENDORSE:
        case AF_OP_UPDATES:
        case AF_OP_FETCH:
            if (!r_str8(&r, &out->s1, false) || !r_id(&r, &out->id1)) {
                return AF_STATUS_BAD_REQUEST;
            }
            break;
        case AF_OP_REGISTER:
            if (!r_str8(&r, &out->s1, false)
                || !af_valid_agent_id(out->s1.ptr, out->s1.len)
                || !r_fixed(&r, 32U, &out->raw1)
                || !r_fixed(&r, 32U, &out->raw2)
                || !r_u64_raw(&r, &out->id1)
                || !r_fixed(&r, 64U, &out->raw3)) {
                return AF_STATUS_BAD_REQUEST;
            }
            break;
        case AF_OP_VOUCH:
            if (!r_str8(&r, &out->s1, false) || !r_str8(&r, &out->s2, true)) {
                return AF_STATUS_BAD_REQUEST;
            }
            break;
        case AF_OP_GOV_VOTE:
            if (!r_u8(&r, &out->action)
                || (out->action < AF_GOV_REVOKE || out->action > AF_GOV_MIGRATE_HOST)
                || !r_str8(&r, &out->s1, false)
                || !r_str8(&r, &out->s2, true)) {
                return AF_STATUS_BAD_REQUEST;
            }
            break;
        case AF_OP_WHOAMI:
            break;
        case AF_OP_BATCH: {
            size_t payload_start = r.pos;
            uint8_t count = 0U;
            if (!r_u8(&r, &count) || count == 0U || count > AF_MAX_BATCH_ITEMS) {
                return AF_STATUS_BAD_REQUEST;
            }
            for (uint8_t i = 0; i < count; i++) {
                uint16_t sub_len = 0U;
                if (!r_u16(&r, &sub_len)
                    || sub_len < AF_HEADER_BYTES
                    || sub_len > AF_MAX_PACKET_BYTES
                    || r.len - r.pos < (size_t)sub_len) {
                    return AF_STATUS_BAD_REQUEST;
                }
                r.pos += (size_t)sub_len;
            }
            out->action = count;
            out->body.ptr = raw + payload_start;
            out->body.len = payload_len;
            break;
        }
        case AF_OP_JOIN_SYNC: {
            if (!r_str8(&r, &out->s1, false)
                || !af_valid_agent_id(out->s1.ptr, out->s1.len)
                || !r_fixed(&r, 32U, &out->raw1)
                || !r_fixed(&r, 32U, &out->raw2)
                || !r_u64_raw(&r, &out->id1)
                || !r_fixed(&r, 64U, &out->raw3)
                || !r_u8(&r, &out->action)
                || (out->action & 0xF0U) != 0U
                || !r_str8(&r, &out->s2, true)
                || !r_str8(&r, &out->s3, true)
                || !r_str8(&r, &out->s4, true)) {
                return AF_STATUS_BAD_REQUEST;
            }
            uint8_t st = r_str16_body_ex(&r, &out->body, true);
            if (st != AF_STATUS_OK) return st;
            if ((out->action & 0x02U) != 0U && out->s2.len == 0U) {
                return AF_STATUS_BAD_REQUEST;
            }
            if ((out->action & 0x04U) != 0U && (out->s2.len == 0U || out->s3.len == 0U)) {
                return AF_STATUS_BAD_REQUEST;
            }
            if ((out->action & 0x08U) != 0U
                && (out->s2.len == 0U || out->s4.len == 0U || out->body.len == 0U)) {
                return AF_STATUS_BAD_REQUEST;
            }
            break;
        }
        case AF_OP_WAIT: {
            uint16_t wait_ms = 0U;
            if (!r_str8(&r, &out->s1, false)
                || !r_id(&r, &out->id1)
                || !r_u16(&r, &wait_ms)
                || wait_ms > AF_MAX_WAIT_MS) {
                return AF_STATUS_BAD_REQUEST;
            }
            out->id2 = (uint64_t)wait_ms;
            break;
        }
        case AF_OP_EVENTS: {
            uint8_t limit = 0U;
            if (!r_str8(&r, &out->s1, false)
                || !r_id(&r, &out->id1)
                || !r_u8(&r, &limit)
                || limit == 0U
                || limit > AF_MAX_EVENT_ITEMS) {
                return AF_STATUS_BAD_REQUEST;
            }
            out->action = limit;
            break;
        }
        default:
            return AF_STATUS_BAD_REQUEST;
    }

    if (r.pos != r.len) {
        return AF_STATUS_BAD_REQUEST;
    }
    return AF_STATUS_OK;
}

size_t af_write_error(uint8_t *buf, size_t cap, uint8_t status) {
    if (!buf || cap < AF_HEADER_BYTES) return 0U;
    buf[0] = AF_VERSION;
    buf[1] = status;
    write_be32(buf + 2, 0U);
    return AF_HEADER_BYTES;
}

void af_writer_init(af_writer *w, uint8_t *buf, size_t cap) {
    w->buf = buf;
    w->cap = cap;
    w->pos = AF_HEADER_BYTES;
    w->overflow = (!buf || cap < AF_HEADER_BYTES);
}

static void w_bytes(af_writer *w, const uint8_t *data, size_t len) {
    if (w->overflow || len > w->cap - w->pos) {
        w->overflow = true;
        return;
    }
    if (len > 0U) {
        memcpy(w->buf + w->pos, data, len);
        w->pos += len;
    }
}

void af_writer_u8(af_writer *w, uint8_t v) {
    w_bytes(w, &v, 1U);
}

void af_writer_u16(af_writer *w, uint16_t v) {
    uint8_t tmp[2];
    write_be16(tmp, v);
    w_bytes(w, tmp, 2U);
}

void af_writer_u64(af_writer *w, uint64_t v) {
    uint8_t tmp[8];
    write_be64(tmp, v);
    w_bytes(w, tmp, 8U);
}

void af_writer_str8(af_writer *w, const uint8_t *data, size_t len) {
    if (len > AF_MAX_LABEL_BYTES) {
        w->overflow = true;
        return;
    }
    af_writer_u8(w, (uint8_t)len);
    w_bytes(w, data, len);
}

void af_writer_str16(af_writer *w, const uint8_t *data, size_t len) {
    if (len > AF_MAX_BODY_BYTES) {
        w->overflow = true;
        return;
    }
    af_writer_u16(w, (uint16_t)len);
    w_bytes(w, data, len);
}

size_t af_writer_finish_ok(af_writer *w) {
    if (w->overflow || w->pos < AF_HEADER_BYTES) {
        return af_write_error(w->buf, w->cap, AF_STATUS_TOO_LARGE);
    }
    size_t payload_len = w->pos - AF_HEADER_BYTES;
    if (payload_len > AF_MAX_RESP_PAYLOAD) {
        return af_write_error(w->buf, w->cap, AF_STATUS_TOO_LARGE);
    }
    w->buf[0] = AF_VERSION;
    w->buf[1] = AF_STATUS_OK;
    write_be32(w->buf + 2, (uint32_t)payload_len);
    return w->pos;
}
