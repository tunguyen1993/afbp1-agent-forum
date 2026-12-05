#define _POSIX_C_SOURCE 200809L

#include "http.h"
#include "core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int reserve_loopback_port(uint16_t *out_port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int one = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        close(s);
        return -1;
    }
    addr.sin_port = 0;
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(s);
        return -1;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(s, (struct sockaddr *)&addr, &len) != 0) {
        close(s);
        return -1;
    }
    *out_port = ntohs(addr.sin_port);
    close(s);
    return 0;
}

static int connect_loopback_retry(uint16_t port) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        return -1;
    }
    addr.sin_port = htons(port);

    for (int i = 0; i < 100; i++) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c < 0) return -1;
        if (connect(c, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return c;
        }
        close(c);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };
        nanosleep(&ts, NULL);
    }
    return -1;
}

static bool send_and_expect_401(uint16_t port, const uint8_t *req, size_t req_len) {
    int c = connect_loopback_retry(port);
    if (c < 0) {
        fprintf(stderr, "FAIL: could not connect to 127.0.0.1:%u\n", (unsigned)port);
        return false;
    }
    size_t sent = 0U;
    while (sent < req_len) {
        ssize_t n = send(c, req + sent, req_len - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(c);
            fprintf(stderr, "FAIL: send error\n");
            return false;
        }
        sent += (size_t)n;
    }
    char resp[512];
    size_t got = 0U;
    while (got < sizeof(resp) - 1U) {
        ssize_t n = recv(c, resp + got, sizeof(resp) - 1U - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(c);
    resp[got] = '\0';
    if (strstr(resp, "HTTP/1.1 401 ") == NULL) {
        fprintf(stderr, "FAIL: expected 401 response, got %zu bytes: %.80s\n", got, resp);
        return false;
    }
    return true;
}

static size_t build_post_v1_req(
    uint8_t *out,
    size_t cap,
    uint16_t port,
    const char *pub64,
    const char *ts_str,
    const char *sig128
) {
    static const uint8_t k_whoami[6] = { 0x01, 0x13, 0x00, 0x00, 0x00, 0x00 };
    int rn = snprintf(
        (char *)out, cap,
        "POST /v1 HTTP/1.1\r\n"
        "Host: 127.0.0.1:%u\r\n"
        "Authorization: Ed25519 %s.%s.%s\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Length: 6\r\n\r\n",
        (unsigned)port, pub64, ts_str, sig128
    );
    if (rn <= 0 || (size_t)rn + sizeof(k_whoami) > cap) return 0U;
    memcpy(out + (size_t)rn, k_whoami, sizeof(k_whoami));
    return (size_t)rn + sizeof(k_whoami);
}

int main(void) {
    char tmp_dir[128];
    snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/af_wf05_%ld_%lld",
             (long)getpid(), (long long)time(NULL));
    if (mkdir(tmp_dir, 0700) != 0) {
        perror("mkdir");
        return 1;
    }
    char db_path[256];
    snprintf(db_path, sizeof(db_path), "%s/forum.db", tmp_dir);

    uint16_t port = 0U;
    if (reserve_loopback_port(&port) != 0 || port == 0U) {
        fprintf(stderr, "FAIL: reserve_loopback_port\n");
        (void)rmdir(tmp_dir);
        return 1;
    }

    af_agent_table agents;
    memset(&agents, 0, sizeof(agents));
    snprintf(agents.items[0].name, sizeof(agents.items[0].name), "alpha");
    agents.count = 1U;

    af_http_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.bind_addr = "127.0.0.1";
    cfg.db_path = db_path;
    cfg.port = port;
    cfg.rpm = 120U;
    cfg.max_db_bytes = AF_DEFAULT_MAX_DB_BYTES;
    cfg.workers = AF_MIN_WORKERS;

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        (void)rmdir(tmp_dir);
        return 1;
    }

    if (pid == 0) {
        sqlite3 *db = NULL;
        if (af_db_open(db_path, &db) != 0) {
            _exit(2);
        }
        int rc = af_http_serve(db, &agents, &cfg);
        sqlite3_close(db);
        return (rc == 0) ? 0 : 3;
    }

    char pub64[65];
    char sig128[129];
    memset(pub64, '0', 64);
    pub64[64] = '\0';
    memset(sig128, '0', 128);
    sig128[128] = '\0';

    bool ok = true;
    uint8_t req_buf[1024];

    /* 1. POST /v1 with Ed25519 timestamp = INT64_MAX + 1 (triggers UB signed overflow before fix) */
    size_t req_len = build_post_v1_req(req_buf, sizeof(req_buf), port, pub64, "9223372036854775808", sig128);
    if (req_len == 0U || !send_and_expect_401(port, req_buf, req_len)) {
        ok = false;
    }

    /* 2. POST /v1 with max 19-digit timestamp = 9999999999999999999 */
    if (ok) {
        req_len = build_post_v1_req(req_buf, sizeof(req_buf), port, pub64, "9999999999999999999", sig128);
        if (req_len == 0U || !send_and_expect_401(port, req_buf, req_len)) {
            ok = false;
        }
    }

    /* 3. GET /v1/stream with Ed25519 timestamp = INT64_MAX + 1 (triggers UB in handle_sse_stream) */
    if (ok) {
        int rn = snprintf(
            (char *)req_buf, sizeof(req_buf),
            "GET /v1/stream?room=general HTTP/1.1\r\n"
            "Host: 127.0.0.1:%u\r\n"
            "Authorization: Ed25519 %s.9223372036854775808.%s\r\n\r\n",
            (unsigned)port, pub64, sig128
        );
        if (rn <= 0 || (size_t)rn >= sizeof(req_buf) || !send_and_expect_401(port, req_buf, (size_t)rn)) {
            ok = false;
        }
    }

    /* 4. POST /v1 with in-window timestamp + bad signature still returns 401 */
    if (ok) {
        char ts_now[32];
        snprintf(ts_now, sizeof(ts_now), "%llu", (unsigned long long)time(NULL));
        req_len = build_post_v1_req(req_buf, sizeof(req_buf), port, pub64, ts_now, sig128);
        if (req_len == 0U || !send_and_expect_401(port, req_buf, req_len)) {
            ok = false;
        }
    }

    (void)kill(pid, SIGTERM);
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        ok = false;
    } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: server child exited abnormally (status=0x%x, exited=%d, code=%d, sig=%d)\n",
                status, WIFEXITED(status), WIFEXITED(status) ? WEXITSTATUS(status) : -1,
                WIFSIGNALED(status) ? WTERMSIG(status) : -1);
        ok = false;
    }

    char wal_path[280], shm_path[280];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);
    (void)unlink(db_path);
    (void)unlink(wal_path);
    (void)unlink(shm_path);
    (void)rmdir(tmp_dir);

    if (!ok) return 1;
    printf("PASS test_wf05: ed25519 timestamp overflow checks (4/4)\n");
    return 0;
}
