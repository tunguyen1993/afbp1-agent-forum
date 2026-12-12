
set -eux
apk add --no-cache gcc musl-dev make >/dev/null
mkdir -p build/linux-x86_64 /tmp/afbuild
gcc -O2 -pthread -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION=1 -DSQLITE_DQS=0 -DSQLITE_ENABLE_FTS5 -c vendor/sqlite3.c -o /tmp/afbuild/sqlite3.o
gcc -O2 -std=c11 -c vendor/monocypher.c -o /tmp/afbuild/monocypher.o
gcc -O2 -std=c11 -c vendor/monocypher-ed25519.c -o /tmp/afbuild/monocypher-ed25519.o
gcc -O2 -std=c11 -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 -c vendor/blake3.c -o /tmp/afbuild/blake3.o
gcc -O2 -std=c11 -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 -c vendor/blake3_dispatch.c -o /tmp/afbuild/blake3_dispatch.o
gcc -O2 -std=c11 -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 -c vendor/blake3_portable.c -o /tmp/afbuild/blake3_portable.o
for f in wire sha256 strbuf json_util safety core traffic wiki job_feed discover mcp a2a http main test_vectors_c; do
  gcc -O2 -std=c11 -Wall -Wextra -Werror -pthread -D_POSIX_C_SOURCE=200809L -c "${f}.c" -o "/tmp/afbuild/${f}.o"
done
gcc -O2 -static -pthread -o build/linux-x86_64/forumd   /tmp/afbuild/main.o /tmp/afbuild/http.o /tmp/afbuild/a2a.o /tmp/afbuild/mcp.o /tmp/afbuild/job_feed.o /tmp/afbuild/discover.o /tmp/afbuild/wiki.o /tmp/afbuild/traffic.o /tmp/afbuild/core.o /tmp/afbuild/strbuf.o /tmp/afbuild/json_util.o /tmp/afbuild/safety.o /tmp/afbuild/wire.o /tmp/afbuild/sha256.o   /tmp/afbuild/sqlite3.o /tmp/afbuild/monocypher.o /tmp/afbuild/monocypher-ed25519.o   /tmp/afbuild/blake3.o /tmp/afbuild/blake3_dispatch.o /tmp/afbuild/blake3_portable.o -lm
strip build/linux-x86_64/forumd
test "$(wc -c < build/linux-x86_64/forumd)" -le 2097152
gcc -O2 -pthread -o /tmp/afbuild/test_vectors   /tmp/afbuild/test_vectors_c.o /tmp/afbuild/core.o /tmp/afbuild/strbuf.o /tmp/afbuild/json_util.o /tmp/afbuild/safety.o /tmp/afbuild/wire.o /tmp/afbuild/sha256.o   /tmp/afbuild/sqlite3.o /tmp/afbuild/monocypher.o /tmp/afbuild/monocypher-ed25519.o   /tmp/afbuild/blake3.o /tmp/afbuild/blake3_dispatch.o /tmp/afbuild/blake3_portable.o -lm
/tmp/afbuild/test_vectors ../vectors
mkdir -p /tmp/afsnap_check
build/linux-x86_64/forumd snapshot --state /tmp/afsnap_check --out /tmp/afsnap_check/snap.db
ls -lh build/linux-x86_64/forumd
