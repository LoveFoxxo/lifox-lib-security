#!/bin/sh
# Build Lifox's OpenSSL runtime without installing over the host OpenSSL.
set -eu
here=$(
	CDPATH=
	cd -- "$(dirname -- "$0")"
	pwd
)
security_root=$(
	CDPATH=
	cd -- "$here/.."
	pwd
)
out=$(readlink -f "${1:-$here/_build}")
jobs=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 2)}
openssl_src="$security_root/openssl"
prefix="$out/stage/usr/lib/lifox-openssl"
mkdir -p "$out/openssl" "$out/stage"

cd "$out/openssl"
"$openssl_src/Configure" --prefix=/usr/lib/lifox-openssl \
	--openssldir=/etc/lifox/ssl shared threads \
	no-tls1 no-tls1_1 no-comp no-weak-ssl-ciphers \
	-Wl,-z,relro,-z,now
make -j"$jobs"
make install_sw DESTDIR="$out/stage"

make -C "$here" clean
make -C "$here" -j"$jobs" \
	OPENSSL_CFLAGS="-I$prefix/include" \
	OPENSSL_LIBS="-L$prefix/lib64 -L$prefix/lib -Wl,-rpath,/usr/lib/lifox-openssl/lib64 -lcrypto"
install -D -m 0755 "$here/lifox-oqs-accel.so" "$prefix/lib64/ossl-modules/lifox-oqs-accel.so"
install -D -m 0644 "$here/openssl.cnf" "$out/stage/etc/lifox/ssl/openssl.cnf"
LIFOX_OPENSSL="$prefix/bin/openssl" LIFOX_OPENSSL_LIB="$prefix/lib64" \
	"$here/test-provider.sh" "$prefix/lib64/ossl-modules/lifox-oqs-accel.so"
printf 'LIFOX_OPENSSL_ROOT=%s\n' "$out/stage"
