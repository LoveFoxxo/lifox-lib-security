#!/bin/sh
set -eu
provider=$(readlink -f "${1:-./lifox-oqs-accel.so}")
provider_dir=$(dirname "$provider")
provider_name=$(basename "$provider" .so)
openssl_bin=${LIFOX_OPENSSL:-openssl}
if [ -n "${LIFOX_OPENSSL_LIB:-}" ]; then
	LD_LIBRARY_PATH=$LIFOX_OPENSSL_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
	export LD_LIBRARY_PATH
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
printf 'Lifox\x00AF_ALG\x00known-answer\x00' > "$tmp/input"
printf '' > "$tmp/empty"
for spec in sha256:32 sha512:64; do
	algorithm=${spec%%:*}
	for input in "$tmp/input" "$tmp/empty"; do
		OPENSSL_MODULES="$provider_dir" "$openssl_bin" dgst "-$algorithm" \
			-provider "$provider_name" -provider default \
			-propquery '?provider=lifox-oqs-accel' \
			-hex -out "$tmp/actual" "$input"
		LD_LIBRARY_PATH='' openssl dgst "-$algorithm" -provider default \
			-hex -out "$tmp/expected" "$input"
		cmp "$tmp/actual" "$tmp/expected"
	done
done
printf 'LIFOX_OPENSSL_OQS_ACCEL_TEST=PASS\n'
