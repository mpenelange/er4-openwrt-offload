#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# On-router check of kmod-octeon-crypto-aes (see the package's files/README).
#
#   octeon-crypto-aes-test            known answers + random cases, ESP loopback
#   octeon-crypto-aes-test bench      also throughput against the generic code
#
# The ESP loopback needs ip-full (busybox ip has no xfrm) and only touches
# its own SA and policies (SPI 0x0c7e0001/2 on 127.0.0.1), so a running
# strongSwan is left alone.

BENCH=0
[ "${1:-}" = bench ] && BENCH=1
FAIL=0

say() { echo "== $*"; }

# Print the /proc/crypto entries whose driver matches $1 (a grep -E pattern).
show_drivers() {
	awk -v pat="$1" '
		/^name/     { name = $3 }
		/^driver/   { drv = $3 }
		/^priority/ { prio = $3 }
		/^selftest/ { st = $3 }
		/^$/ {
			if (drv ~ pat)
				printf "  %-26s %-44s prio %-4s selftest %s\n", name, drv, prio, st
			name = drv = prio = st = ""
		}' /proc/crypto
}

say "octeon drivers in /proc/crypto"
if ! grep -q '^octeon_crypto_aes ' /proc/modules; then
	echo "  octeon-crypto-aes is not loaded (no crypto unit on this CPU? see dmesg)"
	modprobe octeon-crypto-aes 2>&1 | sed 's/^/  /'
fi
show_drivers 'octeon'
echo "  (selftest \"passed\" means nothing here: the kernel's self-tests are compiled out)"

say "known-answer and random tests"
rmmod octeon-crypto-aes-test 2>/dev/null
before=$(dmesg | wc -l)
# insmod by path: OpenWrt's modprobe drops module parameters (bench=)
if insmod /lib/modules/$(uname -r)/octeon-crypto-aes-test.ko bench=$BENCH 2>/dev/null; then
	RESULT=ok
else
	RESULT=FAILED
	FAIL=1
fi
dmesg | tail -n +$((before + 1)) | grep 'octeon-crypto-aes-test' | sed 's/^\[[ 0-9.]*\] //; s/^/  /'
rmmod octeon-crypto-aes-test 2>/dev/null
echo "  result: $RESULT"

# ESP in transport mode from 127.0.0.1 to itself: one SA serves both the
# outgoing and the incoming side, so a ping goes through encrypt and decrypt.
esp_loopback() {
	desc=$1
	spi=$2
	shift 2

	ip xfrm state add src 127.0.0.1 dst 127.0.0.1 proto esp spi "$spi" \
		mode transport "$@" || return 1
	for dir in out in; do
		ip xfrm policy add src 127.0.0.1/32 dst 127.0.0.1/32 proto icmp \
			dir $dir tmpl src 127.0.0.1 dst 127.0.0.1 proto esp \
			spi "$spi" mode transport
	done
	ping -q -c 5 -s 1400 -W 2 127.0.0.1 >/dev/null 2>&1
	ok=$?
	pkts=$(ip -s xfrm state get src 127.0.0.1 dst 127.0.0.1 proto esp spi "$spi" |
		awk '/lifetime current/ { getline; sub(/\(packets\)/, "", $2); print $2; exit }')
	for dir in out in; do
		ip xfrm policy delete src 127.0.0.1/32 dst 127.0.0.1/32 proto icmp dir $dir
	done
	ip xfrm state delete src 127.0.0.1 dst 127.0.0.1 proto esp spi "$spi"
	# Each ping is an ESP packet out and one in, both through this SA
	[ "${pkts:-0}" -ge 10 ] || ok=1
	echo "  $desc: ping $([ $ok = 0 ] && echo ok || echo FAILED), ${pkts:-?} packets through the SA"
	return $ok
}

say "ESP loopback"
if ! ip xfrm state list >/dev/null 2>&1; then
	echo "  skipped: needs ip-full and kmod-ipsec"
else
	# The kernel skips IPsec on lo by default (disable_xfrm, disable_policy):
	# lift that for the test, then put it back.
	lo_xfrm=$(cat /proc/sys/net/ipv4/conf/lo/disable_xfrm)
	lo_policy=$(cat /proc/sys/net/ipv4/conf/lo/disable_policy)
	echo 0 > /proc/sys/net/ipv4/conf/lo/disable_xfrm
	echo 0 > /proc/sys/net/ipv4/conf/lo/disable_policy
	KEY16=000102030405060708090a0b0c0d0e0f
	esp_loopback "rfc4106(gcm(aes)) 128" 0x0c7e0001 \
		aead 'rfc4106(gcm(aes))' 0x${KEY16}01020304 128 || FAIL=1
	esp_loopback "cbc(aes) 128 + hmac(sha1)" 0x0c7e0002 \
		enc 'cbc(aes)' 0x$KEY16 \
		auth-trunc 'hmac(sha1)' 0x${KEY16}10111213 96 || FAIL=1
	echo $lo_xfrm > /proc/sys/net/ipv4/conf/lo/disable_xfrm
	echo $lo_policy > /proc/sys/net/ipv4/conf/lo/disable_policy
	echo "  drivers the SAs used (instances stay in /proc/crypto):"
	show_drivers 'rfc4106|authenc'
fi

[ $FAIL = 0 ] && say "all passed" || say "FAILED"
exit $FAIL
