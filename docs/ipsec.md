# IPsec crypto

`kmod-octeon-crypto-aes` (in the images, and in the feed) registers `aes`, `cbc(aes)`, `ctr(aes)`
and `gcm(aes)` on the cores' COP2 AES and GF(2^128) units, at a priority above the generic code.
xfrm and strongSwan pick them up without any configuration: `rfc4106(gcm(aes))` comes from the
kernel's template, and AES-CBC with HMAC from `authenc` over it and octeon-sha1/sha256.
WireGuard gains nothing, since there is no ChaCha20/Poly1305 hardware. ESP device offload
(`CONFIG_XFRM_OFFLOAD`) is left out on purpose: it would change the vermagic. The official kernel
skips the crypto self-tests (`CRYPTO_MANAGER_DISABLE_TESTS=y`), so
`kmod-octeon-crypto-aes-test` provides `octeon-crypto-aes-test`, which runs known-answer vectors
and comparisons with the generic drivers, plus an ESP loopback. Details are in
`package/kernel/octeon-crypto-aes/files/README`.

## ESP receive fast path (experimental, off by default)

With `esp_fastpath=1`, `kmod-octeon-offload` decrypts received tunnel mode ESP itself, in the
driver's receive path, instead of sending it up the stack (outer `ip_rcv`, conntrack, the UDP
socket, `xfrm_input`, a gro_cell, then the inner packet's forwarding). The inner packet then takes
the forwarding offload as a packet received on the SA's xfrm interface: out through PKO if
nf_flowtable offloaded its flow, to the stack as a packet from that interface if not. Only the
receive side; sending is `esp_fastpath_out`, below.

```sh
echo 1 > /sys/module/octeon_offload/parameters/esp_fastpath   # 0 turns it off again
# or at load time: options octeon-offload esp_fastpath=1   (in /etc/modules.conf)
```

It can be switched at any time. The xfrm interface has to be one of the flowtable's devices (fw4
puts a zone's devices there), as for the software flowtable. While it is off, flows received on
an xfrm interface are refused (`refused_esp_off`) and nothing else changes.

What is handled: IPv4 ESP in UDP to port 4500 (NAT traversal) or plain ESP, to an address of the
router, in one buffer and unfragmented, for an SA that is valid, inbound, IPv4 tunnel mode,
`rfc4106(gcm(aes))` with a 16 byte ICV on a synchronous transform (the SA's own, so COP2 AES with
`kmod-octeon-crypto-aes`), without ESN and with a replay window of at most 32, and bound by its
`if_id` to an xfrm interface that is up, in the same network namespace and not in a VRF.
Everything else goes to the stack untouched, and every such decision is made before the packet is
decrypted (decryption is in place). One `esp_punt_*` counter each in `/proc/octeon_offload`:

| counter | left to the stack because |
| --- | --- |
| `not_esp` | IKE (four zero bytes), a NAT keepalive, or too short or inconsistent lengths |
| `not_local` | the destination isn't an address of this router |
| `no_state` | no SA with this SPI and destination |
| `state` | the SA isn't valid (larval, expired, deleted), or is an outbound one |
| `mode` | not IPv4 tunnel mode |
| `encap` | UDP encapsulation doesn't match the SA's, or the peer's address or port changed (the stack tells strongSwan) |
| `algo` | not AES-GCM with a 16 byte ICV |
| `async` | the SA's transform is asynchronous |
| `reqsize` | its request doesn't fit the per-CPU one (2048 bytes of context) |
| `replay_mode` | ESN, or a replay window over 32 packets |
| `flags` | the SA has a mark, an output mark, DSCP copying, device offload or a security context |
| `aevent` | something listens for xfrm replay events |
| `no_dev` | no usable xfrm interface for the SA's `if_id` |
| `nopolicy` | the xfrm interface has `disable_policy` set |
| `expired` | the SA's hard lifetime ran out with this packet |

The SA is looked up for every packet (`xfrm_state_lookup`), and the rest follows `xfrm_input()`
and `esp_input()` step by step on that state: replay check and lifetime under the state's lock,
decryption without it, then the replay check again, the window, and the byte, packet and
last-used counts. So `ip -s xfrm state`, lifetimes and rekeying work as before, and the stack
may handle other packets of the same SA at the same time. After decryption a packet is accepted
or dropped, never handed back encrypted: `esp_replay`, `esp_auth_fail` (ICV), `esp_crypto_err`,
`esp_bad_trailer` (padding longer than the payload, or a next header that is neither IPv4 nor
IPv6), `esp_dummy` (next header 59), `esp_nomem`. Drops count as `rx_errors` on the xfrm
interface, as with the stack.

Policy: a decrypted packet that goes to the stack (`esp_to_stack`: no offloaded flow, TCP
SYN/FIN/RST, IP options, fragments, too big for the way out, IPv6 inside, or an inner header that
doesn't check out, `esp_inner_bad`) carries its SA in a secpath as from `xfrm_input()`, and the
stack applies its inbound or forward policy as always. A packet the offload forwards
(`esp_offloaded`) never gets there, so the stack's forward policy check (`__xfrm_policy_check()`,
what `ip_forward()` calls) runs on it before it is rewritten: the forward policy for the
interface's `if_id` must match the inner addresses and name this SA (its template: SPI, reqid,
mode, tunnel addresses), and the SA's own selector must match. For a road warrior that is "the
inner source address is the virtual IP this client was given". A packet it refuses is dropped
(`esp_policy_drop`). The software flowtable does less: it forwards a flow's packets from the xfrm
interface without any policy check.

Not the same as the stack:

- The outer packet doesn't pass netfilter, so a rule that drops ESP or UDP 4500 from some source
  isn't applied to packets of an established SA, and the outer connection's conntrack entry is
  only refreshed by what the router sends. Nor does it need the UDP socket strongSwan holds.
- The policy check sees no output interface, so a policy whose selector names one is matched as
  if the packet had none.
- Packets for the stack arrive one by one, without the GRO merging of xfrm's gro_cell.
- ingress hooks (tc, nftables netdev chains) on the xfrm interface don't see offloaded packets,
  as on the ports.
- xfrm's MIB counters (`/proc/net/xfrm_stat`, not built here) aren't kept; the SA's own
  (`replay`, `replay-window`, `integrity-failed`) are.
- Decryption runs on the core that receives (CPU0 with one receive group), not on an RPS core.

## ESP send fast path (experimental, off by default)

With `esp_fastpath_out=1`, a flow that nf_flowtable sends out of an xfrm interface is encrypted in
the receive path too, and leaves as ESP in UDP through the port the SA's peer is behind, instead
of going through the software flowtable, `xfrmi_xmit()`, the policy lookup, `xfrm_output()`,
`esp_output()` and `ip_output()`. The point is order as much as speed: the stack encrypts a
tunnel's packets on whatever cores RPS spreads the inner flows over, so their ESP sequence numbers
leave out of order and a peer with the default 32 packet replay window drops them. Here they are
numbered and sent one after the other on the core that receives.

```sh
echo 1 > /sys/module/octeon_offload/parameters/esp_fastpath_out   # 0 turns it off again
```

A switch of its own, independent of `esp_fastpath`, and it can be flipped at any time: while it
is off, flows out of an xfrm interface are refused (`refused_esp_off`) and offered again once it
is on; turned off, the flows already taken go back to the stack packet by packet
(`esp_out_punt_off`).

What is offloaded: IPv4 TCP and UDP flows received on a port (not ones that came out of a tunnel
here: `refused_esp_out`, as IPv6 and GRE), with or without NAT, whose packets fit the tunnel. The
SA is the one the stack would use: the first packet does `xfrmi_xmit()`'s policy lookup
(`xfrm_lookup_with_ifid()` with the interface's `if_id`, for the packet as it leaves after NAT),
and the flow keeps the bundle it returns (the SA and the outer packet's route), as a socket keeps
its route. Every packet checks it the way the stack checks a cached one (`xfrm_bundle_ok()`): it
is stale, and looked up again, once the SA is deleted, expired or replaced by a rekeyed one, a
policy changes, or a route does. Then, under the SA's lock and as `xfrm_output_one()`: state,
lifetime (`xfrm_state_check_expire()`), the sequence number from `x->replay.oseq`, and the byte,
packet and last-used counts. Both paths number an SA's packets from that one counter under that
one lock, and both hand the number to the SA's own `seqiv` transform to make the IV, so a number
or IV is never used twice whichever path a packet takes. The outer header is built as
`xfrm4_tunnel_encap_add()` builds it (DSCP and ECN from the inner packet, DF copied unless the SA
says otherwise, the route's TTL, an ID from the kernel's generator when DF is clear), the
trailer as `esp_output()`. The frame goes to the outer route's next hop, whose MAC address comes
from the neighbour table for every packet (a stale entry is put up for confirmation, as the
stack's output would).

Every reason not to do this is found before the sequence number is taken and before the packet
is touched, and the packet then goes to the stack as it was received. `esp_out_punt_*`:

| counter | left to the stack because |
| --- | --- |
| `off` | `esp_fastpath_out` was turned off after the flow was taken |
| `rt_stale` | the flow's route to the xfrm interface is stale (the stack then ends the flow) |
| `no_bundle` | the lookup gave no SA: no policy, no SA yet (the lookup asked strongSwan for one), a block policy; tried again after 100 ms |
| `dev` | the xfrm interface collects metadata, crosses namespaces or is in a VRF, or the SA has another `if_id` |
| `state` | the SA isn't valid any more, or is an inbound one |
| `mode` | not a single IPv4 tunnel mode SA |
| `encap` | not ESP in UDP |
| `algo`, `async`, `reqsize` | as for receive |
| `replay_mode` | ESN |
| `flags` | the SA has a mark, an output mark, TFC padding, device offload or a security context |
| `aevent` | something listens for xfrm replay events |
| `route` | the outer packet's route isn't unicast straight out of an Octeon port (a VLAN, PPPoE, bridge or bond on top is the stack's) |
| `neigh` | the next hop's MAC address isn't known yet |
| `room` | the buffer has no room for the headers in front or the trailer behind |
| `expired` | the SA's hard lifetime ran out with this packet |
| `seq` | the SA is within 65536 packets of its last sequence number |

and `esp_out_mtu`: the packet is bigger than the bundle's MTU (what `xfrmi_xmit()` checks), or the
outer packet than the route's or the port's. The stack then sends the ICMP "fragmentation
needed", or without DF fragments the outer packet; neither is done here. `esp_out_nomem`: no
memory to keep a bundle. `esp_out_fast` counts the packets sent, which also count as
`tx_packets` and `tx_bytes` (inner length) on the xfrm interface; `esp_out_crypto_err` and
`esp_out_tx_err` (PKO's queue is full) are drops after the sequence number was taken, counted as
`tx_errors` there.

Not the same as the stack:

- Neither the inner packet (`xfrm4_output()`'s POSTROUTING) nor the outer one (OUTPUT,
  POSTROUTING) passes netfilter, and the outer packet doesn't refresh the conntrack entry of the
  UDP 4500 connection or pass the port's qdisc, as with every offloaded flow.
- The policy lookup is done per flow and bundle, not per packet: a new policy or SA takes effect
  through the same staleness checks a connected socket relies on. The lookup is done again
  when a packet's DSCP or mark differs from the last one's (the outer route may depend on
  them), or the interface's `if_id` or link was changed.
- No ICMP and no fragmentation here (above), and nothing if PKO's queue is full: the packet is
  dropped, where the stack would queue it in the port's qdisc.
- Encryption runs on the core that receives.

`/proc/octeon_offload` also lists the flowtable bindings (`bound <device> <flowtable>`), and the
kernel log says how many flowtables a device is bound to after each bind and unbind: when fw4
reloads, nftables binds the new flowtable before it unbinds the old one, so "unbound" is the
last message, with "still bound to 1".
