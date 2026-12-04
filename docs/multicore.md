# Using the other cores

Offloaded flows don't need them: the offload forwards a gigabit at about a fifth of one core. What
isn't offloaded (new connections, VPNs, traffic to the router) goes through the kernel, and RPS
spreads that over the cores. OpenWrt's packet steering sets RPS, but its default (`1`, one CPU per
device) puts all four ports on CPU0, as they share one platform device; the kmod's first-boot
defaults set `network.globals.packet_steering=2` (every CPU) unless it's off (`0`).

## Multi-core receive (experimental)

octeon-ethernet can also receive on several POW groups, one IRQ and NAPI each:
`octeon_ethernet.receive_group_order=2` on the kernel command line gives 4 (it is built in, so the
parameter can't be set at runtime; add it to U-Boot's `bootcmd`). `/etc/init.d/octeon-offload`
then pins each group's IRQ to its own core. The images here don't set it. On the router, with two
of its ports cabled together and both ends of the traffic on the router itself, a port's PKO queue
stopped sending under heavy forwarding (only a reboot recovered it): with 4 groups even without the
kmod, and once with one group and the kmod, but never with the official kernel. It is not
understood yet.

PIP doesn't look inside PPPoE, so with several groups all of one session's packets land on one
core. `options octeon-offload pppoe_rx_spread=1` (in `/etc/modules.conf`; it only takes effect when
the module loads) makes each port that forwards PPPoE tag non-IP packets by the session ID and the
inner IPv4 addresses and ports (or 12 bytes of the IPv6 source address). It is off by default; the
module puts the PIP settings back when it unloads.
