# What is offloaded


Offloads IPv4/IPv6 TCP and UDP between the ethernet ports, IPv4 NAT, single 802.1Q tags, and
PPPoE (IPv4 and IPv6, untagged or in one tag) on either side, and GRE passing through (version 0,
without NAT: what nf_flowtable offers), also in and out of bonds of the ethernet ports. IPv6 NAT,
PPTP, tunnels ending on the router and so on stay in the software path.

## PPPoE

nf_flowtable hands PPPoE flows over with the port under ppp0 as the way in and out, the PPPoE
server's MAC as the destination, and a PPPoE push for the session. The rule has no PPPoE match,
so the module reads the session from nf_flowtable's flow tuple (the rule's cookie). Received
PPPoE packets are checked in software (PIP doesn't parse IP inside PPPoE): the header, lengths
and the IPv4 header checksum. A NAT'd L4 checksum is updated in place rather than recomputed by
PKO, so a corrupt packet stays corrupt. Packets bigger than ppp0's MTU (1492) go to the stack.
When a PPP device goes down or changes MTU, all PPPoE flows are dropped from the offload and come
back through the software path. `pppoe_flows` in `/proc/octeon_offload` counts the ones received
over PPPoE, and `to_stack_malformed` counts PPPoE packets whose headers didn't check out.

## GRE

fw4 only hands TCP and UDP flows to the flowtable (`meta l4proto { tcp, udp } flow add @ft`), so
GRE passing through is never offered to any offload on a stock firewall. To offload it, add the
rule yourself, e.g. in an fw4 include for the forward chain:

```
meta l4proto gre flow add @ft
```

Only GRE version 0 without NAT is offloaded (nf_flowtable's limit), between two hosts that both
have public, un-NAT'd addresses or across a routed (not masqueraded) LAN.

## Bonding

Bonding (kmod-bonding, unpatched) has no `ndo_fill_forward_path` in 6.12, so nf_flowtable hands
over flows with the bond as the way in or out. The module binds to the bond's flowtable (fw4 puts
the bond itself there), matches packets from its slaves as received on the bond, and sends each
flow out of the slave the bond would pick. It copies the bond's layer2, layer2+3 or layer3+4 hash
and picks from the bond's current slave list, so failover moves flows with it. That works for
balance-xor and 802.3ad bonds whose slaves are all Octeon ports. Other modes and policies are
refused (`refused_bond`). Flows through a bond are dropped from the offload when a slave joins or
leaves, on 802.3ad state changes and failover, and when a bond option changes.
