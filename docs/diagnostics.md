# Diagnostics

Two checks look for a receive buffer owned by the packet pool and the kernel at once, which is
the suspected cause of rare BUG()s in `eth_type_trans()` and transmit stalls under heavy forwarding:

- The kernel patch checks each parked pool skb before the receive path uses it. A bad one is
  logged (`RXGUARD`, first 20 only) and dropped, and counted in
  `/sys/module/octeon_ethernet/parameters/rx_bad_skb`. This check is always on.
- `kmod-octeon-offload` has two more parameters, both off by default: `pool_check=1` checks
  the pool skb of every received and forwarded packet, and `pool_audit_ms=<ms>` drains and checks
  the whole pool that often. While the pool is drained, input is dropped. Findings show up as
  `POOLDBG` lines in the kernel log and as `pooldbg_*` in `/proc/octeon_offload`.

```sh
echo 1 > /sys/module/octeon_offload/parameters/pool_check
echo 1000 > /sys/module/octeon_offload/parameters/pool_audit_ms
# or at load time: options octeon-offload pool_check=1 pool_audit_ms=1000   (in /etc/modules.conf)
```

GPL-2.0.
