# Patch 704: the PKO queue mode

Not part of the offload, but every CN70XX board on the mainline driver needs it, with or without
the kmod. The kernel sizes the packet output unit's (PKO) internal queue memory for the queues in
use (`PKO_REG_QUEUE_MODE`) on older chips only; on the CN70XX the register stays at 0, where the
vendor's SDK sets it. Left at 0, an EdgeRouter 4 under sustained load in both directions loses its
place in a transmit queue every few minutes: PKO takes a command word for a buffer pointer and
frees it to the packet pool (a received packet is then written to memory that was never a packet
buffer), raises `PKO_REG_ERROR[CURRZERO]` and stops sending on that port until a reboot. The
official OpenWrt kernel does this too. With the patch the same load ran 55 minutes without a
stall; set back to 0 on the same boot it stalled within 6 minutes.
