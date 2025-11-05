# Diva DHCP Server

A tiny, stateless DHCP server with attitude.

- Always offers/ACKs a fixed IP for a single client on an isolated test bench.
- Optional `--mac-starts-with` filter to only serve *your* device.
- Broadcast replies to dodge early unicast quirks.
- No leases, no persistence, no apology.
- artisan AI slop!

## Usage
```
sudo diva-dhcp \
  --iface eth0 \
  --offer-ip 192.168.10.50 \
  --server-ip 192.168.10.1 \
  --router 192.168.10.1 \
  --dns 192.168.10.1 \
  --subnet 255.255.255.0 \
  --lease 86400 \
  --mac-starts-with aa:bb:cc
```

**Note:** Run on an isolated network with exactly one client. Root/admin required (raw sockets).
