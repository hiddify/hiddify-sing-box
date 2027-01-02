# DHCP server

[فارسی](dhcp-server.fa.md) · [All Hiddify features](../index.md)

The `dhcp-server` service gives the devices on one network interface their IPv4 addresses, with this device as
their gateway and DNS server. It works on **Linux only** and needs root.

## Why use it

- This device is the router of a network, and nothing else there hands out addresses.

## How it works

- The interface gets `address` while the service runs, if it does not have it, and loses it again at the stop.
- Before it serves it asks the network for an address itself. When another DHCP server answers it does not start,
  says so in the log, and looks again every 15 seconds: two servers in one network break it.
- A device keeps its address while its lease runs, and gets the same one after a restart in most cases, as the first
  choice comes from its MAC address. Nothing is stored.
- A trouble with the interface or the port never stops the box: it is logged, and tried again.

## Configuration

```json
{
  "services": [
    { "type": "dhcp-server", "interface": "eth0", "address": "192.168.200.1/24", "max_clients": 100 }
  ]
}
```

| Field | Meaning | Default |
|---|---|---|
| `interface` | the interface the devices are on | required |
| `address` | this device's address there, with the size of the network (`/8` to `/30`) | required |
| `range_start` | the first address to give | the one after `address` |
| `max_clients` | how many addresses to give | 100, or what fits |
| `lease_time` | how long an address is given for, at least `1m` | `12h` |
| `dns` | the DNS servers of the devices | `address` |

## Notes

- It does not route: that is the TUN with `auto_redirect`, which also answers the DNS queries sent to `address`.
- IPv4 only, and no fixed address for a device.
