# lan_mesh: a Loam bearer over the local network

`lan_mesh` moves Loam's sealed frames between your own devices on the same local network — home Wi-Fi or a wired LAN — with no configuration and no Logos Delivery (Waku) node. It sits beside `ble_mesh` and `shrooms_mesh` and has the same shape (`start`, `flood(topic, payloadB64)`, event `frameReceived`).

Two machines that are on the same subnet find each other with a small UDP multicast beacon, then move frames over TCP. Because the app seals the frames, a LAN observer learns no more than a Waku relay already sees: the content topic and the frame sizes, never the contents.

`loam_core` adds it as a bearer when an app's config says `useLan: true`. With `useDelivery: false` it can be the only bearer, and no Logos Delivery node exists on the machine.

## How it works

- **Discovery.** Each node sends a 28-byte UDP beacon to the multicast group `239.255.76.77:7393` (TTL 1, administratively scoped so routers don't forward it) on every eligible interface, and to each subnet's broadcast address on port 7393, right after start and then every 10 s. The broadcast copy matters: switches and access points with IGMP snooping but no querier stop forwarding the group after a few minutes. The beacon carries only: magic `LOAMLAN`, version, a 16-byte random node id, and the sender's TCP port. No app name, topic, user identity or hostname. The node id is regenerated on every start, so a node is unlinkable across restarts.
- **Interfaces.** Up, running, multicast-capable interfaces with a private IPv4 address (RFC 1918 or 169.254/16). VPN/point-to-point links and host-local container/VM bridges (`docker*`, `br-*`, `veth*`, `virbr*`, `podman*`, `vboxnet*`, `vmnet*`, …) are skipped. A peer heard from several addresses (wired + Wi-Fi) keeps its first address until that one goes quiet for 25 s.
- **Listening.** It listens on **TCP 7394** (or an ephemeral port if 7394 is taken) at this machine's eligible IPv4 addresses only, never on all interfaces. Addresses and multicast groups are re-enumerated every 30 s so a Wi-Fi change is picked up.
- **Flooding.** A flood goes to every live peer over one outgoing TCP connection per peer; connections are used only for sending. The accepting side writes one 24-byte hello (magic `LOAMHLO`, version, its node id) right after accept, and the dialer sends no frame until that id matches the beacon's; anything after the hello is discarded. A peer that isn't a member of the calendar or room can't open the frame, because it's sealed with that space's key.
- **Frames.** Each frame is `u32 length · u8 version(1) · u16 topic length · topic · payload`, capped at 8 MB — byte-identical to `shrooms_mesh`, so the same frame arriving over two bearers counts once. A connection that sends anything else is dropped.
- **No ordering, store or retries.** The app's catch-up (Scala's RBSR) repairs whatever a peer missed while it was away.

## Running an app LAN-only (logosctl)

```sh
export HOME=<dir>/home LOGOSCTL_CONFIG_DIR=<dir>/cfg QT_QPA_PLATFORM=offscreen
export SCALA_DELIVERY_CFG='{"useDelivery":false,"useLan":true}'   # loam_core: LAN bearer only
export SCALA_STORAGE=off                                           # scala ≥ 0.12.6: no Storage node
logosctl daemon start -d
logosctl package install -y <lan_mesh.lgx> <loam_core ≥0.10.0.lgx> <scala ≥0.12.6.lgx>   # delivery_module not needed
logosctl module load loam_core && logosctl call loam_core hdUnlock '<password>'
logosctl module load scala
logosctl module unload storage_module        # the host starts one itself; Scala no longer needs it
```

**Bridge to the Logos network:** run one always-on member with `{"useDelivery":true,"useLan":true}` (delivery_module 0.4.0). It takes in events from both sides, and Scala's catch-up re-serves them, so no keys are needed beyond the calendar's read key.

## Threat model and limits

- **Anyone on the LAN can connect.** Inbound TCP connections are accepted only from an eligible private address in the same subnet, and are capped at 32 concurrent connections, 4 per source IP. An IP at its cap replaces its own idlest connection; when all 32 are taken, the IP holding the most loses its idlest one. A partial frame must complete within 120 s, and at most 24 MB of partial frames are buffered across all connections (beyond that, the one holding the most is dropped). A quiet peer with nothing to send keeps its connection. A peer can see the content topics and the frame sizes in flight; it can never open the sealed contents.
- **A forged beacon can't make us send frames to another service.** We dial only the datagram's source IP, and only if it is private and on our subnet. That address can be forged, so the hello has to prove the node id before any frame goes out; a connection without a valid hello within about 10 s is closed. A forged beacon can still make us open a TCP connection and close it again, or interrupt a peer's connection by changing its port until that peer's next beacon.
- **Slow peers.** Frames for a peer with more than 4 MB already queued are dropped; the app's catch-up repairs the gap.
- **Peer-table caps.** At most 64 peers, and at most 4 node ids per source IP, so one host can't fill the table with fake ids.
- **Discovery rate limit.** At most 50 beacons per second are processed; the excess is counted as dropped.
- **On a public or untrusted network, leave `useLan` off** (or unset). The bearer is meant for your own home/office LAN; the frames stay sealed, but the topics and sizes are visible to anyone on that network.

## Diagnostics

- `peers`: `{"listening":["192.168.1.20:7394"],"port":7394,"peers":[{"id":"<8 hex>","addr":"192.168.1.21:7394","connected":true,"ageMs":1234}],"rx":N,"tx":N,"dropped":N,"status":"..."}`. Node ids are shown as an 8-hex prefix only.
- `status`: e.g. `running: 2 LAN address(es), port 7394, 1 peer(s)`, or `no LAN: not on a private network`.
- `reachablePeers`: the number of outgoing connections in the connected state.

## Known

- **IPv4 only.** IPv6 (including link-local addresses with scope ids) is out of scope in this version.
- **AP/client isolation** on some Wi-Fi networks blocks multicast and peer-to-peer traffic; devices on such a network won't discover each other.
- **Firewalls** must allow UDP **7393** (discovery) and TCP **7394** (frames) between the devices. Distros with a default-deny firewall block both: on ufw (e.g. Omarchy) run `sudo ufw allow in on <wifi-if> proto udp to any port 7393` and the same for `proto tcp ... port 7394`.
- **Test-only override.** With `LAN_MESH_ALLOW_LOOPBACK=1` set in the environment, `127.0.0.0/8` is treated as eligible and the loopback interface may be used. This exists so two processes on one host can find each other in tests. It is read once at `start()`; never set it in production.
