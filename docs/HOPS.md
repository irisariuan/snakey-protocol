# Chains of servers

A server can pass its devices' traffic on to a next server, and that one to
another:

```
 device ══▶ server A ══▶ server B ══▶ server C ──▶ internet
```

The device knows only A. What it sends leaves from C, with C's address.

## Set it up

On A, with the server already running:

```
sudo snakey next set        # pair by B's icons, or paste B's invite
sudo snakey next show
sudo snakey next off        # traffic leaves from A again
```

A becomes an ordinary device of B, with its own keys in `next/` inside A's
folder. For C, run the same on B. Nothing has to be set up on A for this in the
system's firewall, NAT or `ip_forward`; only the last server needs that (see
[USAGE.md](USAGE.md)).

In `server.json` it is

```json
"next": {"config": "next/client.json", "routes": ["10.20.0.0/16"]}
```

- `config` is the client config `snakey setup client` writes. Its settings for
  routes, DNS and the kill switch are about a machine's own traffic and do not
  apply: only the devices' traffic goes on, not A's own.
- `routes` are the networks that go on (`snakey next set -routes …`). Left out,
  everything goes on, except A's tunnel network and the networks in A's own
  `routes`. A default route in A's `routes` does not count for that. With
  `routes`, the more specific network wins, and A's own one if they are equal.
- Devices are told to send what goes on into the tunnel, in addition to A's own
  routes: `routes`, or everything. That does not depend on what the next server
  carries. What it does not carry is refused, and A's log says so. If B carries
  only a few networks, name them in `routes`, and devices keep the rest on
  their own network.
- Devices get the next server's DNS servers if A names none, from the first time
  it was reached. Set `dns` on A if B's DNS server is `10.99.0.1` and A has the
  same tunnel network: that address is A for its devices, so B's cannot be used.
- A change of `next` needs a restart of the server.

## Fast hop: skip the servers between

```
 device ══▶ server A ══▶ server B ══▶ server C ──▶ internet
    ╚═══════════════ direct ═══════════▲
```

With `"fast_hop": true` in the client's config, the device also connects
straight to C, and new connections go that way. The chain stays up beside it:

- It carries everything until the direct session is up, and new connections
  again when that ends. Connections do not change from one way to the other;
  if the direct session does not come back within its grace time, those on it
  break.
- What A and B serve themselves (their tunnel networks and own `routes`) always
  goes to them.

**Who allows it.** Every server that is asked must let the one before it hand
out passes: `sudo snakey device passes NAME on`, on A for the device, on B
for A and on C for B. If C says no, the device goes straight to B, and B passes
its traffic on to C as usual. If A or B says no, there is no direct session. If
C cannot be reached from where the device is, it tries B.

**See the way.** On the device:

```
$ snakey path -config client.json
this machine
└▶ server a   can be skipped
   └▶ server b   fast hop can go straight here
      └▶ server c   cannot be reached straight: passes are off here for "b"; last server
```

A server's name there is its `name` in `server.json`, or the machine's name.
Any device of a server may ask this, also one without passes. A server from
before this version shows as one that does not answer.

**What changes.** C sees the device's real address instead of B's. A and B no
longer see the traffic, so nothing they do to it (a firewall, a log) applies.
The device uses fresh keys for each start of the client. A pass is renewed over
the chain, so when A or B goes away the direct session ends after about two
minutes, or at once if the device's own session with A ends.

The direct server's address goes past the tunnel for everything on the device,
as the ordinary server's does, while the session is up or being tried. That
address comes from B or C, so use fast hop only with servers you trust that far.
After it had to stop at B, the client tries C again when that session ends. One
server gives another at most 32 passes, so with more devices than that some
stop earlier.

## What to expect

- **Next server down.** What belongs there is dropped. It does not leave from
  A, and devices keep the routes, so it does not leave beside the tunnel either.
  Open connections go on when the next server is back, as long as A gets the
  same tunnel address there.
- **Who can read what.** Each `══▶` is encrypted on its own. A and B decrypt
  and encrypt again, so both can read what C can. C sees A's traffic as B's.
- **Equal tunnel networks** (`10.99.0.0/24` everywhere) are fine: A translates
  addresses. `10.99.0.1` is then A for its devices.
- **What passes.** TCP, UDP, ping, and the ICMP errors about them, over IPv4
  and IPv6. Other protocols are dropped. IPv6 needs an IPv6 address for the
  device at A and for A at B. If A has none at B, it is refused. If the device
  has none at A, a client that sends everything into the tunnel blocks IPv6
  itself; with `routes`, its IPv6 stays on its own network.
- **The next server's own tunnel address** takes only DNS and ping from A's
  devices. To B they all are A, so any other service of B there would give them
  A's rights, for example to passes. A server that is too old to say its
  address gets no connections to port 7444 at any private address instead, so
  if it has another `pass_port`, update it.
- **Connections from outside to a device** do not work through a next server.
- **Limits.** 131072 flows, 8192 for one tunnel address of a device.

## How it works

`snakey/hop`: `tunnel.Router` shows each batch of packets from a device to
`hop.Next`, which takes those that go on. It lowers the TTL (so a loop of
servers ends), gives the packet A's address at B, and queues it for the session
with B. Answers go back through the same table. The table keeps one outer port
per device socket whoever the peer is, and lets in only peers that socket sent
to, so calls between two devices can still find a direct path. TCP entries
last 2 hours 4 minutes, UDP 2 minutes (RFC 5382, RFC 4787).

For fast hop the device asks A for a pass (`snakey/pass`) with a number of hops,
A asks B with its own session there, and so on; the last one that agrees books
the device's keys, and the one before it writes the token, because it knows how
to reach it. Each server on the way back adds its rule about which networks it
serves itself, so the device knows what not to send past it. A server reaches
the next one's pass service through the session itself, not the system's
network, where the next one's tunnel address usually is its own.

`scripts/hop-e2e.sh` runs a chain of three servers with real interfaces and checks
for leaks while the next server is down. `scripts/fasthop-e2e.sh` tests the direct
session.
