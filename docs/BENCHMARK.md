# snakey against WireGuard and OpenVPN

First measured 2026-12-12 on emulated links. Raw numbers:
[bench/results/2026-12-12.csv](../bench/results/2026-12-12.csv).

Each dated section below is its own run on a shared machine, and the machine
moves by a quarter or more between runs: compare numbers only inside one table,
never across sections. The newest section comes first and is the current state.

In the tables, `quic` is Viper and `ws` is Boa.

## Short answer

- On links with delay and loss, Mamba and Viper match WireGuard and OpenVPN
  over UDP on speed, and keep latency under load as low as they do.
- Viper does so only because snakey turns off quic-go's own congestion
  control: with it, Viper ran at 2.8 Mbit/s where WireGuard ran at 39
  (see "Why quic-go is patched" below).
- Boa (WebSocket over TCP) is slower on lossy links, as every
  TCP tunnel is, OpenVPN over TCP included. It is still faster than OpenVPN
  over TCP there.
- On a link with no limit, where the CPU is the limit, Mamba, Cobra and Boa
  carry more than wireguard-go (WireGuard in user space) on this
  machine, and Viper 80% of it down and 97% up (it carried a quarter before
  2026-12-17). Kernel WireGuard was not measured. See the next section.
- Viper takes one round trip more than WireGuard to connect (the CONNECT-IP
  request after the QUIC handshake). Mamba connects fastest on every link with
  delay. All are far faster than OpenVPN.
- Krait was not measured here. Once connected it is Mamba on another path.

## Viper and Boa in batches (2026-12-17)

Viper and Boa now move packets in batches, as Mamba and Cobra do, and Viper
no longer drops bursts of received packets in its own queues. The protocols
on the wire did not change. Same machine, same script, 2 runs per cell
(average), iperf3 8 s, one TCP stream. Down / up in Mbit/s on the clean link
(no limit, so both ends' CPU is the limit):

| Tunnel | Before | After | Change |
|---|--:|--:|--:|
| none (the link alone) | 2332 / 1788 | 2392 / 1812 | |
| Mamba | 1590 / 1516 | 1750 / 1615 | |
| Boa | 595 / 450 | **1723 / 1245** | 2.9x / 2.8x |
| Cobra | 1452 / 1376 | 1582 / 1548 | |
| WireGuard (wireguard-go) | 1366 / 1154 | 1334 / 1118 | |
| Viper | 346 / 318 | **1065 / 1083** | 3.1x / 3.4x |
| OpenVPN UDP | 880 / 816 | 894 / 788 | |
| OpenVPN TCP | 491 / 491 | 539 / 531 | |

"Before" is commit d46cd6d, "after" is fba11b1 (the state of main after pull
requests 20, 30 and 46). The two runs were taken hours apart on a shared
machine, so rows whose code did not change (none, WireGuard, OpenVPN) show
how much the machine itself moved: up to 10%. Mamba and Cobra moved by 7% to
13%, close to that, so no change is claimed for them. Raw numbers:
[before](../bench/results/2026-12-17-before.csv),
[after, clean link](../bench/results/2026-12-17-after-clean.csv),
[after, far and lossy links](../bench/results/2026-12-17-after-links.csv).

What changed:

- **Boa** joins the frames of a batch into TLS records of up to 16 KiB, each
  one WebSocket message, once the padded start of a session is over, and
  reads every frame that has arrived in one go (pull request 20).
- **Viper** dropped packets that arrived in a burst: the queue between QUIC
  and the HTTP/3 stream held 32 datagrams, fewer than one burst from the
  network. TCP inside the tunnel took each drop for congestion. The queue
  holds 512 now (pull request 30). With that change alone Viper measured
  659 / 592 in a run of its own, not comparable with the table.
- **Viper** sends packets of one size in one system call (UDP segmentation
  offload; stock quic-go only joins full-size packets, and a tunnelled packet
  is a little smaller), hands every packet that has arrived to the tunnel
  device in one write, and takes batches from it (pull request 46). Measured
  in turn with the step before: 583 / 533 to 874 / 857.
- Not in the table: since then the connection's own queue in front of the
  stream's holds 512 datagrams instead of 128 (pull request 37). Measured in
  turn on top of the table's code: 942 / 945 to 1068 / 1011.

The step measurements are pairs of their own, taken at other times of the
day, and are not in the raw files. The same code gave 659 / 592 in one pair
and 583 / 533 in the next. Pull request 46 gave 874 / 857 in its pair (an
earlier state of it, before its review), and the table's code 942 / 945 in
the last pair and 1065 / 1083 in the table. Most of that is the machine, so
read each pair only as a ratio.

On the links with a limit the link is the limit, not the CPU, so no gain
was expected. On the far link no tunnel's average moved by more than
4 Mbit/s (the largest is Boa's upload, 32.9 to 36.6), with one exception:
one of Viper's two downloads before fell to 20 Mbit/s (the other was 42.9),
and none did after. The lossy link was measured after only. Far link
(50 Mbit/s, 60 ms RTT, 1% loss) and lossy link (20 Mbit/s, 100 ms RTT, 3%
loss), after, down / up in Mbit/s and RTT under load:

| Tunnel | Far | Lossy |
|---|---|---|
| Mamba | 43.4 / 43.0, 67 ms | 16.6 / 16.2, 109 ms |
| WireGuard (wireguard-go) | 43.5 / 43.1, 67 ms | 16.2 / 15.4, 112 ms |
| OpenVPN UDP | 43.7 / 43.6, 67 ms | 16.5 / 12.9, 110 ms |
| Viper | 41.6 / 42.2, 70 ms | 15.8 / 15.8, 113 ms |
| Cobra | 38.8 / 36.5, 133 ms | 12.7 / 12.2, 140 ms |
| OpenVPN TCP | 35.9 / 36.4, 175 ms | 11.7 / 11.0, 246 ms |
| Boa | 33.4 / 36.6, 123 ms | 10.1 / 11.8, 185 ms |

Where Viper's time goes now (CPU profile of both ends at about 1 Gbit/s):
no single place. System calls are about 20%, and each packet is still
copied and allocated about five times on its way through CONNECT-IP, HTTP/3
and QUIC (about 20% together). Each end uses about one core, and a quarter
of the machine is idle, so the rest is waiting between the stages. Kernel
WireGuard, as on a router or a phone, was not measured here and is likely
ahead of every user-space tunnel in this table; see "Limits of these
numbers".

## Mamba after batching (2026-12-13)

Mamba now moves packets in batches (one system call for up to 128), encrypts
and decrypts them on several cores while keeping their order, and on Linux
lets the kernel join and split datagrams (UDP GSO/GRO). The protocol on the
wire did not change. Same machine, same script. Medians of 3 runs, iperf3
10 s. Raw numbers:
[bench/results/2026-12-13-mamba-batch.csv](../bench/results/2026-12-13-mamba-batch.csv).
Down / up in Mbit/s; "delay" is the ping time while the download runs.

| Link | Mamba | Mamba, offload off | WireGuard (wireguard-go) | OpenVPN UDP |
|---|---|---|---|---|
| clean, no limit | **2040 / 1714**, delay 5.3 ms | 1599 / 1528, 4.4 ms | 1552 / 1298, 6.4 ms | 1022 / 1026, 2.2 ms |
| fiber 200 Mbit/s, 10 ms RTT | 184 / 184, 17.9 ms | 184 / 184, 18.0 ms | 184 / 184, 18.0 ms | 185 / 185, 18.3 ms |
| far 50 Mbit/s, 60 ms RTT, 1% loss | 44.2 / 43.8, 66.8 ms | 44.0 / 43.8, 66.5 ms | 43.9 / 44.0, 67.0 ms | 44.5 / 44.4, 67.1 ms |
| lossy 20 Mbit/s, 100 ms RTT, 3% loss | 16.8 / 15.9, 111 ms | 16.7 / 16.5, 110 ms | 16.4 / 16.6, 111 ms | 16.9 / 16.6, 109 ms |

A second clean-link check, 5 runs alternating WireGuard and Mamba
([raw](../bench/results/2026-12-13-clean-5runs.csv)), medians:

| | Down | Up | Delay under load |
|---|--:|--:|--:|
| WireGuard (wireguard-go) | 1721 | 1404 | 6.3 ms |
| Mamba | **2168 (+26%)** | **2028 (+44%)** | **4.8 ms (−24%)** |
| Mamba before batching (run above) | 791 | 780 | |

- On the clean link Mamba is now 26 to 44% faster than wireguard-go and
  keeps the delay under load lower. Before this change it was at half of
  wireguard-go's speed.
- On the links with a speed cap every protocol fills the link; the link is
  the limit, not the tunnel.
- Turning offload off costs about 20% of the speed on the clean link and
  lowers the delay under load a little (fewer packets wait in one large
  datagram).
- Two bugs found by these runs were fixed with it: about 1 download in 20
  stalled (the server cut packets short after padding the first packets of a
  session), and about 6% of packets were dropped in a full receive queue at
  full speed.
- Speed varies with load on the shared machine by up to 15% between runs at
  different times, so compare columns of one table, not across tables.

## Mamba before batching (2026-12-12)

Mamba, snakey's plain-UDP protocol ([MAMBA.md](MAMBA.md)), measured with
everything else again, 2 runs per cell (average), iperf3 10 s. Raw numbers:
[bench/results/2026-12-12-mamba.csv](../bench/results/2026-12-12-mamba.csv).
Down / up in Mbit/s; connect in ms.

| Link | Mamba | Viper | Boa | WireGuard (wireguard-go) | OpenVPN UDP |
|---|---|---|---|---|---|
| clean, no limit | **791 / 780**, 35 ms | 427 / 397, 31 ms | 627 / 520, 32 ms | 1609 / 1395, 43 ms | 1029 / 952, 2086 ms |
| fiber 200 Mbit/s, 10 ms RTT | **184 / 184**, 42 ms | 180 / 182, 65 ms | 174 / 172, 90 ms | 184 / 184, 64 ms | 185 / 185, 2095 ms |
| far 50 Mbit/s, 60 ms RTT, 1% loss | **43.8 / 43.7**, 145 ms | 43.0 / 43.3, 220 ms* | 38.7 / 35.3, 589 ms | 43.7 / 43.3, 164 ms | 43.9 / 43.9, 2144 ms |
| lossy 20 Mbit/s, 100 ms RTT, 3% loss | **16.7 / 16.5**, 236 ms* | 16.5 / 16.4, 344 ms | 11.2 / 7.7, 1459 ms | 16.6 / 16.7, 246 ms | 16.9 / 15.8, 2187 ms |

\* One run of the two took about a second longer: the first handshake packet
was lost and resent after 1 s (Viper far 1,324 ms, Mamba lossy 1,227 ms). The
other run's figure is shown.

- On every limited link Mamba is level with WireGuard, as fast as the link
  allows, and connects fastest on every link with delay: one round trip less than Viper (no
  CONNECT-IP request after the handshake). The bench starts the client with
  no interface (`no_kill_switch`), so Mamba's packet-in-the-first-message is
  not used here; with the kill switch on, the first packet would arrive one
  more round trip sooner.
- On the unlimited link Mamba carries about twice what Viper does, but half
  of wireguard-go: both ends' CPU is the limit there, and Mamba's code is
  simple (one reading goroutine per socket, no batching). The batching above
  changed that.

## First results: Viper, Boa, WireGuard and OpenVPN (2026-12-12)

Median of 3 runs per cell. Each throughput test is one TCP stream (iperf3,
8 s). "Down" means the server sends to the device. "RTT under load" is ping
while the download runs, so it shows how much the tunnel adds to queueing.
"Connect" is from starting the client program until the first ping through
the tunnel is answered, so it includes one round trip for the ping itself.

Links (one-way delay is half the RTT):

| Link | Speed cap | RTT | Random loss (each way) |
|---|---|---|---|
| clean | none | 0 | 0 |
| fiber | 200 Mbit/s | 10 ms | 0 |
| far | 50 Mbit/s | 60 ms | 1% |
| lossy | 20 Mbit/s | 100 ms | 3% |

| Link | Tunnel | Connect (ms) | Idle RTT (ms) | RTT under load (ms) | Down (Mbit/s) | Up (Mbit/s) |
|---|---|--:|--:|--:|--:|--:|
| clean | none | – | 0.2 | 3.4 | 3049 | 2039 |
| clean | quic | 30.0 | 1.1 | 1.9 | 396 | 373 |
| clean | ws | 32.0 | 1.0 | 8.3 | 681 | 474 |
| clean | wireguard | 41.0 | 1.0 | 6.6 | 1349 | 1217 |
| clean | openvpn_udp | 2084 | 0.7 | 2.5 | 909 | 807 |
| clean | openvpn_tcp | 3111 | 0.7 | 10.9 | 493 | 470 |
| fiber | none | – | 10.8 | 18.2 | 192 | 192 |
| fiber | quic | 67.0 | 11.6 | 18.5 | 180 | 182 |
| fiber | ws | 88.0 | 11.6 | 48.4 | 174 | 172 |
| fiber | wireguard | 64.0 | 11.7 | 18.0 | 184 | 184 |
| fiber | openvpn_udp | 2092 | 11.4 | 18.2 | 184 | 184 |
| fiber | openvpn_tcp | 3118 | 11.4 | 42.2 | 177 | 177 |
| far | none | – | 60.9 | 76.3 | 45.2 | 45.4 |
| far | quic | 218 | 62.4 | 64.0 | 42.3 | 42.8 |
| far | ws | 400 | 61.5 | 145 | 37.6 | 33.4 |
| far | wireguard | 167 | 61.6 | 65.6 | 43.3 | 43.4 |
| far | openvpn_udp | 2145 | 61.1 | 67.4 | 44.2 | 43.4 |
| far | openvpn_tcp | 3166 | 136 | 176 | 36.3 | 35.3 |
| lossy | none | – | 101 | 108 | 17.3 | 16.9 |
| lossy | quic | 329 | 103 | 109 | 15.9 | 15.4 |
| lossy | ws | 973 | 122 | 199 | 10.4 | 5.5 |
| lossy | wireguard | 241 | 102 | 108 | 16.5 | 16.4 |
| lossy | openvpn_udp | 3211 | 101 | 115 | 16.6 | 16.3 |
| lossy | openvpn_tcp | 3528 | 307 | 258 | 11.7 | 7.2 |

"none" is the same link with no tunnel, the upper limit.

## Why quic-go is patched

Stock quic-go (v0.66.0 when this was measured) puts every QUIC DATAGRAM frame under its Reno
congestion controller, which cuts its window to 70% on each lost packet. The
TCP connection inside the tunnel already does the same thing, so on random
loss the two controllers stack and the tunnel starves. RFC 9484 Section 10
allows the outer connection to skip congestion control for packets that carry
only DATAGRAM frames. snakey now does that through a small patch to a vendored
quic-go (`third_party/quic-go/SNAKEY-PATCH.md`). This is the same model as
WireGuard, which has no congestion control of its own.

First run, stock quic-go, one run each (IPERF_T=3):

| Link | snakey fast path | WireGuard |
|---|--:|--:|
| far | 2.8 Mbit/s | 39.1 Mbit/s |
| lossy | 0.7 Mbit/s | 13.6 Mbit/s |

`TestFastPathKeepsRateUnderLoss` in `snakey/transport` guards this: it
sends 3000 packets through a relay with 20 ms delay and 2% loss. With the
patch it takes 0.7 s; with congestion control on, 9 s, and the test fails.

## Optional BBR

`"congestion": "bbr"` (server for downloads, device for uploads) paces the
fast path with BBR version 1, ported from Hysteria. Measured the same way,
3 runs each, later the same day
([bench/results/2026-12-12-bbr.csv](../bench/results/2026-12-12-bbr.csv)).
Mbit/s; the upload column also lists each run.

| Link | Down, off | Down, BBR | Up, off | Up, BBR (runs) | RTT under load, off | RTT under load, BBR |
|---|--:|--:|--:|--:|--:|--:|
| clean | 395.6 | 489.9 | 373.4 | 474.6 (474.6, 444.9, 499.5) | 2 | 2 |
| fiber | 179.6 | 179.3 | 181.9 | 168.9 (169.5, 168.9, 167.1) | 18 | 20 |
| far | 42.3 | 42.6 | 42.8 | 42.8 (42.8, 25.0, 43.4) | 64 | 76 |
| lossy | 15.9 | 16.0 | 15.4 | 4.1 (3.6, 7.1, 4.1) | 109 | 164 |

- Downloads with BBR match the default on every link. On the unlimited link
  BBR was faster in both directions (about 480 against 390 Mbit/s); that run
  was separate from the main one and the reason was not checked.
- Uploads with BBR were uneven on the lossy links: some runs at full speed,
  others far below. In the slow runs BBR's debug log
  (`SNAKEY_BBR_DEBUG=1`) shows it leaving its start-up phase during the
  download test, while the device was sending only the inner TCP's ACKs. The
  upload then starts from that low estimate, and BBR version 1 raises its
  estimate only step by step. In the fast runs it left start-up during the
  upload. Why the low ACK-only rate was not treated as application-limited
  was not tracked down.
- So BBR stays off by default. It is there for a link shared with traffic
  that must not be flooded by the tunnel.

## How it was measured

`sudo sh bench/run.sh 3 > results.csv`, then
`python3 bench/summary.py results.csv`.

- One virtual machine: 4 cores of an Intel Xeon at 2.30 GHz, Linux 6.18.
  Server and client run in two network namespaces on the same machine and
  share its CPU.
- The link is `bench/linkemu`, a user-space program joining the namespaces
  with two TUN interfaces. It adds a fixed delay each way, drops packets at
  random with the given chance, and caps the speed with a drop-tail queue of
  one bandwidth-delay product (at least 64 KiB).
- snakey: this repository, `quic` = fast path (HTTP/3, CONNECT-IP,
  datagrams), `ws` = WebSocket with TLS and the inner TLS 1.3 layer, both
  with start-of-connection padding on (the default). Tunnel MTU 1280.
- WireGuard: wireguard-go (golang.zx2c4.com/wireguard
  v0.0.0-20261024220952-b3bc704ef0ee), MTU 1420.
- OpenVPN 2.6.19, peer-to-peer TLS, AES-256-GCM, `--disable-dco` (no kernel
  module), MTU 1500.
- iperf3 3.16, Linux default TCP (CUBIC) inside every tunnel.

## Limits of these numbers

- **Everything runs in user space**, snakey included. Kernel WireGuard (as on
  most routers and phones) uses much less CPU than wireguard-go, so on a
  fast link it would be further ahead.
- **One machine, x86-64.** The router is arm64; its CPU will set the limit on
  fast links. Not measured there.
- **Emulated loss is random and independent.** Real Wi-Fi and mobile loss
  comes in bursts, and real queues differ.
- **Different MTUs**: snakey 1280, WireGuard 1420, OpenVPN 1500. A smaller MTU
  costs a few percent of throughput on capped links.
- **Connect time for OpenVPN** (about 2 s) comes mostly from its own timers
  in this setup, not from the link; it was not tuned.
- **The WebSocket path through Cloudflare** was not measured; Cloudflare adds
  its own hop and TLS termination.
- One TCP stream per test. Many parallel streams, or UDP traffic such as video
  calls, were not measured.
