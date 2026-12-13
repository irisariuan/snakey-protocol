# snakey against WireGuard and OpenVPN

Measured 2026-12-12 on emulated links. Raw numbers:
[bench/results/2026-12-12.csv](../bench/results/2026-12-12.csv).

## Short answer

- On links with delay and loss, snakey's fast path (QUIC) now matches
  WireGuard and OpenVPN over UDP on speed, and keeps latency under load as
  low as they do.
- It did **not** before this change: with stock quic-go it ran at 2.8 Mbit/s
  where WireGuard ran at 39 (50 Mbit/s link, 60 ms RTT, 1% loss). The cause
  was quic-go's own congestion control on the tunnel's packets. It is now off
  (see "The fix" below).
- snakey's fallback (WebSocket over TCP) is slower on lossy links, as every
  TCP tunnel is, OpenVPN over TCP included. It is still faster than OpenVPN
  over TCP there.
- On a link with no limit, snakey's fast path uses more CPU per byte than
  wireguard-go (about 400 against 1350 Mbit/s on this machine). This matters
  on a router and is the next thing to work on.
- Connecting takes one round trip more than WireGuard (the CONNECT-IP request
  after the QUIC handshake), and is far faster than OpenVPN.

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

## Mamba (second run, same machine)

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
  simple (one reading goroutine per socket, no batching). That is where it
  can still improve.

## Results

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

## The fix

Stock quic-go v0.66.0 puts every QUIC DATAGRAM frame under its Reno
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
