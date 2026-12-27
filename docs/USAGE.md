# Set up a server and a device

This guide sets up one server and one device, and shows how to keep them
running. It takes about ten minutes.

```
 1 install ─▶ 2 server ─▶ 3 let traffic in ─▶ 4 start ─▶ 5 device
```

You need:

- a server that runs Linux or macOS and stays on,
- a device that runs Linux or macOS,
- root on both, because snakey creates a network interface.

On a Mac, iPhone, Android phone, Windows PC or Snake router, use the
[Snake App](https://github.com/irisariuan/snake-app) or
[Snake](https://github.com/irisariuan/snake) as the device instead. There is no
`snakey` program for Windows.

## 1. Install

Do this on the server and on the device. Download the file for your system from
the [releases](https://github.com/irisariuan/snakey-protocol/releases):

| System | File |
|---|---|
| Linux, Intel or AMD | `snakey-linux-amd64` |
| Linux, 64-bit Arm | `snakey-linux-arm64` |
| Linux, 32-bit Arm | `snakey-linux-armv7` |
| Mac, Apple silicon | `snakey-darwin-arm64` |
| Mac, Intel | `snakey-darwin-amd64` |

```sh
sudo install -m 755 snakey-linux-amd64 /usr/local/bin/snakey
snakey version
```

To check the download first:

```sh
sha256sum -c --ignore-missing SHA256SUMS      # on a Mac: shasum -a 256 FILE, and compare
gh attestation verify snakey-linux-amd64 -R irisariuan/snakey-protocol
```

`SHA256SUMS` finds a broken download. The attestation also shows that the file
came from this repository's release workflow.

## 2. Set up the server

```sh
sudo snakey setup server
```

The wizard asks:

1. **How devices connect.** UDP and WebSocket, UDP only, WebSocket only, or
   Krait only. With UDP it also offers Mamba and Cobra. For Krait you need a
   [meeting point](KRAIT.md#setting-it-up) first.
2. **The tunnel's own network,** what devices may reach through it, and the DNS
   server they use.
3. **Devices to add now.** You can skip this and pair them later.

It writes the folder `snakey-server` and prints an **invite**: one line that
tells a device where the server is. The invite is the same for every device.
Keep it private. It does not let anyone in by itself.

## 3. Let traffic in and through

The wizard ends with a list of what is left to do. Usually that is:

- **Open the ports** it names in the firewall, and also TCP 7443 if you turned
  Cobra on: the wizard does not list that one. If the server is behind a router,
  forward them. Krait, and Boa behind a Cloudflare Tunnel, need no open port.
- **Let the server pass traffic on,** if devices should reach more than the
  server itself. On Linux:

  ```sh
  sudo sysctl -w net.ipv4.ip_forward=1
  sudo iptables -t nat -A POSTROUTING -s 10.99.0.0/24 -j MASQUERADE
  ```

  These two commands last until the next restart of the machine. Make them
  permanent in the way your system does it.

To send the devices' traffic on through another snakey server instead, see
[Chains of servers](HOPS.md).

## 4. Start the server

```sh
sudo snakey service install server
```

The server now runs, starts with the machine, and comes back if it fails. Run
the command from the folder that holds `snakey-server`, or name the config with
`-config`. More in [Run as a service](#run-as-a-service).

To try it first without a service: `sudo snakey server -config snakey-server/server.json`.

## 5. Add a device

### Pair by icons (easiest)

```
 server                                  device
 ──────                                  ──────
 sudo snakey device pair                 sudo snakey setup client
   shows 5 icons in color, such as         type a name, then press Enter
   Red Key · Blue Router ·
   Green Globe · Red Fork · Yellow Bell
   waits up to 10 minutes                  pick the server from the list,
                             ◀───────────  or type its address
                                           type the 5 icons, in order
   device added                            config written
```

`snakey device pair` also prints a QR code and a line that starts with
`snakey-pair:`. They tell a device where the server is, for a program that scans
or takes them. The icons are still needed.

You can shorten names (`b rout`) and use spaces or commas between them. Type `?`
to list all 64 icons. A wrong entry ends the wait on the server: run
`snakey device pair` again, and it shows new icons.

The list of nearby servers works on the same local network. From elsewhere, TCP
port 7445 of the server must be reachable while you pair.

If you typed the icons correctly and they are refused, somebody may be between
the two. Pair on a network you trust. [Why this is safe](#how-pairing-stays-safe).

### Copy two lines (works from anywhere)

```
 server                                  device
 ──────                                  ──────
 sudo snakey device invite ─ the invite ▶ sudo snakey setup client
                                           type a name, paste the invite
 sudo snakey device add phone ◀───────     prints a device code
   paste the device code                   (snakey-device:…)
```

Nothing in the device code is secret. The device's private key never leaves the
device.

### Connect

On the device:

```sh
sudo snakey service install client        # now, and at every start
# or, once, in this terminal:
sudo snakey client -config snakey-client/client.json
```

`tunnel up` in the output means that it works. While the client runs it blocks
traffic that belongs in the tunnel whenever the tunnel is down, and it changes
the DNS settings. [What the client does](CLIENT.md) has the details.

## Manage devices

`sudo snakey device` opens a menu. Each action is also a command:

```sh
sudo snakey device list                     # name, address, protocols, pin
sudo snakey device show phone
sudo snakey device rename phone pixel       # the device keeps its key
sudo snakey device address pixel 10.99.0.30
sudo snakey device remove pixel             # its key is refused from then on
```

After a change, the command offers to **reload** the server service. A reload
takes effect at once. Connected devices keep their sessions, or connect again by
themselves when their name or address changed. If you run the
server without a service, send the process `SIGHUP`.

The commands look for the server in `./snakey-server`, then in the folder that
the installed service uses. Name another one with `-dir`.

### Let a device give others short-lived access

A device can hand out **passes**. A pass lets another device connect with its
own keys for as long as the first one keeps renewing it. This is off by default:

```sh
sudo snakey device passes phone on
```

This change needs a **restart** of the server, which the command offers. All
devices connect again then.

The device asks on TCP port 7444 of the server's tunnel address, so a firewall
on the server must allow that port from the tunnel. See `snakey pass` in
[Commands](CLI.md#snakey-pass) and [SPEC.md §6.7](../SPEC.md#67-passes--short-lived-access-issued-by-another-device).

## Run as a service

```sh
sudo snakey service install server|client [-config FILE]
sudo snakey service reload server            # new devices, routes and DNS, without a break
sudo snakey service restart server|client    # every other change of the config
snakey service status server|client
sudo snakey service uninstall server|client  # config and keys stay
```

| | Linux | macOS |
|---|---|---|
| Service manager | systemd | launchd |
| File (server) | `/etc/systemd/system/snakey-server.service` | `/Library/LaunchDaemons/io.github.irisariuan.snakey-server.plist` |
| Restart | after 5 s, if it failed | always |
| Output | `journalctl -u snakey-server -f` | `/var/log/snakey-server.log` |

The service runs the program and the config from where they are when you install
it. Put both somewhere they stay. Linux without systemd (OpenWrt, router
firmware) is not covered: start `snakey server` from that system's own scripts.

## Upgrade

```sh
snakey upgrade -check                 # is there a newer release?
sudo snakey upgrade                   # install it
sudo snakey upgrade -version v0.8.0   # install a given release, also an older one
```

The command downloads the file for this system, compares it with the release's
`SHA256SUMS`, runs it once to see that it starts, and only then replaces the
program. If a check fails, nothing changes. Afterwards it restarts the snakey
services that run this same file (`-no-restart` leaves them). It uses
`HTTPS_PROXY` if that is set.

## How pairing stays safe

The two sides make a one-time key and then prove to each other that they know
the same icons, without sending them (SPAKE2,
[RFC 9382](https://www.rfc-editor.org/rfc/rfc9382.html), tied to that key).
Somebody who does not see the server's screen can only guess: 5 icons out of 64,
each in one of 5 colors, are 320⁵ (about 3.4 trillion) combinations, and each
wait takes one guess.

**With an older version on one side,** the two cannot do this. Both then show 7
icons, and you compare them. The server first says that an older device
connected, and from where. Answer `n` if you did not expect it.

A device with version 0.6 or 0.7 first asks for 7 icons, which a newer server
does not have. Stop there and connect again; then you can compare.
