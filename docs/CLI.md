# Commands

`snakey` without arguments prints a short version of this page. Commands that
create a network interface, change a service or replace the program need root
(`sudo`). So do commands that read the server's folder when root made it.

| Command | What it does |
|---|---|
| [`setup`](#snakey-setup) | Sets up a server or a device with questions |
| [`device`](#snakey-device) | Manages a server's devices |
| [`server`](#snakey-server-and-snakey-client), [`client`](#snakey-server-and-snakey-client) | Runs a server or a client |
| [`service`](#snakey-service) | Runs it as a system service |
| [`next`](#snakey-next) | Passes devices' traffic on to another server |
| [`path`](#snakey-path) | Shows which servers this device's traffic passes |
| [`pass`](#snakey-pass) | Short-lived access for another device |
| [`meet`](#snakey-meet) | Runs a meeting point for Krait |
| [`upgrade`](#snakey-upgrade), `version` | Installs a newer release; prints the version |
| [`keygen`, `mambakey`, `knockkey`](#keys) | Make keys by hand |

## `snakey setup`

```
snakey setup [server|client] [-dir DIR]
```

Asks a few questions and writes a complete folder. Without `server` or `client`
it asks which one this machine is. `DIR` is `snakey-server` or `snakey-client` when
left out. It does not overwrite an existing setup.

## `snakey device`

Run it on the server.

```
snakey device [COMMAND] [-dir DIR]
```

| Command | What it does |
|---|---|
| (none) | A menu with everything below except `passes` |
| `list [-json]` | All devices: name, address, protocols, pin |
| `show NAME` | One device in full |
| `pair [NAME]` | Shows 5 colored icons and adds the device that they are entered on |
| `add [NAME] [-pin CODE] [-mamba-key KEY] [-address IP]` | Allows a device. It asks for what is missing |
| `remove NAME [-yes]` | Refuses the device from now on. `-yes` does not ask first |
| `rename NAME NEW` | The device keeps its key |
| `address NAME IP` | Changes its address in the tunnel |
| `passes NAME on\|off` | Lets a device hand out [passes](#snakey-pass) |
| `invite` | Prints the invite |

- `-pin` takes a device code (`snakey-device:…`) or only a pin. A code brings the
  Mamba key along. With only a pin, give `-mamba-key` too, or the device cannot use
  Mamba, Cobra or Krait.
- Press Enter at the question for the code, and the key is made on the server, in
  `devices/NAME/`. Move that folder to the device.
- Without `-dir` it uses `./snakey-server`, or the folder that the installed
  service uses.
- `invite`, `pair` and `add` need the file `endpoints.json`, which the wizard
  writes. [A server set up by hand](CONFIG.md#make-the-keys-by-hand) does not have it.
- After a change it offers to reload the installed service. `passes` needs a
  restart, and the command offers that instead. `-restart` does it
  without asking, and `-no-restart` leaves it.

## `snakey server` and `snakey client`

```
snakey server -config FILE
snakey client -config FILE
```

They run until Ctrl-C. A second Ctrl-C quits at once, without the cleaning up. The
server reloads its devices, routes and DNS on the signal `SIGHUP`.
[CONFIG.md](CONFIG.md) lists the fields of the files.

## `snakey service`

```
snakey service install|uninstall|restart|status server|client [-config FILE]
snakey service reload server
```

`-config` goes with `install`. It is `snakey-server/server.json` or
`snakey-client/client.json` when left out. Details:
[Run as a service](USAGE.md#run-as-a-service).

## `snakey next`

Run it on a server that passes traffic on. See [HOPS.md](HOPS.md).

```
snakey next [show] [-dir DIR]
snakey next set [-routes NETS] [-dir DIR]
snakey next off [-dir DIR]
```

`-routes 10.0.0.0/8,192.168.7.0/24` passes only those networks on. After a
change it offers to restart the installed service; `-restart` and `-no-restart`
work as for `snakey device`.

## `snakey path`

```
snakey path -config CLIENT.json
snakey path -server ADDR
```

Shows the servers on the way, and which of them can be skipped. The client must be
running. `ADDR` is the server's address in the tunnel. Use it for a server that
does not say it, and for a client with `no_kill_switch` or `no_routes`.

## `snakey pass`

A pass lets another device connect for a short time, with its own keys. The
server must allow the device that hands it out: `snakey device passes NAME on`.

```
 guest                      issuing device                 server
 ─────                      ──────────────                 ──────
 snakey keygen, mambakey
 pin, public key ─────────▶ snakey pass issue ───────────▶ books the pass
                 ◀───────── snakey-pass:…     ◀───────────
 snakey pass client
 snakey client ══════════════════════════════════════════▶ connected
```

On the issuing device, with its tunnel up:

```
snakey pass issue -config CLIENT.json -server ADDR -pin PIN
                  [-mamba-key PUBLIC] [-name NAME] [-port PORT] [-hold]
```

It prints a token. `-hold` renews the pass every 20 seconds until you stop it, and
cancels it then. Without `-hold` the pass ends after 2 minutes.

On the guest:

```
snakey pass client -token TOKEN -cert FILE -key FILE [-mamba-key PRIVATE]
```

It prints a client config for the guest's own keys. Save it, and run it with
`snakey client -config`. A pass works with Mamba, Cobra, Viper and Boa. Mamba and
Cobra need `-mamba-key` in both commands. Krait is not included.

## `snakey meet`

```
snakey meet [-listen ADDR] [-cert FILE -key FILE] [-stun ADDR] [-room ROOM]…
```

| Flag | Meaning | Default |
|---|---|---|
| `-listen` | TCP address | `127.0.0.1:8080` |
| `-cert`, `-key` | TLS files. A renewed certificate is read without a restart | no TLS: put a web server in front |
| `-stun` | Also run a STUN server on this UDP address, such as `:3478` | none |
| `-room` | Serve only this room; may be repeated | any room |

See [KRAIT.md](KRAIT.md#setting-it-up).

## `snakey upgrade`

```
snakey upgrade [-check] [-version TAG] [-force] [-no-restart]
```

| Flag | Meaning |
|---|---|
| `-check` | Only says whether there is a newer release |
| `-version` | Installs this release, such as `v0.8.0`. This also goes back to an older one. A prerelease is only installed when you name it |
| `-force` | Installs even if this version is already running |
| `-no-restart` | Does not restart the snakey services afterwards |

## Keys

```
snakey keygen -name NAME [-dir DIR]   # NAME.crt, NAME.key; prints the pin
snakey mambakey                       # prints a private and a public key
snakey knockkey                       # prints a knock key for Viper
```

`keygen` never overwrites a key. [Where each key goes](CONFIG.md#make-the-keys-by-hand).
