# Troubleshooting

A snakey server does not answer anything that it cannot check. So a wrong key, a
wrong clock and a blocked port all look the same on the device: a timeout.

```
 transport failed  protocol=Mamba  err="context deadline exceeded"
```

Read both logs first. The server's shows what it listens on, and the devices it
accepts.

```sh
journalctl -u snakey-server -f          # Linux
tail -f /var/log/snakey-server.log      # macOS
```

## The device does not connect

| Check | How |
|---|---|
| Is the server running? | `snakey service status server` |
| Does the server know the device? | `sudo snakey device list` |
| May the device use this protocol? | The column PROTOCOLS of `snakey device list`. Without a Mamba key it cannot use Mamba, Cobra or Krait |
| Did the server take the change? | `sudo snakey service reload server`, or restart it after a change of anything but devices, routes and DNS |
| Is the port open? | Mamba 7443 and Viper 443 are UDP. Cobra 7443 and Boa 443 are TCP. Those are the wizard's defaults |
| Is the clock right? | Viper needs it to be right to about a minute |
| Is the config complete? | "listed but not configured" means that `transports` names a protocol without a block |

## It connects, but only after some seconds

The first protocols in the order are blocked on this network. Each costs 5
seconds, and Krait 10. Change `transports` in `client.json`.

## It connects, but nothing beyond the server answers

The server must pass traffic on: see
[Let traffic in and through](USAGE.md#3-let-traffic-in-and-through). Then check
that `routes` in `server.json` covers what you want to reach.

## Large packets do not get through

The path between the two must carry UDP packets with `mtu` + 80 bytes for Viper,
which is 1360 bytes by default. On a path that cannot, use a smaller `mtu`, the
same on both sides, or another protocol.

## No network after the client was killed

The interface and its routes go away with the program. The DNS settings may stay.
Start the client again and stop it with Ctrl-C: it puts them back from
`client.dns-backup.json`.

On Linux, two kinds of routes can also stay: the route to the server, and routes
that block IPv6 on a machine where the interface cannot carry it.
`ip -6 route show type blackhole` lists the second kind. Delete them, or restart
the machine.

## Krait finds no path

See [When it works](KRAIT.md#when-it-works). If both sides have a router that
gives every connection another outside port, there is usually no direct path. Add
Cobra or Boa behind Krait in `transports`.

## Pairing

| What you see | What to do |
|---|---|
| The server is not in the list | Type its address. Multicast DNS works only on the same local network |
| The icons are refused | Run `snakey device pair` again and enter the new icons |
| It asks for 7 icons | One side is older. See [With an older version on one side](USAGE.md#how-pairing-stays-safe), or upgrade it |
