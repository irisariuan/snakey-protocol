module github.com/irisariuan/snakey-protocol

go 1.26.12

require (
	filippo.io/nistec v0.0.4
	github.com/coder/websocket v1.8.17
	github.com/dunglas/httpsfv v1.1.2
	github.com/flynn/noise v1.1.0
	github.com/quic-go/quic-go v0.67.0
	github.com/yosida95/uritemplate/v3 v3.0.2
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee
	rsc.io/qr v0.2.0
)

require (
	github.com/google/btree v1.1.2 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.7.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	gvisor.dev/gvisor v0.0.0-20250503011706-39ed1f5ac29c // indirect
)

replace github.com/quic-go/quic-go => ./third_party/quic-go
