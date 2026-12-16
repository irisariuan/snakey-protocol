module github.com/irisariuan/snakey-protocol

go 1.26.0

require (
	github.com/coder/websocket v1.8.16
	github.com/flynn/noise v1.1.0
	github.com/quic-go/connect-ip-go v0.8.0
	github.com/quic-go/quic-go v0.66.0
	github.com/yosida95/uritemplate/v3 v3.0.2
	golang.org/x/crypto v0.54.0
	golang.org/x/net v0.56.0
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee
)

require (
	github.com/dunglas/httpsfv v1.1.1 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	rsc.io/qr v0.2.0 // indirect
)

replace github.com/quic-go/quic-go => ./third_party/quic-go
