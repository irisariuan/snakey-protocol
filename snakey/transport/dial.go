package transport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Target is one way to reach a server. Exactly one field is set.
//
// The protocols are named after snakes: Fast is Viper (HTTP/3 with
// CONNECT-IP over QUIC), WS is Boa (WebSocket over TLS, through a CDN if
// needed), Mamba is Mamba (Noise over plain UDP), Cobra is Cobra (Noise
// over plain TCP, several connections at once).
type Target struct {
	Fast  *FastTarget
	WS    *cdn.Target
	Mamba *mamba.Target
	Cobra *cobra.Target
}

// Name returns the protocol's config name: "quic", "ws", "mamba" or
// "cobra".
func (t Target) Name() string {
	switch {
	case t.Fast != nil:
		return "quic"
	case t.Mamba != nil:
		return "mamba"
	case t.Cobra != nil:
		return "cobra"
	}
	return "ws"
}

// Protocol returns the protocol's snake name: Viper, Boa or Mamba.
func (t Target) Protocol() string { return ProtocolName(t.Name()) }

// ProtocolName maps a transport's config name ("quic", "ws", "mamba")
// to its snake name. Unknown names come back as they are.
func ProtocolName(transport string) string {
	switch transport {
	case "quic":
		return "Viper"
	case "ws":
		return "Boa"
	case "mamba":
		return "Mamba"
	case "cobra":
		return "Cobra"
	}
	return transport
}

// DefaultAttemptTimeout bounds one attempt in Dial. The fast path fails
// only by timing out when UDP is blocked (and a silent server never says
// no), so this is how long a client waits before it falls back.
const DefaultAttemptTimeout = 5 * time.Second

// Dial tries the targets in order and returns the first session that
// comes up. Put the fast path first to prefer speed, or list only the
// WebSocket target to never contact the server's own address.
func Dial(ctx context.Context, targets []Target, d *tunnel.Dialer, attempt time.Duration) (tunnel.Session, error) {
	if len(targets) == 0 {
		return nil, errors.New("snakey: no transport configured")
	}
	if attempt <= 0 {
		attempt = DefaultAttemptTimeout
	}
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	var errs []error
	for _, t := range targets {
		actx, cancel := context.WithTimeout(ctx, attempt)
		var (
			s   tunnel.Session
			err error
		)
		switch {
		case t.Fast != nil:
			s, err = DialFast(actx, *t.Fast, d)
		case t.WS != nil:
			s, err = cdn.Dial(actx, *t.WS, d)
		case t.Mamba != nil:
			s, err = mamba.Dial(actx, *t.Mamba, d)
		case t.Cobra != nil:
			s, err = cobra.Dial(actx, *t.Cobra, d)
		default:
			err = errors.New("empty target")
		}
		cancel()
		if err == nil {
			return s, nil
		}
		log.Info("transport failed", "transport", t.Name(), "protocol", t.Protocol(), "err", err)
		errs = append(errs, fmt.Errorf("%s (%s): %w", t.Protocol(), t.Name(), err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}
