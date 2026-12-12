package transport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Target is one way to reach a server. Exactly one field is set.
type Target struct {
	Fast *FastTarget
	WS   *cdn.Target
}

// Name returns "quic" or "ws".
func (t Target) Name() string {
	if t.Fast != nil {
		return "quic"
	}
	return "ws"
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
		default:
			err = errors.New("empty target")
		}
		cancel()
		if err == nil {
			return s, nil
		}
		log.Info("transport failed", "transport", t.Name(), "err", err)
		errs = append(errs, fmt.Errorf("%s: %w", t.Name(), err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}
