package limits

import "time"

// Limits bounds the resources a single pocketsshd-static process will spend.
type Limits struct {
	MaxConns    int
	MaxChannels int
	IdleTimeout time.Duration
}

// Defaults fills in non-positive limits with safe values.
func (l Limits) Defaults() Limits {
	if l.MaxConns <= 0 {
		l.MaxConns = 64
	}
	if l.MaxChannels <= 0 {
		l.MaxChannels = 16
	}
	return l
}
