package service

import (
	"errors"
	"fmt"
	"sync/atomic"
)

// ErrMessageTooLarge reports a message over the installation's size limit.
var ErrMessageTooLarge = errors.New("message exceeds the size limit")

// maxMessageBytes is the largest message any client may send, the same
// limit SMTP applies to received mail (smtp_max_message_size). Zero means
// unlimited.
var maxMessageBytes atomic.Int64

// SetMaxMessageSize sets the size limit for sent messages; zero removes it.
func SetMaxMessageSize(limit int64) { maxMessageBytes.Store(max(limit, 0)) }

// MaxMessageSize returns the size limit for sent messages, or zero.
func MaxMessageSize() int64 { return maxMessageBytes.Load() }

// CheckMessageSize fails with ErrMessageTooLarge when a message of size
// bytes is over the limit.
func CheckMessageSize(size int) error {
	if limit := maxMessageBytes.Load(); limit > 0 && int64(size) > limit {
		return fmt.Errorf("%w: the message is %.1f MB and the limit is %.1f MB", ErrMessageTooLarge, float64(size)/(1<<20), float64(limit)/(1<<20))
	}
	return nil
}
