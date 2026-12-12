package hongguo

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"syscall"
	"testing"
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

var _ net.Error = timeoutError{}

func TestIsTransientNetworkError(t *testing.T) {
	transient := []error{
		io.EOF,
		io.ErrUnexpectedEOF,
		fmt.Errorf("post: %w", io.EOF),
		&url.Error{Op: "Post", URL: "https://reading.snssdk.com/x", Err: io.EOF},
		syscall.ECONNRESET,
		syscall.ECONNREFUSED,
		syscall.EPIPE,
		syscall.ETIMEDOUT,
		timeoutError{},
	}
	for _, err := range transient {
		if !isTransientNetworkError(err) {
			t.Errorf("expected transient: %v", err)
		}
	}
	hard := []error{
		nil,
		errEmpty,
		errors.New("接口暂未提供本集播放信息"),
		fmt.Errorf("wrapped: %w", errEmpty),
	}
	for _, err := range hard {
		if isTransientNetworkError(err) {
			t.Errorf("expected not transient: %v", err)
		}
	}
}
