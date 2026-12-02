package hub

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestStraceSummaryAcrossBufferBoundary(t *testing.T) {
	const prefix = "123 12:00:00.000000 write(1, \""
	const suffix = "\", 65535) = -1 EBADF (Bad file descriptor) <0.001000>"
	for _, length := range []int{65536, 65540, 131080} {
		line := prefix + strings.Repeat("x", length-len(prefix)-len(suffix)) + suffix + "\n"
		_, total, err := straceCalls(strings.NewReader(line))
		if err != nil || total.Calls != 1 || total.Errors != 1 || total.Seconds != 0.001 {
			t.Errorf("line of %d bytes: %+v, %v", length, total, err)
		}
	}
}

func TestStraceSummaryReturnsReadFailure(t *testing.T) {
	failure := errors.New("storage read failed")
	for _, length := range []int{100, 65536, 131080} {
		trace := io.MultiReader(strings.NewReader(strings.Repeat("x", length)), iotest.ErrReader(failure))
		if _, _, err := straceCalls(trace); !errors.Is(err, failure) {
			t.Errorf("after %d bytes: got %v, want %v", length, err, failure)
		}
	}
}
