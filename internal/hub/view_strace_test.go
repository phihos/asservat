package hub

import (
	"errors"
	"io"
	"runtime"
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

func TestStraceSummaryIncludesCallsResumedInsideTheWindow(t *testing.T) {
	trace := "42 12:00:00.001 <... poll resumed>) = -1 EINTR (Interrupted system call) <0.003000>\n" +
		"42 12:00:01.001 read(3,  <unfinished ...>\n" +
		"42 12:00:01.002 <... read resumed>\"x\", 1) = 1 <0.001000>\n"
	rows, total, err := straceCalls(strings.NewReader(trace))
	if err != nil || len(rows) != 2 || total.Calls != 2 || total.Errors != 1 {
		t.Fatalf("calls in the window: %+v, total %+v, error %v", rows, total, err)
	}
	if rows[0] != (straceCall{Name: "poll", Calls: 1, Errors: 1, Seconds: 0.003}) ||
		rows[1] != (straceCall{Name: "read", Calls: 1, Seconds: 0.001}) {
		t.Fatalf("resumed and paired calls: %+v", rows)
	}
}

func TestStraceSummaryDoesNotCopyEveryArgument(t *testing.T) {
	// All writes name the same syscall. Only their return values and
	// durations matter to the summary, regardless of the argument size.
	const count = 96
	line := "17 11:22:33.123456 write(1, \"" + strings.Repeat("x", 49152) + "\", 49152) = 49152 <0.001000>\n"
	trace := strings.Repeat(line, count)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	rows, all, err := straceCalls(strings.NewReader(trace))
	runtime.ReadMemStats(&after)
	if err != nil || len(rows) != 1 || rows[0].Name != "write" || all.Calls != count || all.Errors != 0 {
		t.Fatalf("summary: %v, %v, %v", rows, all, err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated >= uint64(len(trace)) {
		t.Errorf("summarizing %d input bytes allocated %d bytes", len(trace), allocated)
	}
}
