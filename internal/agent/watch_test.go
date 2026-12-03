package agent

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"asservat.local/asservat/internal/api"
)

func TestCrashes(t *testing.T) {
	terminated := func(id string, code int32, reason string) *corev1.ContainerStateTerminated {
		return &corev1.ContainerStateTerminated{ContainerID: id, ExitCode: code, Reason: reason}
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-1"}}
	set := func(s ...corev1.ContainerStatus) { pod.Status.ContainerStatuses = s }
	seen := map[string]string{}

	set(corev1.ContainerStatus{Name: "app", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}})
	if got, _ := crashes(pod, seen); got != "" {
		t.Fatal("a running container crashed:", got)
	}
	// The kubelet first shows the terminated container, then its successor
	// with the termination as last state: one crash.
	set(corev1.ContainerStatus{Name: "app", State: corev1.ContainerState{Terminated: terminated("c1", 137, "OOMKilled")}})
	if got, _ := crashes(pod, seen); got != "container app crashed: exit code 137, OOMKilled" {
		t.Fatal(got)
	}
	set(corev1.ContainerStatus{Name: "app", RestartCount: 1, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		LastTerminationState: corev1.ContainerState{Terminated: terminated("c1", 137, "OOMKilled")}})
	if got, _ := crashes(pod, seen); got != "" {
		t.Fatal("one crash reported twice:", got)
	}
	// Also when the kubelet fills in the time of the termination later.
	pod.Status.ContainerStatuses[0].LastTerminationState.Terminated.FinishedAt = metav1.Now()
	if got, _ := crashes(pod, seen); got != "" {
		t.Fatal("one crash reported twice:", got)
	}
	// The next crash of the same container, together with a sidecar's.
	set(corev1.ContainerStatus{Name: "app", RestartCount: 2, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		LastTerminationState: corev1.ContainerState{Terminated: terminated("c2", 1, "Error")}},
		corev1.ContainerStatus{Name: "proxy", State: corev1.ContainerState{Terminated: terminated("p1", 2, "Error")}})
	if got, _ := crashes(pod, seen); got != "container app crashed: exit code 1, Error; container proxy crashed: exit code 2, Error" {
		t.Fatal(got)
	}
	// A clean exit and the stop of a deleted pod are no crashes.
	set(corev1.ContainerStatus{Name: "job", State: corev1.ContainerState{Terminated: terminated("j1", 0, "Completed")}})
	if got, _ := crashes(pod, seen); got != "" {
		t.Fatal("a completed container crashed:", got)
	}
	now := metav1.Now()
	pod.DeletionTimestamp = &now
	set(corev1.ContainerStatus{Name: "app", State: corev1.ContainerState{Terminated: terminated("c3", 143, "Error")}})
	if got, _ := crashes(pod, seen); got != "" {
		t.Fatal("a deleted pod crashed:", got)
	}
}

func BenchmarkCrashWatchHealthyPod(b *testing.B) {
	pod := &corev1.Pod{Status: corev1.PodStatus{
		InitContainerStatuses: []corev1.ContainerStatus{{Name: "setup", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}}}},
		ContainerStatuses:     []corev1.ContainerStatus{{Name: "app", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}},
	}}
	seen := map[string]string{}
	b.ReportAllocs()
	for b.Loop() {
		crashes(pod, seen)
	}
}

func TestRingKeepsTheLastSecondsWithoutPayload(t *testing.T) {
	le := binary.LittleEndian
	stream := []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0}
	stream = le.AppendUint32(stream, 1) // Ethernet
	packet := make([]byte, 14+20+8)     // Ethernet, IPv4, UDP
	packet[12], packet[13], packet[14], packet[23] = 0x08, 0x00, 0x45, 17
	packet = append(packet, "secret payload"...)
	for second := uint32(100); second < 200; second++ {
		stream = le.AppendUint32(stream, second)
		stream = le.AppendUint32(stream, 0)
		stream = le.AppendUint32(stream, uint32(len(packet)))
		stream = le.AppendUint32(stream, uint32(len(packet)))
		stream = append(stream, packet...)
	}
	record := 16 + 14 + 20 + 8
	count := func(r *ring) (int, uint32) {
		t.Helper()
		got := r.snapshot(time.Time{}, time.Time{})
		if !bytes.Equal(got[:24], stream[:24]) || (len(got)-24)%record != 0 || strings.Contains(string(got), "secret") {
			t.Fatal("snapshot is not a pcap file of bare headers")
		}
		return (len(got) - 24) / record, le.Uint32(got[24:])
	}

	r := &ring{window: 30 * time.Second, limit: 1 << 20}
	if r.snapshot(time.Time{}, time.Time{}) != nil {
		t.Fatal("snapshot before the stream began")
	}
	if err := r.fill(bytes.NewReader(stream)); err != nil {
		t.Fatal(err)
	}
	if n, first := count(r); n != 31 || first != 169 {
		t.Fatal("window: packets", n, "from second", first)
	}
	// A capture takes the packets from a moment on: here the last ten seconds.
	if got := r.snapshot(time.Unix(190, 0), time.Time{}); len(got) != 24+10*record || le.Uint32(got[24:]) != 190 {
		t.Fatal("packets from a moment on", (len(got)-24)/record)
	}
	// A watch that was approved for payload keeps whole packets.
	r = &ring{window: 30 * time.Second, limit: 1 << 20, payload: true}
	if err := r.fill(bytes.NewReader(stream)); err != nil {
		t.Fatal(err)
	}
	if got := r.snapshot(time.Time{}, time.Time{}); len(got) != 24+31*(16+len(packet)) || !strings.Contains(string(got), "secret payload") {
		t.Fatal("payload ring", len(got))
	}
	// The byte limit drops the oldest packets first.
	r = &ring{window: time.Hour, limit: 10 * (record + recordHead)}
	if err := r.fill(bytes.NewReader(stream)); err != nil {
		t.Fatal(err)
	}
	if n, first := count(r); n != 10 || first != 190 {
		t.Fatal("limit: packets", n, "from second", first)
	}
}

// packetStream is a pcap stream of so many UDP packets with payload, a
// thousand per second.
func packetStream(packets int) []byte {
	le := binary.LittleEndian
	stream := []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0}
	stream = le.AppendUint32(stream, 1) // Ethernet
	packet := make([]byte, 14+20+8+98)  // Ethernet, IPv4, UDP and what tcpdump hands over of the payload
	packet[12], packet[13], packet[14], packet[23] = 0x08, 0x00, 0x45, 17
	for i := range packets {
		stream = le.AppendUint32(le.AppendUint32(stream, uint32(100+i/1000)), 0)
		stream = le.AppendUint32(le.AppendUint32(stream, uint32(len(packet))), 1400)
		stream = append(stream, packet...)
	}
	return stream
}

// reads counts the reads of a stream.
type reads struct {
	src   *bytes.Reader
	count int
}

func (r *reads) Read(p []byte) (int, error) {
	r.count++
	return r.src.Read(p)
}

// A pcap stream is read in pieces as large as they come, not with two reads
// (system calls, of a pipe) per packet.
func TestPacketsAreReadInBulk(t *testing.T) {
	src := &reads{src: bytes.NewReader(packetStream(10000))}
	r := &ring{window: time.Hour, limit: 1 << 20}
	if err := r.fill(src); err != nil {
		t.Fatal(err)
	}
	if src.count > 100 {
		t.Fatal("reads of 10000 packets:", src.count)
	}
}

func BenchmarkRingFill(b *testing.B) {
	stream := packetStream(10000)
	b.ReportAllocs()
	for b.Loop() {
		r := &ring{window: 5 * time.Second, limit: 1 << 20}
		if err := r.fill(bytes.NewReader(stream)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLinesFill(b *testing.B) {
	stream := strings.Repeat("1234  12:00:00.000000 read(3, \"\"..., 4096) = 4096 <0.000012>\n", 10000)
	b.ReportAllocs()
	for b.Loop() {
		l := &lines{window: time.Hour, limit: 64 << 10}
		l.fill(strings.NewReader(stream))
	}
}

func BenchmarkMatchLines(b *testing.B) {
	stream := strings.Repeat("2026-11-23T12:00:00Z served GET /api/items in 12ms status=200\n", 10000)
	pattern := regexp.MustCompile(`(?i)timeout|panic`)
	b.ReportAllocs()
	for b.Loop() {
		matchLines(strings.NewReader(stream), pattern, func(string) {})
	}
}

// A buffer holds what its limit says, also while it drops: the lines and
// packets that went must not stay in memory behind those that are kept.
func TestBuffersHoldNoMoreThanTheirLimit(t *testing.T) {
	const limit = 1 << 20
	held := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	l := &lines{window: time.Hour, limit: limit}
	most, before := uint64(0), held()
	for range 40 { // 100 lines of 1 KiB each time, 4 MiB in all
		l.fill(strings.NewReader(strings.Repeat(strings.Repeat("x", 1023)+"\n", 100)))
		if now := held(); now > before { // the heap may also have shrunk since
			most = max(most, now-before)
		}
	}
	runtime.KeepAlive(l)
	if most > limit*115/100 {
		t.Fatalf("a buffer of %d bytes held %d", limit, most)
	}
}

// The circular buffer holds the records that a list of them would hold,
// whatever their lengths and wherever they lie around its end.
func TestRecentHoldsTheLastRecords(t *testing.T) {
	const limit = 5000
	var r recent
	var listed [][]byte
	start, size := time.Unix(1700000000, 0), 0
	for i := range 3000 {
		record := bytes.Repeat([]byte{byte(i)}, 1+(i*37)%300)
		at := start.Add(time.Duration(i) * time.Second)
		r.add(at, 20*time.Second, limit, record[:len(record)/2], record[len(record)/2:])
		listed, size = append(listed, record), size+recordHead+len(record)
		for size > limit || len(listed) > 21 {
			size -= recordHead + len(listed[0])
			listed = listed[1:]
		}
		if got := r.since(time.Time{}, time.Time{}, nil); !bytes.Equal(got, bytes.Join(listed, nil)) {
			t.Fatalf("after %d records the buffer holds %d bytes, a list %d", i+1, len(got), len(bytes.Join(listed, nil)))
		}
		if got, want := r.since(at.Add(-2*time.Second), time.Time{}, []byte("since")), bytes.Join(listed[max(0, len(listed)-3):], nil); string(got) != "since"+string(want) {
			t.Fatalf("after %d records: the last three seconds are %d bytes, in a list %d", i+1, len(got)-5, len(want))
		}
	}
	// A record that the limit cannot hold is not kept, and costs nothing held.
	r.add(start.Add(3000*time.Second), time.Hour, limit, make([]byte, limit))
	if got := r.since(time.Time{}, time.Time{}, nil); !bytes.Equal(got, bytes.Join(listed, nil)) || len(r.buf) > limit {
		t.Fatal("after a record over the limit:", len(got), len(r.buf))
	}
}

// A buffer full of small records, the headers of packets or the lines of a
// trace, holds its limit and not half as much again for keeping each
// record by itself.
func TestBuffersOfSmallRecordsHoldTheirLimit(t *testing.T) {
	held := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	le := binary.LittleEndian
	stream := []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0}
	stream = le.AppendUint32(stream, 1) // Ethernet
	packet := make([]byte, 60)          // with its record header 76 bytes
	for range 300000 {                  // 21 MiB
		stream = le.AppendUint32(le.AppendUint32(stream, 100), 0)
		stream = le.AppendUint32(le.AppendUint32(stream, uint32(len(packet))), uint32(len(packet)))
		stream = append(stream, packet...)
	}
	traced := strings.Repeat(strings.Repeat("x", 99)+"\n", 250000) // 24 MiB
	before := held()
	r := &ring{window: time.Hour, limit: ringBytes, payload: true}
	if err := r.fill(bytes.NewReader(stream)); err != nil {
		t.Fatal(err)
	}
	packets := held() - before
	l := &lines{window: time.Hour, limit: ringBytes}
	l.fill(strings.NewReader(traced))
	calls := held() - before - packets
	t.Logf("a buffer of %d MiB holds %.1f MiB as packets of 76 bytes and %.1f MiB as lines of 100 bytes", ringBytes>>20, float64(packets)/(1<<20), float64(calls)/(1<<20))
	if most := uint64(ringBytes * 105 / 100); packets > most || calls > most {
		t.Fatal("more than the limit")
	}
	if got := r.snapshot(time.Time{}, time.Time{}); len(got) < ringBytes*3/4 || (len(got)-24)%76 != 0 {
		t.Fatal("packets in a full buffer:", len(got))
	}
	if got := l.since(time.Time{}, time.Time{}); len(got) < ringBytes*3/4 || len(got)%100 != 0 {
		t.Fatal("lines in a full buffer:", len(got))
	}
	runtime.KeepAlive(stream) // or the measure is short of what was read
	runtime.KeepAlive(traced)
}

// A watch for restarts reports a container that was started again, also
// after a clean exit; one for readiness a pod that was ready and no longer
// is. Neither reports the state in which a pod is first seen.
func TestRestartsAndReadiness(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-1"}}
	container := func(restarts int32, last *corev1.ContainerStateTerminated) {
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", RestartCount: restarts, LastTerminationState: corev1.ContainerState{Terminated: last}}}
	}
	restart := api.Condition{Kind: api.OnRestart}
	seen := map[string]string{}
	container(3, nil)
	if got, _ := met(restart, pod, seen); got != "" {
		t.Fatal("the restarts before the watch:", got)
	}
	if got, _ := met(restart, pod, seen); got != "" {
		t.Fatal("no change:", got)
	}
	// The count rises before the new instance runs: the report waits for it.
	container(4, &corev1.ContainerStateTerminated{ExitCode: 0, Reason: "Completed"})
	if got, _ := met(restart, pod, seen); got != "" {
		t.Fatal("a restart whose new instance does not run yet:", got)
	}
	pod.Status.ContainerStatuses[0].State.Running = &corev1.ContainerStateRunning{}
	if got, _ := met(restart, pod, seen); got != "container app was restarted: it ended with exit code 0, Completed" {
		t.Fatal(got)
	}
	// A crash watch does not report that clean exit.
	if got, _ := met(api.Condition{}, pod, map[string]string{}); got != "" {
		t.Fatal("a clean exit as a crash:", got)
	}
	// A container in a crash loop may never be seen running: its restart is
	// reported when the next one shows that it went on.
	container(5, &corev1.ContainerStateTerminated{ExitCode: 1, Reason: "Error"})
	if got, _ := met(restart, pod, seen); got != "" {
		t.Fatal("a restart whose new instance does not run yet:", got)
	}
	if got, _ := met(restart, pod, seen); got != "" {
		t.Fatal("the same state again:", got)
	}
	container(6, &corev1.ContainerStateTerminated{ExitCode: 1, Reason: "Error"})
	if got, _ := met(restart, pod, seen); got != "container app was restarted: it ended with exit code 1, Error" {
		t.Fatal("a crash loop:", got)
	}
	if got, _ := met(restart, pod, seen); got != "" {
		t.Fatal("reported twice:", got)
	}

	ready := func(status corev1.ConditionStatus, message string) {
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: status, Message: message}}
	}
	unready := api.Condition{Kind: api.OnNotReady}
	seen = map[string]string{}
	ready(corev1.ConditionFalse, "containers with unready status: [app]")
	if got, _ := met(unready, pod, seen); got != "" {
		t.Fatal("a pod that was not ready when first seen:", got)
	}
	ready(corev1.ConditionTrue, "")
	if got, _ := met(unready, pod, seen); got != "" {
		t.Fatal("a pod that became ready:", got)
	}
	ready(corev1.ConditionFalse, "containers with unready status: [app]")
	if got, _ := met(unready, pod, seen); got != "pod is not ready any more: containers with unready status: [app]" {
		t.Fatal(got)
	}
	if got, _ := met(unready, pod, seen); got != "" {
		t.Fatal("reported twice:", got)
	}
	// Ready again and then stopped on purpose: no report.
	ready(corev1.ConditionTrue, "")
	met(unready, pod, seen)
	now := metav1.Now()
	pod.DeletionTimestamp = &now
	ready(corev1.ConditionFalse, "")
	if got, _ := met(unready, pod, seen); got != "" {
		t.Fatal("a deleted pod:", got)
	}
}

// A log watch finds the lines that its pattern matches, also the last one
// without a line end and one that is longer than the reader's buffer, and
// shortens a line for the capture's reason.
func TestMatchLines(t *testing.T) {
	long := strings.Repeat("x", 100<<10) + " timeout at the end of a long line"
	stream := strings.NewReader("served a request\nERROR: upstream timeout after 30s\n" + long + "\nall well\npanic: timeout")
	var found []string
	matchLines(stream, regexp.MustCompile(`(?i)timeout|panic`), func(line string) { found = append(found, line) })
	if len(found) != 3 || found[0] != "ERROR: upstream timeout after 30s" || !strings.HasSuffix(found[1], "end of a long line") || found[2] != "panic: timeout" {
		t.Fatal(len(found), found[0])
	}
	if got := clip(found[0]); got != found[0] {
		t.Fatal("a short line was cut:", got)
	}
	if got := clip(strings.Repeat("é", 150)); len(got) > 204 || !strings.HasSuffix(got, "…") || !utf8.ValidString(got) {
		t.Fatal("a long line:", len(got))
	}
}

// The lines that a watch keeps of a tool's output are those of its window,
// within its limit of bytes; a capture takes them from a moment on.
func TestLinesKeepTheLastOfAStream(t *testing.T) {
	l := &lines{window: time.Hour, limit: 80} // four lines and their heads fit, or two of the longer ones
	l.fill(strings.NewReader("one\ntwo\nthree\nwithout an end"))
	if got := string(l.since(time.Time{}, time.Time{})); got != "one\ntwo\nthree\nwithout an end" {
		t.Fatalf("%q", got)
	}
	if got := l.since(time.Now().Add(time.Minute), time.Time{}); len(got) != 0 {
		t.Fatalf("lines of the future: %q", got)
	}
	// Over the limit the oldest go.
	l.fill(strings.NewReader(strings.Repeat("a line of twenty-two\n", 10)))
	if got := string(l.since(time.Time{}, time.Time{})); got != strings.Repeat("a line of twenty-two\n", 2) {
		t.Fatalf("over the limit: %q", got)
	}
	// Out of the window they go as well.
	old := &lines{window: time.Millisecond, limit: 1 << 20}
	old.fill(strings.NewReader("early\n"))
	time.Sleep(5 * time.Millisecond)
	old.fill(strings.NewReader("late\n"))
	if got := string(old.since(time.Time{}, time.Time{})); got != "late\n" {
		t.Fatalf("out of the window: %q", got)
	}
}
