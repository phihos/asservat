package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

// A capture of a workload asks the API server for each of its pods on the
// node at once. With client-go's own limit of 5 requests a second, the
// recordings of 200 pods on one node started 40 seconds late and their logs
// failed with "client rate limiter Wait returned an error".
func TestTheAgentAsksForManyPodsAtOnce(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"one","namespace":"load"}}`)
	}))
	defer server.Close()
	kube, err := kubeClient(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var all sync.WaitGroup
	for range 200 {
		all.Go(func() {
			if _, err := kube.CoreV1().Pods("load").Get(ctx, "one", metav1.GetOptions{}); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
}

// What is wrong with a hub's settings is said in words an operator can act
// on at its start, not in those of the library that found it: a setting
// that is not there by its flag, and a master key that is no key by what
// one is and how one is made.
func TestTheHubSaysWhatIsWrongWithItsSettings(t *testing.T) {
	if _, err := needed("dsn-file", ""); err == nil || !strings.Contains(err.Error(), "--dsn-file") || !strings.Contains(err.Error(), "not set") {
		t.Errorf("a setting that is not there is said as %v", err)
	}
	if _, err := needed("dsn-file", filepath.Join(t.TempDir(), "gone")); err == nil || !strings.Contains(err.Error(), "--dsn-file") || strings.Contains(err.Error(), "not set") {
		t.Errorf("a file that is not there is said as %v", err)
	}
	for _, key := range []string{"U29tZXRoaW5nIGluIGJhc2U2NA==", "abcd", ""} {
		if _, err := masterKey(key); err == nil || !strings.Contains(err.Error(), "64 hexadecimal") || !strings.Contains(err.Error(), "openssl rand -hex 32") {
			t.Errorf("the key %q is refused with %v", key, err)
		}
	}
	if key, err := masterKey(strings.Repeat("0a", 32)); err != nil || len(key) != 32 {
		t.Errorf("a key of 32 bytes: %v %d", err, len(key))
	}
}

// A flag that is wrong is said in one line and nothing else: the usage of
// all flags, which the flag package prints after its error, is all that
// the last lines of a restarting pod's log would show.
func TestAWrongFlagIsSaidInOneLine(t *testing.T) {
	flags := func() *flag.FlagSet {
		f := flag.NewFlagSet("hub", flag.ContinueOnError)
		f.Duration("retention", time.Hour, "how long evidence is kept")
		f.Int("approvals", 0, "how many must approve")
		f.Bool("require-reason", false, "whether a reason is needed")
		return f
	}
	var printed bytes.Buffer
	f := flags()
	f.SetOutput(&printed)
	err := parsed(f, []string{"--retention", "7d"})
	if err == nil || !strings.Contains(err.Error(), "-retention") || !strings.Contains(err.Error(), `"7d"`) || !strings.Contains(err.Error(), "168h") || strings.Contains(err.Error(), "\n") {
		t.Errorf("a time span that cannot be read is said as: %v", err)
	}
	if printed.Len() != 0 {
		t.Errorf("printed beside the error:\n%s", printed.String())
	}
	if err := parsed(flags(), []string{"--no-such-flag"}); err == nil || !strings.Contains(err.Error(), "no-such-flag") || !strings.Contains(err.Error(), "hub -h") {
		t.Errorf("a flag that is none is said as: %v", err)
	}
	// What is no time span is not told how one is written.
	for _, wrong := range [][]string{{"--approvals", "two"}, {"--require-reason=perhaps"}} {
		if err := parsed(flags(), wrong); err == nil || strings.Contains(err.Error(), "time span") || !strings.Contains(err.Error(), "hub -h") {
			t.Errorf("%v is said as: %v", wrong, err)
		}
	}
	if err := parsed(flags(), []string{"--retention", "36h30m"}); err != nil {
		t.Errorf("a time span that can be read: %v", err)
	}
}
