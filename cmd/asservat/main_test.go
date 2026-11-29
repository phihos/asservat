package main

import (
	"context"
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
