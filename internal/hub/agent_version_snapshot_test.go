package hub

import (
	"encoding/json"
	"maps"
	"net/http/httptest"
	"slices"
	"testing"

	"asservat.local/asservat/internal/api"
)

func TestClusterListDropsVersionWithFullAgentStream(t *testing.T) {
	h := Hub{Config: Config{Clusters: []Cluster{{Name: "edge"}}}, agents: newAgents()}
	old := h.agents.connect("edge", "node-a", "version-a")
	b := h.agents.connect("edge", "node-b", "version-b")
	for i := 0; i <= cap(old); i++ {
		h.agents.send("edge", "node-a", api.Command{Type: "beat"})
	}
	h.agents.disconnect("edge", "node-a", old)
	checkListing := func(nodes []string, versions map[string]string) {
		t.Helper()
		res := httptest.NewRecorder()
		if err := h.listClusters(res, httptest.NewRequest("GET", "/api/clusters", nil), User{}); err != nil {
			t.Fatal(err)
		}
		var clusters []struct {
			Nodes    []string
			Versions map[string]string
		}
		if err := json.Unmarshal(res.Body.Bytes(), &clusters); err != nil {
			t.Fatal(err)
		}
		if len(clusters) != 1 || clusters[0].Nodes == nil || !slices.Equal(clusters[0].Nodes, nodes) || !maps.Equal(clusters[0].Versions, versions) {
			t.Fatalf("want nodes %v and versions %v, got %s", nodes, versions, res.Body)
		}
	}
	checkListing([]string{"node-b"}, map[string]string{"node-b": "version-b"})
	replacement := h.agents.connect("edge", "node-a", "new-version")
	h.agents.disconnect("edge", "node-a", old)
	checkListing([]string{"node-a", "node-b"}, map[string]string{"node-a": "new-version", "node-b": "version-b"})
	h.agents.disconnect("edge", "node-a", replacement)
	h.agents.disconnect("edge", "node-b", b)
	checkListing([]string{}, nil)
}
