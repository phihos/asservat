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
	h.agents.connect("edge", "node-b", "version-b")
	for i := 0; i <= cap(old); i++ {
		h.agents.send("edge", "node-a", api.Command{Type: "beat"})
	}
	h.agents.disconnect("edge", "node-a", old)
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
	if len(clusters) != 1 || !slices.Equal(clusters[0].Nodes, []string{"node-b"}) || !maps.Equal(clusters[0].Versions, map[string]string{"node-b": "version-b"}) {
		t.Fatalf("node list after dropped stream: %s", res.Body)
	}
}
