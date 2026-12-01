package hub_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The API reference names every request that the hub answers for people
// and their programs, and none that it does not answer: a page that is
// written by hand goes out of date the day a route is added.
func TestTheAPIReferenceNamesEveryRoute(t *testing.T) {
	source, err := os.ReadFile("hub.go")
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	// A route as the hub registers it and as the page writes it, with every name in it left out.
	shape := func(route string) string {
		route, _, _ = strings.Cut(route, "?")
		route = regexp.MustCompile(`\{[^}]+\}|<[^>]+>`).ReplaceAllString(route, "*")
		// A file's name has its pod before it: one name to the hub, two to the page.
		return regexp.MustCompile(`\*(/\*)+`).ReplaceAllString(route, "*")
	}
	registered := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:user|admin)\("((?:GET|POST|PUT|DELETE) /[^"]+)"`).FindAllStringSubmatch(string(source), -1) {
		registered[shape(m[1])] = true
	}
	// What the hub answers without a user's token as well: probes, the sign-in, Alertmanager, the agents.
	answered := map[string]bool{}
	for _, m := range regexp.MustCompile(`"((?:GET|POST|PUT|DELETE) /[^"]+)"`).FindAllStringSubmatch(string(source), -1) {
		answered[shape(m[1])] = true
	}
	if len(registered) < 30 {
		t.Fatalf("only %d routes found in hub.go: the test no longer reads how they are registered", len(registered))
	}
	named := map[string]bool{}
	for _, m := range regexp.MustCompile("`((?:GET|POST|PUT|DELETE) /[^`\\s]+)").FindAllStringSubmatch(string(page), -1) {
		named[shape(m[1])] = true
	}
	// The console's viewers ask the hub in ways of their own, which the page names as a group and not one by one.
	internal := regexp.MustCompile(`/views/|/summaries/|/describe$|^GET /api/views/|^POST /api/views/`)
	for route := range registered {
		if !named[route] && !internal.MatchString(route) {
			t.Errorf("docs/api.md does not name %s", route)
		}
	}
	for route := range named {
		if !answered[route] {
			t.Errorf("docs/api.md names %s, which the hub does not answer", route)
		}
	}
	// The tools that an agent is offered: the page's table has each of them, and no other.
	tools, err := os.ReadFile("mcp.go")
	if err != nil {
		t.Fatal(err)
	}
	offered := map[string]bool{}
	for _, m := range regexp.MustCompile(`\{Name: "([a-z_]+)"`).FindAllStringSubmatch(string(tools), -1) {
		offered[m[1]] = true
	}
	_, table, found := strings.Cut(string(page), "## MCP tools")
	table, _, _ = strings.Cut(table, "\n## ")
	listed := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\|").FindAllStringSubmatch(table, -1) {
		listed[m[1]] = true
	}
	if !found || len(offered) < 10 {
		t.Fatalf("the page's table of tools was found: %v; tools read from mcp.go: %d", found, len(offered))
	}
	for tool := range offered {
		if !listed[tool] {
			t.Errorf("docs/api.md does not list the tool %s", tool)
		}
	}
	for tool := range listed {
		if !offered[tool] {
			t.Errorf("docs/api.md lists the tool %s, which the hub does not offer", tool)
		}
	}
}
