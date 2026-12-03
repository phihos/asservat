package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"asservat.local/asservat/internal/api"
	"asservat.local/asservat/internal/coredesc"
)

// mcpReadLimit bounds one read_artifact result so that it fits a model's
// context; a caller pages with offset.
const mcpReadLimit = 64 << 10

// pageOffset bounds the starting byte of an MCP text page, including an empty page at EOF.
func pageOffset(offset, size int64) int64 { return min(max(offset, 0), size) }

func readArtifact(ctx context.Context, h *Hub, u User, args json.RawMessage) (any, error) {
	var in struct {
		ID, Name   string
		Offset     int64
		SampleType string
		Cumulative bool
		Filter     string
		Summary    bool
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, err
	}
	c, err := h.loadVisible(ctx, u, in.ID, h.Store.captureForFile)
	if err != nil {
		return nil, err
	}
	a, err := h.Store.Artifact(ctx, c.ID, in.Name)
	if err == ErrNotFound {
		return nil, errStatus{http.StatusNotFound, fmt.Sprintf("the capture has no file %q; get_capture lists its files", in.Name)}
	}
	if err != nil {
		return nil, err
	}
	// A core, or its description: what the core viewer shows, as
	// text, a window of it at a time. A description from an older
	// Asservat is made anew first, as for the viewer.
	viewer := api.ViewerOf(a.Name)
	if viewer == "core" {
		return h.readCoreText(ctx, u, c.ID, a.Name, in.Offset)
	}
	// What a viewer shows of a binary file, as text.
	if viewer == "pprof" || viewer == "heap" || viewer == "pcap" {
		if err := h.Store.Audit(ctx, u.Name, "artifact.read", c.ID, map[string]any{"name": a.Name, "summary": true}); err != nil {
			return nil, err
		}
		var text string
		switch viewer {
		case "pprof":
			text, err = h.profileText(ctx, a, in.SampleType, in.Cumulative)
		case "heap":
			text, err = h.heapText(ctx, a)
		default:
			packets := c.Recording(api.KindPcap)
			text, err = h.packetText(ctx, a, in.Filter, packets == nil || packets.Params["payload"] != "true")
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"size": a.Size, "text": text}, nil
	}
	if in.Summary && viewer != "strace" {
		return nil, errNoTrace
	}
	detail := map[string]any{"name": a.Name, "offset": in.Offset}
	if in.Summary {
		detail = map[string]any{"name": a.Name, "summary": true}
	}
	if err := h.Store.Audit(ctx, u.Name, "artifact.read", c.ID, detail); err != nil {
		return nil, err
	}
	if in.Summary {
		rows, all, err := h.traceSummary(ctx, a)
		if err != nil {
			return nil, err
		}
		return map[string]any{"size": a.Size, "text": straceText(rows, all)}, nil
	}
	from := pageOffset(in.Offset, a.Size)
	var buf bytes.Buffer
	if from < a.Size {
		text := &window{w: &buf, skip: from, max: mcpReadLimit}
		if err := h.plain(ctx, a, text); err != nil && !text.full() {
			return nil, fmt.Errorf("read %s: %w", a.Name, err)
		}
	}
	if bytes.IndexByte(buf.Bytes(), 0) >= 0 {
		return nil, errStatus{http.StatusUnprocessableEntity, fmt.Sprintf("%s is binary; download /api/captures/%s/artifacts/%s", a.Name, c.ID, a.Name)}
	}
	return map[string]any{"size": a.Size, "offset": from, "text": string(bytes.ToValidUTF8(buf.Bytes(), nil))}, nil
}

func (h *Hub) readCoreText(ctx context.Context, u User, capture, file string, offset int64) (any, error) {
	name := strings.TrimSuffix(file, coredesc.Suffix)
	// Why the description is an older one, if it stays one.
	var stale string
	select {
	case result := <-h.renew(ctx, u, capture, name):
		if stale = result.reason; result.err != nil {
			slog.Warn("core not described again", "capture", capture, "name", name, "error", result.err)
			stale = "the hub could not describe the core dump again right now"
		}
	case <-ctx.Done(): // the work goes on for the next reader
		return nil, ctx.Err()
	}
	described, err := h.Store.Artifact(ctx, capture, name+coredesc.Suffix)
	if err == ErrNotFound {
		return nil, errStatus{http.StatusUnprocessableEntity, fmt.Sprintf("%s has no description; download /api/captures/%s/artifacts/%s and open it with a debugger", name, capture, name)}
	}
	if err != nil {
		return nil, err
	}
	if err := h.Store.Audit(ctx, u.Name, "artifact.read", capture, map[string]any{"name": described.Name, "summary": true, "offset": offset}); err != nil {
		return nil, err
	}
	report, err := h.inMemory(ctx, described)
	if err != nil {
		return nil, err
	}
	text := coreText(report.Bytes())
	if stale != "" && coredesc.DescribedBy(report.Bytes()) < coredesc.Version {
		text = "Described by an older version of Asservat, so some details may be missing (" + stale + "). A new dump is described in full.\n\n" + text
	}
	if awaited := coredesc.Awaits(report.Bytes()); len(awaited) > 0 {
		text = "The program's own stacks (" + strings.Join(awaited, ", ") + ") could not be read from this core: the machine's threads show the runtime, not the program.\n\n" + text
	}
	from := pageOffset(offset, int64(len(text)))
	return map[string]any{"size": len(text), "offset": from, "text": strings.ToValidUTF8(text[from:min(from+mcpReadLimit, int64(len(text)))], "")}, nil
}
