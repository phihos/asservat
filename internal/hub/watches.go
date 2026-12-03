package hub

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

// A watch is a standing capture request: whenever a container of its
// workload crashes, the pod's node agent reports it and the hub creates the
// capture for that pod, as the user who created the watch.

// Watch validates and records a watch and hands it to the cluster's agents.
func (h *Hub) Watch(ctx context.Context, u User, in api.WatchRequest) (api.Watch, error) {
	in.Watch, in.Trigger, in.On, in.Pods = "", "", "", nil
	if err := in.Validate(); err != nil {
		return api.Watch{}, errStatus{http.StatusBadRequest, err.Error()}
	}
	if err := in.When.Validate(); err != nil {
		return api.Watch{}, errStatus{http.StatusBadRequest, err.Error()}
	}
	if in.When.Kind == api.OnAlert && h.AlertToken == "" {
		return api.Watch{}, errStatus{http.StatusBadRequest, "this hub does not accept alerts: no alert token is configured (hub.alertToken in its Helm values)"}
	}
	if dump := in.Recording(api.KindCoredump); dump != nil && dump.Params["process"] != "" && in.When.Crash() {
		return api.Watch{}, errStatus{http.StatusBadRequest, "a crash watch records whichever process crashes, so it does not take a process"}
	}
	// Both attach to the process, which only one can do at a time.
	if trace := in.Recording(api.KindStrace); trace != nil && trace.Buffers() && in.Recording(api.KindCoredump) != nil && !in.When.Crash() {
		return api.Watch{}, errStatus{http.StatusBadRequest, "a system call trace that runs while the watch waits holds the process, so the watch cannot also take a core dump of it"}
	}
	if in.Count < 0 || in.BeforeSeconds < 0 {
		return api.Watch{}, errStatus{http.StatusBadRequest, "count and beforeSeconds must not be negative"}
	}
	if err := h.reasoned(in.CaptureRequest); err != nil {
		return api.Watch{}, err
	}
	if err := h.allowed(ctx, u, in.Cluster, in.Namespace); err != nil {
		return api.Watch{}, err
	}
	res, err := h.agents.query(ctx, in.Cluster, "", api.Query{Op: "workload", Namespace: in.Namespace, Workload: in.Workload})
	if err != nil {
		return api.Watch{}, err
	}
	w := api.Watch{ID: uuid.NewString(), CaptureRequest: in.CaptureRequest, When: in.When, BeforeSeconds: in.BeforeSeconds, Requester: u.Name, Sensitive: in.Sensitive(), Selector: res.Selector, Remaining: max(in.Count, 1)}
	if w.Sensitive && h.approvesOwn(u) {
		// Their own approval is the first, and the only one where one is enough.
		w.Approvals = []string{u.Name}
		if h.startsOwn(u) {
			w.Approver = u.Name
		}
	}
	if err := h.Store.CreateWatch(ctx, &w, u.Groups); err != nil {
		return w, err
	}
	// The watch is committed. Finish its audits and publish the change even
	// if the caller disconnects during completion.
	ctx = context.WithoutCancel(ctx)
	defer h.pushWatches(ctx, w.Cluster)
	if err := h.Store.Audit(ctx, u.Name, "watch.create", "", w); err != nil {
		return w, err
	}
	if len(w.Approvals) > 0 {
		if err := h.Store.Audit(ctx, u.Name, "watch.approve", "", map[string]any{"id": w.ID, "own": true}); err != nil {
			return w, err
		}
	}
	return w, nil
}

// watches lists the user's watches, or everyone's for an administrator.
func (h *Hub) watches(ctx context.Context, u User) ([]api.Watch, error) {
	requester := u.Name
	if u.Admin {
		requester = ""
	}
	list, err := h.Store.Watches(ctx, requester)
	if list == nil {
		list = []api.Watch{}
	}
	// Whether a watch is armed is not seen from the watch: the hub says how
	// many agents of its cluster it holds a stream to.
	ids := make([]string, len(list))
	for i := range list {
		agents := h.agents.connectedCount(list[i].Cluster)
		list[i].Agents = &agents
		ids[i] = list[i].ID
	}
	if err != nil {
		return list, err
	}
	// And what it has recorded so far: a watch that only counts down says
	// neither that it fired nor where its captures are.
	// Without them a watch is listed all the same: they are a way to its
	// captures, not what the list is for.
	made, err := h.Store.CapturesOf(ctx, ids)
	if err != nil {
		slog.Warn("the captures that watches made were not read", "error", err)
		return list, nil
	}
	for i := range list {
		list[i].Captures = made[list[i].ID]
	}
	return list, nil
}

// Unwatch ends a watch of the user, or any for an administrator.
func (h *Hub) Unwatch(ctx context.Context, u User, id string) error {
	if uuid.Validate(id) != nil {
		return ErrNotFound
	}
	cluster, err := h.Store.deleteUserWatch(ctx, id, u)
	if err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)
	defer h.pushWatches(ctx, cluster)
	return h.Store.Audit(ctx, u.Name, "watch.delete", "", map[string]string{"id": id})
}

// ApproveWatch lets a sensitive watch start. The approval precedes the crash,
// so it covers the captures that the watch creates.
func (h *Hub) ApproveWatch(ctx context.Context, u User, id string) (api.Watch, error) {
	if uuid.Validate(id) != nil {
		return api.Watch{}, ErrNotFound
	}
	w, _, err := h.Store.Watch(ctx, id)
	if err != nil {
		return w, err
	}
	if err := h.decides(ctx, u, w.Cluster, w.Namespace, w.Requester); err != nil {
		return api.Watch{}, err
	}
	if err := h.mayApprove(u, w.Requester); err != nil {
		return w, err
	}
	if slices.Contains(w.Approvals, u.Name) && w.Approver == "" {
		return w, errStatus{http.StatusConflict, "you have approved this watch; it needs another person's approval"}
	}
	ok, err := h.Store.ApproveWatch(ctx, &w, u.Name, h.needed())
	if err != nil {
		return w, err
	}
	if !ok {
		return w, errStatus{http.StatusConflict, "the watch is not awaiting approval"}
	}
	ctx = context.WithoutCancel(ctx)
	defer h.pushWatches(ctx, w.Cluster)
	if err := h.Store.Audit(ctx, u.Name, "watch.approve", "", map[string]string{"id": id}); err != nil {
		return w, err
	}
	return w, nil
}

// DenyWatch refuses a sensitive watch that awaits approval: it watches
// nothing and stays in its requester's list with who refused it and why,
// until it is deleted, and the audit log says who refused it and what it
// was. Who may approve it may refuse it; once it is approved it runs, and
// ends by being deleted by its requester or an administrator.
func (h *Hub) DenyWatch(ctx context.Context, u User, id, why string) error {
	if uuid.Validate(id) != nil {
		return ErrNotFound
	}
	w, _, err := h.Store.Watch(ctx, id)
	if err != nil {
		return err
	}
	if err := h.decides(ctx, u, w.Cluster, w.Namespace, w.Requester); err != nil {
		return err
	}
	if err := h.mayApprove(u, w.Requester); err != nil {
		return err
	}
	// Only while it awaits approval: one that is approved in this moment stays.
	gone, err := h.Store.DenyWatch(ctx, id, u.Name, why)
	if err != nil {
		return err
	}
	if !gone {
		return errStatus{http.StatusConflict, "the watch is not awaiting approval"}
	}
	ctx = context.WithoutCancel(ctx)
	defer h.pushWatches(ctx, w.Cluster)
	return h.Store.Audit(ctx, u.Name, "watch.deny", "", map[string]string{"id": id, "requester": w.Requester, "cluster": w.Cluster, "namespace": w.Namespace, "workload": w.Workload, "reason": w.Reason, "why": why})
}

// pushWatches sends the cluster's watches to its connected agents and tells
// the event streams. An agent that is away receives them when it connects.
func (h *Hub) pushWatches(ctx context.Context, cluster string) {
	read := h.agents.watchRead.Add(1)
	list, err := h.Store.ActiveWatches(ctx, cluster)
	if err != nil {
		// The agents keep their previous list until the next change or reconnect.
		slog.Error("watches not sent", "cluster", cluster, "error", err)
	} else {
		h.agents.broadcastWatches(cluster, read, list)
	}
	h.notify("watches")
	select { // the schedule looks at the watches again
	case h.scheduled[cluster] <- struct{}{}:
	default:
	}
}

func (h *Hub) createWatch(w http.ResponseWriter, r *http.Request, u User) error {
	var in api.WatchRequest
	if err := decode(r, &in); err != nil {
		return err
	}
	watch, err := h.Watch(r.Context(), u, in)
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusCreated)
	return reply(w, watch)
}

func (h *Hub) listWatches(w http.ResponseWriter, r *http.Request, u User) error {
	list, err := h.watches(r.Context(), u)
	if err != nil {
		return err
	}
	return reply(w, list)
}

func (h *Hub) approveWatch(w http.ResponseWriter, r *http.Request, u User) error {
	watch, err := h.ApproveWatch(r.Context(), u, r.PathValue("id"))
	if err != nil {
		return err
	}
	return reply(w, watch)
}

func (h *Hub) denyWatch(w http.ResponseWriter, r *http.Request, u User) error {
	why, err := denialReason(r)
	if err != nil {
		return err
	}
	return h.DenyWatch(r.Context(), u, r.PathValue("id"), why)
}

// denialReason reads why a request is denied, which who denies may say for
// the requester to read: {"reason": "..."}. A body is not needed.
func denialReason(r *http.Request) (string, error) {
	var said struct{ Reason string }
	if err := json.NewDecoder(r.Body).Decode(&said); err != nil && !errors.Is(err, io.EOF) {
		return "", errStatus{http.StatusBadRequest, "the reason of a denial is sent as {\"reason\": \"...\"}"}
	}
	return strings.TrimSpace(said.Reason), nil
}

func (h *Hub) deleteWatch(w http.ResponseWriter, r *http.Request, u User) error {
	return h.Unwatch(r.Context(), u, r.PathValue("id"))
}

// agentTrigger creates the capture of a watch for a pod whose container
// crashed. The creator's permission is checked again: it may have been
// revoked since the watch was created.
func (h *Hub) agentTrigger(w http.ResponseWriter, r *http.Request, cluster string) error {
	var in api.Trigger
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !api.ValidName(in.Pod) || in.Node == "" || uuid.Validate(in.ID) != nil {
		return errStatus{http.StatusBadRequest, "invalid trigger"}
	}
	id := r.PathValue("id")
	if uuid.Validate(id) != nil {
		return ErrNotFound
	}
	watch, groups, err := h.Store.Watch(r.Context(), id)
	if err == nil && (watch.Cluster != cluster || watch.Sensitive && watch.Approver == "") {
		err = ErrNotFound
	}
	if err != nil {
		return err
	}
	u, err := h.creator(watch.Requester, groups)
	if err != nil {
		return err
	}
	if err := h.allowed(r.Context(), u, cluster, watch.Namespace); err != nil {
		return err
	}
	remaining, err := h.Store.FireWatch(r.Context(), id)
	if err != nil {
		return err
	}
	request := watch.CaptureRequest
	request.Watch, request.Trigger, request.On, request.Pods, request.Reason = id, in.ID, watch.When.Kind, []string{in.Pod}, in.Message
	if watch.Reason != "" {
		request.Reason += " (" + watch.Reason + ")"
	}
	_, err = h.recordTrigger(r.Context(), u, request, []api.Pod{{Name: in.Pod, Node: in.Node}}, watch.Approver, "", remaining)
	return err
}

// fire creates the capture of a watch for something that the hub learns of
// itself, named by key, unless that was recorded before: of the pod named,
// or of all pods of the workload. The creator's permission is checked
// again, as for an agent's report.
func (h *Hub) fire(ctx context.Context, id, key, pod, on, message string) (api.Capture, error) {
	watch, groups, err := h.Store.Watch(ctx, id)
	if err == nil && watch.Sensitive && watch.Approver == "" {
		err = ErrNotFound
	}
	if err != nil {
		return api.Capture{}, err
	}
	u, err := h.creator(watch.Requester, groups)
	if err != nil {
		return api.Capture{}, err
	}
	if err := h.allowed(ctx, u, watch.Cluster, watch.Namespace); err != nil {
		return api.Capture{}, err
	}
	res, err := h.agents.query(ctx, watch.Cluster, "", api.Query{Op: "resolve", Namespace: watch.Namespace, Workload: watch.Workload})
	if err != nil {
		return api.Capture{}, err
	}
	pods := slices.DeleteFunc(res.Pods, func(p api.Pod) bool { return pod != "" && p.Name != pod })
	if len(pods) == 0 {
		return api.Capture{}, errStatus{http.StatusUnprocessableEntity, "the watch's workload has no such running pod"}
	}
	remaining, err := h.Store.FireWatchOnce(ctx, id, key)
	if err != nil {
		return api.Capture{}, err
	}
	request := watch.CaptureRequest
	request.Watch, request.On, request.Reason = id, on, message
	for _, p := range pods {
		request.Pods = append(request.Pods, p.Name)
	}
	if watch.Reason != "" {
		request.Reason += " (" + watch.Reason + ")"
	}
	return h.recordTrigger(ctx, u, request, pods, watch.Approver, key, remaining)
}

// Once a trigger has consumed a count, finish recording and updating the
// watch even if the agent disconnects or the scheduler's deadline expires.
func (h *Hub) recordTrigger(ctx context.Context, u User, request api.CaptureRequest, pods []api.Pod, approver, key string, remaining int) (api.Capture, error) {
	ctx = context.WithoutCancel(ctx)
	capture, err := h.record(ctx, u, request, pods, "capture.trigger", approver)
	if err != nil {
		if e := h.Store.RefundWatch(ctx, request.Watch, key); e != nil {
			slog.Error("watch's count not given back", "watch", request.Watch, "error", e)
		}
		return api.Capture{}, err
	}
	if remaining == 0 {
		if err := h.Store.DeleteWatch(ctx, request.Watch); err != nil {
			slog.Error("ended watch not deleted", "watch", request.Watch, "error", err)
		}
		h.pushWatches(ctx, request.Cluster)
	}
	return capture, nil
}

// creator returns the user a watch records for, with what they may do
// today where the hub knows that. A user of the hub's own list has the
// groups that the list gives now, and one who was taken off it records
// nothing more. Of a user of an identity provider the hub knows only the
// groups that their token named when they made the watch, which are those
// the watch was stored with.
func (h *Hub) creator(name string, stored []string) (User, error) {
	for _, s := range h.Users {
		if s.Name == name {
			return h.withAdmin(User{Name: name, Groups: s.Groups}), nil
		}
	}
	if h.Verify == nil {
		return User{}, errStatus{http.StatusForbidden, "the watch's requester is no longer a user of this hub"}
	}
	return h.withAdmin(User{Name: name, Groups: stored}), nil
}

// RecordNow makes a watch record at once, whatever it waits for: the pod
// named, or all pods of its workload. It uses up one of the watch's count.
func (h *Hub) RecordNow(ctx context.Context, u User, id, pod string) (api.Capture, error) {
	if uuid.Validate(id) != nil {
		return api.Capture{}, ErrNotFound
	}
	w, _, err := h.Store.Watch(ctx, id)
	if err != nil {
		return api.Capture{}, err
	}
	if !u.Admin && w.Requester != u.Name {
		return api.Capture{}, ErrNotFound
	}
	if w.Sensitive && w.Approver == "" {
		return api.Capture{}, errStatus{http.StatusConflict, "the watch awaits an administrator's approval"}
	}
	return h.fire(ctx, id, "asked "+uuid.NewString(), pod, api.OnAsked, "asked for by "+u.Name)
}

func (h *Hub) recordNow(w http.ResponseWriter, r *http.Request, u User) error {
	var in struct{ Pod string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil && err != io.EOF {
		return errStatus{http.StatusBadRequest, "invalid JSON"}
	}
	c, err := h.RecordNow(r.Context(), u, r.PathValue("id"), in.Pod)
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusCreated)
	return reply(w, c)
}

// RunSchedule records for the watches that wait for a time, when it comes.
// It sleeps until the next of their times and is woken when watches change.
// A time that came while the hub was down is recorded when it starts,
// unless another came since: of a time that repeats, only the last. A time
// that cannot be recorded for now, as while no agent is connected, is tried
// again after a pause until it can or the next one comes; one that is
// refused, as when its creator may no longer record, is given up.
func (h *Hub) RunSchedule(ctx context.Context) {
	var schedules sync.WaitGroup
	for cluster, changes := range h.scheduled {
		schedules.Go(func() { h.runClusterSchedule(ctx, cluster, changes) })
	}
	schedules.Wait()
}

// A slow query in one cluster must not hold up a deadline or a newly armed watch in another.
func (h *Hub) runClusterSchedule(ctx context.Context, cluster string, changes <-chan struct{}) {
	done := map[string]time.Time{} // the last time recorded for each watch
	active := map[string]time.Time{}
	for {
		list, err := h.Store.watchesForCondition(ctx, api.OnTime, cluster)
		var timer <-chan time.Time
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Error("schedule", "cluster", cluster, "error", err)
			timer = time.After(time.Minute) // retry after a failure
		}
		var soonest time.Time
		for _, w := range list {
			last, next := w.When.Due(time.Now())
			recorded := done[w.ID]
			if !last.IsZero() && !recorded.Equal(last) {
				// An agent that does not answer must not hold up the times
				// of the other watches: it gets as long as a retry waits.
				once, cancel := context.WithTimeout(ctx, h.ScheduleRetry)
				_, err := h.fire(once, w.ID, "time "+last.UTC().Format(time.RFC3339Nano), "", api.OnTime, "at the time set, "+last.UTC().Format(time.RFC3339))
				cancel()
				var refused errStatus
				switch {
				case err == nil || err == ErrNotFound: // not found: recorded before, or the watch has ended
					recorded = last
				case errors.As(err, &refused) && refused.code < 500: // not the cluster's failure to answer
					slog.Warn("time not recorded", "watch", w.ID, "error", err)
					recorded = last
				case ctx.Err() == nil:
					slog.Warn("time not recorded; trying again", "watch", w.ID, "in", h.ScheduleRetry, "error", err)
					timer = time.After(h.ScheduleRetry)
				}
			}
			if !recorded.IsZero() {
				active[w.ID] = recorded
			}
			if !next.IsZero() && (soonest.IsZero() || next.Before(soonest)) {
				soonest = next
			}
		}
		// A successful scan carries forward only watches still present.
		if err == nil {
			done, active = active, done
		}
		clear(active)
		if !soonest.IsZero() && (timer == nil || time.Until(soonest) < h.ScheduleRetry) {
			timer = time.After(time.Until(soonest))
		}
		select {
		case <-ctx.Done():
			return
		case <-changes:
		case <-timer:
		}
	}
}
