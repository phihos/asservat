# Design

## Overview

Asservat records evidence from workloads in many Kubernetes clusters so that
developers can debug problems that do not reproduce in a lab. This document is
the whole specification: what the system guarantees, how its parts work and
what is deliberately left out. Change it together with the code.

## Components

| Component | Runs as | Does |
| --- | --- | --- |
| Hub | One Deployment in one cluster | Authenticates users, records requests and approvals, pushes work to agents, encrypts and stores evidence, opens files for their viewers, serves console, REST API and MCP |
| Node agent | DaemonSet in every cluster (host PID namespace, `SYS_ADMIN`, `SYS_PTRACE`, `NET_ADMIN`, `NET_RAW`, `SYS_RESOURCE`, `SYSLOG`, `SETUID`, `SETGID`) | Holds one outbound stream to the hub, records evidence from the pods of its node, answers the hub's questions about its cluster |
| PostgreSQL | Bundled or external | Captures, tasks, watches, artifact index, audit log |
| Evidence store | Volume or S3 bucket | Encrypted artifact bytes |

For S3 multipart uploads the hub allocates memory as encrypted evidence
arrives. A long recording reuses the same blocks for successive parts.
The hub opens the upload before reading the recording so a bucket can
refuse it even when the source has produced no bytes.

Registering another cluster or changing the hub's user list leaves the local
agent pods running. Rotating their chart-managed token rolls the DaemonSet.

The hub sends capture requests, recording status, watches and audit details to
PostgreSQL as JSON, including when its connection uses unprepared queries.

Both components are the same binary (`asservat hub`, `asservat agent`). The
agent's image, which every node pulls, is the hub's without the viewers'
tools (Wireshark's sharkd, graphviz, Go's trace tool) and without those
that read the stacks of Python and .NET programs from a core (pystack and
dotnet-dump, each with a runtime of its own): the same tag with
`-agent`. The published images' layers are compressed with zstd, which
containerd, CRI-O and Docker from version 23 read. They are published for
amd64 and arm64: each architecture's images are built on a machine of that
architecture and pushed under the tag with `-amd64` or `-arm64` at its
end, and the tags without it are lists that point to both, so that a node
pulls its own.

A core is as large as the memory its process has mapped, and where the
process never touched it gdb writes nothing: the file has holes, which
take no room on the node. Read as it is it would be zeros for all of
them, and a process that maps a terabyte it never uses would have the
hub store a terabyte. So the agent sends a core without its holes, as its
data with the places they belong at, and the hub stores it so and puts the
holes back for whoever reads it: the size and the checksum of a core are
those of the file as it is downloaded, which a debugger opens as before.
The hub checks what it is sent, an agent's word, as it unpacks it to
count and sum it, and takes no size beyond a process's address space.
The agent packs all data extents with one copy buffer. The hub reuses a
copy buffer across the file’s data and holes when unpacking. A
packed core is complete once its end record is followed by a clean end of
stream. A storage read error at that point fails the read. If storage refuses
a packed upload midstream, the hub ends validation and reports the storage
failure to the agent. When a sparse upload ends early, the agent stops packing
the file before retrying it or releasing it.

The agent finds a container's processes once per capture, in the node's
`/proc`, by the container's ID in their cgroup. A core dump or a trace may
come to one of them minutes later, and a process number is given out again
once its process has ended, which a workload can bring about. So a process
is known by its number and the time it started: both are compared before
a tool is set on it and again before what the tool recorded is sent, and
what is not the container's own is deleted on the node, unsent. For a
core that prevents it: gdb holds the process from its first look on. For
a trace it finds it out afterwards: strace takes a process by its number,
so another one that came by the number in that instant is traced, and its
trace is deleted instead of sent.

gdb takes the cores and describes them from what a workload and the debug
servers hand it. Its makers do not count a fault in reading such files as
one of security and tell to sandbox it for files that are not trusted. To
take a core gdb has to be root, which attaching to another user's process
needs; it reads no debug information then. To describe a core it is not:
on a node, where the agent is root, the describing gdb runs as the user
`nobody` in root's group, without any capability, and is handed the core,
its script and the program's files open; root's group may read them while
it runs. A fault in it reaches what that user and group may read, not
the node. A program or library that a container lets only its own user
read is then not read by gdb either, and its frames show addresses. The
description names such programs and libraries, and the viewer says so. The
tools that unpack downloaded debug packages run the same way. A program, a library or a debug
file can carry scripts for gdb, which gdb runs where the file lies in a
directory it trusts; the directories of downloaded debug files are such.
Every gdb that Asservat starts is told to load none (`set auto-load off`):
it runs the describer's own script and no other. For that the agent takes
a core with gdb itself, as gdb's `gcore` script does, which cannot be told.

## Capture lifecycle

1. A user requests a capture: cluster, namespace, workload and one or more
   **recordings**, each an evidence kind with its parameters. A workload is a
   Deployment, StatefulSet or DaemonSet, or a single pod by its name. Every
   pod that none of those selects is offered by name: one that nobody
   owns, and one that a Job, an operator's resource or a rollout
   controller owns, whose kinds Asservat need not know. A pod that has
   ended well is offered only if nobody owns it; one that has failed is
   offered, for its state and its logs.
   A request that is not understood is told what is wrong with it: the
   field whose value is of the wrong kind, a field that is none (a typing
   error would otherwise be left out without a word), a cluster that is
   not there, with the names of those that are, and which name is no name.
   A client that sends a field which an older hub does not know yet is
   refused the same way and told which: the hub is upgraded first.
2. The hub checks the permission and asks an agent of the cluster for the
   workload's pods. Any connected agent in that cluster can answer these
   cluster-wide queries. If its stream closes before it replies, the hub asks
   another connected agent in that cluster. A query about a process on a specific node goes to
   that node's agent. If the request names pods, the hub selects those names
   from the agent's reply. Each selected pod becomes a **task** for the agent on the
   pod's node. A pod that does not run, because it waits for its image or
   for a node or because it has ended, is recorded where the request asks
   for nothing but pod state and logs: they come from the Kubernetes API
   and say why it does not run; a pod without a node is recorded by the
   agent that answered. Everything else needs a running process, and a
   request for it is told which pods do not run and what can be had of
   them. A workload without any pod, such as one scaled to zero,
   cannot be recorded now; the answer says so and that a watch waits for a
   pod. Where pods are named and none of them runs, it names those that do.
3. A capture with a sensitive recording waits in `PendingApproval` until an
   administrator approves or denies it, as a whole. Any other capture is
   `Queued` at once. Once the hub starts saving the capture, it finishes
   auditing the request and dispatching any queued tasks even if the requester disconnects.
   The capture, its tasks, the request or trigger audit, and any automatic
   approval audit commit together. If an audit insert fails, a retry can
   create the capture once. An administrator’s approval or denial also commits
   with its audit entry. If that entry cannot be saved, the administrator can
   retry the decision. Agents receive tasks only after commit.
4. The hub pushes each task over the node agent's stream. Every stream starts
   with the node's open tasks: the agent starts those it missed, stops those
   that were cancelled or deleted meanwhile, and reports a task as failed
   that was running when the agent restarted. An agent that is told to
   stop, as every upgrade tells each of them, lets its tasks finish first:
   it ends their time frames as a user's stop does, begins nothing new, and
   waits up to 20 of the 30 seconds that Kubernetes gives it for them to
   send their files and report. Only one that is killed leaves a task
   behind to be reported as failed.
5. The agent makes all recordings of the pod at once, streams the files to
   the hub and reports the task as `Completed` or `Failed`. A task is
   `Completed` if at least one recording succeeded and names those that
   failed. The capture is `Completed` if at least one pod succeeded; its
   message then tells how many pods and how many recordings failed, and the
   console shows it in the list.
6. The requester or an administrator downloads the files. When the retention
   ends the hub deletes the capture and its files. When a user deletes a
   running capture, the hub cancels its tasks after the database commits the
   deletion. When retention expires during a recording, the hub also cancels
   the open tasks on their nodes after committing the expiry. The database
   commits deletion and its audit entry together. If the audit write fails,
   the capture and files remain available and no cancellation is sent.
   The requester can retry. An expired capture remains due for the retention
   worker's existing retry after a minute. After commit the hub finishes
   removing the files even if the requester disconnects. The hub also finishes
   auditing a committed stop, cancellation or sharing change after a disconnect.
   A retention hold or release commits with its audit entry. If the audit
   write fails, the prior deadline, holder and reason still apply and the
   administrator can retry.
   An investigation can
   outlast it: an administrator keeps one capture longer
   (`POST /api/captures/{id}/keep` with `days` and a `reason`), for up to
   `hub.maxKeep` from that day (90 days by default). At zero, administrators can still release
   existing holds in the console. New holds are disabled, and the expiry
   notice directs users to download the files. The
   limit is the installation's, since what is kept takes room in the
   evidence store and is sensitive data held for longer. The capture says
   who keeps it, until when and why, and the audit log records it. Changing
   a hold also updates the retention timer when the new deadline is earlier.
   A tar restore extracts only the evidence referenced by the database dump.
   A restore puts the evidence in place before the hub opens the recovered
   database, so retention can remove files that expired during downtime.
   PostgreSQL measures retention from capture creation and holds from the time
   they are granted. It decides which captures are due. The hub schedules its wakeup
   from the remaining interval on the database clock. Retention
   checks the current expiry as it locks the capture for deletion, so an
   extension granted after the expiry scan still takes effect. With
   `days: 0` it is the retention's again, which deletes it at once if its
   time has passed. The release response reports the restored expiry even if
   retention deletes the capture before the reply. Without a hold, the way to
   keep evidence was to download it, which takes it out of Asservat's control.

While a capture runs, the agent reports how each recording of each pod gets
on (waiting, running, completed, failed), and the hub says how much of the
time frame is left. Files appear as their recordings end.

A running capture can be **stopped**: the recordings that run over time end
at once and keep what they have, and the capture completes. A profile that
runs over time cannot be cut short and is abandoned, except a JVM's flight
recording, which keeps what it has. A capture can also be
cancelled while it waits or runs, which abandons the recordings in progress,
and deleted at any time. A cancellation commits the capture state, task
states and audit entry together. If the audit write fails, the agent keeps
recording and the requester can retry. For a stop, cancellation or deletion, the hub
sends one command per affected node. The agent applies it to all of that
capture’s tasks on its node. An agent stops its capture over MCP as well
(`stop_capture`, with the same rule for whose capture it is). Cancelling,
deleting and approving are not offered to agents: they lose evidence or
decide about sensitive data, and stay with people. What an agent gets
wrong it is told so that it can act on it: a required argument that is missing is named, an unknown tool is answered
with the names of the tools, and the server says which version of the hub
it is. A namespace without workloads has an empty list of them, over REST
and MCP alike, and the console's form says "No workloads in this
namespace". The second click of a double click does
nothing anywhere in the console: by then the first has changed what stands
under the pointer, so that a double click on "Next" chose something in the
step it led to, and one on "Share" shared a capture and took it back. A
button whose action still runs, as on a slow line, shows that it is at
work and is not pressed again: a second request would make a second
capture. A start of the page that takes longer than a moment says that it
loads, and a quick one says nothing. When the hub cannot be reached, because
the line dropped or the hub restarts, the page says so by itself: it learns
of it from the stream of events that breaks, from the browser, and from a
request that does not get through, including a response interrupted after
its headers arrive. No event tells when the hub is back, so
the page asks every three seconds until it is answered; then it follows
the events again and has anew what it missed. Leaving the console releases
its event stream, even if the browser caches the page for Back. Returning
reopens the stream and refreshes the lists. If the first read of the watches
or captures fails, the console shows the error and refreshes when its
event stream opens. What the form of a new
capture cannot load at the start, as the namespaces of a cluster whose
agents are away, is said at the form and does not keep the page from
following the hub. A file's viewer whose
session has ended says that, and not that the file could not be opened;
one whose program in the hub ended with a restart says that the view has
closed and opens the file again when asked.

The console measures elapsed recording time from the earliest recording start
to capture completion, even when the timestamps use different UTC offsets.
If no recording has a start time, it uses the capture creation time.

The recordings of a capture share everything but their kind and parameters:

- the same pods and the same start;
- one time frame, `durationSeconds`, for those that run over time (`pcap`,
  `strace`, `pprof` and followed `logs`); it defaults to 30 seconds if one
  of the first three is requested;
- one approval, needed if any recording is sensitive, before which none of
  them starts;
- one trigger, when they belong to a watch.

A capture holds at most one recording of each kind, because two would write
the same files. A core dump and a system call trace both attach to the
process, which only one can do at a time: the trace starts when the core is
written. A request with a single `kind` and `params` is the short form of
one recording.

## Watches

A watch is a standing capture request for problems nobody is present for:
whenever a pod of the workload meets the watch's condition, the capture is
made for that pod. A request names the condition as `when.kind` and gives
what the condition needs under `when.params`, every value as a string:
`"when": {"kind": "log", "params": {"pattern": "timeout"}}`. Without
`when` the watch waits for a crash.

A watch is carried out by the agents of its cluster and waits with the hub
while none is connected. That it then watches nothing is not seen from the
watch, so the hub says with every watch it lists how many agents of its
cluster are connected (`agents`), and the console writes "Not watching: no
agent of this cluster is connected" at a watch that has none. Consoles are
told when an agent comes or goes. The cluster listing reports node names
and versions from the same set of open agent connections. Opening the
Clusters page reads that list afresh. While the page is visible, agent
connection changes refresh it without disturbing a draft capture. When the console first
connects to live updates, it refreshes the lists so changes made while the
page was loading appear. For each open console, the hub keeps one pending
hint each for capture and watch changes, audit entries, and agent connections.
An audit entry or agent disconnect still reaches the console during a burst
of capture updates.
When several change hints arrive during a live
list refresh, the console reads that list once more after the refresh
finishes. Pending approval and active-count reads also combine live updates
independently, so a slow cluster does not hold up the capture rows.
If watch list requests overlap, only the latest request updates
the table, count and links to waiting watches.

A listed watch also names the captures it has made so far and that are
still there (`captures`, each with its ID and number), and the console
shows them in the watch's row as links: a watch that only counted down
said neither that it had fired nor where its recordings were. A capture
leads back to the watches while its watch still waits, and says "a watch
that has ended" once it does not.

| Condition (`when.kind`) | Met when | The capture finds |
| --- | --- | --- |
| `crash` (the default) | A container terminates with an exit code other than zero, which includes being killed for exceeding its memory limit | What the crashed container left behind, see below |
| `restart` | A container is started again, whatever ended it: a failure, a clean exit, a failed liveness probe | The pod as it runs again |
| `not-ready` | The pod was ready and no longer is: its readiness probe fails | The pod in that state |
| `log` | A container writes a log line that the regular expression `pattern` matches; `container` limits it to one container | The pod from that moment |
| `memory` | A container's memory use is above `above`: a share of its limit (`80%`) or a size (`500Mi`) | The container before the kernel ends it |
| `cpu` | A container's CPU use is above `above`: a number of CPUs (`1.5`) or a share of its limit (`90%`) | The container while it is busy |
| `throttled` | A container is held back by its CPU limit in more than `above` (`25%`) of the time | The container while it wants more CPU than it gets |
| `memory-growth` | A container's memory grows by more than `above` (`100Mi`) within `seconds` | A leak while it grows |
| `pressure` | A container stalls for `of` (`memory`, `cpu` or `io`) in more than `above` (`20%`) of the time | The container while it waits for the resource |
| `threads` | A container has more than `above` threads and processes | The container with its threads |
| `open-files` | A container's processes hold more than `above` files open | The container with its open files |
| `tcp-retransmits` | The pod sends more than `above` TCP segments per second again | The pod while packets are lost |
| `tcp-failures` | More than `above` of the pod's TCP connection attempts per second fail | The pod while it cannot connect |
| `event` | Kubernetes warns about the pod with an event of type `Warning`: of `reason` (`Unhealthy`, `BackOff`, `FailedMount`), or of any | The pod while Kubernetes has trouble with it |
| `time` | The time `at` comes, and with `every` again after each so many seconds | All pods of the workload at that time |
| `alert` | The Prometheus alert `name` fires, as Alertmanager tells the hub | The pod that the alert names, or all pods of the workload, while the alert fires |

Creating a watch returns its ID, creation time and initial count even if
the first trigger uses up its count before the response reaches the caller.
The watch and its creation and automatic approval audit entries commit together.
If either audit write fails, a retry can create the watch once. Once
a watch change is committed, the hub notifies the
scheduler, consoles and connected agents even if the caller disconnects.
Watch approval, denial and user-requested deletion each commit with their audit
entry. If the audit write fails, the watch stays as it was and the caller can retry. Agents and
the scheduler receive the change after commit.
A failed agent refresh leaves the scheduler and console notifications intact.
If two callers remove the same watch, the hub audits the caller who removed
it. The other caller receives the usual response for a watch that has ended.

1. A user creates a watch: a capture request, with one or more recordings,
   a condition, and the number of times to record (default 1). The
   permission is the same as for a capture. A watch
   for evidence that needs approval waits until an administrator approves
   it, by the same rules as a capture. The approval precedes the event, so
   it covers the captures that the watch creates.
2. The hub sends the cluster's watches to its agents, and again whenever they
   change or an agent connects. Overlapping refreshes cannot replace a
   newer broadcast with an older one. Each agent follows the pods of its node
   through one Kubernetes watch, however many watches wait, and tells each
   watch of its workload's pods.
3. The agent reports a pod that meets the condition, and the hub creates the
   capture for that pod, as the user who created the watch, after checking
   that user's permission again. Containers of a pod that is being deleted
   do not count.
4. If the hub loses the database reply while counting a trigger, before
   it commits the count, the recording slot remains available for a retry.
   Once the hub has read the count, it finishes committing and recording
   even if the caller disconnects or the scheduling deadline expires.
   The count, capture, tasks and audit entry commit together. Even when
   triggers overlap, a failed recording leaves its slot available.
   The watch ends after it has recorded as often as asked, or when its
   creator or an administrator deletes it.

For a log condition the agent follows the logs of the watched pods on its
node from the moment it sees the pod. It reads the files that the container
runtime writes on the node (`/var/log/pods`), told of every change by the
kernel (inotify), so the lines do not travel through the kubelet and the API
server while the watch waits. The capture's reason quotes the line, cut at
200 characters. After a report the pod's further lines are passed over for
the watch's time frame (30 seconds where it has none), because they belong
to the incident that is being recorded. Where the agent cannot read the
files (a runtime that keeps them elsewhere, a static pod, a line of more
than 64 KiB) it follows the Kubernetes log stream instead; a stream that
ends is opened again after a pause that grows up to a minute, as nothing
tells when it can be read again.

The conditions about what a container uses, from `memory` to
`tcp-failures`, take `seconds`, for how long the use must stay above (for
`memory-growth`: the time within which it grows), and `container`. The agent measures every 5
seconds from the container's own accounting, the files of its cgroup,
which it reaches through the container's main process; this needs cgroup
v2. Use is a level and no event: the kernel only tells when a container
reaches its own limits, which is too late. Memory is counted as Kubernetes
does (without file cache that can be dropped). A condition is met once the
use has been above for as long as asked, and again only after it has been
below; a pod that is already above when the watch starts is recorded. A
share of a limit that the container does not have is never met. Pressure is
the kernel's own account of stalled tasks over the last 10 seconds, threads
are the cgroup's count of tasks, open files are counted in `/proc` for the
container's processes, and the TCP counters are those of the pod's network
namespace, which all its containers share.

A watch for an alert leaves the query to Prometheus, as an alerting rule,
and lets Alertmanager tell the hub when it fires: a webhook receiver for
`POST /api/alerts` with the hub's alert token (`hub.alertToken`) as bearer
token. So nothing is polled, and the hub knows neither the address nor the
credentials of Prometheus. Without the token the hub accepts no alerts and
no watches for them. An alert meets the watches that name its `alertname`;
its labels `namespace` and `cluster`, where it has them, must be the
watch's. Its label `pod` names the pod to record; without it all pods of
the workload are recorded. Alertmanager repeats a notification while the
alert fires: one start of one alert (its fingerprint) is recorded once per
watch. If the hub or a cluster temporarily fails to record a firing, the hub
continues handling the other alerts and returns HTTP 503. Alertmanager can
retry the batch, and each watch skips firings it already recorded. This
also applies when a matching cluster has no connected agent. While it
stays offline, each retry can report a failed delivery for the whole batch.
The capture's reason is the alert's `summary` or `description`. Who
holds the alert token can make these watches record, as their creators and
only what they asked for.

For the Prometheus operator the chart can install the receiver as an
`AlertmanagerConfig` (`hub.alertmanagerConfig`), with a route that sends
every alert at once and on its own: a watch records the moment an alert
fires, not the end of the wait that gathers a group. The operator lets the
alerts go on to the other routes. An Alertmanager passes such an object
only the alerts of its own namespace unless its
`alertmanagerConfigMatcherStrategy` is `None`.

For events the agent watches the warnings about each watched pod on its
node, which the API server sends as they come; a warning that repeats is
one event whose count rises, and each rise meets the condition. Warnings
from before the watch are passed over. A pod is watched from when it is
bound to the node, so warnings about its start are told; those about its
scheduling come before that and are not.

Time and alert watches are sent to nodes only when a recording needs
a pre-trigger buffer. Otherwise the agents receive the capture tasks when
the hub fires the watch.

The hub keeps the times: it sleeps until the next time of any watch and
records all pods of the workload then, as the watch's creator. Each cluster
follows its own deadlines and watch changes, so an agent waiting to reply in
one cluster does not delay a recording in another. A time that
came while the hub was down is recorded when it starts, however late; of a
time that repeats, only the last one that came. A sensitive time watch
becomes eligible on final approval. If its time has already passed, the
scheduler then records the most recent due occurrence. Repeat intervals are whole
seconds and must fit the scheduler’s duration (at most 9,223,372,036 seconds).
The console shows whole-minute intervals in minutes and all others in seconds.
A time that cannot be
recorded, as while no agent of the cluster is connected, is tried again
every minute until it can or the watch's next time comes; one that is
refused, as when the watch's creator may no longer record there, is given
up and logged.

Any watch records at once when its creator or an administrator asks it to
(`POST /api/watches/{id}/record`, optionally with a `pod`; **Record now**
in the console): of all pods of its workload or the one named, as one of
its count. With what the watch keeps running, the files reach back before
that moment, which a capture that starts now cannot do.

Once the hub counts a trigger, it finishes creating the capture even if
the reporting connection closes or the scheduling deadline passes. After
the final capture it removes the watch and tells its agents to stop watching.

Except after a crash, the pod is alive when its capture starts: the
recordings that run over time (CPU profile, memory growth, system calls)
then show it in the state that met the condition, and a core dump is taken
of the running process.

### What reaches back before the moment

A recording that starts when the condition is met shows what follows, and
after a crash only the restarted process. Some recordings can therefore be
kept running while the watch waits, so that their files begin
`beforeSeconds` before the moment (the time frame if not given):

| Kind | Kept running | Cost while the watch waits |
| --- | --- | --- |
| `pcap` | Unless `before=false` | A `tcpdump` per watched pod and its packet headers in the agent's memory |
| `cpu` | Unless `before=false` | The profiler runs on the node: about 1 % of a CPU and some 100 MiB of the agent's memory |
| `memory` | Only with `before=true` | The same, and every page fault on the node takes a few microseconds longer |
| `strace` | Only with `before=true` | The traced process is slowed for as long as the watch waits, much if it makes many system calls; nothing else can attach to it, so such a watch takes no core dump of it |

The agent keeps the samples of a profile by the second, and the packets
and the lines of a trace with their times, and drops what is older than
the window; packets and system calls are held in memory, at most 16 MiB of
each per pod. When a pod leaves the workload, the agent stops its packet,
system call and sampled profile recordings. A replacement pod starts with
its own buffers even if it has the same name. A capture of the watch takes the seconds before it and then
the time frame after it, in one file; after a crash only the seconds
before. The agent uses the container termination time Kubernetes reports
when available, including its final second. It saves the buffered packets
and system calls before tracing a restarted process. For a trace that has ended, it keeps the final lines even if the agent read them after the reported second. A recording that is not
kept running starts with the capture, as in a capture made by hand. A watch
ends with the report of its last time; the agent goes on observing it for
its time frame and half a minute more, so that the capture which that
report starts still finds what was kept running.

Some kinds behave differently in a watch's capture:

| Kind | Triggered capture holds |
| --- | --- |
| `pcap` | The packets from before the condition was met, and unless a crash ended the pod's container those of the time frame after it, cut after their headers unless the watch was approved for `payload=true`. The agent runs `tcpdump` in every watched pod and keeps them in memory, at most 16 MiB per pod (about 150,000 packet headers), oldest dropped first |
| `logs` | After a crash: the current and the previous instance of each container, so that the crashed one is included whether or not it has restarted |

| `coredump` | After a crash: the core that the kernel wrote of the crashed process, see below |

An agent that starts or reconnects takes the pods' state at that moment as
its baseline: what happened while it was away is not recorded, and its
packet buffers start empty. Agents older than the hub take every watch for
a crash watch.

### Cores of crashed processes

The kernel hands the core of every process that dies of a fatal signal to
one program per node, named by the sysctl `kernel.core_pattern`. With
`agent.coreHandler.enabled`, the agent makes a copy of its binary in a
directory on the node (`agent.coreHandler.hostPath`) that program while it
runs, and restores the previous setting when it stops. It also raises
`kernel.core_pipe_limit` from 0 to 16, so that the kernel waits for the
handler.

- The handler keeps a core only if the process belongs to a pod of an
  approved `coredump` watch; the agent marks those pods in the directory.
  Every other core it passes on to the handler that the node had before,
  such as apport or systemd-coredump, run as the kernel would have run it:
  the agent's pattern asks the kernel for the values that the node's
  handler takes as well, and the agent's handler gives them on with the
  core. A node that wrote cores to files (a pattern without `|`) writes
  none of unwatched processes while the agent's handler is installed, and
  neither does one whose handler's values do not fit behind the agent's in
  the 127 characters of a core pattern, which the agent logs.
- A later core of the same container replaces the earlier one. The handler
  stops writing when less than 10 % of the node's disk is free, which is the
  kubelet's default eviction threshold.
- With each core the handler keeps the program's files that the core maps,
  while the crashed process and its container's files are still there
  (the kernel waits for the handler). The agent describes the core with
  them: by then the container is gone, and its next instance may not run
  yet.
- The capture that the crash triggers uploads the pod's cores and deletes
  them from the node. Until then they rest there unencrypted.
- A process can die and leave a core while its container goes on, as a
  worker that its parent starts again. The kubelet reports no crash then.
  The watch records all the same, with that core: the kernel tells the
  agent when the handler has finished a core, and if no crash's report has
  taken it ten seconds later, the agent reports it to the hub like a crash
  ("process 4711 of container web left a core dump; its container goes
  on"). Ten seconds, as nothing tells that a container will go on: it is
  what the kubelet is given to report a container that ended with its
  process, whose report then takes the core with the crash's other
  recordings. Without this the core, which the watch was approved for,
  rested on the node unread until the watch ended. Only a watch for core
  dumps records so; one for packets or logs waits for the container's
  crash.
- Of several watches for a pod, one records a core: it is set aside for
  the report before the report is sent. A report that the hub does not
  take, as that of a watch which has ended and which the agent observes a
  while longer, gives its cores back, for another watch of the pod to
  record. Cores leave the node when no watch is left that wants them.
- A process that the kernel kills for exceeding a memory limit leaves no
  core, and neither does one that exits by itself.

## Choosing without knowing

A user picks what to record from what the cluster shows, and never has to
know a name, a process ID or the syntax of a filter. The console offers
namespaces, workloads and containers as lists, and two inspections of the
chosen workload's pods. Both are answered by the pods' node agents, need the
same permission as a capture and store nothing.

- **Processes.** The programs that run in each container, with how many
  processes run them and how much memory the largest one holds, read from the
  nodes' `/proc`. A core dump or system call trace takes the container's main
  process, or with `process=<executable>` every process that runs that
  program. Arguments, environment and files are not read.
- **Traffic.** The agents record the packet headers of the pods for 5 seconds
  (at most 30, because the request stays open meanwhile) and sort them into
  flows: traffic that comes in on a port of the pod, with the number of
  peers; traffic that the pod sends to a peer's port; and traffic inside the
  pod. The opening packet of a connection decides which side serves, then
  the ports that the pod listens on, then the lower port. A peer is named if
  it is a Service or pod that the user may know: of the same namespace, or
  of any for an administrator. Every flow carries the packet filter that
  selects it. The filter for incoming traffic names only the port, because
  the peers change; the one for outgoing traffic names the peer's address
  too. The console turns ticked flows into the capture's filter. Sampling again keeps the
  current filter until the user picks a flow or edits it. If sampling fails,
  the last sample remains available. The sample
  is written to the audit log. No packets in a sample does not mean that the
  workload has no connections.

- **Profile endpoints.** An agent asks every TCP port that a pod listens on
  for the index or information page of each family of endpoints it knows,
  with a two-second limit. The agent keeps the endpoints it recognizes
  and releases each probe page as soon as it has read it. That starts no profiling. It also reads from the
  node's `/proc` whether a container runs a HotSpot JVM, which can be asked
  for its own diagnostics, and says why a JVM cannot be asked; nothing is
  written or signalled for that. It is written to the audit log.

The same inspections are MCP tools (`list_processes`, `sample_traffic`,
`find_profile_endpoints`).

### Known profile endpoints

Profiling over HTTP is a convention of some runtimes and libraries, not of
all languages. Asservat knows these:

| Served by | Recognized by | Endpoints |
| --- | --- | --- |
| Go `net/http/pprof`; libraries for other languages that serve the same paths and index, such as pprof-rs or pypprof | `/debug/pprof/` | CPU profile, heap, allocations, goroutine stacks, blocking, mutex contention, execution trace |
| C and C++ with gperftools or brpc | `/pprof/symbol` | CPU profile, heap, heap growth |
| Java with Spring Boot Actuator | `/actuator` | Thread dump; heap dump (memory, needs approval) |
| .NET with dotnet-monitor | `/info` | Trace; heap objects without contents; memory dump (needs approval) |
| A HotSpot JVM itself, without an endpoint | The process has HotSpot's `libjvm.so` loaded | Thread dump; class histogram; heap dump (memory, needs approval); flight recording for the time frame |

When two selected endpoints on one port use the same filename, the files
are named by endpoint, for example `go-cpu.pprof` and `native-cpu.pprof`.
Selecting several ports also adds the port number to each HTTP profile filename.

Because Asservat knows what each returns, only those that return memory
need approval. An endpoint outside this list can return anything, so
requesting one by `port` and `path` needs approval. The port must be a
TCP port from 1 through 65535. Applications without
such an endpoint (most Python, Node.js, Ruby and PHP services, and Java or
.NET ones without the tools above) get a CPU profile and a profile of
memory growth by sampling (`cpu` and `memory`, below); what a process holds
by allocation site, blocking and traces need the runtime's own endpoint.

### A JVM's own diagnostics

A HotSpot JVM answers diagnostic commands over a socket in its `/tmp`, the
attach mechanism that `jcmd` and `jstack` use, so a Java program needs no
Actuator. This is the one case in which Asservat writes into a workload's
container and signals its process, by the maintainer's decision
(2026-11-23). The diagnostics are requested like endpoints, with the
container in place of a port (`<container>/<endpoint>`):

| Endpoint | Command | File | Cost |
| --- | --- | --- | --- |
| `jvm-threads` | `Thread.print -l` | `jvm-threaddump.txt` | A stop of milliseconds |
| `jvm-histogram` | `GC.class_histogram` | `jvm-histogram.txt` | The JVM stops for a full collection and a walk of its heap: seconds for a heap of gigabytes |
| `jvm-heapdump` (needs approval) | `GC.heap_dump` | `jvm-heapdump.hprof` | The JVM stops as for the histogram and while it writes the dump, which takes about the size of the live heap of the container's ephemeral storage until the agent has read it |
| `jvm-recording` | `JFR.start`, then `JFR.stop` when the time frame ends or the capture is stopped | `jvm-recording.jfr`, for JDK Mission Control; its samples open in the console | The flight recorder's own while it runs, which its makers give as about 1 % of CPU time; its file is written at the end |

1. The agent tells a JVM from the node's `/proc`: a process of the
   container, its main process first, that has HotSpot's `libjvm.so`
   mapped as code, none of OpenJ9's libraries, and that handles SIGQUIT.
   Only such a process is ever signalled, because SIGQUIT ends a process
   that does not handle it. An OpenJ9 JVM (IBM Semeru), which attaches
   differently, a JVM started with `-XX:+DisableAttachMechanism` (on its
   command line or in `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`,
   `_JAVA_OPTIONS`) or with `-Xrs` are told as such and left alone.
2. If the JVM's socket (`/tmp/.java_pid<pid>`) is not there, the agent
   writes the empty marker file `/tmp/.attach_pid<pid>` into the container
   and sends the JVM SIGQUIT, which makes it open the socket. It waits for
   the socket as long as the JDK's own client does, 10 seconds, told by the
   kernel (inotify), and removes the marker. It signals once: a JVM
   that is opening its socket prints its threads at a second signal.
   Diagnostics asked at the same time take turns for this step by a lock
   (flock) on the container's `/tmp`, which writes nothing there, so that
   only the first signals. A JVM that does not find the marker
   prints its threads to its standard output instead, as at any SIGQUIT.
   The JVM keeps the socket open from then on.
3. The agent sends one of the commands above. It has no way to send
   another: not the socket's `load`, which loads an agent library into the
   JVM, nor a command that changes its flags.
4. A heap dump and a flight recording are written by the JVM itself, to a
   file in the container's `/tmp` with a name that cannot be guessed. The
   agent reads it from there and deletes it in every outcome, also when
   the capture is cancelled meanwhile. The JVM ends a recording by itself
   a minute after the time frame, should the agent be gone; that file
   then stays. The flight recorder leaves an empty directory in `/tmp`
   until the JVM ends.

The JVM takes requests only from its own user and group (JDK 8; later
versions also from root). The agent therefore starts itself again as that
user, for which it has the capabilities `SETUID` and `SETGID`; that child
has no capabilities (unless the JVM runs as root, as the agent does), is
handed the container's `/tmp` and the JVM's
process as open files, and signals the JVM itself, since the agent may not
signal other users' processes. The container's `/tmp` is opened within
the container's root (`openat2` with `RESOLVE_IN_ROOT`, Linux 5.6), so a
link there cannot lead the agent to the node's files, and neither the
socket nor the JVM's file is followed if it is a link.

This needs a `/tmp` in the container that the JVM can write: with a
read-only root file system and no volume there, the JVM cannot open its
socket. It works with HotSpot from JDK 8 on (tested with 8, 11, 17, 21
and 25); a flight recording needs a JVM that has the flight recorder
(OpenJDK 8 from update 262).

### CPU profiles by sampling

The kind `cpu` needs nothing from the application. For the time frame the
agent runs the OpenTelemetry eBPF profiler, which it contains as a library:
programs in the node's kernel take the stack of whatever runs on a CPU, 99
times per second, and unwind native code (Go, C, C++, Rust) as well as the
interpreters and virtual machines of Python, Java, Node.js, Ruby, PHP, Perl,
.NET and Erlang, without attaching to a process or loading anything into
it. The profiler samples the whole node; the agent keeps the samples of the
recorded pods' containers and drops the rest. A pod's processes are in a PID
namespace below the agent's, and the profiler is started so that it
follows that down; where its start cannot read how the namespaces nest it
is started a second time, since without that it sees no process of a pod.
It runs only while a
recording wants it. While it runs, its programs and maps in the kernel
count as the agent's memory, over 100 MiB; when the last sampled recording
ends, the agent has them and the profiler's heap released.

Each pod yields `sampled-cpu.pprof`, in pprof's format, with the process
name and ID as labels of every sample, so pprof can narrow to one process.
Interpreted and Go functions are named by the profiler. For other native
code the agent reads the names from the binaries' symbol tables in the
container; a function of a stripped binary appears as `file+0xaddress`,
except for the functions it exports.

A CPU is looked at 99 times a second. A pod that is nearly idle uses a few
milliseconds of CPU time in half a minute, which can fall between the
looks; measured, about two thirds of the samples that its CPU time would
give arrive. A recording without
a sample therefore says what the pod's processes used in that time, as the
kernel counted it ("about 30ms of CPU time in 30s"), and to record for
longer or while the pod is busy; only a pod that used nothing is told so.
A recording that found nothing to record, this one, a memory growth
recording of a pod that took no new memory, or a packet capture during
which no packet came or matched the filter, has not failed: it is completed
and says what it found, and its capture is not one with failed recordings.

### Memory growth by sampling

The kind `memory` uses the same profiler to show which code makes a pod's
memory grow. The kernel gives a process a page of memory when the process
first touches it, which is a page fault. For the time frame the profiler
takes the stack at every page fault (a probe on the kernel's
`handle_mm_fault`), and the agent keeps those of the recorded pods. Each
pod yields `sampled-memory.pprof`, which counts page faults and the bytes
they bring in, one page per fault, by the application's stack; the
kernel's own frames are left out.

This is the way to see memory from outside that costs the application
nearly nothing and works for every runtime. Tracing every `malloc` and
`free` instead (as bcc's memleak does) would also tell what is still held,
but slows a program that allocates much several times over, and misses
runtimes with their own heap such as Go and Java.

!!! warning
    The profile shows growth while it records. Memory that was taken
    before, and memory that an allocator hands out again without asking the
    kernel, cause no page fault and do not appear: a core dump shows what a
    process holds. A fault that brings in a huge page counts as one page.
    While it records, every page fault on the node takes a few microseconds
    longer, also those of other pods.

!!! note
    The node needs Linux 5.10 or later. On an older kernel the recording
    fails and says so; the other recordings of the capture are not affected.

## Evidence kinds

The agent runs standard tools from the node, so the files are in each tool's
own format and nothing is injected into the pod. The one exception is a
JVM's own diagnostics, for which a marker file is written into the
container and the JVM is signalled (see above); no code is loaded there
either:

| Kind | How | Sensitive |
| --- | --- | --- |
| `pod-state` | Kubernetes API: pod object and events for that pod UID, as kubectl prints them (without `managedFields`) | No |
| `logs` | Kubernetes API: per container, the init containers among them, since a pod that does not get past one has its reason there; `tailLines`, followed for `durationSeconds`. Of a container that has restarted the instance before the restart is recorded as well (`<container>.previous.log`): the reason for a restart stands there. With `previous` only that instance is recorded | No |
| `pcap` | `tcpdump` in the pod's network namespace; `filter`; every packet is cut after its transport header unless `payload=true`. For a live upload, the agent strips payload as the uploader reads, so filtering stops when the upload stops. The agent's own connections to the hub are left out | With `payload=true` |
| `strace` | `strace -f` on the container's main process, or on every process of `process`; buffer contents omitted unless `strings=true`. The trace rests in the agent's scratch directory and is uploaded when it is complete, so that the traced process does not wait for the way to the hub | With `strings=true` |
| `cpu` | Samples of the pod's processes by eBPF programs in the node's kernel, for `durationSeconds`; all containers of the pod | No |
| `memory` | Stacks of the pod's processes at their page faults, taken by an eBPF program in the node's kernel, for `durationSeconds`; all containers of the pod | No |
| `pprof` | HTTP GET of profile endpoints inside the pod's network namespace, all at once: `endpoints` lists known ones as `<port>/<endpoint>`; or `port` and `path` name another one. A JVM's own diagnostics, `<container>/<endpoint>` in the same list, are asked over its attach socket | For an endpoint that returns memory, and for one that Asservat does not know |
| `coredump` | `gcore` on the container's main process, or on every process of `process`; the process pauses while the core is written. gdb's description of the core, for a Go program with Delve's goroutines, is stored next to it | Yes |

When pods of one workload have different main executables for the same
container, the console offers the main process of each pod or a specific
executable for system call traces and core dumps. The form waits for the
process choices to load before accepting the request. A container with no
observed processes can still be selected by its main process, for example
to trace it on its next restart.

The main process of a container is the oldest process in the container's
cgroup whose parent is outside of it. The agent tells a container's
cgroup by the container's ID in its path, except for its own container,
whose cgroup the kernel shows it without one: there it takes the processes
whose cgroup reads like its own.

The pod overview shows an empty container state as Waiting, the Kubernetes
default. A container without a reported status appears as Unknown.

For a capture the agent asks the API server for each pod it records, and
for its events and logs where those are recorded: a few requests for
each pod of the workload on its node, all at once. Its client does not
limit them by itself, as client-go would to 5 a second, behind which the
recordings of 200 pods on one node started 40 seconds late and their logs
failed. The API server limits its clients itself, with API Priority and
Fairness.

## Looking at files in the browser

A file can be looked at in the console without downloading it. Each kind of
file gets a viewer that follows the tool people use for it, and the hub does
the reading with that tool's own engine where one exists, so the viewer
shows what the tool would show.

| File | Viewer | Read by |
| --- | --- | --- |
| Packet capture | Like Wireshark's main window: display filter with validation and field completion, packet list with the colouring rules, packet details and bytes side by side or stacked, follow stream; conversations, endpoints, protocol hierarchy and expert information, whose rows filter the list | Wireshark's `sharkd` in the hub |
| Logs | Like the log panels of Lens and the Kubernetes dashboard: numbered lines with a timestamp switch whenever the file contains timestamps, the time range in UTC, search by text or regular expression, only the matching lines, the selected line wrapped (JSON spread out). What a program writes for a terminal, colours and other control sequences, is left out of what is shown and searched; the file keeps it. The JVM's class histogram, text as well, opens in it | The browser |
| Pod object, events | Like the detail panels of Lens and the Kubernetes dashboard: properties, conditions, containers with their states, volumes; events as a table with the occurrence count and most recent observation for each series; the object as a folding JSON tree with a filter | The browser |
| System call trace | A table of calls, narrowed by system call, process, failure, duration and text, with interrupted calls joined. A call that began before the trace window shows the return and marks the missing arguments with an ellipsis. The viewer also shows the summary that `strace -c` prints, which the hub makes of the whole trace where it is larger than the viewer loads. Selecting a syscall in the summary opens the filtered calls and focuses the syscall selector. Calls found only beyond the preview are marked in the summary | The browser |
| Profile in pprof's format (`*.pprof`) | pprof's own web interface: flame graph, top, graph, peek; against a base, another profile of the same kind from the user's captures, the difference (pprof's `-diff_base`) | pprof in the hub (`dot` draws the graph) |
| JVM flight recording (`*.jfr`) | pprof's web interface, as for a profile: the hub turns what the recorder sampled into a profile with two kinds of value, where the threads ran (`samples`, of `jdk.ExecutionSample`) and where they allocated (`allocated`, of `jdk.ObjectAllocationSample` or, before JDK 16, the events about allocation buffers). The recording's other events (locks, garbage collection, I/O) are for JDK Mission Control; a recording without such samples says so instead of opening | The hub, then pprof |
| .NET trace (`*.nettrace`) | pprof's web interface, as for a profile: the hub turns the runtime's samples of the threads' stacks into a profile, with the methods' names that the trace holds. This is the view of PerfView's thread time stacks and of `dotnet-trace report`; the trace's other events are not shown | The hub, then pprof |
| Go execution trace (`trace.out`) | Go's own trace tool (`go tool trace`): goroutine analysis, the trace viewer, blocking and scheduler profiles, user tasks and regions | Go's trace tool in the hub |
| Goroutine dump, thread dump | Like the tools that analyse them (panicparse, the thread dump analysers of Java IDEs): the same stacks together with their number, by state, with search | The browser |
| Heap dump of Java (`*.hprof`) or of .NET (`*.gcdump`) | Like the first views of a heap analyser (VisualVM, Eclipse MAT, PerfView): a summary, the histogram of classes with the number and size of their objects, narrowed by name and sorted, the biggest single objects, and for Java the kinds of GC roots and the threads' stacks | The hub |
| Core dump | Like a debugger's view of a stopped program (Visual Studio Code): threads, for a Go program goroutines, call stack, the frame's variables, instructions and registers, modules, memory map | gdb, and Delve for a Go program, on the node, when the core is recorded |

The events table shows fractional seconds when Kubernetes records them and
orders observations newest first. The pod and event viewers build the folding JSON tree when its tab first opens.

The hub reads a heap dump once as a stream and counts objects by class.
A dump with zero recorded objects shows empty class and largest-object lists.
It retains summary data and metadata, including a table of Java names
indexed by the string IDs in the dump. It discards object contents. The sizes are the objects' own ("shallow"), computed as heap
analysers do; for a JVM with compressed references, which is taken to be so
when the objects lie within 32 GiB, they are the figures of the JVM's own
class histogram. What an object keeps alive ("retained size", dominators,
paths to GC roots) needs the whole object graph in memory and stays with an
analyser on the user's machine.

A .NET heap dump (gcdump) holds the objects' types and sizes without
their contents; the hub counts them per type, as `dotnet-gcdump report`
does.

A flight recording is read with Grafana's parser for it
(`github.com/grafana/jfr-parser`, the one Pyroscope takes recordings in
with), of which the hub uses the part that reads events, not the one that
makes profiles for Pyroscope.

A .NET trace is read in the format that .NET 5 to 10 write ("Nettrace"
version 4). Its samples are taken of every managed thread at an interval,
whether the thread ran or waited, so the profile shows thread time, not
CPU time; for CPU time, the sampled profile (`cpu`) is the one to take.
Frames outside of compiled .NET methods are shown as `[native code]`.

The memory dumps of .NET download only: reading their managed objects
needs the .NET SDK's tools, which would add several hundred megabytes to
the image.

A core is a memory image: without the program's executable and libraries a
debugger shows addresses, not functions. Those files are on the node while
the pod exists, and they are not evidence. So the agent has gdb describe
every core right after recording it, reading the program's files through a
process of the same container (for a crashed process, the files that the
core handler kept), and uploads the description as `<core>.analysis.json` next to
the core. The viewer shows that file; it does not browse the core's memory.
Variables appear where the program carries debug information. gdb unwinds
the stacks of Go programs poorly and knows nothing of goroutines: for a Go
program, Delve (as a library in the agent) adds the goroutines with their
state, call stacks and variables, and the viewer lists them before the
threads. It describes at most 10000 goroutines, those running on a thread
first, because the viewer reads at most 64 MiB and a goroutine takes about
4 KiB. Most Go programs in containers are built without debug information
(`-ldflags="-s -w"`), where Delve finds no goroutines. Every Go program
carries its line table, though, which names the function, file and line of
each address and the calls that the compiler inlined, and the runtime keeps
frame pointers. For such a program the agent finds the runtime's list of
goroutines by what it looks like in memory, walks their stacks and those of
the threads along the frame pointers and names the frames from the line
table (Go 1.20 and later on amd64 and arm64; inlined calls as their own
frames). These stacks have functions, files and lines, but no variables,
and the viewer says so. Where neither works, gdb's description stands
alone.

A core of a Python program shows gdb the interpreter, whose threads all
stand in its evaluation loop. What the program did is in the interpreter's
memory. pystack (in the hub's image, with a Python of its own) reads it from the
core and the interpreter's files, stripped or not: the describer adds the
interpreter's threads with their Python frames (function, file, line,
arguments and local variables) as `runtimeStacks`, and the viewer lists
them before the machine's threads, as it does goroutines. The threads
have no names: a core holds none, and pystack would give each the name of
whatever process has its number where the core is read. Other language
runtimes are added in the same form. A runtime knows its threads by
their numbers inside the container, and a core that the agent takes
numbers them as the node does: the description holds both numbers of each
thread, so that a runtime's thread is told to be the core's, and the hub
keeps them when it describes a core again.

The tools that read a runtime's stacks, pystack and dotnet-dump, are a
third of an image that has them, and every node would pull them for the
few cores of such programs. So the agent's image has neither: the agent
describes a core of a Python or .NET program with gdb and notes in the
description which runtime's stacks it awaits. The hub gets the core and
the program's files anyway. When the files have arrived, the last of a
core's uploads, it adds the awaited stacks from them and stores the
description in place of the agent's, which takes seconds for Python and up
to a minute for .NET; a viewer or `read_artifact` that opens the core
meanwhile waits for it, and after a restart of the hub the first opening
does the work. The hub decrypts the core into its work directory for this,
which so needs room for the largest such core. Where a tool fails, as
when a server does not answer, the description stays gdb's and goes on
awaiting the missing stacks. A retry preserves each runtime stack already
collected and runs only the tools for the missing stacks. The hub tries again when the core is opened ten
minutes or more after the last try. Not at every opening, as a try
decrypts the whole core and may wait minutes for a server; and not only
after the hub has started anew, as it was until Microsoft's symbol server
was seen to be down for some minutes at a time. dotnet-dump
reads cores of its own processor only: the .NET cores of a cluster of
another architecture than the hub's are described without managed stacks.

A core of a .NET program shows gdb the runtime: threads in `libcoreclr.so`
and in code that the runtime compiled, which has no symbols. dotnet-dump
(in the hub's image, with a .NET runtime of its own under `/opt/asservat-dotnet`)
reads the runtime's memory, and the describer adds the managed threads in
the same form: the methods of each stack, the source lines where the image
has the program's PDBs, and the exception that a thread holds with its
message. It gives no arguments or local variables, and of a thread's name
only what the runtime uses the thread for. The frames that the runtime
itself marks on a stack are left out. dotnet-dump reads the memory with a
helper library that belongs to each build of the runtime
(`libmscordaccore.so`) and that it loads into itself: the library's code
runs in the hub. So it is never taken from the workload's
image, though every image has it. Microsoft's symbol server has the helper
of each runtime that Microsoft built, under the build ID of that runtime's
`libcoreclr.so`: the describer sends `msdl.microsoft.com` this build ID,
follows its redirect to Azure's blob storage (`*.blob.core.windows.net`)
and keeps the download in its work directory until unused for a week.
Nothing verifies the download beyond HTTPS: Microsoft publishes no
checksum or signature for it. It is fetched only where debuginfod servers
are named, the same switch as for the other downloads, and dotnet-dump's
own asking of that server is turned off. A server that does not answer a
download, this one or one of debug information, or answers that it cannot
serve right now (429, 502, 503, 504), is asked a second time
before the download counts as failed. So is Microsoft's server when it
forbids a helper (403): it says 404 for one that it does not have, and was
seen to forbid one that it has. Microsoft's server may be silent for
four minutes, as its own client lets it, the others for ten seconds. The
assemblies and PDBs of the
image are data and are read from it. A core from gcore or the kernel does
not hold the pages of mapped files that the process did not change, which
dotnet-dump needs of the assemblies and of the runtime's libraries: the
describer gives it a copy of the core in the work directory with those
pages appended from the files, and removes the copy afterwards. While a
.NET core is described, the work directory so needs room for the core
once more and about 100 MiB; on a filesystem that shares the blocks of a
copy, as Btrfs, for the 100 MiB only. Described without
managed stacks are: a runtime that Microsoft's server does not have, as
those that distributions build from source; a program that maps no
`libcoreclr.so` because it carries the runtime in its executable
(NativeAOT, single-file programs); a core of another processor than the
hub's, whose helper is another file; and every .NET
core where no server may be asked. The helper of a runtime that was built for musl, as in Alpine
images, loads only into a tool that itself runs on musl: the hub's image
has the tool's runtime a second time for that, built for musl (under
`/opt/asservat-dotnet-musl`, about 85 MB), and the describer runs that one
when the helper asks for musl's C library.

gdb walks a stack by the unwind tables of the functions on it. musl, the C
library of Alpine images, carries none, and no frame pointers: a thread
that waits in it, as most threads of a core do, ends there for gdb, and
the program's own functions stay unseen, though the program has its
symbols. For a frame in a module without unwind tables (told by the size
of its `.eh_frame` beside its code) an unwinder in the description script
takes the first word above the stack pointer that is the address after a
call instruction as the caller's return address, and gdb walks on by the
caller's own tables (amd64 and arm64). On arm64 that word does not tell
where the caller's stack begins, which its tables count from: there the
frame pointer does, which arm64 compilers keep by default, and a caller
built without one is walked wrongly from there on. The frames found so are marked `≈`
in the viewer: a reading of the stack, most likely right, not certain.

The stacks of a stripped program in another language show
addresses unless gdb finds its debug information: with `debuginfodURLs`
(`--debuginfod-urls`) it fetches that from debuginfod servers, by default
from the elfutils project's server, which asks those of Debian, Fedora,
Arch and others, and from Ubuntu's. The describer asks the servers itself,
for the debug files of the stripped files a core maps, and gdb asks none:
gdb's own client waited minutes on a server that neither answered nor
closed. A server that does not answer within 10 seconds is not asked
again for a minute, by any core; what no server has is asked for again
after a day. The cores that an agent or the hub describes at the same time
ask together for no more than six files at a time, and for one file once:
the cores of a capture are of the same program, and a hundred of them at
once made a public server refuse.
The servers are sent the build IDs of the programs and libraries of the
cores that are described, which name compiled files and hold nothing of a
process; an installation without a way out sets the list empty. The
downloads rest in the scratch directory and are removed when unused for
a week.

No debuginfod server knows the programs of RHEL's universal base images,
Rocky, Alma, Amazon Linux 2023 or Alpine, but these publish their debug
information as packages. Where debuginfod servers are named, the describer
fetches those too, for the stripped programs and libraries of a core,
telling the distribution by the container's `/etc/os-release`. For the RPM
distributions it downloads the list of packages of the release's debug
repositories (from `cdn-ubi.redhat.com`, `dl.rockylinux.org`,
`repo.almalinux.org`, `cdn.amazonlinux.com`), which names the build IDs
that each debug package covers, looks the build IDs up in it and downloads
the packages that have them: the vendor learns the names of those
packages, no build ID. The list is asked for anew after a day. For Alpine
it reads from the container's list of installed packages which packages
own the files and asks `dl-cdn.alpinelinux.org` for the debug package
(`<origin>-dbg`) of each in its version. The debug files are unpacked with
`bsdtar` into the scratch directory, kept there until unused for a week,
and given to gdb as further debug directories. A server that does not
answer, or sends nothing more, within 10 seconds is given up, and the core
is described without. Much is not there to be found: the universal base
images' repositories and Rocky's list only the latest build of each
package, so that an image built before a library's last update finds
nothing for that library; Alpine builds debug packages for some ninety
sources only (musl, OpenSSL, Python, curl among them, not BusyBox) and
keeps the latest revision of each only. Alma and Amazon Linux keep every
build. What an image's own package manager installed is found; a program
built outside of the distribution is not.

The agent also uploads the program's files next to the core, as
`<core>.files.tar`: the executable and the libraries that the core maps
(not the data files a program may map as well), at the paths the program
saw them, with the links by which the program asks for its libraries, and
with `/etc/os-release` and Alpine's list of installed packages, by which
the debug packages are found, and for a .NET program with the managed
assemblies that the core maps and their PDBs (some 28 MiB for an ASP.NET
program). The agent follows the links of a container's
paths itself, within the container's root: the kernel would follow a link
to an absolute path on the node, and a container could so lead the agent
to the node's files (the kind of fault behind CVE-2019-14271 in `docker cp`
and CVE-2019-1002101 in `kubectl cp`). A container can also put a link in
a file's place after its path was looked at (the race of CVE-2018-15664 in
`docker cp`), so every file is opened by the kernel within the container's
root (`openat2` with `RESOLVE_IN_ROOT`, Linux 5.6) and read from what was
opened. gdb follows links as the kernel does, so it reads the program's
files through a directory of links that the agent makes for each core: one
by each name of a mapped file or a library asked for, to the file as the
agent holds it open, not to its path. The tools that read Python and
.NET stacks take paths and follow them as the kernel does: they are not in
the agent's image and run at the hub only, on the files as they were
unpacked there, which no container can exchange.
Unpacked, they are what a debugger needs to open the core where
it is downloaded to (`gdb -iex 'set sysroot <dir>' <dir>/<program> <core>`;
with `-iex` gdb knows the directory before it reads the core, and does
not first warn of every library it misses). The console says so at the
archive, and the README where it shows the downloads.
The hub unpacks such an archive, which a cluster's agent sent and is not
trusted, with every name followed within the directory it unpacks into
(Go's `os.Root`): links of the archive cannot lead a later entry out of
it. The tools the hub starts take no code from its work directory.

A file's own word of its sizes is not taken for memory: the hub reads a
heap dump's records as their bytes arrive, holds at most 256 MiB of a
profile or a core's description in memory (also of a compressed profile
as it unpacks) and tells the reader to download what is larger. When reading
a profile or core description into memory, the hub sizes the decryption
destination from the byte count it recorded at upload. What it
had decrypted into its work directory goes when it starts, in case it was
killed with files open.

They also let the hub describe a core again: a description names the
version of the describer that made it, and when the viewer opens a core
whose description is from an older one, the hub describes it anew from the
stored core and files, in its work directory, and stores the new
description in place of the old. That can take a minute or more with
debug information to download: the answer to the viewer begins with a
space for every beat of the hub's streams, so that a proxy keeps waiting,
and the work goes on if the viewer is closed. If the evidence store cannot
read the program files, opening the core again retries the read. A capture from before the files were
kept stays as it was described, and the viewer says so. A trace of
system calls, which is text and large, is with `summary` returned as the
viewer's summary: what `strace -c` prints. A call with a long argument
contributes its failure and duration even when the result spans two read
buffers. The hub summarizes ordinary lines directly from the read buffer
and reuses scratch space for longer lines. For the binary
files that have a viewer in the hub, MCP's `read_artifact` returns what the
viewer shows, as text: a core, by its own name or its description's, as
why the process stopped, then the stacks of its program as its runtime
sees them, those with the same state and stack told once with their
number, then the machine's threads, and not the memory map, which is most
of a description; a profile, a .NET trace and a flight recording as pprof's list of the
60 functions with the most weight, a heap dump as its 60 largest classes,
its biggest objects and its threads' stacks, a packet capture as its
protocols, conversations and Wireshark's expert information, or with a
display filter as the packets that match; where none does and the capture
was recorded without payload, the answer says that a filter on what
packets carry finds nothing in headers alone. The viewers that read in
the browser fetch the file like a download and read at most 64 MiB of it,
because the text and an index of its lines stay in the browser's memory.
The viewer decodes UTF-8 as chunks arrive, including characters that span chunks.
A file of exactly 64 MiB is shown in full. For larger files, the text
preview ends at that byte boundary. Scrolling viewers draw rows for the browser
viewport even while their stylesheet is loading. If a recording has more rows
than the browser can represent at full height, its scrollbar still reaches
the entire list and a link opens the requested row.

What the pages show of a capture comes from workloads and from the
clusters' agents and is not trusted: every value is written into a page
as text, numbers and states included, a viewer takes only an ID for the
capture it is asked for, and the hub takes from an agent only the states
there are, for the recordings the capture has. The end-to-end run's
browser check feeds the pages values that carry script and fails when
any runs. As a second line the pages tell the browser to run scripts
from the hub's own files only (a content security policy without
`unsafe-inline` for scripts), so the console's script is a file and no
page carries script in its markup.

Selecting a JSON log line indents it when doing so preserves its contents.
If serialization would round a number or discard a repeated key, the viewer
shows the original message.

A viewer's address names the spot it shows (the packet and display filter,
the log line, the trace entry, the stack, the heap histogram’s filter and sort,
the base of a comparison), so a
copied link leads there. A log or system call trace ignores an invalid row
number and uses the moment in the link if one is given. Logs, packets and system calls of a capture share
a clock: for a selected line, packet, call or event, the page offers the
capture's other such files at that moment, and each opens at the first
entry from then on. Moment links preserve the recorded fractional second
up to nanoseconds, including when several entries fall within one millisecond.
A system call trace takes its date from the start of the pod's recording.
Older captures without that field use the request date.
The file's name in the viewer's bar is the choice among the capture's files
that have a viewer. A JVM class histogram is available there only. Its rows
carry no timestamps.

Changing a packet filter keeps the details and copied link tied to a packet
in the new list, even if a previous request is still in flight.

The profile viewer lists comparison bases from recent captures while the profile
opens. The reader can load older captures a page at a time. An open
comparison closes when either input capture is deleted or the viewer loses
access to it because sharing ends.

When opening one file, the hub reads the capture metadata needed to check
access and interpret the recording, and the record for that file. Looking up
one file does not enumerate the capture's other files or pod tasks.

A packet capture or a profile is not sent to the browser. It is opened as a
**view**.
Navigating away from a tool-backed viewer releases its stream and tool.
Returning with Back reopens the file at its URL. The browser opens it with an event stream; the view lives as long as that stream, so nothing has to guess when somebody
stopped looking, and it ends early when the capture is deleted or its
retention ends. The viewer's questions about the file go to the view and
only its opener may ask them. For a packet capture, the hub decrypts the
file into its work directory (`--work-dir`, an `emptyDir` in the chart),
starts one `sharkd` for the view, and removes the file's name as soon as
`sharkd` has it open. Of `sharkd`'s requests, the hub passes on those that
read the loaded capture and no others; of its statistics, those that count
packets. A profile is parsed in the hub's
memory by pprof's library, which hands the hub the pages of its web
interface; the view serves them, except those that write pprof's settings
or read the profiled program's binary. Go's trace tool is no library: the
hub builds it from the toolchain's source (`cmd/trace`) into the image,
runs one for the view on a loopback port, and passes its pages on. The tool
writes its links from the root of its own server, so the hub rewrites them
to the view's pages. It reads the whole trace into memory; the decrypted
file is removed once it serves. If the viewer cannot finish opening the result, it closes the stream and offers to reopen the file.

## Look

An Asservat is a piece of evidence in custody. The mark is the yellow
numbered marker that is set next to evidence, and marker yellow is the one
loud colour: it means "recorded here" and the next step to take. Every
capture has a number, counted up per installation, shown on such a marker:
outlined while the capture holds no files, filled once it does. Headings,
numbers and states are set in Barlow Condensed capitals, text in IBM Plex
Sans, hashes, sizes and filters in IBM Plex Mono; the hub serves the fonts
itself (`/assets/`), so the console fetches nothing from elsewhere. The
look covers the console and the viewers, and a viewer is the console's
page with a file on it. Every page has the same bar, in the theme of the
system, none dark by itself. Under the bar every viewer has the same rows:
the views of the file with the count of what is shown at their right end,
then what narrows the list, the search first, then the file. A list is
rows of one height under small capital headings, as in the console's
tables, and what is selected is marker yellow. A view that is read like a
page, as a pod's state or a heap dump's summary, is a sheet on the ground
as a capture is in the console's list. A viewer keeps the panes of the tool
that people know for its kind of file (Wireshark's three, a debugger's
threads and stack beside a frame) and every colour that tells something:
Wireshark's colouring rules colour the packets, its display filter is
green or red, its expert severities have their colours, a log's levels
colour the line's text, a warning event is tinted. Colour that only
decorated is gone. A viewer shows its capture's number on a marker beside the file's
name. The pages that pprof and Go's trace tool draw themselves keep their
layout and the colours of their graphs, and are light in either theme; the
hub adds a stylesheet to them that sets them in Asservat's type and gives
pprof's bar the look of a viewer's row. pprof draws a function's box as
wide as its share, so that a small one cannot hold its name: the row above
its page says how the name is read (point at the box) and how the box is
made wide (click it), which pprof itself does not say.

When the hub accepts a new capture or watch, the console leaves the form
and opens its list. If the list cannot be refreshed, it confirms creation
and shows the refresh error there.

After creating a capture, the console refreshes its capture list directly.
When refreshing both lists, the console reports a watch-list error and still
loads captures. A capture recorded by a watch says so without claiming whether the
watch is still active until its status can be read again.

The list of captures shows one line per capture: its number, state, what
was recorded and why, where, when and by whom. Times in the console are
those of the reader's clock, and say on request what they are in UTC, in
which the recorded files say theirs. It is loaded a page at a
time, the newest first. The first page of captures or audit entries starts
at the newest stored record, irrespective of the hub clock. Captures created at the same instant are ordered
by descending capture number, so each appears once across pages. Its search asks the hub (`GET /api/captures?q=`),
which looks through all captures that the user may see and not through the
pages that are loaded: every word has to be found, in the number, cluster,
namespace, workload, requester, reason, state (including the displayed
“Awaiting approval”), a kind of evidence by its
ID or by the name the console shows it under, or a pod. That is a scan of
the table, which holds what the retention leaves: 5,000 captures are
searched in under a tenth of a second in a local test with three pods per capture.
The hub assembles each capture’s searchable text once and matches all the words literally against it. The console shows results and errors
for the latest search. The same holds for those in
progress and those that have ended (`state=active`, `state=done`): the hub
tells them apart, among all captures. How many are in progress, the number
beside "Captures", is the hub's count of all that the user sees
(`GET /api/captures/progress`). The console refreshes this count when capture
data changes. Searching, filtering and paging only request the matching captures.
For the active count and state-filtered lists, the hub asks the clusters for
permission only in namespaces with shared captures matching the requested state.
Within two days of the
end of its retention the line says when its files are deleted, which is a
working day's notice to download them or have the capture kept; a kept
capture's line says until when. It lists the newest 50 and
more on request, and a find box narrows it by any of those words. An open
capture shows each pod with its recordings in the order they were asked
for, each with what it was asked with in words ("CPU profile and Heap on
port 6060", "full packets", "the last 200 lines") and not as the request
names it, and under each recording the files it made, with their full names,
what each file is, its size, and the ways to it: **Open** where a viewer
exists, and **Download**; a file's name leads to the file as well. Once
the capture has ended, the pods on which a recording failed stand first,
so that among a hundred they are not looked for. A
download that broke off is taken up where it stopped: the hub sends the
rest of a file from the byte a client names (`Range: bytes=<n>-`, as
`curl -C -` and browsers send it) and names the file's checksum as its
`ETag`, so that a client knows it is the same file. If the requested range starts at or beyond the end,
the hub returns HTTP 416 with the current size. The error carries no attachment
filename or evidence checksum and creates no download audit entry. A stored file is read
from its beginning for that, since it is encrypted piece after piece; what
is left out costs the hub time and the connection nothing. A
capture with several files also goes home in one piece
(`GET /api/captures/{id}/archive`): a tar of the files as they are, in a
directory that names the capture, with the list of their checksums
(`sha256sum -c SHA256SUMS`), for whoever may download each of them and
recorded once in the audit log. The hub reads the file metadata together,
then streams the evidence in filename order. It reads a core description’s
metadata again on reaching it, since a viewer can replace it while the core streams. A `HEAD` request for either download returns
the headers without decrypting the evidence or building a tar. The audit log
records an authorized header request as `artifact.headers` or `capture.headers`.
Earlier entries do not distinguish header requests from downloads. For a single
file the hub checks that the store can open it before returning download
headers. If a restored bucket is missing the object, the client receives an
HTTP error and the hub logs the storage error. If a capture or audit link has an invalid
percent escape, the console opens the captures list. A capture
has an address of its own, `/#capture=<id>`, under which the list opens it
and brings it into sight. When a link clears a search or state filter, it
starts at the newest page of the unfiltered list. To reach an older capture, the console reads
each page once until it finds the capture, reaches the end, or the operator leaves the link. Loading older
captures appends the next page. A live refresh still updates all visible pages. On a reload
or a return from a viewer, the capture list restores the tab’s search,
state filter and number of loaded pages before restoring its scroll position. The number
of a file's capture in its viewer leads there. The audit log's page names what an
entry is about as a link while it is there, the capture and the file that
was opened or downloaded, and writes a request as a sentence ("CPU profile
for 30 s · Deployment/api in prod / payments") and not as the fields it
was sent with. A capture of more than five pods shows a line
for each pod instead, which says how each recording went on it and how
much it left, and opens the pod's files: with all of them open, a capture
of 200 pods was a page of 55,000 pixels. The hub tells which recording a file is from by
the name the agent gave it; the files of a profile endpoint are named by
the application and are those that remain. Deleting a capture that holds
files asks first.

## Permissions

- A user is identified by a name and groups, from a static token or an OIDC ID
  token. These are the subjects that the clusters' RBAC knows.
  The token sign-in form distinguishes a refused token from a hub or gateway
  failure while checking it.
- A browser signs in at the OIDC issuer (authorization code flow with PKCE). The
  hub asks the issuer what it serves when that is needed, not as a condition
  of its start: while the issuer is away the hub runs, for those who sign
  in with a token of its own and for the agents, signing in through the
  issuer says that it cannot be reached, and it works again when the issuer
  answers, without a restart. Argo CD and Grafana do the same. A sign-in
  that does not go through ends at the sign-in page, which says what was
  the matter: that the issuer cannot be reached, that it refused, that the
  sign-in was not begun in this browser, or that its answer was not
  accepted. The address names which by one of those words, for which the
  page has its sentences; a text in the address is not shown, and the hub's
  log has the whole of it.
  The hub verifies the ID token and keeps the name and groups in a session
  cookie that it signs with a key derived from the master key. The session
  lasts 12 hours, so the groups are at most that old. Signing out ends
  that session and not the one at the issuer: whoever presses the sign-in
  button again on that browser is signed in without being asked, for as
  long as the issuer's session lasts. Ending it there as well (OIDC's
  RP-initiated logout) was looked into on 2026-11-29 and not built: it
  takes keeping the ID token for the hint and a further address to
  register at the issuer, and Argo CD and Grafana end theirs only where a
  logout address is configured. The sign-in page says so after signing
  out, and where the issuer names the place to end its session
  (`end_session_endpoint`) the words lead there: a plain link with the
  client's ID, without hint or return address, so nothing is kept or
  registered for it and the issuer asks its user before it ends the
  session. A watch records
  for its requester for as long as it waits. For a user of the hub's own
  list it does so with the groups the list gives them at that moment, and
  not at all once they are off the list. For a user of an identity
  provider the hub knows only the groups their token named when they made
  the watch: the watch of someone who has left a group there is to be
  deleted, or the group's rights in Kubernetes taken.
- Captures are owned by name, and the names go to the clusters as they
  are. The claim that names a user must therefore be one that the issuer
  keeps unique and that users cannot choose. A name or a group that begins
  with `system:` is Kubernetes's own (`system:masters` may do everything)
  and is not taken from a token: such a user is refused, such a group left
  out.
- The console and the MCP tools offer namespaces, workloads and containers
  from the cluster; nothing of that is typed. A user is offered the
  namespaces in which they may capture. Where there are several to choose
  from, the console chooses none: its form begins without a namespace and
  a workload, as the first of a list is one click away from a request
  nobody meant. If the user changes a cluster, namespace or workload while
  its choices are loading, the form ignores the previous target’s reply.
  If the selected cluster disappears while the console is disconnected,
  reconnecting refreshes the form’s choices from the available clusters.
  If a saved cluster, namespace or workload has disappeared, reopening the
  draft keeps its settings and returns to the target step for review.
  What a condition of a watch asks for, such as the pattern
  of a log line, stands at the chosen condition and comes into sight with
  it, and the cursor goes to a field that was left empty. What is entered
  is kept for the browser's session and put back when the page is loaded
  anew, as when a phone puts the page away, until the request is sent or
  its user signs out. The form accepts edits once its initial choices and
  draft have loaded. The form restores the chosen process, profile port and
  profile endpoints after it discovers what the workload still offers.
  When a process or profile lookup fails, reselecting the recording retries
  it for the same workload. The retry keeps a selected process if it is
  still offered and preserves a custom profile path. Successful lookups are reused. Where there is
  no namespace, the console
  says so in the first step of a new capture, names the right that is
  missing (`pods/exec`) and does not go on to the next step.
- A user may list and capture the workloads of a namespace if a
  `SubjectAccessReview` in that cluster allows them to create `pods/exec` in
  the namespace. Exec already exposes memory, files and traffic of a pod, so
  capturing grants nothing new, and permissions stay in Kubernetes RBAC.
- Members of the administrator groups may capture everywhere, approve or deny
  sensitive captures, manage clusters and read the audit log.
- Approving is a right of its own, and the cluster's RBAC gives it as it
  gives capturing: a user may approve and deny the requests for a namespace
  if a `SubjectAccessReview` in that cluster allows them the verb `approve`
  on `captures` of the group `asservat.io` there. No such resource exists;
  RBAC answers for whatever a role names, so a Role and a RoleBinding in
  the namespace are all it takes, and nothing is installed into the
  cluster. So a team's lead or a data owner can decide for their
  namespaces without being an administrator. Who may approve is shown the
  requests from other people that wait there (`GET /api/approvals`: who asks, for what and
  why) and sees such a request until it is decided; what is recorded is
  not theirs, and with the decision the capture is gone for them. The console
  ignores older replies when refreshing the list of pending approvals. If
  that list cannot load, it hides the old controls and shows the error. A
  successful refresh restores the current list. Their
  approvals and administrators' count alike where several are needed. Only
  the approval that queues the capture sends its tasks. The hub finishes
  dispatch after that decision commits even if the approver disconnects. If
  a reconnecting node has already started a task, the hub sends the tasks
  that are still queued to their nodes. A
  burst of namespace checks can fill an agent’s command queue. The list waits
  for queue space within its five-second permission budget and keeps the agent
  connected. A cluster whose agents do not answer lets nobody but administrators
  approve.
- A request that waits says whom to ask. The hub tells nobody outside
  itself that one waits (no mail, no chat), so the console names who may
  approve it as far as the hub knows them by name: the administrator
  groups (`approverGroups` of `/api/me`), and whoever the cluster lets
  approve in the namespace. The hub's figures say how many requests
  wait and for how long the oldest has (`asservat_approvals_waiting`,
  `asservat_approvals_waiting_oldest_seconds`), so the installation's own
  alerting can tell those who approve.
- Who denies a request may say why (`{"reason": "..."}` with the denial of
  a capture or a watch; the console asks for it). The requester reads it
  with the denied request, next to who denied it, and the audit log keeps
  it. Without it a requester learned that the answer was no and nothing
  more.
- What the console says is also heard: every place where it says that
  something went wrong is announced to assistive technology as an alert,
  what it confirms as a status, and a file's viewer has the file's name
  for its heading and announces why a file did not open. Text meets WCAG
  AA contrast in both themes, and everything is reached by keyboard, with
  a ring around where the keyboard stands, also around a viewer's pane
  that is moved in with the arrow keys. The
  keyboard goes on where a key press led to: at the form's heading after
  the button that opens it, at a step's name after "Next" and "Back", and
  at the new capture after the request is sent, which is also what a
  screen reader then says. A watch-list refresh keeps focus on the same action
  or capture link of the same watch. If that control disappears, focus moves
  to the Watches heading. In the namespace approval list, focus stays on the
  same request and decision across refreshes. If the decision disappears,
  focus moves to the capture search field. The
  console's pages and the viewers pass axe-core's rules for WCAG 2.1 A and
  AA and its best practices, in both themes; that is a check by rule, not
  a reading with a screen reader.
- What the console asks before it acts (why a request is denied, for how
  long and why a capture is kept, whether to delete) it asks in a dialog
  of its own, which says what will happen and does not go on without what
  is required. A question before something is deleted starts with the
  keyboard at "Cancel", as the ARIA Authoring Practices advise for what
  cannot be undone: a second Enter deletes nothing. The browser's own
  question boxes are not used.
- Nobody approves their own request, unless the installation allows it to
  its administrators (`hub.allowSelfApproval`, for a single administrator). Where it
  does, an administrator's sensitive requests and watches start without a
  separate approval and are recorded as approved by themselves. The capture
  and watch lists show the administrator an Approve button only when they
  can give that approval.
- With `hub.approvals` above 1 a request that needs approval needs that
  many, each of another person and none of the requester. It stays
  `PendingApproval`, with the names of those who approved so far
  (`approvals`), until the last approves; `approver` then names them all.
  The requester's line in the list says how far it is ("1 of 2 approvals:
  carol"), and who has approved keeps seeing it wait among what awaits
  them, without a decision left to make, so that both know whom to ask.
  One refusal denies it. Where an administrator may approve their own
  requests, theirs counts as the first, and the request waits for the
  others. A watch is approved the same way, once, for all its captures,
  and refused by whoever may approve it (`POST /api/watches/{id}/deny`):
  a refused watch watches nothing and stays in its requester's list,
  with who refused it and why (`deniedBy`, `deniedReason`), until it is
  deleted; the audit log says who refused it and what it was. Once approved it runs, and ends by being deleted.
- With `hub.requireReason` a request that needs approval must say why it
  is made, an administrator's own as well: the approver decides by the
  reason, and the audit log keeps it with the request. Requests that need
  no approval need none.
- A capture and its files are visible to its requester and to administrators.
  Its requester, or an administrator, can share it: it is then also there,
  to look at and to download, for everyone who may capture in its
  namespace, which the cluster's RBAC tells at every access as it does for
  a new capture. Nobody else learns that it exists, and only its requester
  and administrators change, stop or delete it. A sharing change and its
  audit entry commit together.
  The audit log also records every file that a colleague opens. If deletion
  wins a race with a sharing request, the request returns 404 and the audit
  log contains no sharing entry for it. What a colleague has open
  closes when the sharing ends. The capture list and its active count allow
  five seconds for cluster permission checks. If a cluster does not answer,
  users still see their own captures and shared captures from namespaces
  whose checks succeeded. The hint that the hub sends every signed-in
  browser when something changed names no capture.

## Security

- **Threat model.** Operators keep everyone who is not an Asservat
  administrator out of the Asservat namespaces. Whoever can write there, and
  any cluster administrator, is trusted.
- **Clusters** are configuration of the hub (`hub.clusters`: a name and a
  join token each), like its users. Nothing registers a cluster at run time.
- **Agents** authenticate with their cluster's join token. For a report or a file of a pod the hub reads the capture's request and state and whether the pod is one of its tasks, nothing of its other pods, so that a capture costs the hub by its pods and not by their square. A token can upload files for the pods of open captures of its
  own cluster, report their status and answer queries about that cluster,
  and nothing else. Use HTTPS between clusters.
- **Evidence at rest** is encrypted by the hub: AES-256-GCM in 64 KiB chunks
  with a random key per file, wrapped by the master key from the hub's Secret.
  The hub sizes its encrypted output buffer from the first chunk it writes
  and its decryption buffer from the chunks it reads. Each buffer is reused
  for the rest of the file when it fits.
  Losing the master key loses the evidence.
- **Evidence on its way.** What the hub answers about evidence, and the
  files themselves, carry `Cache-Control: no-store`: a browser's cache on
  a shared computer and a proxy between keep none of it (OWASP REST
  Security Cheat Sheet, for responses with sensitive data). The cookie in
  which the console hands its token to downloads and event streams, which
  cannot send a header, is `SameSite=Strict` and, over https, `Secure`
  (OWASP Session Management Cheat Sheet).
- **Audit.** Requests, watches and the captures they
  trigger, approvals, denials, stops, cancellations, deletions, expiries and
  every download and every file opened in a viewer are recorded with the
  actor. Administrators read the log on the console's audit log page,
  newest first, or from `GET /api/audit`. "Opened in a viewer" is recorded
  where the hub opens the file and hands the browser what it asks for
  (packets, a profile, a heap dump, the summary of a trace). A text file
  (a log, a pod's state, stacks, the calls of a trace, the description of
  a core dump) is read whole by the browser that shows it, and is recorded
  as a download, which it is. A system call trace is recorded as both: its
  calls are read whole, its summary is made by the hub. The record does
  not depend on what the browser says it does with the file. An auditor's
  questions are about
  one capture or one person: the log is narrowed to either (`capture` and
  `actor` of the request; on the page from an open capture's "Audit log of
  this capture" and from a name in the log), and says what it is narrowed
  to. Changing the filter clears the old rows and their pagination cursor
  before loading the new results. When loading older entries, the console appends them only if they
  continue from the oldest entry still displayed. A delayed refresh cannot
  replace newer audit entries already shown by a live update. New and older
  entries are inserted around the displayed rows so keyboard focus stays on
  the audit entry being read. The page follows what happens:
  the hub hints at every entry on the console's stream of events, and the
  new entries go on top, until **Pause** holds the list still to be read;
  it then says how many wait. When the entire newest page is new, it
  shows the page size as a lower bound. With `hub.auditToLog`
  (`--audit-to-log`) the hub also writes each entry to its standard output
  as a line of JSON, for the cluster's log collector to carry to a SIEM:
  the hub is given no address or credentials of one, and connects to none.
  It is off unless set, as it puts the names of people, workloads and files
  into the cluster's logs.
- A file that is open in a viewer rests decrypted in the hub's work
  directory until the program that reads it has opened it, and in that
  program's memory while the view lasts. If the viewer closes during preparation,
  the hub stops decrypting the file at the next chunk. The program (`sharkd` for packet
  captures) parses recorded traffic inside the hub's container. A profile
  is only ever decrypted into the hub's memory, and so is a heap dump, as
  a stream of which the hub keeps the counts per class.
- A core file rests unencrypted on the node until its upload ends, then it
  is deleted: in the agent's scratch volume, or for a crashed process in the
  core handler's directory.

## Mechanisms

- **No polling.** The hub pushes commands on the agents' open streams and
  change hints to browsers over Server-Sent Events. Agents learn of crashes
  from a Kubernetes watch. The retention loop finds its next wakeup before reading the captures
  due for deletion, so expiries between the reads still wake the loop.
- **Streams through proxies.** A proxy in front of the hub ends a connection
  that stays silent (HAProxy after 50 seconds by default, nginx and cloud
  load balancers after 60). The hub therefore writes a line every 20
  seconds into each open stream that has nothing to say: an empty comment
  into an event stream, a command that asks for nothing to an agent.
- **Metrics.** With `hub.metrics.enabled` the hub serves its own figures
  for Prometheus at `/metrics` on a port of its own, which the ingress does
  not reach and which asks for no sign-in: the agents connected per
  cluster, captures by state, watches, the stored evidence and the files
  open in viewers. They are counted when they are asked for and name
  clusters and states, no workload, namespace or person. A cluster with
  fewer agents connected than it has nodes is what to alert on: it shows
  otherwise only when evidence is wanted. Agents serve nothing.
- **Values.** The chart has a schema of its values
  (`values.schema.json`): a key it does not know, as one that is
  misspelled, and a value of the wrong kind are refused by `helm install`
  and `helm upgrade`, where they were ignored or failed only when the hub
  started. A new value gets its entry there with its default; `helm lint`
  fails without it.
- **Versions.** The binary knows the commit it was built from. An agent
  tells the hub when it connects, the hub lists it with the cluster's
  nodes (`versions` of `GET /api/clusters`) and says its own (`version` of
  `/api/me`), and the console marks an agent that runs something else:
  the hub's cluster is upgraded first and the others after it, each on
  its own. A binary that was built without it, as in development, says
  nothing and marks nothing.
- **One hub replica.** Connected agents and event streams are in memory.
  Captures, approvals and queued tasks are in PostgreSQL and survive a restart;
  agents reconnect by themselves. A task that ends while the hub is away,
  as during an upgrade, reports its result when its agent's stream to the
  hub is open again, and counts as running until then. A file that rests
  on the node, as a core or a trace that was set aside does, is uploaded
  again from its beginning then. If the hub already stored it and its reply was
  lost, it acknowledges the repeat upload. Different bytes under the same name
  are refused and the original file stays available. An interrupted transfer
  that reports a read error leaves no partial evidence. This includes a pod
  log stream that breaks between Kubernetes and the agent before its recording
  window ends. If storage refuses a
  file, the hub reports that failure even while the recording is quiet. What a
  tool writes while it runs (packets, a profile from an endpoint) cannot be
  read again. If uploading that stream fails, the agent interrupts the recording
  tool and reports the upload error, even if the tool has gone quiet. A hub that is told to
  stop therefore ends the running captures as a user's stop does and waits
  for connected agents to finish sending their files, including when a user
  already asked the capture to stop. If the shutdown stop was sent but its
  audit entry could not be saved, the hub logs the error and still waits
  for those agents. Once only tasks on disconnected nodes
  remain, shutdown can finish as soon as the active uploads are done. It waits up to 20 seconds of the 30 that
  Kubernetes gives it, so that they keep what they recorded. Only a hub
  that is killed cuts such an upload off; it is then lost, and its
  recording is reported as failed.
- **The agent's own traffic.** An agent dials the hub from the source ports
  61000 to 61063, above Linux's default range for outgoing connections, and
  every packet capture, packet buffer and traffic sample leaves TCP on
  those ports out. A capture of a pod through which the agent's connection
  passes (the hub's pod, a pod on the host's network) would otherwise
  record its own upload.
- **Limits.** `read_artifact` over MCP returns 64 KiB of a text file per
  call. Continue at the returned `nextOffset` until it equals `size`. A UTF-8
  character split by the byte boundary appears whole on the following page,
  which can include up to three bytes from the preceding range. A negative byte offset starts at zero. An offset at or past the end uses the stored size and returns
  an empty page at the file size. Summaries return up to 60 functions of a
  profile, classes of a heap dump or packets and conversations of a packet
  capture, so that a result fits a model's context. A watch's packet buffer is 16 MiB per pod
  because it lives in the agent's memory. A capture's duration is what the
  user requests. There are no other built-in limits; add one only with a
  measured reason.

## Not built yet

What use of Asservat shows to be missing goes here, in rough order of
value.

No known gaps are listed at present.

## Decided against (maintainer, 2026-11-25)

These were looked into and are not to be built unless the maintainer asks
for them again:

- What a process holds in memory by allocation site, for applications that
  serve no profile endpoint. Looked into on 2026-11-24 and not built, for
  want of a way that pays: a Go program records its allocations by itself
  only where it links the runtime's memory profile, which the linker turns
  off in programs that never ask for it, the ones without an endpoint among
  them (`runtime.disableMemoryProfiling`); the profiler's own heap probe
  needs probe points in the allocator that applications do not carry; and
  following every `malloc` and `free` of a process from the kernel slows
  programs that allocate much and needs kernel programs of Asservat's own.
  What there is instead: memory growth by sampling for every language, the
  heap dump and class histogram of a JVM, and the heap profile of a Go
  program that does serve an endpoint.
- Several hub replicas. An agent holds one stream to one hub, and a view of
  a file lives in the hub that opened it, so replicas would have to pass
  requests on to one another. Against that stands what one hub costs: a
  restart, as in every upgrade, takes it away for some seconds (four,
  measured on a three-node cluster), captures, watches and queued tasks are
  in PostgreSQL and survive it, a recording that ends meanwhile reports when
  the hub is back, and agents return within seconds.
