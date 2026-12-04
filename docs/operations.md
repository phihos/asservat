# Operating Asservat

## Overview

This guide covers what you need to run Asservat beyond the install steps in the
[README](../README.md): what to back up, how to upgrade, how much the
components use, and where to look when something does not work. The
[design](./design.md) explains why things work the way they do.

## What to back up

An installation keeps its state in three places. You need all three to restore
evidence.

| What | Where | What is lost without it |
| --- | --- | --- |
| The master key | Secret `<release>-hub`, key `master-key` | Every stored file. Each file is encrypted with its own key, and those keys are wrapped with the master key. |
| The database | The chart's PostgreSQL (`<release>-postgres`), or your own (`hub.database.existingSecret`) | Captures, watches, approvals, the index of files and the audit log. |
| The evidence | The hub's volume (`hub.storage.size`), or your S3 bucket (`hub.storage.s3`) | The recorded files themselves. |

!!! warning
    Back up the master key when you install, and keep it apart from the
    evidence. The chart creates it once and keeps it across upgrades and
    `helm uninstall` (`helm.sh/resource-policy: keep`), but nothing can
    recreate it. Evidence without its master key cannot be read by anyone.

!!! warning
    The chart keeps the master key and the database password by looking
    them up in the cluster when it renders. Tools that render without a
    cluster (`helm template | kubectl apply`, Argo CD) get new ones at
    every render: applying that replaces the master key, and the stored
    evidence can no longer be read. Install and upgrade with `helm`
    itself, or keep the Secret out of what such a tool applies.

Save the master key in a private backup directory. Replace the previous copy only
after Kubernetes returns a nonempty key and the new file has been written:

```sh
(
  backup=$(mktemp ./master-key.b64.XXXXXX) || exit 1
  trap 'rm -f "$backup"' 0
  kubectl -n <namespace> get secret <release>-hub -o jsonpath='{.data.master-key}' > "$backup" &&
    test -s "$backup" &&
    mv "$backup" master-key.b64
)
```

### Take a consistent backup

The database dump sets the recovery point. A capture recorded later is outside
that backup. If retention, an operator, or a new core description removes a
blob between the dump and the evidence copy, the restored database can list
a file that the backup cannot supply.

Start each backup attempt in a new directory on the backup host. Retain the
saved master key for restore along with the
previous verified dump and its matching evidence snapshot or archive until
you have checked the new set. If a command fails, discard the incomplete
set and retry in a fresh directory.

```sh
backup_dir=$(mktemp -d ./asservat-backup.XXXXXXXX) && cd "$backup_dir"
```

Continue in that directory only if the command succeeded. The export
commands below refuse to overwrite an existing dump or archive.

For a consistent recovery point, schedule a maintenance window, finish active
recordings, then stop the hub and wait for its pod to exit:

```sh
kubectl -n <namespace> scale deploy/<release>-hub --replicas=0
kubectl -n <namespace> wait --for=delete pod -l app.kubernetes.io/instance=<release>,app.kubernetes.io/component=hub --timeout=60s
```

With the hub stopped, dump PostgreSQL. For the chart's database:

```sh
(set -C
  kubectl -n <namespace> exec <release>-postgres-0 -- pg_dump -U asservat asservat > asservat.sql
)
```

Take a backup of PVC `<release>-evidence` with your volume backup tool, or
back up the evidence bucket if using S3. Keep the hub stopped until the dump
has finished and the evidence snapshot's recovery point is fixed. With a
file-by-file copy, wait for the copy to finish. Then resume service:

```sh
kubectl -n <namespace> scale deploy/<release>-hub --replicas=1
kubectl -n <namespace> rollout status deploy/<release>-hub
```

If taking a **live** volume backup, run the dump first, then copy the files
from the running hub. This method needs the completeness check below:

```sh
(set -C
  kubectl -n <namespace> exec deploy/<release>-hub -- bash -o pipefail -c 'cd /data && find . -maxdepth 1 -type f -printf "%f\0" | tar -cf - --null -T -' > evidence.tar
)
```

Restore the SQL dump into a disposable database. For the tar produced above,
run the following on the backup host with `PGDATABASE` pointing to that
restored database. Each line in `missing-blobs` is an indexed file absent
from the archive. If any are missing, take a fresh backup during a maintenance
window. Keep `indexed-blobs` with its matching dump and archive for restore.
An archive can contain files created after the dump. Those files have no
capture or retention deadline in the recovered database.

```sh
export LC_ALL=C
psql -XAt -v ON_ERROR_STOP=1 -c 'SELECT DISTINCT blob FROM artifacts' > indexed-blobs &&
  sort -u -o indexed-blobs indexed-blobs &&
  tar -tf evidence.tar > archived-blobs &&
  sort -u -o archived-blobs archived-blobs &&
  comm -23 indexed-blobs archived-blobs > missing-blobs &&
  test ! -s missing-blobs
```

This checks file presence. A restore drill that downloads evidence and checks
its SHA-256 also exercises the master key and file contents.

### Restore

The end-to-end test runs these steps on every change: it deletes the hub's
database, volumes and Secret and brings a capture back with its file.

1. Put the master key back before you install. The Secret belongs to the
   chart's release, so mark it as Helm's; the chart then keeps the key and
   fills in the rest. In Bash, decode and validate the saved key before
   creating the Secret. Continue to installation only if the commands succeed:

```bash
master_key=$(base64 -d < master-key.b64) &&
  [[ $master_key =~ ^[[:xdigit:]]{64}$ ]] &&
  kubectl -n <namespace> create secret generic <release>-hub --from-literal=master-key="$master_key" &&
  kubectl -n <namespace> label secret <release>-hub app.kubernetes.io/managed-by=Helm &&
  kubectl -n <namespace> annotate secret <release>-hub \
    meta.helm.sh/release-name=<release> meta.helm.sh/release-namespace=<namespace>
```

2. Keep user traffic off the new installation until recovery finishes. Install the chart with your values:

```sh
helm install <release> charts/asservat -n <namespace> -f values.yaml
```

   For a tar backup, wait for the fresh hub and extract the archive through
   its mounted volume **before loading the database dump**. Stop here if
   extraction fails. Use the `indexed-blobs` list from the completeness check
   on this dump (regenerate it from the dump if necessary). Only those files
   belong to the recovery point. An empty list means there is no evidence
   to extract. When the recovered database first opens, retention can
   immediately delete evidence that expired during downtime.

```sh
kubectl -n <namespace> rollout status deploy/<release>-hub &&
  kubectl -n <namespace> exec -i deploy/<release>-hub -- sh -c 'cat > /work/restore-blobs' < indexed-blobs &&
  if test -s indexed-blobs; then
    kubectl -n <namespace> exec -i deploy/<release>-hub -- tar -C /data -xf - --verbatim-files-from -T /work/restore-blobs < evidence.tar
  fi
```

3. Stop the hub and load the dump into a database that is empty. The hub
   creates its tables when it starts, so the database it has just made has to
   go first:

```sh
kubectl -n <namespace> scale deploy/<release>-hub --replicas=0 &&
  kubectl -n <namespace> wait --for=delete pod -l app.kubernetes.io/instance=<release>,app.kubernetes.io/component=hub --timeout=60s &&
  kubectl -n <namespace> exec <release>-postgres-0 -- psql -U asservat postgres -c 'DROP DATABASE asservat' &&
  kubectl -n <namespace> exec <release>-postgres-0 -- psql -U asservat postgres -c 'CREATE DATABASE asservat OWNER asservat' &&
  kubectl -n <namespace> exec -i <release>-postgres-0 -- psql -X -U asservat asservat -v ON_ERROR_STOP=1 --single-transaction -f - < asservat.sql
```

   Continue only if the commands succeeded. If loading the dump fails, PostgreSQL
   rolls back the import. Keep the hub stopped while correcting the error.

4. For a volume snapshot or bucket backup, restore the evidence to the
   configured storage while the hub is stopped. Once both the evidence
   and the database are in place, start the hub and resume traffic after
   the rollout succeeds:

```sh
kubectl -n <namespace> scale deploy/<release>-hub --replicas=1 &&
  kubectl -n <namespace> rollout status deploy/<release>-hub
```

Evidence is deleted when its retention ends (`hub.retention`, 7 days by
default), so a backup of the evidence is only worth as much as its age
allows. If you record evidence for an incident you must keep, download it:
a local copy is outside Asservat's control and its retention. To hold
evidence for longer inside Asservat, an administrator keeps the capture
(**Keep longer** in the open capture, with a reason) for up to
`hub.maxKeep`, 90 days unless you set it; `0` turns that off. Plan the
evidence store for what is kept.

## Upgrading

Upgrade the hub's cluster first, then the others. Use the chart that belongs
to the image you install: the chart passes flags to the binary, and an older
binary rejects flags it does not know.

Which clusters are done shows on the console's **Clusters** page: an agent
that does not run what the hub runs is marked there with the version it
runs, or as "older than the hub" if it is from before agents said theirs.
The versions are the commits the images were built from.

```sh
helm upgrade <release> charts/asservat -n <namespace> -f values.yaml
```

What happens during an upgrade:

- **The hub restarts once.** There is one hub replica, so the console and API
  are away for some seconds. Captures, approvals, watches and queued tasks are
  in PostgreSQL and survive.
- **Agents reconnect by themselves** and take up their watches again. An
  agent waits five seconds at the most between two tries and gives a try
  that meets no answer three, so it is back at the latest eight seconds
  after the hub answers again. Until then the hub refuses requests for its
  cluster ("no agent of this cluster is connected").
- **Captures that run are ended, and keep what they have.** A hub that is
  told to stop ends the running captures as **Stop and keep** does and
  waits up to 20 seconds for the files that the agents are sending. Their
  recordings show as "stopped early", and the audit log says that the hub
  was stopped. Upgrade when no capture runs that has to reach its full
  time frame.
- **A recording that ends while the hub is away** reports its result when the
  hub is back. Files that rest on the node (core dumps, system call traces)
  are uploaded again then. A packet capture or a profile whose upload is
  cut off all the same, as when the hub is killed and not stopped, is lost,
  and its recording shows as failed.
- **Open viewers close.** Reload the page to open the file again.
- **An agent that restarts** first lets the captures on its node finish:
  told to stop, it ends their time frames as **Stop and keep** does and
  waits up to 20 seconds for them to send what they have. Their recordings
  show as "stopped early". Only an agent that is killed, or a capture that
  does not finish in that time, ends with its task failed and a message
  that says so.

!!! note
    The database schema is brought up to date by the hub when it starts.
    There is no separate migration step, and a newer hub can read what an
    older one stored: after every change, the published images of the
    commit before are installed, recorded with and upgraded, and what was
    recorded before has to read the same after. Going back to an older hub
    after an upgrade is not tested.

Descriptions of core dumps improve between versions. When you open a core
dump that an older version described, the hub describes it again from the
stored core and program files. This can take a minute, and the viewer waits
for it.

### Removing Asservat from a node

When the agents stop, they put the node's `kernel.core_pattern` back as it
was. With the core handler enabled, its directory on the node
(`agent.coreHandler.hostPath`, `/var/lib/asservat` by default) stays: it
holds the handler's program and any core that was not uploaded yet. What
is in it is readable by root only; the names in it can be listed by anyone
on the node. Delete it on each node after you uninstall. `helm uninstall`
also leaves the volumes of the evidence and of the bundled PostgreSQL
(the PersistentVolumeClaims); delete them if the evidence is to go. An agent
that was killed instead of stopped could not put the pattern back; the next
agent on that node does, so let the agents start once more before you
remove the directory, or set the pattern yourself.

## Sizing

The numbers below were measured on a three-node cluster; the idle ones are
the medians of a week there, with some captures a day. The chart requests
somewhat more than the components use when idle and sets no limits; set
limits that fit what you record.

| Component | Idle | While working |
| --- | --- | --- |
| Node agent (per node) | 1 millicore, 10 MiB | Runs `tcpdump`, `strace` or `gdb` inside its pod while recording. The sampling profiler takes about 100 MiB while a CPU profile or memory growth is recorded, and gives it back afterwards. |
| Hub | 1 millicore, 15 to 40 MiB | Each open packet capture runs a reader of about 150 MiB. Describing a core dump runs `gdb`, and for Python and .NET programs their own tools. |
| PostgreSQL (chart's own) | 10 millicores, 30 MiB | Up to 190 MiB after it has worked, which it gives back slowly. Grows with the audit log, which is kept after captures are deleted. |

The hub's idle cost grows with the nodes whose agents are connected, by
about 30 KiB each: with 1,000 connections held open it used 78 MiB and
1 millicore, with 5,000 it used 194 MiB and 3 millicores, and answered the
API as fast as before. These connections were simulated on one machine.

A capture costs the hub by the pods it records. With agents that were
simulated but did their part, a status at the start and the end and a
file of 64 KiB for each pod, one capture took the hub 0.8 seconds of
processor time and 116 MiB at its peak for 500 pods, 3.4 seconds and
352 MiB for 2,000, and 8.8 seconds and 777 MiB for 5,000; it was complete
after 4, 17 and about 45 seconds, most of which PostgreSQL spends
committing the pods' reports one after another. The memory is what the files take while they arrive, about
150 KiB for each that is being stored at that moment.

An agent's cost while recording grows with the pods it records on its
node, since each recording runs its own `tcpdump` or `strace`. Measured
with 200 pods on one node (8 CPUs), all recorded at once for 5 seconds: a
capture of logs, pod state and packet headers was complete after 12 seconds
and took the agent's memory to 285 MiB at its peak, about 1.4 MiB for each
pod; system call traces of all 200 were complete after 12 seconds as well.
Two minutes later the agent was back at 26 MiB. Core dumps cost more: the
agent runs a debugger for each process and holds each core in its scratch
volume until it is uploaded. For the cores of 100 pods of a small program
at once, 5 MiB each, its memory as Kubernetes counts it peaked at
1.2 GiB, which includes the cache of the core files, and the capture was
complete after 7 seconds. The debuggers themselves take little, also for
large processes: for the cores of 20 processes of 300 MiB each at once
the agent's own memory stayed under 270 MiB, the capture was complete
after 24 seconds, and the hub had added the Python stacks to all of them
11 seconds later with 25 MiB of its own. What such cores need is room: 6.4 GiB
in the agent's scratch volume here, until they were uploaded.

A watch for packets keeps one `tcpdump` running for each pod it watches, so
that a capture can begin before the moment it waited for. On the same node
a watch on all 200 pods held the agent at 329 MiB, about 1.6 MiB for each
pod, and at 2 millicores while nothing happened; idle it uses 9 MiB. When
all 200 containers were killed at once, the watch started a capture for
each. The memory is
taken as long as the watch waits: watch the workloads you expect to fail,
not every pod of a cluster.

Plan disk space for three things:

- **Evidence storage** (`hub.storage.size`, 20 GiB by default): the sum of
  what you record within the retention. A core dump takes about as much as the
  memory its process used. Its size as shown and as downloaded is that of
  everything the process mapped, which can be far more: what the process
  never touched is not stored. The file's size in the console says on
  hover what the hub stores of it, and `asservat_evidence_bytes` counts
  that.
- **The hub's work directory** (an `emptyDir`): room for the largest core dump
  of a Python or .NET program, because the hub decrypts it there to read its
  stacks, and for a core dump that is described again.
- **Each node**: a core dump rests unencrypted in the agent's scratch volume,
  or for a crashed process in the core handler's directory
  (`agent.coreHandler.hostPath`), until its upload ends, and is deleted then.
  It holds the process's memory, so keep that directory readable by root only. The core handler stops writing when less than 10 %
  of the node's disk is free.

The agent image, which every node pulls, is about 60 MiB to pull. The hub
image is several times that: it carries the viewers' tools and the runtimes
that read Python and .NET stacks. Layers are compressed with zstd, which containerd, CRI-O and Docker from
version 23 can read.

## Network

| From | To | Why |
| --- | --- | --- |
| Every node agent | The hub (`agent.hubURL`) | One outbound stream per agent: commands down, evidence up. Workload clusters need no inbound access. Use HTTPS between clusters. |
| The hub | PostgreSQL, and your S3 endpoint if you use one | State and evidence. |
| The hub | Your OIDC issuer, if configured | Sign-in. |
| The hub and agents | The servers in `debuginfodURLs`, distributions' package servers, and Microsoft's symbol server | Debug information for stripped programs, and the helper library for .NET stacks. Set `debuginfodURLs: []` to download nothing; core dumps are then described without. |
| Alertmanager | The hub (`/api/alerts`) | Only if you use watches that record when an alert fires. |

A proxy in front of the hub must allow long-lived connections. The hub
writes a line into every idle stream every 20 seconds, so the usual idle
timeouts of 50 to 60 seconds do not cut them.

## Monitoring

The hub serves its own figures for Prometheus when you set
`hub.metrics.enabled`, at `/metrics` on a port of its own (`9090`) that the
ingress does not reach. With the Prometheus operator,
`hub.metrics.serviceMonitor.enabled` installs a ServiceMonitor; give it the
labels that your Prometheus selects ServiceMonitors by. The figures name
clusters and states, no workload, namespace or person. Agents serve nothing.

| Metric | What it tells |
| --- | --- |
| `asservat_cluster_agents_connected{cluster}` | Node agents of a cluster whose stream to the hub is open. |
| `asservat_captures{state}` | Captures that the hub holds, by state. It falls when captures expire or are deleted. |
| `asservat_watches` | Watches that the hub holds: those that wait for their condition and those that await approval. |
| `asservat_approvals_waiting` | Requests, captures and watches, that await approval. |
| `asservat_approvals_waiting_oldest_seconds` | For how long the oldest of them has waited; 0 with none. |
| `asservat_evidence_files`, `asservat_evidence_bytes` | Stored evidence, before encryption. |
| `asservat_views_open` | Files that are open in a viewer and held by a program in the hub's pod. |

Three things are worth an alert. Two show otherwise only when evidence is
wanted. The third is how those who approve are told: the hub sends no mail
and no chat message, so a request waits until someone opens the console,
unless your alerting tells them:

```yaml
groups:
  - name: asservat
    rules:
      # A node without its agent records nothing. In the hub's own cluster
      # kube-state-metrics knows the number of nodes; for another cluster
      # write its number in place of the count.
      - alert: AsservatAgentsMissing
        expr: asservat_cluster_agents_connected{cluster="<cluster>"} < on() count(kube_node_info)
        for: 10m
      # No figures at all: the hub is away, or Prometheus does not reach it.
      - alert: AsservatHubAway
        expr: absent(asservat_cluster_agents_connected)
        for: 10m
      # A request has waited for approval for more than an hour. Route it to
      # those who approve; the figures name no person and no workload.
      - alert: AsservatApprovalWaits
        expr: asservat_approvals_waiting_oldest_seconds > 3600
```

Ten minutes pass over an upgrade, during which the hub and every agent
restart once. Watch the space of the evidence store with what you already
have for volumes or buckets, for example
`kubelet_volume_stats_used_bytes / kubelet_volume_stats_capacity_bytes` for
the hub's volume: a full store refuses new files, and the console says so.

## Troubleshooting

### A cluster shows no connected agents

Open **Clusters** in the console. If a cluster lists no nodes, look at an
agent's log:

```sh
kubectl -n <namespace> logs ds/<release>-agent --tail=20
```

- "The hub does not know this agent's join token": the token in
  `agent.token` is not the one in `hub.clusters` for that cluster.
- "The hub cannot be reached at <address>": `agent.hubURL` is wrong, or
  something between the cluster and the hub blocks the connection. The
  error beside it says which (`connection refused`, a timeout).
- "What answers at <address> does not take this agent": a server
  answered, but not as a hub does: `agent.hubURL` leads to something else,
  or to a hub that failed. The error says what it answered.
- "The hub does not answer ... it may be restarting": the agent was
  connected before. It tries again every five seconds at the most.
- "The hub's certificate ... is not trusted here": it is not publicly
  trusted. Set `agent.caCert` to its CA certificate.

### A capture stays in "Awaiting approval"

Core dumps, packet captures with payload, system call traces with data and
memory dumps need approval: an administrator's, or that of someone whom
the cluster lets approve in the namespace (see "Who may approve" in the
[README](../README.md) for the role). Nobody approves their own request unless
`hub.allowSelfApproval` is set, which is meant for installations with a
single administrator. With `hub.approvals` above 1 the capture waits until
that many people have approved; it shows who has so far.

### A recording failed

Open the capture in the console. Each recording shows what the agent said.
Common causes:

- **The pod ended before the recording did.** The files recorded up to then
  are kept.
- **"No pod … is running".** The workload is scaled to zero, or its pods
  wait for an image or a node, or have ended. Of pods that do not run, pod
  state and logs can be recorded, and they say why the pods do not run;
  everything else needs a running process. For a workload without any pod,
  a watch waits for one.
- **No profile endpoint answered.** The application serves none on the
  ports the pod listens on. Use "CPU profile" or "Memory growth" instead,
  which need nothing from the application.
- **A JVM cannot be asked.** It runs OpenJ9, or was started with attach
  disabled or with `-Xrs`. The message says which.
- **The hub could not store the file.** Its evidence store did not take it:
  the volume is full, or the S3 bucket is not there or refuses the hub's
  credentials. The hub's log has the store's own words, and says when it
  starts if the server did not confirm the bucket.

### A recording is done but has no file, or says "stopped early"

- **"No sample fell on the pod's processes"** on a CPU profile, or "took no
  new memory" on memory growth: the recording ran and found nothing, which
  is not a failure. A pod that is nearly idle uses a few milliseconds of
  CPU time in half a minute, and the profile looks at a CPU 99 times a
  second. Record for longer, or while the pod is busy.
- **"No packet went to or from the pod"**, or "no packet matched the
  filter", on a packet capture: nothing was sent or received while it
  listened. Its file holds a header and no packet. Check the filter, or
  record while the pod has traffic.
- **"No container has started yet, so there are no logs"**: the pod waits
  for its image or for a node. Its pod state, recorded with it, says what
  it waits for.
- **"Stopped early"** without anyone having stopped the capture: the hub or
  the node's agent was restarted while it ran, as during an upgrade. The
  recording kept what it had. The audit log names the hub's stop; an
  agent's says so in the recording itself.

### A crash left no core dump

A crash watch for core dumps needs the agents' core handler
(`agent.coreHandler.enabled=true`) and an approved watch before the crash.
A process that the kernel kills for exceeding its memory limit leaves no
core dump, and neither does one that exits by itself. On the node, the file
`last-core` in the handler's directory says what the handler did with the
last core dump it was given.

### A core dump shows addresses instead of function names

The program is stripped and its debug information could not be found. Check
that the hub and agents can reach the servers in `debuginfodURLs`. Programs
built outside a distribution's packages have no debug information to fetch;
for Go programs Asservat reads function names from the binary itself.

### The agent's log says "Failed to load" while a profile is recorded

The sampling profiler reads the programs of every process on the node, not
only of the pods it records, and logs each one it cannot read, such as
`Failed to load /app/erts-17.0.2/bin/beam.smp ... symbol not found`. These
lines come from the profiler itself, as warnings or errors. In a profile
only the stacks of the program that a line names are incomplete.

### The audit log

Administrators see who requested, approved, downloaded and opened what under
**Audit log** in the console, or from `GET /api/audit`. The log is kept after
the captures it describes are deleted.

### Sending the audit log to a SIEM

Set `hub.auditToLog=true`. The hub then writes every entry of the audit log
to its standard output as well, one line of JSON each, and the log
collector that your cluster already runs (Fluent Bit, Vector, Promtail)
carries it to your SIEM like any other pod log. The hub needs no address or
credentials of the SIEM for this, and the SIEM none of the hub.

```json
{"log":"audit","id":4711,"at":"2026-11-28T09:28:47.512Z","actor":"alice","action":"artifact.download","capture":"1e8fa4a6-8f8a-4a71-a9cd-435a0ed857da","number":71,"detail":{"name":"api-7d9c/capture.pcap"}}
```

| Field | What it holds |
| --- | --- |
| `log` | Always `audit`: what tells these lines from the hub's other output, which is plain text on standard error |
| `id`, `at` | The entry's number and time, the same as `GET /api/audit` returns |
| `actor` | Who did it: the user's name, or `retention` where the hub deleted evidence whose time was up |
| `action` | What was done, such as `capture.request`, `capture.approve`, `artifact.download`, `artifact.view`, `watch.create` |
| `capture`, `number` | The capture it was done to, where there is one: its ID, and the number the console shows it under |
| `detail` | What the action is about: the file, the workload, the reason given |

Select the lines by `log` being `audit` in your collector. The switch is off
by default because the lines name people, workloads and files, and so put
user data into your cluster's logs: whoever may read the hub's pod log may
read them. Entries from before you set it are in the database only;
`GET /api/audit` returns them, the newest first.

## Further reading

- [Design](./design.md): how each kind of evidence is recorded, the
  permission model and the security properties.
- [README](../README.md): installation and a tour of the console.
