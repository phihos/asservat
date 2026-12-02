# REST API

## Overview

Everything the console does, it does over this API, so a script can do the
same. The [README](../README.md#use) shows the common requests as `curl`
commands; this page lists all of them. AI agents use the MCP endpoint
(`POST /mcp`) instead, which offers a subset of these as tools.

All paths are below `https://<hub-host>`. Requests and answers are JSON
unless a file is transferred.

## Signing in and errors

Send your token with every request: a token from `hub.users`, or an ID token
of the OIDC issuer (`hub.oidc`).

```sh
curl -H "Authorization: Bearer $TOKEN" https://<hub-host>/api/me
```

An error is answered with a status and a sentence that says what is wrong:

```json
{"error": "durationSeconds must be a number, and is string"}
```

| Status | Meaning |
| --- | --- |
| 400 | The request is not understood. Unknown fields are refused, so that a misspelled one does not go unnoticed. |
| 401 | No token, or one that the hub does not accept. |
| 403 | You may not do this, for example capture in this namespace. |
| 404 | There is no such thing, or you may not see it. The hub does not tell the two apart. |
| 409 | The thing is not in a state for this, for example stopping a capture that has ended. |
| 422 | The request is understood and cannot be carried out, for example no pod of the workload is running. |
| 503 | The hub cannot ask the cluster: no agent of it is connected. |

!!! note
    What the hub answers about evidence carries `Cache-Control: no-store`.
    Do not put a caching proxy in front of the API.

## Finding what to record

You may capture in a namespace if the cluster's RBAC lets you exec into its
pods (`pods/exec`). Administrators may capture everywhere.

| Request | Answer |
| --- | --- |
| `GET /api/me` | Who you are: name, groups, whether you are an administrator, and the installation's settings that the console needs. |
| `GET /api/clusters` | The clusters, the nodes whose agent is connected, and the version each agent runs. |
| `GET /api/clusters/<cluster>/namespaces` | The namespaces in which you may capture. |
| `GET /api/clusters/<cluster>/namespaces/<namespace>/workloads` | The workloads as `Kind/name`: Deployments, StatefulSets, DaemonSets, and by its own name every pod that none of them selects. |
| `GET /api/clusters/<cluster>/namespaces/<namespace>/containers?workload=<Kind/name>` | The containers of the workload's pods. |
| `GET /api/clusters/<cluster>/namespaces/<namespace>/processes?workload=<Kind/name>` | The programs that run in the pods, for a core dump or a trace of one of them. |
| `POST /api/clusters/<cluster>/namespaces/<namespace>/traffic?workload=<Kind/name>&seconds=<1-30>` | The connections of the pods during those seconds, from packet headers, to build a packet filter from. |
| `POST /api/clusters/<cluster>/namespaces/<namespace>/profiles?workload=<Kind/name>` | The profile endpoints that the pods serve. |

## Captures

| Request | What it does |
| --- | --- |
| `POST /api/captures` | Requests a capture. Answers 201 with the capture; its `state` is `PendingApproval` if a recording is sensitive. |
| `GET /api/captures` | Lists your captures and those shared with you, the newest first; everyone's for an administrator. |
| `GET /api/captures/progress` | How many of them are in progress: `{"active": 3}`. |
| `GET /api/captures/<id>` | One capture with the state of each pod and recording, and its files. |
| `POST /api/captures/<id>/stop` | Ends a running capture early. What was recorded so far is kept. |
| `POST /api/captures/<id>/cancel` | Withdraws a capture that waits or runs. Recordings in progress are abandoned. |
| `DELETE /api/captures/<id>` | Deletes the capture and its files for everyone. |
| `POST /api/captures/<id>/share` | With `{"shared": true}`, lets everyone who may capture in its namespace open and download it; `false` takes that back. |
| `POST /api/captures/<id>/keep` | Administrators only. With `{"days": 30, "reason": "..."}`, keeps an ended capture beyond the retention, up to `hub.maxKeep`; `{"days": 0}` gives it back to the retention. |
| `POST /api/captures/<id>/approve` | Approves a capture that waits. For administrators and for whom the cluster grants the verb `approve` in the namespace; nobody approves their own request unless `hub.allowSelfApproval` is set. Where the installation needs several approvals (`hub.approvals`), the capture waits until that many people have approved and names them in `approvals`; approving a second time yourself answers 409. |
| `POST /api/captures/<id>/deny` | Refuses it, optionally with `{"reason": "..."}`, which the requester reads. |
| `GET /api/approvals` | The requests of others, captures and watches, that you may decide. |

Stopping, cancelling, deleting and sharing are for the capture's requester
and for administrators.

The list takes these query parameters:

| Parameter | Meaning |
| --- | --- |
| `q` | Words to find, all of them, in the number, cluster, namespace, workload, requester, reason, state, kind of evidence or a pod. The hub looks through all captures, not through one page. |
| `state` | `active` for captures in progress, `done` for those that have ended. |
| `limit` | The length of a page; 50 if it is not given. |
| `before`, `beforeNumber` | The `createdAt` and `number` of the last capture on the previous page. Supplying only `before` returns captures strictly older than that time. |

A capture request names where to record and what:

```json
{
  "cluster": "prod-eu",
  "namespace": "payments",
  "workload": "Deployment/api",
  "pods": [],
  "durationSeconds": 30,
  "reason": "the ledger loses connections",
  "recordings": [
    {"kind": "pcap", "params": {"filter": "tcp port 5432"}},
    {"kind": "logs", "params": {"tailLines": "200"}}
  ]
}
```

`pods` narrows the capture to some pods of the workload; leave it out for
all of them. Parameter values are strings. The kinds and their parameters
are listed in the [design](design.md#evidence-kinds).

### Files

| Request | What it does |
| --- | --- |
| `GET /api/captures/<id>/artifacts/<pod>/<file>` | Downloads a file in its own format. `X-Checksum-Sha256` and the `ETag` carry its checksum. |
| `GET /api/captures/<id>/archive` | Downloads all files of the capture as one tar, with `SHA256SUMS`. |

Both download paths accept `HEAD` for their headers. A file reports its full
size and checksum even when the request includes `Range`.

A download that broke off can be taken up where it stopped: the hub answers
a request for one range of bytes (`Range: bytes=<n>-`), which `curl -C -`
sends for you.

!!! warning
    A downloaded file is outside Asservat's control. It is not deleted when
    the retention ends.

## Watches

A watch records the pod that meets a condition. See the
[README](../README.md#use) for the conditions.

| Request | What it does |
| --- | --- |
| `POST /api/watches` | Creates a watch: a capture request with `when` (the condition, a crash if left out), `count` (how often it records, 1 if left out) and `beforeSeconds`. Answers 201. A watch for sensitive evidence waits for approval once. |
| `GET /api/watches` | Lists your watches, everyone's for an administrator, with the captures each has made. A refused watch stays in the list with `deniedBy` and `deniedReason` until it is deleted. |
| `POST /api/watches/<id>/record` | Makes the watch record now: all pods, or with `{"pod": "<name>"}` one. Counts as one of its recordings. |
| `POST /api/watches/<id>/approve` | Approves a watch that waits. |
| `POST /api/watches/<id>/deny` | Refuses it, optionally with `{"reason": "..."}`. |
| `DELETE /api/watches/<id>` | Ends the watch. Its captures stay. |

## Following what happens

| Request | What it does |
| --- | --- |
| `GET /api/events` | A stream of server-sent events. Each event says that something changed; ask the lists again when one arrives. The hub writes a comment line every 20 seconds so that proxies keep the stream open. |

## Audit log

Administrators only.

| Request | What it does |
| --- | --- |
| `GET /api/audit` | The audit log, the newest entries first. |

| Parameter | Meaning |
| --- | --- |
| `limit` | The length of a page; 50 if it is not given. |
| `before`, `beforeId` | The `at` and `id` of the last entry of the page before, to get the next page. |
| `capture` | Only the entries about this capture (its ID). |
| `actor` | Only what this person did. |

To send the audit log to a SIEM, see
[the operations guide](operations.md#sending-the-audit-log-to-a-siem).

## MCP tools

An AI agent connects to `POST /mcp` (Model Context Protocol over HTTP) with
the same bearer token as a person and may do what that person may. The
tools describe themselves to the agent; this table is for whoever decides
what to let an agent do.

| Tool | What it does |
| --- | --- |
| `list_clusters` | The clusters and the nodes whose agent is connected. |
| `list_namespaces` | The namespaces of a cluster in which the user may capture. |
| `list_workloads` | The workloads of a namespace. |
| `list_processes` | The programs that run in a workload's pods. |
| `sample_traffic` | The connections of a workload's pods during a few seconds, each with a packet filter for it. |
| `find_profile_endpoints` | The profile endpoints that a workload's pods serve. |
| `request_capture` | Requests a capture. One with sensitive recordings waits for a person's approval. |
| `get_capture` | One capture: its state, pods and files. |
| `list_captures` | The user's most recent captures and those shared with them. |
| `stop_capture` | Ends a running capture early and keeps what it recorded. |
| `read_artifact` | Reads a file: text as it is, 64 KiB at a time; a system call trace, profile, heap dump, packet capture or core dump as a summary or the part that is asked for. |
| `watch` | Creates a watch. |
| `list_watches` | The user's watches, with those that await approval or were refused. |
| `record_now` | Makes a watch record at once. |
| `delete_watch` | Ends a watch. |

Approving, denying, cancelling, deleting, sharing and keeping are not
offered as tools: they decide about sensitive data or lose evidence, and
stay with people.

## Other endpoints

| Request | For |
| --- | --- |
| `GET /healthz` | Kubernetes probes. Needs no token. |
| `POST /api/alerts` | Alertmanager, with the secret from `hub.alertToken`. See the [README](../README.md#use). |
| `POST /mcp` | AI agents (Model Context Protocol), with the same tokens. |
| `GET /api/login`, `/auth/login`, `/auth/callback`, `POST /auth/logout` | The console's sign-in through single sign-on. |
| `/api/captures/<id>/views/...`, `/summaries/...`, `/describe`, `/api/views/...` | The console's file viewers. They are not a stable interface: use the files themselves. |
| `/agent/...` | The node agents, with their cluster's join token. |

## Further Reading

- [Design](design.md): what each kind of evidence records and how.
- [Operations guide](operations.md): installing, upgrading, monitoring and troubleshooting.
