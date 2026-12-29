# opencode-peer

Peer-to-peer task delegation and collaboration between [OpenCode](https://opencode.ai) 2.6+ servers.

Multiple OpenCode nodes can call each other's agents directly over HTTP: delegate tasks, continue multi-turn threads, broadcast work, transfer files, interrupt running tasks and discover peers on the LAN. No central broker is required.

## Features

- **Task delegation**: `peer_task` creates a fresh remote session and waits for the final reply.
- **Multi-turn threads**: `peer_continue` sends follow-ups into the same remote session while preserving context.
- **Broadcast**: `peer_broadcast` sends the same task to several peers in parallel and aggregates replies.
- **Async tasks**: tasks are persisted in plugin storage; `peer_result` / `peer_tasks` fetch pending replies after timeouts or restarts.
- **File transfer**: `peer_upload` / `peer_download` move binary files (up to 50 MB) directly through the remote server's filesystem API without consuming model context.
- **Interruption**: `peer_interrupt` stops a running remote agent and records any partial reply.
- **LAN discovery**: `peer_discover` finds nodes via AES-256-GCM authenticated UDP announces using a shared group secret.
- **Permission profiles**: `readonly` / `standard` / `full`, set in the caller's config and enforced as remote session-level OpenCode permission rules.
- **Loop protection**: hop counts carried in task markers limit agent-to-agent delegation depth (`maxHops`, default 2).

## Requirements

- OpenCode **2.6+** (developed and tested on 2.6.7)
- Plugin is plain ESM JavaScript with no npm dependencies; Node.js runtime comes with OpenCode.
- OpenCode's HTTP server must be reachable from peer nodes (default port `49374`), with Basic auth password from the remote server's `service.json`.

> Note: the plugin uses some OpenCode HTTP endpoints marked experimental in 2.6 (for example session wait and filesystem write). A future OpenCode upgrade may require a plugin update; test after upgrading.

## Install

Clone straight into OpenCode's config directory:

```bash
git clone https://github.com/huang1982/opencode-peer.git ~/.config/opencode/opencode-peer
```

Update later:

```bash
git -C ~/.config/opencode/opencode-peer pull --ff-only
```

Restart the OpenCode service after installing or upgrading. For a specific system-wide path, use the absolute path in the config below.

## Configuration

Add one plugin entry per node in `~/.config/opencode/opencode.json` (or your OpenCode config file):

```json
{
  "package": "/home/you/.config/opencode/opencode-peer",
  "options": {
    "name": "node-a",
    "maxHops": 2,
    "defaultProfile": "standard",
    "peers": {
      "node-b": {
        "url": "http://192.168.1.20:49374",
        "passwordFile": "/home/you/.config/opencode/secrets/peer-node-b",
        "directory": "/home/you",
        "profile": "standard"
      }
    },
    "discovery": {
      "enabled": true,
      "port": 49375,
      "groupSecretFile": "/home/you/.config/opencode/secrets/peer-group",
      "profile": "standard"
    }
  }
}
```

- `package` must be an absolute path (avoid `~`, it is not always expanded).
- `name` is this node's unique display name; peers use it in task markers and outputs.
- `peers.<name>.passwordFile` contains the remote node's OpenCode `service.json` `password` (Basic auth user is always `opencode`). Use `chmod 600` on secret files.
- `directory` is the default working directory for sessions created on that remote node; `agent` optionally selects a remote agent.
- `profile` is the permission profile applied to sessions created on that peer (`readonly`, `standard`, or `full`).
- `maxHops` limits cross-node delegation depth; default `2`.
- `defaultProfile` applies to peers without an explicit `profile`; default `standard`.

### Automatic discovery

For LAN discovery, every node needs the **same** group secret file (for example a random 32-byte hex string, mode `600`):

```bash
mkdir -p ~/.config/opencode/secrets
openssl rand -hex 32 > ~/.config/opencode/secrets/peer-group
chmod 600 ~/.config/opencode/secrets/peer-group
# copy the exact same content to the other nodes
```

- Nodes broadcast AES-256-GCM encrypted announces to UDP `49375` every 30 seconds.
- A discovered node's OpenCode password comes from its own `service.json` (override with `discovery.servicePasswordFile`); discovered nodes are usable immediately without static `peers` entries.
- Static `peers` entries take precedence when names collide. Discovered nodes are cached for 120 seconds; periodic announces refresh them.
- Broadcast discovery works on the same L2 subnet. For routed networks/VPNs, add destinations to `discovery.unicastTo` (host/IP strings; UDP port is `discovery.port`).
- `discovery.profile` (default `standard`) and `os.homedir()` (or `discovery.directory`) are used for discovered peers.

### Peer rules (optional)

`options.rules` (string or array of strings; default empty, `[]` disables) adds collaboration rules. They are appended to every peer tool description, printed by `peer_list`, and forwarded inside remote task prompts as `[peer-rules from=<node>]...[/peer-rules]`:

```json
{
  "rules": [
    "Report file paths relative to the remote working directory.",
    "Do not modify system configuration under /etc."
  ]
}
```

## Permission profiles

Each peer gets a permission profile passed to the remote server as the new session's `permissions` ruleset. The rules live in the caller's config, not in tool inputs, so the model cannot elevate them. Rules are applied on top of the remote agent's own rules (last matching rule wins).

| Profile | Allowed | Denied |
|---|---|---|
| `readonly` | `read`, `glob`, `grep`, `webfetch`, `websearch`, `question`, `skill` | everything else (no `shell`, no `edit`, no `subagent`, no MCP) |
| `standard` (default) | remote agent's normal tools, including `shell` | `edit` (write/edit/patch) and `subagent` |
| `full` | remote agent's normal tools, unrestricted | — |

- A peer's optional `permissions` array (`{ "action", "resource", "effect" }` rules) is appended after the profile rules to deny specific commands/paths or relax a rule.
- `full` is needed only for tasks that must edit files or spawn subagents on the remote side; diagnostics, log reading and analysis work under `standard`.
- Follow-up turns in a thread keep the permission profile the session was created with.

## Tools

- `peer_list` — list configured and discovered peers, ping `/api/info`, report version/profile/URL, and show rules.
- `peer_task({peer, task, title?, timeoutSeconds?})` — create a fresh remote session, send the task, wait for completion, return the final assistant text. Default timeout 180s. On timeout returns `taskID` + remote `sessionID`.
- `peer_continue({task, taskID? | peer+sessionID, timeoutSeconds?})` — send a follow-up into an existing remote session (multi-turn thread). The remote agent keeps its conversation context.
- `peer_broadcast({task, peers?, title?, timeoutSeconds?})` — send the same task to several peers in parallel (default: all configured peers) and return an aggregated comparison. Partial failures/timeouts do not abort the others.
- `peer_result({taskID? | peer+sessionID, timeoutSeconds?})` — fetch a pending task's result; waits when `timeoutSeconds > 0`, otherwise returns current status. Prefers `taskID`.
- `peer_interrupt({taskID? | peer+sessionID})` — stop the running agent in a remote session; updates the persisted record to `interrupted` with any partial reply.
- `peer_upload({peer, localPath, remotePath?, timeoutSeconds?})` — copy a local file (binary-safe, up to 50 MB) to the remote node. Default destination: `<remote directory>/opencode-peer-inbox/<filename>`.
- `peer_download({peer, remotePath, localPath?, timeoutSeconds?})` — copy a remote file (binary-safe, up to 50 MB) to this node. Default destination: `~/.local/share/opencode/peer-downloads/<peer>/<filename>`.
- `peer_discover({timeoutSeconds?})` — broadcast a discovery request on the LAN and list peers that answer; discovered peers become usable automatically by every peer tool.
- `peer_tasks({peer?, status?, limit?})` — list persisted task records (status, peer, session, timestamps, elapsed time, turns, reply preview).

## Quick example

```text
peer_task({peer: "node-b", task: "Check recent errors in /var/log and summarize"})
→ returns taskID

peer_continue({taskID: "...", task: "Turn that summary into three fix suggestions"})
```

To let a remote agent read a local file, upload it first and pass the returned remote path in the task text:

```text
peer_upload({peer: "node-b", localPath: "./app.log", remotePath: "/tmp/app.log"})
peer_task({peer: "node-b", task: "Analyze /tmp/app.log and list the root cause"})
```

## How it works

- **Task prompting**: remote tasks are sent as `[peer-task from=<node> hops=<n>]` messages (follow-ups as `[peer-followup ...]`). A local prompt hook records hop counts per session; delegation tools refuse when hops exceed `maxHops`.
- **Waiting**: after sending a prompt, the plugin subscribes to the remote server's `/api/event` SSE stream (`session.idle`, `session.execution.succeeded`, `session.execution.failed`) and re-reads messages on wakeup. If the stream is unavailable, it falls back to `/api/experimental/session/{id}/wait`, then to short-interval polling.
- **Persistence**: task threads are stored in OpenCode plugin storage under `task:<peer>:<sessionID>` with `taskID`, `promptMessageID`, status, `turns`, elapsed time, reply (capped at 100k chars) and error. State survives plugin reloads and server restarts.
- **File transfer**: upload uses `POST /api/experimental/fs/write?path=…` with a raw body; download uses `GET /api/fs/read/<name>?location[directory]=<dir>`. Both use the peer password and do not invoke a model.
- **Interruption**: calls `POST /api/session/{id}/interrupt`, waits briefly for the session to settle (`outcome: interrupted`) and records any partial reply.

## Security notes

- A peer password grants the same access as that OpenCode server's API, and file transfer runs with the remote OpenCode process's filesystem permissions. Treat peer password files as sensitive credentials.
- The discovery group secret decrypts announces containing node passwords. Only share it with trusted nodes and keep it mode `600`.
- Permission profiles restrict what tools the remote agent session may use, but they are only as strong as the remote server's own permission enforcement. Use `readonly` / `standard` when you do not need remote file edits.
- Do not expose the OpenCode server port directly to the public internet; use a trusted LAN, VPN or Tailscale.

## License

No license has been added yet.
