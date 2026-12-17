# omp-remote-workers

An [omp](https://github.com/can1357/oh-my-pi) plugin that runs durable omp workers on another machine over SSH. Your local session stays the orchestrator. Each worker is a headless omp process in its own systemd user unit on the remote host, so it keeps running when your laptop sleeps or the SSH connection drops.

- The `remote_worker` tool starts, lists, inspects, steers, re-models and stops workers.
- Each lead worker and each of its running subagents appears in Agent Hub, so you can open its transcript, chat to steer it, or kill it from the native UI (TUI or Tern).
- Workers' final answers come back to the owning session as reports, including ones written while you were offline.
- `/remote-tree` browses the live worker tree.

## Requirements

On the remote host:

- Linux with a systemd user manager. Turn on lingering (`sudo loginctl enable-linger $USER`) so workers survive logout.
- Python 3.11 or newer.
- `omp` in `~/.local/bin` or on the user service `PATH`, logged in to the providers your workers use.
- The project checkouts workers will run in.

On your machine:

- omp with plugin support.
- An SSH alias for the host that works without prompts: key auth, a known host key, `BatchMode=yes`.

## Install

```sh
# 1. The extension
omp plugin install github:al-dioooo/omp-remote-workers

# 2. The broker on the remote host (run again after each plugin upgrade)
~/.omp/plugins/node_modules/omp-remote-workers/scripts/install-broker.sh my-worker-host
```

3. Create `~/.omp/agent/remote-workers.json`:

```json
{
	"host": "my-worker-host",
	"label": "Workbench",
	"rules": "The host is shared with CI. Check free -m before heavy steps and run full test suites one at a time."
}
```

| Field   | Required | Meaning                                                                                       |
| ------- | -------- | --------------------------------------------------------------------------------------------- |
| `host`  | yes      | SSH alias (or `user@host`) from your SSH config                                               |
| `label` | no       | Name shown in Agent Hub, prompts and messages; defaults to `host`                             |
| `rules` | no       | Extra standing instructions added to every worker brief, after the built-in hand-off rules |

The file lives in the active agent directory (`PI_CODING_AGENT_DIR` if set). `OMP_REMOTE_WORKERS_CONFIG` overrides the path. omp reads it when a session starts, so restart the session after you change it.

## Use

Ask the agent to hand work to a worker, for example "start a remote worker in /home/me/src/app to fix issue #12". The agent uses the `remote_worker` tool:

| Action   | Fields                                       | Effect                                                                    |
| -------- | -------------------------------------------- | ------------------------------------------------------------------------- |
| `start`  | `cwd` (absolute, on the host), `brief`, `model`? | Starts a lead worker with a self-contained brief                          |
| `list`   |                                              | Workers started by this session                                           |
| `status` | `id`                                         | One worker and the addresses of its running subagents                     |
| `steer`  | `id`, `message`, `child`?                    | Sends a message to the lead, or to one subagent                           |
| `model`  | `id`, `model`                                | Switches the lead's model                                                 |
| `stop`   | `id`, `child`?                               | Stops one subagent, or the lead and its unit                              |

Leaving `model` out starts the worker on your session's exact provider/model. The broker refuses to fall back to another model.

Workers belong to the session that started them. Resume that session to receive reports that arrived while you were away and to get its Agent Hub rows back.

## What crosses the wire

- **To the host:** the brief, steering messages, model IDs and worker IDs. Your local history and credentials stay local.
- **Back as reports:** the worker's final text answers, with secrets redacted (keys, tokens, PEM blocks, `password=`-style assignments, URL credentials).
- **Back as transcripts** (Agent Hub only): user, assistant and tool-result messages, including tool calls and thinking, with the same redaction. Text blocks are cut at 16 KiB. Tool `details`, images and provider signatures stay on the host. The full session files are in `~/.local/state/omp-remote/sessions/<worker-id>/` on the host.

## Limits

- At most 16 live workers per host.
- A new Agent Hub row replays the worker's whole transcript (about 1 MiB per poll), so a long session can take a few seconds to fill in.
- Finished subagents keep their transcript in Agent Hub but cannot be revived from it.

## Uninstall

```sh
omp plugin uninstall omp-remote-workers
ssh my-worker-host 'systemctl --user stop "omp-remote-*"; rm -rf ~/.local/lib/omp-remote ~/.local/state/omp-remote'
```

The second command stops every worker and deletes their sessions.

## License

MIT
