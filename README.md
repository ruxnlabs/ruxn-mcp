# ruxn-mcp

Open-core MCP server and HTTP/JSON v1 contract (`ruxn-api`, `ruxn-backend`, `ruxn-mcp`) for controlling Guesthouse VMs and remoteman hosts.

Licensed under `MIT OR Apache-2.0` with zero GPL dependencies (communicates with `guesthouse-vm` and `remoteman-ctl` out-of-process over stdio).

## Build and install

Build `ruxn-mcp` from source and install into `~/.local/bin`:

```sh
cargo build --release
install -m 755 target/release/ruxn-mcp ~/.local/bin/ruxn-mcp
```

For local display observation and input, also build `remoteman-ctl` from [ruxnlabs/remoteman](https://github.com/ruxnlabs/remoteman) and place it on `PATH` (or in `~/.local/bin/remoteman-ctl`):

```sh
cargo build --release -p remoteman-ctl
install -m 755 target/release/remoteman-ctl ~/.local/bin/remoteman-ctl
```

## Quick start

Check auto-detected local providers (`guesthouse-vm`, `remoteman-ctl`, `lens`, paired hosts):

```sh
ruxn-mcp --check
```

Print a ready-to-paste MCP client configuration (Claude Code / Cursor / Codex):

```sh
ruxn-mcp --print-mcp-config
```

Run over stdio (default) or Streamable HTTP:

```sh
ruxn-mcp --transport stdio
ruxn-mcp --transport http --listen 127.0.0.1:8787 --http-key-file ~/.config/ruxn-mcp/http-key
```

### The key of the HTTP transport

Over HTTP every call to `/mcp` must carry a key, as any user and program of a computer reaches its loopback ports. `ruxn-mcp` does not start `--transport http` without one, on any address. Make it once:

```sh
mkdir -p ~/.config/ruxn-mcp
(umask 077; openssl rand -hex 32 > ~/.config/ruxn-mcp/http-key)
```

Pass the file with `--http-key-file`; it must be readable by its owner alone (mode `0600`). Or set the key itself in `RUXN_MCP_HTTP_KEY`, which is the only way on Windows. There is no option that takes the key, as others can read a command line. A key has 16 characters at least. The client sends it as `Authorization: Bearer KEY`, for example in Claude Code's `.mcp.json`:

```json
{
  "mcpServers": {
    "ruxn": {
      "type": "http",
      "url": "http://127.0.0.1:8787/mcp",
      "headers": { "Authorization": "Bearer ${RUXN_MCP_HTTP_KEY}" }
    }
  }
}
```

or in Codex's `config.toml`:

```toml
[mcp_servers.ruxn]
url = "http://127.0.0.1:8787/mcp"
bearer_token_env_var = "RUXN_MCP_HTTP_KEY"
```

A call without the right key gets `401`. On a loopback address, a request whose `Host` or `Origin` is not `localhost` or a loopback address gets `403`, so that no web page gets there by a name of its own. On any other address an `Origin` must be the address the request went to. There the key and everything else cross the network unencrypted: put a proxy with TLS in front, or keep to loopback and forward the port with `ssh -L`. `/healthz` answers `ok` without a key. The stdio transport needs none.

## Pairing a remoteman host (one-time)

If a target host has not been paired yet or requires second-factor confirmation, run `remoteman-ctl --pair` once against the host:

```sh
remoteman-ctl --pair HOST:7791
```

Approve the pairing code shown on stderr in the host's remoteman app (or pass `--totp CODE` if the host enforces TOTP). The host's certificate fingerprint is stored in your remoteman state directory for future connections.

You can also list standalone hosts in `~/.config/ruxn-mcp/hosts.json` (with optional `"relay"` and `"relay_token"` fields when connecting through `remoteman-relay`):

```json
{
  "hosts": [
    {
      "id": "lab-box",
      "name": "Lab Box",
      "addr": "10.0.0.50:7791",
      "os": "linux"
    }
  ]
}
```

A Guesthouse machine with "Allow MCP control" off stays off limits when its remote view is paired or listed here: it is known by its fingerprint and address.

## Passwords and other fields the model must not type

`act` types what the model writes, so a password typed that way has been through the model. `secure_input` is for those fields: with the field focused in the target (a sign-in box, a `sudo` prompt, a UAC prompt that asks for a password), the tool returns a one-time `http://127.0.0.1:PORT/i/...` link. The person opens it on the computer `ruxn-mcp` runs on, sees the target's screen, and types there; the target gets the keystrokes, and the model is told only `entered`, `cancelled`, `expired` or `target_changed`. The last says that the target was turned off or started again meanwhile, or that its name is another machine's now: the text is for the screen that was there, and is typed nowhere else. The page answers this computer alone, and the link is spent once used.

## Handing a target to a person

`human_takeover` returns a `remoteman://` link to the address a device on the network reaches, with the host's fingerprint, and a `next` line saying what the person must do. A device the host has not paired with is refused until a person opens pairing and accepts it on the host.

`pair_device` does that without the Guesthouse window, on a Linux host whose Guesthouse has `guesthouse-vm mcp-pair`. It opens pairing for a machine whose remote view a person has switched on, and returns the link for the device and a one-time `http://127.0.0.1:PORT/p/...` page. The person opens the link on their device and the page on the computer the machine runs on; the page shows the name the device gives and six digits, which the device shows too, and the person accepts or declines. The model is told only how it ended (`device_waiting`, `paired`, `declined`, `timed_out`, `closed`), never the device's name or the digits. The page answers this computer alone. That keeps the answer out of the conversation; it is no barrier to a program that already runs on that computer.

## Throwaway copies

`create_throwaway` copies a machine that has "Allow MCP control" on, and only that. It needs a `guesthouse-vm` with `duplicate --lease` and `set --lease`. An older one is refused before anything is copied, as with it a copy that you keep could not be told from one that may go. A `name` that is already a machine's name or id is refused, so leave it out unless you need one, and use the `id` that comes back.

The copy is deleted once it has run and stopped. With `ttl_seconds` it is also turned off and removed when they are over. Guesthouse gives each copy a lease and ends it once you make the copy yours: turn Throwaway off, rename it or change any other setting, copy it, export it or take a snapshot of it. From then on neither happens. `ruxn-mcp` sets, turns off and removes a copy only by its lease, so one you keep stays, even if you decide it at the last moment. Starting and using a copy does not make it yours.

The deadlines are noted in `~/.local/state/ruxn-mcp/copies` (`$XDG_STATE_HOME/ruxn-mcp/copies`), one file for each copy, readable by you alone. If `ruxn-mcp` ends before the time is up, the next one that runs removes the copy, whichever client starts it. With several running, one of them does. A removal that fails is tried again after a minute, then less and less often, up to once an hour. While the drive with the machines is not there, a deadline waits for it. If `ruxn-mcp` is ended while a copy is being made, that copy goes up to an hour later than asked for.

If `guesthouse-vm` refuses `cores`, `ram_gib` or `vram_gib`, the call fails and says which copy was made all the same and what it lacks.

When `guesthouse-vm` refuses something, the model is told only that it did. The reason, which can name other machines, is in `ruxn-mcp`'s log on stderr.

## Running commands and copying files (`exec` and `cp`)

Both `exec` and `cp` are denied by default and require explicit per-VM opt-in on a Linux or macOS Guesthouse host with `guesthouse-vm mcp-agent` (on macOS, `guesthouse-vm` and `lens` are discovered under `/Applications/Guesthouse.app/Contents/Helpers` and `~/Applications/Guesthouse.app/Contents/Helpers` when not on `PATH` or set via `GUESTHOUSE_VM_BIN` / `GUESTHOUSE_LENS_BIN`; on Linux `GUESTHOUSE_MACHINES_DIR` falls back to `GUESTHOUSE_MACHINES`, while on macOS `GUESTHOUSE_MACHINES` is intentionally ignored to match release `guesthouse-vm` builds):

- `exec` runs an executable and argument vector directly inside a running VM through the guest agent (no shell). Enable per VM with `guesthouse-vm set <vm> allow-mcp-exec on` (and `allow-mcp-admin on` for elevated `admin: true` runs). `stdout` and `stderr` are each capped at 32 KiB, and the compact MCP response is bounded at 40,000 bytes (keeping head and tail with an omission count and `truncated: true` when cut), default timeout is 600 s (max 600 s; pass a shorter `timeout_ms` when a command should stop sooner), and `exec` is never automatically retried. The time counts from the call on, and without `wait_ms` the wait for a guest whose agent isn't there yet is part of it. If it is up before the command was sent, the answer is `timeout` and its `message` says that nothing was started.
  - `desktop: true` runs it with the environment of the desktop session that the guest's user is signed in to, so it can open windows and talk to the desktop. Without a session it fails with `no_desktop_session` before anything starts. It cannot be combined with `admin`. On Windows every command runs in the desktop session, with or without it.
  - `stdin` (UTF-8 text) or `stdin_base64` (strict RFC 4648 standard base64 for binary data) passes up to 128 KiB of decoded standard input directly to the command over `DATA`/`CREDIT` frames (mutually exclusive; omitted or null leaves stdin closed at immediate EOF). Input is always inline—never a host file path—and is never written to logs or diagnostics.
- `cp` copies a single file, or with `recursive: true` a directory tree (regular files and directories only; no symlinks, hardlinks, or special files), between an allowlisted host folder and a running VM (`direction: "upload"` requires a `read` or `read_write` folder; `direction: "download"` requires a `write` or `read_write` folder). Allowlist folders per VM with `guesthouse-vm mcp-folder` (`list_targets` reports folder names, modes, and `hidden` policy only, never host paths). `host_path` is relative to the allowlisted folder (no leading `/`, `..`, `\`, or drive prefixes; `.` is allowed only for `recursive: true` uploads with a concrete `guest_path` without a trailing `/` or `\`), hidden-file policy and byte/entry caps apply across the whole tree, recursive downloads never overwrite an existing `host_path`, default timeout is 120 s (max 600 s), and `cp` is never automatically retried.
- Both take `wait_ms` (max 600 s) for a VM that is starting: they wait that long for its agent, `exec` with `desktop` for the desktop session too, and only then does `timeout_ms` begin to count. A VM that is off is `vm_not_running` at once. Only what is sure not to have started is asked again.
- An older `guesthouse-vm` that does not know `desktop`, `wait_ms`, `stdin`, or `recursive` refuses a request carrying one of them before it does anything, and the tool says to upgrade Guesthouse. An older guest agent without `exec_stdin` or `cp_dir` fails cleanly with `start_failed` before starting anything rather than silently dropping input or falling back to a single file. Over the remote fleet backend (`--backend remote`), `ruxn-mcp` checks `GET /v1/capabilities` for `exec_stdin` or `cp_recursive` before dispatching requests that use those options so older fleet servers cannot silently ignore them.

### Client timeouts for long `exec` and `cp` calls

Over stdio, `ruxn-mcp` sends MCP `notifications/progress` updates every 15 seconds while `exec` or `cp` runs if the client sent `_meta.progressToken`. Some MCP clients still apply their own call limits; to let a 10-minute command finish (plus grace):

- **Claude Code:** Over `stdio`, the default limits (~28 h overall, 30 min idle) already cover a 10-minute call, and progress notifications reset `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT`. If you lower those limits, or use `--transport http` (60 s default per-request limit and 5 min default idle limit), set `"timeout": 660000` (milliseconds) on the server entry in `.mcp.json`, or raise `MCP_TOOL_TIMEOUT` / `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT` (and `MCP_TIMEOUT` for HTTP).
- **Codex:** Progress notifications do not extend `tool_timeout_sec` (default 60 s). Set it per server in `~/.codex/config.toml` (or `.codex/config.toml`):

```toml
[mcp_servers.ruxn]
tool_timeout_sec = 660
```

## Inspecting Lens recordings (`lens_timeline` and `lens_report`)

`lens_timeline` and `lens_report` provide read-only access to a VM's recorded Lens events without duplicating any diagnosis logic in `ruxn-mcp`:

- **Off by default per VM:** Both tools require explicit per-VM opt-in: "Allow MCP control" must be enabled for the VM in Guesthouse (with `allow_mcp_lens` not set to `false`), and Lens recording must be enabled in that VM's Lens store `config.json` (`"enabled": true`) with an explicit `vm_id` binding (`--vm-id`) matching the Guesthouse machine id in both `config.json` and `run.json`. Opted-in VMs advertise `lens_timeline` and `lens_report` in `list_targets`.
- **Discovery and `--check`:** `ruxn-mcp` invokes the `lens` CLI out of process. It discovers `lens` from `LENS_BIN`, `GUESTHOUSE_LENS_BIN`, bundled beside `ruxn-mcp`, `PATH`, `Guesthouse.app/Contents/Helpers/lens` (under `/Applications` or `~/Applications` on macOS), `~/.local/bin/lens`, or `~/.local/lib/guesthouse/current/lens`, and locates the store via `LENS_STORE_DIR`, `GUESTHOUSE_LENS_DIR`, or the platform default (`~/Library/Application Support/Guesthouse/Lens` on macOS; `$XDG_STATE_HOME/guesthouse/lens` or `~/.local/state/guesthouse/lens` on Linux). Run `ruxn-mcp --check` to verify detection (`lens=<path>` or `lens=missing`).
- **Bounded outputs and timeouts:** `lens_timeline` filters a run's timeline (limit defaults to 100, max 500; offset max 100000); `lens_report` inspects a single `event_id` with timing, facts, artifact metadata, symbol/frame diagnostics, and surrounding context (`context_limit` defaults to 10 before and after, max 50). Both responses are capped at 128 KiB of formatted MCP JSON text (`truncated: true` when trimmed). Local Lens queries enforce an overall 15 s deadline across target lookup, store verification, `lens` CLI execution, and post-call verification (remote fleet HTTP cap is 60 s).
- **Host-local privacy boundaries:** Every query is scoped strictly to the authorized target and its own `vm_id`-bound runs (verified via `config.json`, `run.json`, symlink checks across the store and `artifacts/`, private read-only staging from verified file descriptors, and post-call re-verification) and never accepts host paths, store overrides, or PDB paths. Both local and remote fleet responses contain V1 facts only — never `possible_causes`, never host filesystem paths, and never raw minidumps or dump payloads (artifacts are exposed only as opaque metadata references with `policy: "local_only"`, secrets are redacted, and follow-up `next` hints are rewritten into safe `lens_timeline` / `lens_report` tool arguments).

## Remote fleet backend

Set `RUXN_ENDPOINT` (and optionally `RUXN_API_KEY`) to route MCP tools to a `ruxn-fleet` HTTP/JSON v1 server (`openapi/v1.yaml`):

```sh
export RUXN_ENDPOINT="https://fleet.example.com"
export RUXN_API_KEY="..."
ruxn-mcp --backend remote
```

## Commercial support

Teams using ruxn-mcp, Guesthouse or remoteman for automated GPU fleets, headless workstations or embedded streaming can arrange paid pilots, SLA support, custom engineering and commercial licensing through [RUXN LLC Enterprise](https://ruxn.com/enterprise/). Reach us at [x@ruxn.com](mailto:x@ruxn.com).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). Copyright (C) 2026 RUXN LLC.
