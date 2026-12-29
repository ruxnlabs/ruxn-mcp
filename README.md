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

Check auto-detected local providers (`guesthouse-vm`, `remoteman-ctl`, paired hosts):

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
ruxn-mcp --transport http --listen 127.0.0.1:8787
```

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

## Passwords and other fields the model must not type

`act` types what the model writes, so a password typed that way has been through the model. `secure_input` is for those fields: with the field focused in the target (a sign-in box, a `sudo` prompt, a UAC prompt that asks for a password), the tool returns a one-time `http://127.0.0.1:PORT/i/...` link. The person opens it on the computer `ruxn-mcp` runs on, sees the target's screen, and types there; the target gets the keystrokes, and the model is told only `entered`, `cancelled` or `expired`. The page answers this computer alone, and the link is spent once used.

## Handing a target to a person

`human_takeover` returns a `remoteman://` link to the address a device on the network reaches, with the host's fingerprint, and a `next` line saying what the person must do. A device the host has not paired with is refused until a person opens pairing and accepts it on the host.

`pair_device` does that without the Guesthouse window, on a Linux host whose Guesthouse has `guesthouse-vm mcp-pair`. It opens pairing for a machine whose remote view a person has switched on, and returns the link for the device and a one-time `http://127.0.0.1:PORT/p/...` page. The person opens the link on their device and the page on the computer the machine runs on; the page shows the name the device gives and six digits, which the device shows too, and the person accepts or declines. The model is told only how it ended (`device_waiting`, `paired`, `declined`, `timed_out`, `closed`), never the device's name or the digits. The page answers this computer alone. That keeps the answer out of the conversation; it is no barrier to a program that already runs on that computer.

## Running commands and copying files (`exec` and `cp`)

Both `exec` and `cp` are denied by default and require explicit per-VM opt-in on a Linux Guesthouse host with `guesthouse-vm mcp-agent`:

- `exec` runs an executable and argument vector directly inside a running VM through the guest agent (no shell). Enable per VM with `guesthouse-vm set <vm> allow-mcp-exec on` (and `allow-mcp-admin on` for elevated `admin: true` runs). `stdout` and `stderr` are each capped at 32 KiB (`truncated: true` when cut), default timeout is 600 s (max 600 s; pass a shorter `timeout_ms` when a command should stop sooner), and `exec` is never automatically retried. The time counts from the call on, and without `wait_ms` the wait for a guest whose agent isn't there yet is part of it. If it is up before the command was sent, the answer is `timeout` and its `message` says that nothing was started.
  - `desktop: true` runs it with the environment of the desktop session that the guest's user is signed in to, so it can open windows and talk to the desktop. Without a session it fails with `no_desktop_session` before anything starts. It cannot be combined with `admin`. On Windows every command runs in the desktop session, with or without it.
- `cp` copies a single file between an allowlisted host folder and a running VM (`direction: "upload"` requires a `read` or `read_write` folder; `direction: "download"` requires a `write` or `read_write` folder). Allowlist folders per VM with `guesthouse-vm mcp-folder` (`list_targets` reports folder names and modes only, never host paths). `host_path` is relative to the allowlisted folder (no leading `/`, `..`, `\`, or drive prefixes), default timeout is 120 s (max 600 s), and `cp` is never automatically retried.
- Both take `wait_ms` (max 600 s) for a VM that is starting: they wait that long for its agent, `exec` with `desktop` for the desktop session too, and only then does `timeout_ms` begin to count. A VM that is off is `vm_not_running` at once. Only what is sure not to have started is asked again.
- A `guesthouse-vm` from before `desktop` and `wait_ms` refuses a request with one of them before it does anything, and the tool says to upgrade Guesthouse.

### Client timeouts for long `exec` and `cp` calls

Over stdio, `ruxn-mcp` sends MCP `notifications/progress` updates every 15 seconds while `exec` or `cp` runs if the client sent `_meta.progressToken`. Some MCP clients still apply their own call limits; to let a 10-minute command finish (plus grace):

- **Claude Code:** Over `stdio`, the default limits (~28 h overall, 30 min idle) already cover a 10-minute call, and progress notifications reset `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT`. If you lower those limits, or use `--transport http` (60 s default per-request limit and 5 min default idle limit), set `"timeout": 660000` (milliseconds) on the server entry in `.mcp.json`, or raise `MCP_TOOL_TIMEOUT` / `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT` (and `MCP_TIMEOUT` for HTTP).
- **Codex:** Progress notifications do not extend `tool_timeout_sec` (default 60 s). Set it per server in `~/.codex/config.toml` (or `.codex/config.toml`):

```toml
[mcp_servers.ruxn]
tool_timeout_sec = 660
```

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
