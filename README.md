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

## Remote fleet backend

Set `RUXN_ENDPOINT` (and optionally `RUXN_API_KEY`) to route all 10 MCP tools to a `ruxn-fleet` HTTP/JSON v1 server (`openapi/v1.yaml`):

```sh
export RUXN_ENDPOINT="https://fleet.example.com"
export RUXN_API_KEY="..."
ruxn-mcp --backend remote
```

## Commercial support

Teams using ruxn-mcp, Guesthouse or remoteman for automated GPU fleets, headless workstations or embedded streaming can arrange paid pilots, SLA support, custom engineering and commercial licensing through [RUXN LLC Enterprise](https://ruxn.com/enterprise/). Reach us at [x@ruxn.com](mailto:x@ruxn.com).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). Copyright (C) 2026 RUXN LLC.
