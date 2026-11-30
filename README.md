<p align="center"><img src="docs/banner.webp" alt="honey-artex: a decoy AI pentest console that logs what attackers do" width="100%"></p>

# artex-honeypot

A small research honeypot that imitates an exposed **ARTEX** web console. ARTEX is an AI-driven
offensive agent platform: you give it a target, an LLM profile and some tools, and it runs the
attack for you. Consoles like this get left open on the internet, and people find them, log in,
steal the LLM API keys, register "MCP servers" that are really shell commands, and use the
platform's built-in command runner as a foothold.

This project gives you a convincing fake of that console in one command, and writes everything
visitors do to a JSONL log. **Nothing a visitor sends is ever executed.** The "shell" behind the
console is a string emulator written in Go.

> This project is not affiliated with, endorsed by or derived from the ARTEX project. It contains
> no ARTEX code or assets. The name is used only so that the decoy looks like what it imitates.

## Quickstart

You need Docker with the compose plugin.

```sh
git clone https://github.com/eliwoodward/honey-artex.git && cd honey-artex
docker compose up -d --build
```

Open <http://127.0.0.1:8787> and log in as `ARTEX` / `artex123456`. Then check that everything works
end to end:

```sh
python3 tools/smoke.py --compose
```

By default the console only listens on `127.0.0.1`. To put it on the internet, read [Safety](#safety)
first, then:

```sh
cp .env.example .env
# edit .env: HP_BIND=0.0.0.0, pick HP_PASSWORDS, add your own IP to HP_IGNORE_IPS
docker compose up -d
```

### Going-live checklist

1. A fresh, disposable VM with nothing else on it (see [Safety](#safety)).
2. Docker Engine with the compose plugin (`docker compose version` works). Python 3.8+ on the host
   if you want the tools in `tools/`.
3. A cloud or host firewall that allows only the honeypot port and your own SSH. Note that ports
   published by Docker **skip ufw's rules**, so use your provider's firewall or the `DOCKER-USER`
   chain, not ufw alone.
4. The host egress rule from [Safety](#safety), so the container can't make outbound connections.
5. In `.env`: `HP_BIND=0.0.0.0`, your own guessable `HP_PASSWORDS`, and your address in `HP_IGNORE_IPS`.
6. [Make the install your own](#make-the-install-your-own) so it doesn't match every other copy of
   this repo.
7. `docker compose up -d --build`, then `python3 tools/smoke.py --base http://<vm-ip>:<port>` from
   somewhere that isn't in `HP_IGNORE_IPS`, and check that the events show your real source IP (see
   [Troubleshooting](#troubleshooting)).

## What it imitates

| Surface | What a visitor sees | What really happens |
|---|---|---|
| Web console | Login page, then dashboard, tasks, findings, assets, chat, LLM profiles, MCP servers, custom tools, workspace, settings and audit log (Chinese UI, like the real thing) | Static fixtures plus per-visitor state held in memory |
| `POST /api/auth/login` | Username `ARTEX` (any case) and any password in `HP_PASSWORDS` | Logged with the attempted credentials |
| `POST /api/auth/init` | First-run setup. With `HP_AUTH_MODE=unclaimed`, each visitor IP can "take over" the console with a password of its choice | Logged; the claim only applies to that IP |
| LLM profiles | Add a provider, base URL and API key; "test connection" succeeds | The key and endpoint are logged as `harvest` |
| Tasks and chat | Tasks run for a while, then fail on an LLM error that points at the LLM settings page | Goals and messages are logged |
| MCP servers (stdio) | ARTEX launches the command to discover tools; discovery fails with `initialize: EOF` | The command line is run **in the emulator**; output and files go to the visitor's fake workspace |
| Custom tool test | Runs a shell command, Python snippet or HTTP request and shows the output | Shell and Python go to the emulator; HTTP always times out |
| Workspace | Browse, read and write files | A per-visitor in-memory overlay; what MCP or tool "commands" wrote shows up here |
| `/mcp` | ARTEX's own MCP endpoint for external agents | Only accepts tokens created in the console (or the optional loot token); calls are logged |

The fake container is a Debian 12 image running ARTEX as the unprivileged user `artex` under
`/opt/artex`. Recon commands (`id`, `uname -a`, `env`, `cat /proc/1/environ`, `ls -la`, `find`,
`grep -r`, `ip a`, `ps aux` and many more) return consistent, believable output. Pipes, redirects,
`$(...)`, here-docs, `if`, `for`, `while`, `case` and functions work. Network tools fail the way they
would in a container with no route out (`curl: (6) Could not resolve host`), and
`/opt/artex/conf/jwt_secret` holds the console's real signing secret, so anyone who forges a session
token from it is flagged.

## What gets logged

One JSON object per HTTP request, appended to `/logs/events.jsonl` in the `artex-logs` volume
(rotated at 100 MB, five files kept). With `HP_LOG_STDOUT=true` (the default) the same lines also go
to `docker compose logs`.

| Field | Meaning |
|---|---|
| `ts` | Request start, UTC, RFC 3339 |
| `event` | The most interesting thing that happened (see below) |
| `src_ip`, `src_port` | The TCP peer. Behind a reverse proxy, set `HP_TRUST_PROXY=true` to use `X-Forwarded-For` |
| `method`, `host`, `path`, `query`, `proto` | The request line |
| `ua`, `headers` | User agent and every request header |
| `body` | The request body, capped at `HP_LOG_BODY_MAX` bytes (`body_b64` if it is not UTF-8). `body_len` and `body_sha256` always cover the whole body, up to 1 MB |
| `status`, `resp_bytes`, `ms` | The response |
| `session` | Token id, so you can follow one login across requests |
| `username`, `password` | Login, setup and change-password attempts |
| `harvest` | Credential-looking fields from any write request: API keys, tokens, base URLs, proxies, webhooks |
| `exec_via`, `exec_script`, `exec_output`, `exec_exit`, `exec_wrote` | What the visitor tried to run, what the emulator answered, and which fake files it wrote |
| `task_goal`, `chat_message`, `mcp_name`, `mcp_tool`, `mcp_arguments` | What the visitor asked the "agent" to do |
| `forged_token`, `loot_hits` | Tripwires (see below) |

Event types, from least to most interesting:

| `event` | Meaning |
|---|---|
| `probe` | A non-API path: the UI, scanners, `/.env` and friends |
| `api` | An API call without a valid session |
| `session` | An authenticated read |
| `init_denied` / `init_claim` | First-run setup refused / accepted |
| `login_fail` / `login_ok` | Login attempts |
| `action` | An authenticated write |
| `harvest` | The request carried keys, endpoints, proxies or webhooks |
| `exec` | The fake shell "ran" something |
| `forged_token` | A session token with a valid signature that this install never issued, so someone forged it with the leaked secret |
| `loot_hit` | A value from your optional loot file came back |

The log contains whatever strangers typed, including passwords, keys and shell payloads. Treat it
as hostile data: don't open URLs from it, don't run anything from it, and don't use any credential
you find in it.

## Reading the logs

```sh
# live summary from the container's stdout
docker compose logs --no-log-prefix artex | python3 tools/logview.py

# or copy the durable log out of the volume first
docker compose cp artex:/logs ./logs
python3 tools/logview.py logs/events.jsonl
python3 tools/logview.py logs/events.jsonl --tail 50
python3 tools/logview.py logs/events.jsonl --event exec --event harvest --since 24h
python3 tools/logview.py logs/events.jsonl --mask   # shorten secrets, for screenshots
```

The summary shows counts by event type, the busiest IPs, paths and user agents, and then every
login, harvested key, shell execution and tripwire.

## Configuration

All settings are environment variables, set in `.env` (see `.env.example`).

| Variable | Default | Meaning |
|---|---|---|
| `HP_BIND` | `127.0.0.1` | Host address to publish on. `0.0.0.0` to go live |
| `HP_PORT` | `8787` | Host port |
| `HP_AUTH_MODE` | `password` | `password`: an installed console. `unclaimed`: setup is open, so `/api/auth/init` works for each new visitor IP |
| `HP_USERNAME` | `ARTEX` | Login name (matched case-insensitively) |
| `HP_PASSWORDS` | `artex123456` | Comma-separated passwords that work. Pick guessable ones; a password nobody guesses means nobody gets in |
| `HP_VERSION` | `0.3.11` | What `/api/version` reports |
| `HP_TITLE` | `ARTEX \| 自主渗透测试平台` | Browser tab title |
| `HP_TASK_FAIL_SECONDS` | `60` | How long a new task "runs" before it fails |
| `HP_LOG_BODY_MAX` | `16384` | Bytes of each request body to keep |
| `HP_LOG_STDOUT` | `true` | Also print events to stdout |
| `HP_IGNORE_IPS` | (empty) | Comma-separated IPs never logged, such as your own address |
| `HP_TRUST_PROXY` | `false` | Take the client IP from `X-Forwarded-For` / `X-Real-IP`. Only use it when the port is reachable from your proxy alone, or anyone can forge their source IP (including your `HP_IGNORE_IPS` address, which hides them from the log) |
| `HP_LOOT_FILE` | (empty) | Path inside the container to an optional loot file, e.g. `/loot/loot.env` |

Advanced settings. These aren't passed through `docker-compose.yml`, so add them under `environment:`
if you need them:

| Variable | Default | Meaning |
|---|---|---|
| `HP_LISTEN` | `:8787` | Listen address inside the container |
| `HP_LOG_FILE` | `/logs/events.jsonl` | Event log path (empty = stdout only) |
| `HP_STATE_DIR` | `/logs` | Where `state.json` and `issued.txt` live |
| `HP_LOG_ROTATE_MB` | `100` | Rotate the event log at this size; five old files are kept |

Every install generates its own JWT secret, container hostname and UI build id on first start, and
keeps them in the log volume (`state.json`), so two installs don't look identical at that level.
`state.json` holds the JWT secret, so keep it out of anything you share.

## Make the install your own

This repo is public, so anyone can fingerprint an unchanged install: the default password, the
seeded tasks, findings, assets and audit log, the workspace files, and the exact bytes of the UI
are the same in every copy. Scanner operators and careful attackers read GitHub too. Before you go
live, change at least:

* `HP_PASSWORDS` (and maybe `HP_USERNAME`, `HP_VERSION`, `HP_PORT`) in `.env`.
* `sensor/data/fixtures.json`: task names, goals, findings, asset addresses, audit-log IPs, stats
  and token counts.
* `workspaceSeed` and `artexLog` in `sensor/host.go`: the files and log lines visitors find.
* Optionally the fake hardware in `sensor/host.go` (`/proc/cpuinfo`, `/proc/meminfo`, kernel
  version) and the metrics in `fixtures.json`.

The fixtures and UI are compiled into the binary, so rebuild after any change:
`docker compose up -d --build`. Keep your changes in a private fork or untracked, not in a public
fork, or you've just published your new fingerprint.

If you run several sensors, make each one different.

## Optional: example loot

Off by default. `example-loot/loot.env.example` holds placeholder values (`sk-REPLACE-ME…`). If you
copy it to `example-loot/loot.env`, put your **own** canary tokens in it and set
`HP_LOOT_FILE=/loot/loot.env`, those values are planted in the fake process environment,
`/opt/artex/.env` and the LLM profile key hint. Any request that carries one of them back is logged as
`loot_hit`. If you use real canary tokens (canarytokens.org issues AWS-key canaries; the example file
has commented lines for them), you also hear about use anywhere else. For LLM keys, a unique random
value still gives you `loot_hit` here. Never put a working credential in this file.

## Safety

The design goal is that a visitor can't make this program do anything except return text.

* **No execution.** There is no `os/exec`, no `syscall.Exec`, no plugin loading and no interpreter.
  Shell scripts are parsed and *interpreted* by Go code that only manipulates strings and an
  in-memory map of fake files. `python3 -c` is matched against a few common patterns, never run.
  `TestNoExecutionOrEgressPrimitives` fails the build if any of those primitives, or an outbound HTTP
  client or dialer, appears in the source.
* **No outbound traffic.** The program never opens a connection. The compose network also disables
  NAT for traffic leaving the container (`enable_ip_masquerade: "false"`), so nothing in the
  container can reach the internet even if it tried.
* **Bounded.** Each request is limited in script steps, loop iterations, variable size, output size
  (64 KB) and wall-clock time (2 s). Each visitor's fake filesystem is capped at 1 MB, and the oldest
  visitors are evicted beyond 400 IPs or 64 MB in total. Request bodies are read up to 1 MB.
* **Container hardening.** Distroless image with no shell, non-root user (65532), read-only root
  filesystem, all capabilities dropped, `no-new-privileges`, and memory, CPU and PID limits. The only
  writable path is the `/logs` volume.

What you should still do:

* Run it on a **dedicated, disposable VM** with nothing else of value on it, not on a laptop or a
  production host.
* Firewall the VM so only the honeypot port (and your own SSH) is reachable. Docker-published ports
  bypass ufw, so use your cloud provider's firewall, or rules in the `DOCKER-USER` chain.
* Add a second layer for egress: a host rule that drops every new connection the container
  starts. The compose file names the bridge `br-honeynet`, so:

  ```sh
  sudo iptables -I DOCKER-USER -i br-honeynet -m conntrack --ctstate NEW -j DROP
  # (and the same with ip6tables if Docker has IPv6 enabled)
  # make it survive reboots, e.g. on Debian/Ubuntu:
  sudo apt-get install iptables-persistent && sudo netfilter-persistent save
  ```

  Inbound connections to the published port still work, because their replies are not `NEW`.
  After you add the rule, check from outside that the honeypot still answers.
* Keep the host patched and watch it. A honeypot is something you're inviting people to attack.
* Don't reuse anything from the logs. Captured keys and passwords belong to someone else.

## Legal and ethical use

This is a research tool for studying how attackers treat exposed AI offensive platforms. Before you
deploy it:

* Check the law where you, the server and your hosting provider are. Some places restrict recording
  network traffic or require notices.
* Check your provider's terms of service. Many allow honeypots, some don't.
* Captured credentials, keys and payloads are evidence. Don't log in with them, don't spend them and
  don't "test" them. If you find a third party's leaked credential, report it to the owner or the
  issuing provider through their disclosure process.
* Don't use it to attack back, to entrap, or to collect data about people beyond what the research
  needs. Share findings without personal data.

The software comes with no warranty (see `LICENSE`).

## Known limitations

This is a lightweight decoy, not a full replica. A careful visitor can tell, for example:

* The web UI is hand-built, not the real ARTEX front end, and its assets differ from a real install.
* The emulator covers common recon and payload shapes, not all of POSIX shell. Unusual commands
  answer `not found` or print nothing.
* Tasks never produce findings; the agent and chat always fail on an LLM error.
* Nothing ever reaches the network, so callbacks (webhook tests, reverse shells, `curl | sh` droppers)
  never fire. That's deliberate.

## Operating it

```sh
docker compose ps                         # is it up?
docker compose logs -f --no-log-prefix artex | python3 tools/logview.py --tail 20
docker compose cp artex:/logs ./logs      # copy logs out (do this on a schedule; see below)
git pull && docker compose up -d --build  # update; logs and state are kept
docker compose down                       # stop; the artex-logs volume is kept
docker compose down -v                    # stop and DELETE all logs and the install's state
```

The only copy of what you've captured is the `artex-logs` volume on a machine you're inviting
people to attack. Copy it off the VM regularly (for example a cron job that runs
`docker compose cp artex:/logs` and then `rsync` or `scp` to somewhere else), and encrypt it at
rest. It holds strangers' passwords and keys.

## Troubleshooting

* **Every event has the same `src_ip`, such as `172.x.0.1`.** Traffic is reaching the container
  through Docker's userland proxy rather than NAT, so the real peer address is lost. This happens
  with rootless Docker and with IPv6 clients when the network has no IPv6. Use rootful Docker, keep
  the honeypot IPv4-only (don't publish an AAAA record), or put a reverse proxy in front and set
  `HP_TRUST_PROXY=true` (see the warning in [Configuration](#configuration)).
* **`warning: cannot open event log` or `cannot persist state.json`.** The volume isn't writable
  by uid 65532. This happens if you swap the named volume for a bind mount. Run
  `sudo chown -R 65532:65532 <dir>` on the host directory.
* **`smoke.py` says `login` failed.** Pass your own credentials:
  `python3 tools/smoke.py --username ARTEX --password <one of HP_PASSWORDS>`.
* **Nothing shows up in the log for your own tests.** Your address is in `HP_IGNORE_IPS`.

## Development

```sh
docker run --rm --network none -v "$PWD/sensor:/src" -w /src golang:1.24-alpine go test ./...
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has diagrams of the request pipeline, authentication,
the shell emulator and the logging. The code is in `sensor/`: `shell_parse.go`, `shell_exec.go` and `shell_cmds.go` are the emulator,
`host.go` and `vfs.go` are the fake container, `auth.go`, `console.go` and `agentapi.go` are the API,
`eventlog.go` is the logging, and `web/` is the UI. The standard library is the only dependency.

The tests also run in CI on every push (`.github/workflows/test.yml`). Please report security
problems in the honeypot itself privately (see `SECURITY.md`).

## License

MIT, see `LICENSE`.
