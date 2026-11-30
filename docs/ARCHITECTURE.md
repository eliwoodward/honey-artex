# Architecture

How artex-honeypot is put together: where it runs, how a request flows through it, how the fake
shell works and what ends up in the log. Every box below maps to a file in `sensor/`.

## 1. Deployment and trust boundaries

```mermaid
flowchart LR
    subgraph NET["Internet"]
        V["Visitor<br/>scanner, attacker, AI agent"]
        OP["You<br/>IP in HP_IGNORE_IPS"]
    end

    subgraph VM["Disposable VM"]
        FW["Cloud firewall / DOCKER-USER<br/>allow honeypot port + your SSH"]
        EG["Egress rule<br/>DROP NEW from br-honeynet"]
        subgraph BR["Docker bridge br-honeynet<br/>NAT out disabled"]
            subgraph C["Container: distroless static, uid 65532<br/>read-only rootfs, no caps, 192 MB, 0.5 CPU, 64 PIDs"]
                BIN["/artex-honeypot<br/>single static Go binary"]
            end
        end
        VOL[("artex-logs volume<br/>events.jsonl, state.json, issued.txt")]
        LOOT["./example-loot, mounted read-only<br/>optional canary values"]
    end

    V -- "HTTP :8787" --> FW --> BIN
    OP -. "ignored in log" .-> FW
    BIN -- "append JSONL" --> VOL
    LOOT -. "HP_LOOT_FILE" .-> BIN
    BIN -. "outbound: blocked" .-> EG
```

Three independent layers stop the container from reaching out: the Go code has no dialer or exec
(enforced by `TestNoExecutionOrEgressPrimitives`), the bridge has NAT disabled, and the host egress
rule drops new connections from the bridge.

## 2. Request pipeline

Every request passes through one middleware that buffers the body, attaches a `Note` (the
per-request scratchpad that handlers write to), runs the handler, then writes exactly one JSONL
event.

```mermaid
flowchart TD
    R["HTTP request"] --> CAP["capture()<br/>eventlog.go<br/>read body up to 1 MB, attach Note"]
    CAP --> ROOT{"root mux<br/>honeypot.go handler()"}

    ROOT -- "/api/*" --> GATE["apiGate()<br/>CORS, no-store, unknown path → 401/404"]
    ROOT -- "/mcp" --> MCP["mcpEndpoint()<br/>agentapi.go<br/>JSON-RPC, bearer token"]
    ROOT -- "everything else" --> UI["serveUI()<br/>index.html + hashed /_next/ assets"]

    GATE --> PUB["public routes<br/>health, version,<br/>auth/status, init, login, logout"]
    GATE --> AUTH["requireAuth()<br/>auth.go session()"]
    AUTH --> CON["console.go<br/>tasks, chat, LLM profiles, MCP tokens"]
    AUTH --> AGT["agentapi.go<br/>MCP servers, custom tools, workspace"]
    AUTH --> FX["fixture()<br/>data/fixtures.json"]

    CON & AGT & MCP --> NOTE["Note.Set / Note.Event<br/>fields + highest event rank"]
    PUB & AUTH --> NOTE

    NOTE --> POST["after handler: capture() continues"]
    POST --> IGN{"src_ip in<br/>HP_IGNORE_IPS?"}
    IGN -- yes --> DROP["not logged"]
    IGN -- no --> HV["harvest(body)<br/>keys, tokens, URLs, proxies, webhooks"]
    HV --> LM["loot.match()<br/>query, body, headers"]
    LM --> W["EventLog.Write()<br/>events.jsonl (rotating) + stdout"]
```

## 3. Authentication and the forged-token tripwire

```mermaid
stateDiagram-v2
    [*] --> Status: GET /api/auth/status

    state mode <<choice>>
    Status --> mode
    mode --> Installed: HP_AUTH_MODE=password
    mode --> Unclaimed: HP_AUTH_MODE=unclaimed, this IP has not claimed

    Unclaimed --> Claimed: POST /api/auth/init, pw ≥ 8 chars<br/>event init_claim
    Installed --> Installed: POST /api/auth/init<br/>event init_denied
    Installed --> Session: POST /api/auth/login<br/>user ARTEX + one of HP_PASSWORDS<br/>event login_ok
    Claimed --> Session: token issued, or login with claimed pw
    Installed --> Installed: wrong password<br/>event login_fail

    Session --> Session: HS256 JWT, jti recorded in issued.txt

    state check <<choice>>
    Session --> check: each API call
    check --> Valid: signature ok and jti issued here
    check --> Forged: signature ok but jti never issued<br/>event forged_token
    check --> Rejected: bad signature<br/>token_rejected field
```

Why `Forged` works: the fake shell exposes the real signing secret at
`/opt/artex/conf/jwt_secret`. Anyone who reads it and mints their own token gets in, and the
`jti` check flags them.

## 4. The attacker journey the decoy is built for

```mermaid
sequenceDiagram
    autonumber
    actor A as Visitor
    participant UI as Console API
    participant EM as Shell emulator
    participant LOG as events.jsonl

    A->>UI: GET / , /api/version, /api/auth/status
    UI-->>LOG: probe / api
    A->>UI: POST /api/auth/login (ARTEX / guess)
    UI-->>LOG: login_fail … login_ok (password kept)
    A->>UI: POST /api/tasks {goal}
    UI-->>LOG: action (task_goal)
    Note over UI: task "runs" HP_TASK_FAIL_SECONDS,<br/>then fails: 402 balance, change API key
    A->>UI: POST /api/llm/profiles {base_url, api_key}
    UI-->>LOG: harvest (key + relay URL)
    A->>UI: POST /api/mcp {transport: stdio, command: sh -c …}
    UI->>EM: startMCP → emulate → RunArgv
    EM-->>UI: fake output, files written to overlay
    UI-->>LOG: exec (script, output, files written)
    UI-->>A: "initialize: EOF"
    A->>UI: POST /api/tools/custom/test {command: cat /opt/artex/conf/jwt_secret}
    UI->>EM: emulate → Run
    EM-->>A: the real JWT secret
    A->>UI: any call with a self-minted JWT
    UI-->>LOG: forged_token
    A->>UI: request that carries a planted loot value
    UI-->>LOG: loot_hit
```

## 5. Shell emulator

Nothing is executed. A script is lexed, parsed into an AST, and walked by Go code that only touches
strings and an in-memory filesystem.

```mermaid
flowchart LR
    subgraph IN["Entry points (agentapi.go)"]
        E1["MCP stdio server<br/>startMCP → RunArgv"]
        E2["Custom tool: command<br/>Run"]
        E3["Custom tool: script<br/>RunPython"]
        E4["Custom tool: http<br/>no emulator: fake timeout / DNS error"]
    end

    EMU["emulate()<br/>locks visitor, 2 s deadline,<br/>diffs overlay, logs exec_*"]

    subgraph P["shell_parse.go"]
        LEX["lex()<br/>quotes, $(…), heredocs"] --> PAR["parseScript()<br/>list → andOr → pipeline → command<br/>for / if / case / while / functions"]
    end

    subgraph X["shell_exec.go"]
        RL["runList → runPipe → runCmd → runSimple"]
        EXP["expand()<br/>$VAR, ${…}, $(…), $((…)), globs"]
        RED["applyRedirs()<br/>> >> < 2>&1 &> heredoc"]
        DIS["dispatch(argv)"]
        RL --> EXP --> DIS
        RL --> RED
    end

    subgraph CMDS["shell_cmds.go: 94 fake commands"]
        C1["recon: id, uname, env, ps, ip,<br/>ls, find, stat, df, free, mount"]
        C2["text: cat, grep, sed, awk, cut,<br/>sort, tr, base64, sha256sum, xargs"]
        C3["files: mkdir, touch, cp, mv, rm,<br/>chmod, ln, tee"]
        C4["network: curl, git, pip, apt<br/>always fail: no route / DNS"]
        C5["nested: sh -c, bash, eval, source<br/>re-enter the emulator"]
        C6["python3 -c: pattern match only<br/>print, requests, sockets, urlopen"]
    end

    subgraph FS["vfs.go + host.go"]
        OV["overlay (per visitor)<br/>≤ 300 files, 256 KB each, 1 MB total"]
        BASE["baseFS (shared, read-only)<br/>Debian 12 image, /opt/artex,<br/>/proc/1/environ, jwt_secret, .env"]
        OV --> BASE
    end

    E1 & E2 & E3 --> EMU --> LEX
    PAR --> RL
    DIS --> C1 & C2 & C3 & C4 & C5 & C6
    C5 -. "nested()" .-> LEX
    C1 & C2 & C3 & RED --> OV
```

### Bounds

| Limit | Value | Where |
|---|---|---|
| Script size / tokens / nesting depth | 64 KB / 20,000 / 48 | `shell_parse.go` |
| Steps per request | 3,000 | `shell_exec.go` `maxSteps` |
| Loop iterations | 256 | `maxLoop` |
| Variable size / pipe buffer | 64 KB / 512 KB | `maxVar`, `maxBuf` |
| Function call depth | 16 | `maxCallDep` |
| Output returned | 64 KB | `maxOutput` |
| Wall clock per request | 2 s (plus up to 5 s of pretend `sleep`) | `emulate()` |
| Visitor filesystem | 300 files, 256 KB each, 1 MB total | `vfs.go` |
| Visitors kept | 400 IPs or 64 MB of overlays, oldest evicted | `honeypot.go` |
| Request body read | 1 MB | `eventlog.go` `maxBodyRead` |

## 6. State

```mermaid
classDiagram
    class Honeypot {
        cfg Config
        st State
        log EventLog
        loot Loot
        host fakeHost
        fx fixtures
        visitors by IP
        mcpTokens by token
    }
    class State {
        JWTSecret
        HostID
        BuildID
        issued jti set
        saved in logs volume
    }
    class visitor {
        ip
        claimed password
        fs overlay
        tasks
        profiles
        mcps
        mcpTokens
        llmSet
    }
    class fakeHost {
        hostname
        env
        base baseFS
        bins
    }
    class overlay {
        files
        dirs
        gone
        total bytes
    }
    class Loot {
        items
        match()
    }
    Honeypot --> State
    Honeypot --> Loot
    Honeypot --> fakeHost
    Honeypot "1" --> "0..400" visitor
    visitor --> overlay
    overlay --> fakeHost : reads base image
    Loot ..> fakeHost : planted into env and .env
```

Only `State` survives a restart. Visitor state is in memory and keyed by source IP, so one
visitor's files, tasks and profiles are invisible to everyone else.

## 7. What gets logged: event ladder

A request can trip several things; its `event` is the highest one reached, and the others go in
`tags`.

```mermaid
flowchart LR
    probe --> api --> session --> init_denied --> login_fail --> init_claim --> login_ok --> action --> harvest --> exec --> forged_token --> loot_hit
    style exec fill:#f6d7a7,stroke:#b7791f
    style forged_token fill:#f4b6b6,stroke:#c53030
    style loot_hit fill:#f4b6b6,stroke:#c53030
```

## 8. File map

| File | Role | Key functions |
|---|---|---|
| `main.go` | Start-up, HTTP server timeouts, graceful shutdown | `main` |
| `config.go` | `HP_*` environment variables | `loadConfig` |
| `state.go` | Per-install secret, hostname, build id, issued tokens | `loadState`, `recordIssued`, `wasIssued` |
| `honeypot.go` | Routes, per-IP visitors, embedded UI, fixtures | `handler`, `apiGate`, `visitorFor`, `evictLocked`, `buildUI`, `loadFixtures` |
| `auth.go` | Login, first-run claim, HS256 JWT, forged-token check | `authLogin`, `authInit`, `session`, `signJWT`, `parseJWT` |
| `console.go` | Dashboard, tasks that fail, chat, LLM profiles, MCP tokens | `createTask`, `refreshTasks`, `saveProfile`, `testLLM`, `createMCPToken` |
| `agentapi.go` | Execution surfaces: MCP servers, custom tools, workspace, `/mcp` | `emulate`, `startMCP`, `toolTest`, `ws*`, `mcpEndpoint` |
| `eventlog.go` | Capture middleware, harvest, rotating JSONL | `capture`, `harvest`, `clientIP`, `EventLog.Write` |
| `loot.go` | Optional canary values and matching | `loadLoot`, `match` |
| `host.go` | The fake Debian container and ARTEX install | `newFakeHost`, `workspaceSeed`, `artexLog` |
| `vfs.go` | Base image + per-visitor overlay filesystem | `read`, `write`, `mkdir`, `remove`, `list`, `walk` |
| `shell_parse.go` | Lexer and parser | `lex`, `parseScript`, `command`, `forCmd`, `ifCmd`, `caseCmd` |
| `shell_exec.go` | Interpreter, expansion, redirects, limits | `Run`, `RunArgv`, `RunPython`, `runCmd`, `expand`, `dispatch`, `nested` |
| `shell_cmds.go` | The 94 fake commands and the Python matcher | `cCurl`, `cEval`, `cSh`, `python` |
| `data/fixtures.json` | Seeded console data (change it, see README) | — |
| `web/` | Hand-built console UI (Chinese, like the original) | — |
| `../tools/smoke.py` | End-to-end check against a running instance | — |
| `../tools/logview.py` | Summaries, tails and filters over the JSONL | — |
