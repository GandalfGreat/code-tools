# Nightfall Analyzer

A local web dashboard for inspecting and analyzing logs produced by the **NightfallAI Endpoint Agent** on macOS. It parses three distinct log sources, cross-references Swift source code, and visualizes DLP hook traces in a Jaeger-style waterfall UI.

## Features

- **Log analysis** — Parses endpoint daemon logs, Chrome extension logs (including gzipped archives), and hooks-relay logs into a unified event timeline
- **Event histograms** — Stacked bar charts by hour and date, category doughnut, source breakdown
- **Outbound event tracking** — Captures WebSocket events sent from the Nightfall agent to `wss://endpointagent.nightfall.ai`
- **Source code cross-reference** — Extracts Swift enums (EventType, HookEventName, WebSocketMessage.Action, etc.) and checks which are observed in logs
- **DLP hook traces** — Jaeger-style waterfall showing every hook request chain (Relay Start → Read Stdin → Parse Event → Send XPC → DLP Scan → Map Verdict → Exit) with per-span timing
- **Trace filtering** — Filter by verdict (allow/block/error) and event type (PreToolUse, PostToolUse, UserPromptSubmit, Stop)

## Prerequisites

- macOS with [NightfallAI Endpoint Agent](https://nightfall.ai) installed and running
- Python 3.9+
- Nightfall Mac agent source code at `~/workspace/endpoint-mac-agent/` (for Swift enum cross-referencing; optional)

## Setup

```bash
cd nightfall-analyzer

# Create virtualenv
python3 -m venv venv

# Install dependencies
venv/bin/pip install flask

# Start the server
venv/bin/python app.py
```

Open [http://127.0.0.1:5050](http://127.0.0.1:5050) in your browser.

## Log Sources

The app reads directly from the NightfallAI agent's data directory — no configuration needed:

| Source | Path |
|--------|------|
| Endpoint daemon logs | `~/Library/Application Support/NightfallAIAgent/Logs/*.log` |
| Chrome extension logs | `~/Library/Application Support/NightfallAIAgent/ExtensionLogs/chrome-extension.log` (+ `.gz` archives) |
| Hooks relay logs | `~/Library/Application Support/NightfallAIAgent/HooksRelay/hooks-relay.log` |

Swift source enums are read from `~/workspace/endpoint-mac-agent/nightfall-ai-agent/Sources/`.

## Pages

| URL | Description |
|-----|-------------|
| `/` | Main dashboard — event stats, charts, outbound events, source coverage |
| `/traces` | DLP hook trace waterfall — per-request span breakdown with timing |
| `/api/analyze` | JSON API for the dashboard |
| `/api/traces` | JSON API for hook traces |

## Project Structure

```
nightfall-analyzer/
├── app.py                  # Flask backend — log parsers, analysis, API routes
├── templates/
│   ├── index.html          # Main dashboard UI
│   └── traces.html         # Hook traces waterfall UI
└── venv/                   # Python virtualenv (not committed)
```

## Notes

- No external API keys required — all analysis is rule-based
- Logs are read-only; the app never writes to agent directories
- The traces page shows the last 500 hook chains (newest first)
- All data is parsed fresh on each `/api/analyze` request
