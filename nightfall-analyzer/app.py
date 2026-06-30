import re
import json
import gzip
from datetime import datetime
from collections import defaultdict
from pathlib import Path
from flask import Flask, render_template, jsonify

LOG_BASE = Path.home() / "Library/Application Support/NightfallAIAgent"
SRC_BASE = Path.home() / "workspace/endpoint-mac-agent/nightfall-ai-agent"

app = Flask(__name__)
_cache = {}


# ──────────────────────────────────────────────
# Log parsers
# ──────────────────────────────────────────────

def parse_endpoint_logs():
    """Format: 2026/06/22 13:40:07:195  Info: message"""
    events = []
    pattern = re.compile(
        r'^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}):\d+\s+(Info|Warn|Error|Debug):\s+(.+)$'
    )
    log_dir = LOG_BASE / "Logs"
    for log_file in sorted(log_dir.glob("*.log")):
        with open(log_file, 'r', errors='replace') as f:
            for line in f:
                m = pattern.match(line.strip())
                if m:
                    ts_str, level, msg = m.groups()
                    try:
                        ts = datetime.strptime(ts_str, "%Y/%m/%d %H:%M:%S")
                        events.append({
                            'ts': ts.isoformat(), 'level': level,
                            'source': 'endpoint', 'msg': msg,
                            'hour': ts.hour, 'date': ts.strftime('%Y-%m-%d'),
                        })
                    except Exception:
                        pass
    return events


def parse_extension_logs():
    """Format: 2026-06-30T05:37:33.152Z INFO [pid] [component] message"""
    events = []
    pattern = re.compile(
        r'^(\S+Z)\s+(INFO|DEBUG|WARN|ERROR)\s+\[\d+\]\s+\[([^\]]+)\]\s+(.+)$'
    )
    ext_dir = LOG_BASE / "ExtensionLogs"

    def process_line(line):
        m = pattern.match(line.strip())
        if not m:
            return None
        ts_str, level, component, msg = m.groups()
        try:
            ts = datetime.fromisoformat(ts_str.replace('Z', '+00:00')).replace(tzinfo=None)
            return {
                'ts': ts.isoformat(), 'level': level.capitalize(),
                'source': 'extension', 'component': component, 'msg': msg,
                'hour': ts.hour, 'date': ts.strftime('%Y-%m-%d'),
            }
        except Exception:
            return None

    for gz_file in sorted(ext_dir.glob("*.log.gz")):
        with gzip.open(gz_file, 'rt', errors='replace') as f:
            for line in f:
                e = process_line(line)
                if e:
                    events.append(e)

    cur = ext_dir / "chrome-extension.log"
    if cur.exists():
        with open(cur, 'r', errors='replace') as f:
            for line in f:
                e = process_line(line)
                if e:
                    events.append(e)

    return events


def parse_hooks_relay():
    """Format: [requestId=xxx] 2026/06/30 14:21:39.219847 [INFO] message"""
    events = []
    pattern = re.compile(
        r'^\[requestId=([a-f0-9]+)\]\s+(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\.\d+\s+\[(\w+)\]\s+(.+)$'
    )
    relay_log = LOG_BASE / "HooksRelay/hooks-relay.log"
    if relay_log.exists():
        with open(relay_log, 'r', errors='replace') as f:
            for line in f:
                m = pattern.match(line.strip())
                if m:
                    req_id, ts_str, level, msg = m.groups()
                    try:
                        ts = datetime.strptime(ts_str, "%Y/%m/%d %H:%M:%S")
                        events.append({
                            'ts': ts.isoformat(), 'level': level.capitalize(),
                            'source': 'hooks', 'request_id': req_id, 'msg': msg,
                            'hour': ts.hour, 'date': ts.strftime('%Y-%m-%d'),
                        })
                    except Exception:
                        pass
    return events


# ──────────────────────────────────────────────
# Categorization
# ──────────────────────────────────────────────

CATEGORY_RULES = [
    # hooks source
    ('hooks', lambda e: 'userpromptsubmit' in e['msg'].lower(), 'claude_prompts'),
    ('hooks', lambda e: 'pretooluse' in e['msg'].lower() or 'posttooluse' in e['msg'].lower(), 'claude_tool_calls'),
    ('hooks', lambda e: True, 'hooks_relay'),
    # extension source
    ('extension', lambda e: e.get('component') == 'upload', 'file_uploads'),
    ('extension', lambda e: e.get('component') in ('native-process', 'native'), 'browser_config'),
    ('extension', lambda e: True, 'extension_other'),
    # endpoint source
    ('endpoint', lambda e: 'clipboard' in e['msg'].lower(), 'clipboard'),
    ('endpoint', lambda e: '[ne]' in e['msg'].lower() or 'networkextension' in e['msg'].lower(), 'network_extension'),
    ('endpoint', lambda e: 'started' in e['msg'].lower() or 'version' in e['msg'].lower(), 'agent_lifecycle'),
    ('endpoint', lambda e: 'status bar' in e['msg'].lower(), 'ui_events'),
    ('endpoint', lambda e: 'activetabdetails' in e['msg'].lower() or 'copy source' in e['msg'].lower(), 'browser_tracking'),
    ('endpoint', lambda e: 'daemon' in e['msg'].lower() or 'registration' in e['msg'].lower() or 'xpc' in e['msg'].lower(), 'daemon_comm'),
    ('endpoint', lambda e: 'screencapture' in e['msg'].lower() or 'screen capture' in e['msg'].lower(), 'screen_capture'),
    ('endpoint', lambda e: e['level'] == 'Error', 'errors'),
    ('endpoint', lambda e: e['level'] == 'Warn', 'warnings'),
    ('endpoint', lambda e: True, 'system'),
]

def categorize(event):
    src = event['source']
    for rule_src, test, cat in CATEGORY_RULES:
        if rule_src == src and test(event):
            return cat
    return 'other'


# ──────────────────────────────────────────────
# Aggregation
# ──────────────────────────────────────────────

def aggregate(events):
    by_hour = defaultdict(int)
    by_date = defaultdict(int)
    by_source = defaultdict(int)
    by_category = defaultdict(int)
    by_level = defaultdict(int)
    by_date_cat = defaultdict(lambda: defaultdict(int))
    by_hour_cat = defaultdict(lambda: defaultdict(int))

    for e in events:
        cat = e['category']
        by_hour[e['hour']] += 1
        by_date[e['date']] += 1
        by_source[e['source']] += 1
        by_category[cat] += 1
        by_level[e['level']] += 1
        by_date_cat[e['date']][cat] += 1
        by_hour_cat[e['hour']][cat] += 1

    return {
        'by_hour': {str(k): v for k, v in sorted(by_hour.items())},
        'by_date': dict(sorted(by_date.items())),
        'by_source': dict(by_source),
        'by_category': dict(sorted(by_category.items(), key=lambda x: -x[1])),
        'by_level': dict(by_level),
        'by_date_cat': {k: dict(v) for k, v in sorted(by_date_cat.items())},
        'by_hour_cat': {str(k): dict(v) for k, v in sorted(by_hour_cat.items())},
    }


# ──────────────────────────────────────────────
# Rule-based analysis engine (no LLM required)
# ──────────────────────────────────────────────

CATEGORY_DESCRIPTIONS = {
    'browser_config':    'Chrome extension polling the agent for DLP configuration (every ~60s)',
    'extension_other':   'Browser extension activity — scans, policy checks, content inspection',
    'hooks_relay':       'Nightfall intercepting Claude Code tool calls for DLP review',
    'file_uploads':      'Browser file upload events monitored for sensitive data',
    'clipboard':         'Clipboard copy/paste events tracked for data exfiltration risk',
    'claude_tool_calls': 'Claude Code PreToolUse/PostToolUse hooks — each tool call inspected',
    'claude_prompts':    'Claude Code UserPromptSubmit hooks — prompts scanned before sending',
    'ui_events':         'Agent status bar / tray icon lifecycle events',
    'browser_tracking':  'Active browser tab URL and user captured for copy-source attribution',
    'network_extension': 'macOS Network Extension controlling/filtering network traffic',
    'agent_lifecycle':   'Agent process start, stop, version changes',
    'daemon_comm':       'XPC communication between agent components (daemon ↔ UI agent)',
    'screen_capture':    'Screen replay / capture events (off by default)',
    'errors':            'Error-level events requiring attention',
    'warnings':          'Warning-level events — degraded functionality or missed events',
    'system':            'Miscellaneous system-level agent events',
}

def _peak_hours(by_hour_cat):
    hour_totals = {int(h): sum(cats.values()) for h, cats in by_hour_cat.items()}
    if not hour_totals:
        return []
    peak = sorted(hour_totals.items(), key=lambda x: -x[1])[:3]
    def fmt(h):
        if h == 0: return '12am'
        if h < 12: return f'{h}am'
        if h == 12: return '12pm'
        return f'{h-12}pm'
    return [fmt(h) for h, _ in peak]

def _busiest_day(by_date):
    if not by_date:
        return None, 0
    day, count = max(by_date.items(), key=lambda x: x[1])
    return day, count

def _agent_restarts(events):
    return [e for e in events if e['category'] == 'agent_lifecycle'
            and 'started' in e['msg'].lower()]

def _errors(events):
    return [e for e in events if e['level'] in ('Error', 'Warn')]

def _extract_domains(events):
    domains = set()
    for e in events:
        if e['category'] == 'browser_tracking':
            m = re.search(r'domain=([^\s,]+)', e['msg'])
            if m:
                domains.add(m.group(1))
    return domains

def _hook_verdicts(events):
    block = sum(1 for e in events if e['source'] == 'hooks' and 'action=block' in e['msg'])
    allow = sum(1 for e in events if e['source'] == 'hooks' and 'action=allow' in e['msg'])
    return allow, block

def analyze_events(events, agg):
    dates = list(agg['by_date'].keys())
    total = len(events)
    restarts = _agent_restarts(events)
    err_events = _errors(events)
    peak = _peak_hours(agg['by_hour_cat'])
    busiest_day, busiest_count = _busiest_day(agg['by_date'])
    domains = _extract_domains(events)
    allow, block = _hook_verdicts(events)
    tool_calls = agg['by_category'].get('claude_tool_calls', 0)
    prompts = agg['by_category'].get('claude_prompts', 0)
    clips = agg['by_category'].get('clipboard', 0)
    uploads = agg['by_category'].get('file_uploads', 0)

    # Summary
    date_range = f"{dates[0]} to {dates[-1]}" if len(dates) > 1 else (dates[0] if dates else 'unknown')
    summary = (
        f"NightfallAI agent logged {total:,} events across {len(dates)} day(s) ({date_range}). "
        f"The agent monitored {clips} clipboard events, {tool_calls + prompts} Claude Code interactions, "
        f"and {uploads} file upload events. "
        f"{'The agent restarted ' + str(len(restarts)) + ' time(s), indicating process or update activity. ' if restarts else ''}"
        f"Peak activity hours were {', '.join(peak)}."
    )

    # Key events
    key_events = []
    for r in restarts[:5]:
        ver = re.search(r'version ([\d.]+)', r['msg'])
        key_events.append(f"[{r['ts'][:16]}] Agent started — version {ver.group(1) if ver else 'unknown'}")
    for e in err_events[:5]:
        key_events.append(f"[{e['ts'][:16]}] {e['level']}: {e['msg'][:100]}")
    if block:
        key_events.append(f"{block} Claude Code hook(s) returned action=block (DLP policy triggered)")
    if domains:
        key_events.append(f"Browser copy-source domains tracked: {', '.join(list(domains)[:5])}")

    # Activity patterns
    by_dow = defaultdict(int)
    for date_str, count in agg['by_date'].items():
        try:
            dow = datetime.strptime(date_str, '%Y-%m-%d').strftime('%A')
            by_dow[dow] += count
        except Exception:
            pass
    active_days = sorted(by_dow.items(), key=lambda x: -x[1])
    activity = (
        f"Activity peaks at {', '.join(peak)} (local time). "
        f"Busiest day was {busiest_day} with {busiest_count:,} events. "
        + (f"Most active day-of-week: {active_days[0][0]}. " if active_days else "")
        + f"Claude Code generated {tool_calls} tool-call hook events and {prompts} prompt hook events, "
        f"suggesting active AI-assisted development sessions."
    )

    # Anomalies
    anomalies = []
    missed = [e for e in events if 'missed' in e['msg'].lower() and e['level'] == 'Warn']
    if missed:
        anomalies.append(f"{len(missed)} 'Missed clipboard event' warning(s) — agent briefly overloaded or sleeping")
    conn_drops = [e for e in events if 'interrupted' in e['msg'].lower() or 'invalidated' in e['msg'].lower()]
    if conn_drops:
        anomalies.append(f"{len(conn_drops)} daemon connection drop(s) — XPC service was temporarily unavailable")
    if block:
        anomalies.append(f"{block} DLP hook block(s) detected — a Claude Code action was denied by policy")
    high_days = [(d, c) for d, c in agg['by_date'].items() if c > total / len(dates) * 2]
    for d, c in high_days[:2]:
        anomalies.append(f"{d} had unusually high activity: {c:,} events ({c/total*100:.0f}% of total)")
    if not anomalies:
        anomalies.append("No significant anomalies detected in this log window")

    # Insights
    insights = []
    browser_config_pct = agg['by_category'].get('browser_config', 0) / total * 100
    insights.append(
        f"Browser config polling accounts for {browser_config_pct:.0f}% of all events — "
        "this is expected heartbeat traffic (every 60s), not actionable."
    )
    if tool_calls > 0:
        avg_per_day = tool_calls / len(dates)
        insights.append(
            f"Claude Code is actively monitored: {tool_calls} tool calls across {len(dates)} days "
            f"({avg_per_day:.0f}/day avg) — every Bash, Read, Edit call passes through Nightfall DLP."
        )
    if clips > 0:
        insights.append(
            f"{clips} clipboard events captured — Nightfall is tracking copy/paste activity "
            "and attributing it to browser tab sources for DLP context."
        )
    if len(restarts) > 2:
        insights.append(
            f"Agent restarted {len(restarts)} times — consider checking for crashes or frequent OS updates "
            "triggering process restarts."
        )
    if err_events:
        err_count = agg['by_level'].get('Error', 0)
        warn_count = agg['by_level'].get('Warn', 0)
        insights.append(
            f"{err_count} errors and {warn_count} warnings logged — review daemon connection drops "
            "and missed clipboard events for stability improvements."
        )

    return {
        'summary': summary,
        'key_events': key_events,
        'activity_patterns': activity,
        'anomalies': anomalies,
        'insights': insights,
        'top_categories_explained': CATEGORY_DESCRIPTIONS,
    }


# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────

# ──────────────────────────────────────────────
# Source code event type extraction
# ──────────────────────────────────────────────

# Which Swift enum names we care about, mapped to a human label and subsystem
ENUM_TARGETS = {
    'EventType':             ('Core exfiltration event types sent to server',         'exfil'),
    'ExfilMedium':           ('Channel/medium through which exfiltration occurs',      'exfil'),
    'PolicyMonitoringType':  ('Backend policy monitoring categories',                  'policy'),
    'PolicyType':            ('Policy enforcement actions (BLOCK/MONITOR/NOTIFY)',      'policy'),
    'Action':                ('Rule-engine action returned per event',                  'policy'),
    'PBEventType':           ('Pasteboard/clipboard operation types',                  'clipboard'),
    'ESEventType':           ('macOS Endpoint Security file/process events',           'filesystem'),
    'LineageEventType':      ('Data lineage tracking operations',                      'filesystem'),
    'WebSocketMessage.Action': ('WebSocket messages from browser extension → agent',   'websocket'),
    'HookEventName':         ('Claude Code / AI agent hook event names',               'hooks'),
    'HookOutcome':           ('Hook evaluation result sent to telemetry',              'hooks'),
    'BrowserExtensionEvent': ('Browser extension lifecycle telemetry events',          'telemetry'),
    'SessionType':           ('User session classification (personal/business)',        'session'),
    'ContentType':           ('Content type scanned by DLP engine',                    'dlp'),
    'MonitoringType':        ('Network monitoring classification',                     'network'),
}

def extract_swift_enums():
    """Parse Swift source files and extract enum cases with their raw values."""
    results = {}  # enum_name -> list of {case, raw_value, file}

    swift_files = list(SRC_BASE.rglob("*.swift"))
    # Strip test files to avoid noise
    swift_files = [f for f in swift_files if 'Tests' not in str(f) and 'xcuserdata' not in str(f)]

    enum_block_re = re.compile(
        r'enum\s+(\w+)\s*(?::\s*[^\{]+)?\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}',
        re.DOTALL
    )
    case_re = re.compile(r'case\s+(\w+)\s*(?:=\s*"([^"]+)")?')

    for swift_file in swift_files:
        try:
            text = swift_file.read_text(errors='replace')
        except Exception:
            continue

        for m in enum_block_re.finditer(text):
            enum_name = m.group(1)
            body = m.group(2)
            if enum_name not in ENUM_TARGETS:
                continue

            cases = []
            for cm in case_re.finditer(body):
                case_name = cm.group(1)
                raw = cm.group(2) or case_name  # use raw value if present, else case name
                cases.append({'case': case_name, 'raw': raw, 'file': str(swift_file.relative_to(SRC_BASE))})

            if cases:
                if enum_name not in results:
                    results[enum_name] = cases
                else:
                    results[enum_name].extend(cases)

    return results


def build_log_corpus():
    """Build a single searchable string from all log content for cross-referencing."""
    parts = []
    log_dir = LOG_BASE / "Logs"
    for f in log_dir.glob("*.log"):
        try:
            parts.append(f.read_text(errors='replace'))
        except Exception:
            pass

    relay = LOG_BASE / "HooksRelay/hooks-relay.log"
    if relay.exists():
        parts.append(relay.read_text(errors='replace'))

    ext_dir = LOG_BASE / "ExtensionLogs"
    for gz in ext_dir.glob("*.log.gz"):
        try:
            with gzip.open(gz, 'rt', errors='replace') as fh:
                parts.append(fh.read())
        except Exception:
            pass
    cur = ext_dir / "chrome-extension.log"
    if cur.exists():
        parts.append(cur.read_text(errors='replace'))

    return '\n'.join(parts)


def analyze_source_events():
    """Extract enum types from source code and cross-reference with logs."""
    enums = extract_swift_enums()
    corpus = build_log_corpus()

    output = []
    for enum_name, cases in sorted(enums.items()):
        desc, subsystem = ENUM_TARGETS.get(enum_name, ('', 'other'))
        # Deduplicate cases
        seen_cases = {}
        for c in cases:
            k = c['case']
            if k not in seen_cases:
                seen_cases[k] = c
        unique_cases = list(seen_cases.values())

        case_details = []
        for c in unique_cases:
            # Search for case name and raw value in logs
            found_by_raw = bool(c['raw'] and c['raw'] in corpus)
            found_by_case = bool(c['case'] in corpus)
            observed = found_by_raw or found_by_case
            # Count approximate occurrences
            count = corpus.count(c['raw']) if c['raw'] else 0
            if count == 0:
                count = corpus.count(c['case'])
            case_details.append({
                'case': c['case'],
                'raw': c['raw'],
                'observed': observed,
                'count': count,
                'file': c['file'],
            })

        case_details.sort(key=lambda x: -x['count'])

        observed_count = sum(1 for c in case_details if c['observed'])
        output.append({
            'enum': enum_name,
            'description': desc,
            'subsystem': subsystem,
            'total_cases': len(case_details),
            'observed_in_logs': observed_count,
            'cases': case_details,
        })

    output.sort(key=lambda x: -x['observed_in_logs'])
    return output


# ──────────────────────────────────────────────
# Hook trace parser
# ──────────────────────────────────────────────

SPAN_NAMES = [
    ('hook-relay starting',   'Relay Start',    '#3b82f6'),
    ('stdin read',            'Read Stdin',     '#06b6d4'),
    ('parsed hook event',     'Parse Event',    '#8b5cf6'),
    ('sending XPC message',   'Send XPC',       '#f59e0b'),
    ('XPC response received', 'DLP Scan',       '#10b981'),
    ('verdict mapped',        'Map Verdict',    '#a78bfa'),
    ('hook-relay exiting',    'Exit',           '#64748b'),
]

def parse_hook_traces():
    relay_log = LOG_BASE / "HooksRelay/hooks-relay.log"
    if not relay_log.exists():
        return []

    line_re = re.compile(
        r'^\[requestId=([a-f0-9]+)\]\s+(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+\[(\w+)\]\s+(.+)$'
    )
    event_re = re.compile(
        r'source=(\S+)\s+event=(\S*)\s+tool=(\S*)\s+toolUseId=(\S*)\s+sessionId=(\S+)\s+contents=(\d+)\s+contentBytes=(\d+)'
    )
    action_re = re.compile(r'action=(\w+)')
    latency_re = re.compile(r'agent responded in ([\d.]+)(ms|µs|s)')
    bytes_re   = re.compile(r'bodyBytes=(\d+)')
    stdin_re   = re.compile(r'bytes=(\d+)')

    raw = {}
    for line in relay_log.read_text(errors='replace').splitlines():
        m = line_re.match(line.strip())
        if not m:
            continue
        rid, ts_str, level, msg = m.groups()
        try:
            ts = datetime.strptime(ts_str, '%Y/%m/%d %H:%M:%S.%f')
        except Exception:
            continue
        raw.setdefault(rid, []).append({'ts': ts, 'msg': msg.strip()})

    traces = []
    for rid, steps in raw.items():
        if len(steps) < 3:
            continue
        steps.sort(key=lambda x: x['ts'])
        t0 = steps[0]['ts']
        t_end = steps[-1]['ts']
        total_ms = (t_end - t0).total_seconds() * 1000

        # Extract fields from parsed hook event line
        source, event, tool, session = 'unknown', 'unknown', '', ''
        content_bytes, body_bytes, stdin_bytes = 0, 0, 0
        verdict = 'unknown'
        latency_ms = 0.0

        for s in steps:
            msg = s['msg']
            em = event_re.search(msg)
            if em:
                source, event, tool = em.group(1), em.group(2), em.group(3)
                session = em.group(5)[:8]
                content_bytes = int(em.group(7))

            am = action_re.search(msg)
            if am and 'action=' in msg:
                verdict = am.group(1)

            lm = latency_re.search(msg)
            if lm:
                val, unit = float(lm.group(1)), lm.group(2)
                latency_ms = val if unit == 'ms' else (val / 1000 if unit == 'µs' else val * 1000)

            bm = bytes_re.search(msg)
            if bm:
                body_bytes = int(bm.group(1))

            sm = stdin_re.search(msg)
            if sm and 'stdin read' in msg:
                stdin_bytes = int(sm.group(1))

        # Build spans with relative offsets
        spans = []
        prev_ts = t0
        for s in steps:
            for key, label, color in SPAN_NAMES:
                if key in s['msg']:
                    delta_from_start = (s['ts'] - t0).total_seconds() * 1000
                    delta_from_prev  = (s['ts'] - prev_ts).total_seconds() * 1000
                    spans.append({
                        'label': label,
                        'color': color,
                        'offset_ms': round(delta_from_start, 3),
                        'duration_ms': round(delta_from_prev, 3),
                        'msg': s['msg'][:200],
                    })
                    prev_ts = s['ts']
                    break

        traces.append({
            'id': rid[:12],
            'ts': t0.isoformat(),
            'date': t0.strftime('%Y-%m-%d'),
            'time': t0.strftime('%H:%M:%S'),
            'event': event or 'unknown',
            'tool': tool or '',
            'source': source,
            'session': session,
            'verdict': verdict,
            'total_ms': round(total_ms, 3),
            'latency_ms': round(latency_ms, 3),
            'content_bytes': content_bytes,
            'body_bytes': body_bytes,
            'stdin_bytes': stdin_bytes,
            'spans': spans,
        })

    traces.sort(key=lambda x: x['ts'])
    return traces


@app.route('/api/traces')
def get_traces():
    traces = parse_hook_traces()
    # Aggregate stats
    by_verdict = {}
    by_event = {}
    latencies = []
    for t in traces:
        by_verdict[t['verdict']] = by_verdict.get(t['verdict'], 0) + 1
        by_event[t['event']] = by_event.get(t['event'], 0) + 1
        if t['total_ms'] > 0:
            latencies.append(t['total_ms'])

    latencies.sort()
    p50 = latencies[len(latencies)//2] if latencies else 0
    p95 = latencies[int(len(latencies)*0.95)] if latencies else 0
    p99 = latencies[int(len(latencies)*0.99)] if latencies else 0

    return jsonify({
        'total': len(traces),
        'by_verdict': by_verdict,
        'by_event': by_event,
        'p50_ms': round(p50, 3),
        'p95_ms': round(p95, 3),
        'p99_ms': round(p99, 3),
        'avg_ms': round(sum(latencies)/len(latencies), 3) if latencies else 0,
        'traces': traces[-500:],  # last 500
    })


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/traces')
def traces():
    return render_template('traces.html')


def parse_outbound_events():
    """Extract events the agent sends TO wss://endpointagent.nightfall.ai"""
    events = []
    ws_pattern = re.compile(
        r'^(\S+Z)\s+\S+\s+\[\d+\]\s+\[([^\]]+)\]\s+(.+)$'
    )
    ext_dir = LOG_BASE / "ExtensionLogs"

    OUTBOUND_COMPONENTS = {'clipboard', 'websocket', 'auth'}
    SKIP_MSGS = {'GETBROWSERCONFIG', 'GETPORT', 'GETDEVICEINFO',
                 'Message loop', 'Log writer', 'Process started'}

    def process(line):
        m = ws_pattern.match(line.strip())
        if not m:
            return None
        ts_str, comp, msg = m.groups()
        if comp not in OUTBOUND_COMPONENTS:
            return None
        if any(s in msg for s in SKIP_MSGS):
            return None
        try:
            ts = datetime.fromisoformat(ts_str.replace('Z', '+00:00')).replace(tzinfo=None)
        except Exception:
            return None

        # Classify the outbound event type
        if comp == 'clipboard':
            if msg.startswith('COPY'):
                etype = 'clipboard_copy'
            elif msg.startswith('PASTE') or 'Paste allowed' in msg:
                etype = 'clipboard_paste'
            else:
                etype = 'clipboard_other'
        elif comp == 'websocket':
            if 'TAB_CHANGED' in msg:
                etype = 'tab_changed'
            elif 'CLIPBOARD_PERMISSION' in msg:
                etype = 'clipboard_permission'
            elif 'CLEANUP_FILE_UPLOADS' in msg:
                etype = 'file_upload_cleanup'
            elif 'connection established' in msg:
                etype = 'ws_connected'
            elif 'connection closed' in msg or 'error' in msg.lower():
                etype = 'ws_error'
            elif 'Reconnecting' in msg:
                etype = 'ws_reconnect'
            elif 'failed' in msg.lower():
                etype = 'ws_send_failed'
            else:
                etype = 'ws_other'
        elif comp == 'auth':
            etype = 'auth_failed' if 'failed' in msg.lower() else 'auth_ok'
        else:
            etype = 'other'

        # Extract domain if present
        domain = ''
        dm = re.search(r'"domain"\s*:\s*"([^"]+)"', msg)
        if dm:
            domain = dm.group(1)

        blocked = 'true' in msg.lower() and '"blocked":true' in msg

        return {
            'ts': ts.isoformat(),
            'hour': ts.hour,
            'date': ts.strftime('%Y-%m-%d'),
            'component': comp,
            'event_type': etype,
            'domain': domain,
            'blocked': blocked,
            'msg': msg[:200],
        }

    for gz_file in sorted(ext_dir.glob("*.log.gz")):
        with gzip.open(gz_file, 'rt', errors='replace') as f:
            for line in f:
                e = process(line)
                if e:
                    events.append(e)

    cur = ext_dir / "chrome-extension.log"
    if cur.exists():
        with open(cur, 'r', errors='replace') as f:
            for line in f:
                e = process(line)
                if e:
                    events.append(e)

    # Add SENDLOGS heartbeats from native-process
    sendlogs_pattern = re.compile(
        r'^(\S+Z)\s+\S+\s+\[\d+\]\s+\[native-process\]\s+SENDLOGS:\s+received\s+(\d+)\s+entries'
    )
    for gz_file in sorted(ext_dir.glob("*.log.gz")):
        with gzip.open(gz_file, 'rt', errors='replace') as f:
            for line in f:
                m = sendlogs_pattern.match(line.strip())
                if m:
                    ts_str, count = m.groups()
                    try:
                        ts = datetime.fromisoformat(ts_str.replace('Z', '+00:00')).replace(tzinfo=None)
                        events.append({
                            'ts': ts.isoformat(), 'hour': ts.hour,
                            'date': ts.strftime('%Y-%m-%d'),
                            'component': 'native-process',
                            'event_type': 'sendlogs_heartbeat',
                            'domain': '', 'blocked': False,
                            'msg': f'SENDLOGS: {count} entries sent to server',
                        })
                    except Exception:
                        pass

    cur = ext_dir / "chrome-extension.log"
    if cur.exists():
        with open(cur, 'r', errors='replace') as f:
            for line in f:
                m = sendlogs_pattern.match(line.strip())
                if m:
                    ts_str, count = m.groups()
                    try:
                        ts = datetime.fromisoformat(ts_str.replace('Z', '+00:00')).replace(tzinfo=None)
                        events.append({
                            'ts': ts.isoformat(), 'hour': ts.hour,
                            'date': ts.strftime('%Y-%m-%d'),
                            'component': 'native-process',
                            'event_type': 'sendlogs_heartbeat',
                            'domain': '', 'blocked': False,
                            'msg': f'SENDLOGS: {count} entries sent to server',
                        })
                    except Exception:
                        pass

    events.sort(key=lambda x: x['ts'])
    return events


def aggregate_outbound(events):
    by_type = defaultdict(int)
    by_hour = defaultdict(int)
    by_date = defaultdict(int)
    by_domain = defaultdict(int)
    by_date_type = defaultdict(lambda: defaultdict(int))
    blocked_count = 0

    for e in events:
        et = e['event_type']
        by_type[et] += 1
        by_hour[e['hour']] += 1
        by_date[e['date']] += 1
        by_date_type[e['date']][et] += 1
        if e['domain']:
            by_domain[e['domain']] += 1
        if e['blocked']:
            blocked_count += 1

    top_domains = dict(sorted(by_domain.items(), key=lambda x: -x[1])[:20])

    return {
        'by_type': dict(sorted(by_type.items(), key=lambda x: -x[1])),
        'by_hour': {str(k): v for k, v in sorted(by_hour.items())},
        'by_date': dict(sorted(by_date.items())),
        'by_date_type': {k: dict(v) for k, v in sorted(by_date_type.items())},
        'top_domains': top_domains,
        'blocked_count': blocked_count,
    }


@app.route('/api/analyze')
def analyze():
    events = []
    events.extend(parse_endpoint_logs())
    events.extend(parse_extension_logs())
    events.extend(parse_hooks_relay())
    events.sort(key=lambda x: x['ts'])

    for e in events:
        e['category'] = categorize(e)

    agg = aggregate(events)
    llm = analyze_events(events, agg)

    outbound = parse_outbound_events()
    out_agg = aggregate_outbound(outbound)
    source_events = analyze_source_events()

    return jsonify({
        'total_events': len(events),
        'aggregations': agg,
        'llm_analysis': llm,
        'outbound': {
            'total': len(outbound),
            'aggregations': out_agg,
        },
        'source_events': source_events,
    })


if __name__ == '__main__':
    app.run(debug=False, port=5050)
