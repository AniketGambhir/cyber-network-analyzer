"""
CyberNet - Network Connectivity & Security Analyzer
Discrete Mathematics course project (Graph Theory, Sets, Relations, Logic, BFS)

Run locally :  python app.py
Render      :  start command  ->  gunicorn app:app
"""
from collections import deque
from flask import Flask, render_template_string, request
from traffic_analyzer import analyze_traffic

app = Flask(__name__)

DEFAULT_DEVICES = "PC1\nPC2\nPC3\nRouter\nServer"
DEFAULT_CONNECTIONS = "PC1,Router,2,yes\nPC2,PC1,3,yes\nPC3,Router,4,yes\nRouter,Server,5,yes"


# --------------------------------------------------------------------------
# 1. Parsing  (names are compared case-insensitively and trimmed, so
#    "pc1", " PC1 " and "PC1" are the same vertex - a common cause of
#    "No path found" / "Disconnected" bugs)
# --------------------------------------------------------------------------
def key(name):
    return " ".join(name.strip().split()).lower()


def parse_devices(text):
    """One device per line (commas also accepted). Returns (display list, key->display map)."""
    names, seen = [], {}
    for raw in text.replace(",", "\n").splitlines():
        label = " ".join(raw.strip().split())
        if label and key(label) not in seen:
            seen[key(label)] = label
            names.append(label)
    return names, seen


def parse_connections(text, seen):
    """
    Accepts Device1,Device2,Weight,yes/no.
    Legacy Device1,Device2,yes/no rows are also accepted with weight 1.
    Returns (edges, errors). Edge = (a, b, weight, authorized_bool).
    """
    edges, errors = [], []
    for raw in text.replace(";", "\n").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) == 3 and parts[2].lower() in ("yes", "no", "y", "n"):
            a, b, auth_text = parts
            weight = 1.0
        elif len(parts) == 4:
            a, b, weight_text, auth_text = parts
            try:
                weight = float(weight_text)
            except ValueError:
                errors.append(f"Invalid weight in connection: '{line}'")
                continue
            if weight < 0:
                errors.append(f"Weight must be zero or positive: '{line}'")
                continue
            if auth_text.lower() not in ("yes", "no", "y", "n"):
                errors.append(f"Authorization must be yes or no: '{line}'")
                continue
        else:
            errors.append(f"Expected Device1,Device2,Weight,yes/no: '{line}'")
            continue

        if not a or not b:
            errors.append(f"Device names cannot be empty: '{line}'")
            continue
        if key(a) == key(b):
            errors.append(f"Ignored self-connection: '{line}'")
            continue

        auth = auth_text.lower() in ("yes", "y")
        for n in (a, b):
            if key(n) not in seen:
                seen[key(n)] = " ".join(n.split())
        edges.append((seen[key(a)], seen[key(b)], weight, auth))
    return edges, errors


# --------------------------------------------------------------------------
# 2. Graph algorithms
# --------------------------------------------------------------------------
def build_graph(devices, edges):
    """Adjacency list for an undirected graph G = (V, E)."""
    g = {d: set() for d in devices}
    for a, b, _, _ in edges:
        g[a].add(b)
        g[b].add(a)
    return g


def components(g):
    """Connected components using BFS. Returns list of sets."""
    seen, comps = set(), []
    for s in g:
        if s in seen:
            continue
        comp, q = {s}, deque([s])
        seen.add(s)
        while q:
            u = q.popleft()
            for v in g[u]:
                if v not in seen:
                    seen.add(v)
                    comp.add(v)
                    q.append(v)
        comps.append(comp)
    return comps


def shortest_path(devices, edges, start, goal):
    """Dijkstra shortest path using authorized edges and non-negative weights."""
    if start not in devices or goal not in devices:
        return None, None

    weighted = {d: [] for d in devices}
    for a, b, weight, authorized in edges:
        if authorized:
            weighted[a].append((b, weight))
            weighted[b].append((a, weight))

    distances = {d: float("inf") for d in devices}
    previous = {d: None for d in devices}
    unvisited = set(devices)
    distances[start] = 0

    while unvisited:
        current = min(unvisited, key=lambda d: distances[d])
        if distances[current] == float("inf"):
            break
        unvisited.remove(current)
        if current == goal:
            break

        for neighbor, weight in weighted[current]:
            if neighbor in unvisited:
                candidate = distances[current] + weight
                if candidate < distances[neighbor]:
                    distances[neighbor] = candidate
                    previous[neighbor] = current

    if distances[goal] == float("inf"):
        return None, None

    path = []
    current = goal
    while current is not None:
        path.append(current)
        current = previous[current]
    path.reverse()
    return path, distances[goal]


def critical_devices(g):
    """Articulation points: removing the device increases the number of components."""
    base = len(components(g))
    crit = []
    for d in g:
        if not g[d]:
            continue
        reduced = {u: (nbrs - {d}) for u, nbrs in g.items() if u != d}
        if len(components(reduced)) > base:
            crit.append(d)
    return crit


# --------------------------------------------------------------------------
# 3. Logic / Boolean security rules
# --------------------------------------------------------------------------
def security_rules(devices, g, edges):
    """
    Rule 1:  unauthorized(connection)                     -> ALERT
    Rule 2:  device has an unauthorized connection        -> device = HIGH RISK
    Rule 3:  device is isolated (degree = 0)              -> device = WARNING
    Rule 4:  none of the above                            -> device = SAFE
    """
    alerts = [f"Unauthorized connection: {a} - {b}" for a, b, weight, ok in edges if not ok]
    risky = {d for a, b, weight, ok in edges if not ok for d in (a, b)}
    status = {}
    for d in devices:
        if d in risky:
            status[d] = "HIGH RISK"
        elif not g[d]:
            status[d] = "WARNING"
        else:
            status[d] = "SAFE"
    return alerts, status


def analyze(devices_text, connections_text, start, dest):
    devices, seen = parse_devices(devices_text)
    edges, errors = parse_connections(connections_text, seen)
    devices = devices + [n for k, n in seen.items() if n not in devices]
    g = build_graph(devices, edges)

    comps = components(g)
    connected = len(comps) == 1 and len(devices) > 0
    degree = {d: len(g[d]) for d in devices}
    top = max(degree.values()) if degree else 0
    most_connected = [d for d in devices if degree[d] == top and top > 0]
    crit = critical_devices(g)

    start_n = seen.get(key(start)) if start.strip() else None
    dest_n = seen.get(key(dest)) if dest.strip() else None
    path, path_weight = shortest_path(devices, edges, start_n, dest_n) if start_n and dest_n else (None, None)
    path_msg = ""
    if not (start_n and dest_n):
        path_msg = "Start or destination device not found in the device list."

    alerts, status = security_rules(devices, g, edges)
    if any(s == "HIGH RISK" for s in status.values()):
        overall = "RISK"
    elif any(s == "WARNING" for s in status.values()) or not connected:
        overall = "WARNING"
    else:
        overall = "SAFE"

    return dict(
        devices=devices, edges=edges, errors=errors, graph=g, degree=degree,
        total=len(devices), links=len(edges), connected=connected,
        comps=[sorted(c) for c in comps], most=most_connected, crit=crit,
        path=path, path_weight=path_weight, path_msg=path_msg, start=start_n or start, dest=dest_n or dest,
        alerts=alerts, status=status, overall=overall,
    )


# --------------------------------------------------------------------------
# 4. Web page
# --------------------------------------------------------------------------
PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberNet - Network Connectivity &amp; Security Analyzer</title>
<style>
:root{--bg:#02040a;--card:#060a11;--line:#0b2a3d;--cy:#00d4ff;--tx:#e8f1f8;--mut:#7f93a6;--ok:#00d4ff;--warn:#ffb400;--bad:#ff4d5e}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% 90%,#052233 0,#02040a 45%);color:var(--tx);font-family:"Segoe UI",Arial,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;padding:20px 48px;border-bottom:1px solid #0a1a26;background:#000}
.logo{font-weight:900;letter-spacing:3px;font-size:22px}.logo b{color:var(--cy)}
header span{color:var(--mut);letter-spacing:1px}.on{color:var(--cy);font-size:13px;letter-spacing:2px}
main{max-width:1200px;margin:0 auto;padding:32px 24px 60px}
section{margin-bottom:34px}.num{color:var(--cy);letter-spacing:4px;font-size:13px}
h2{font-size:34px;letter-spacing:3px;margin:6px 0 4px;text-transform:uppercase}
.sub{color:var(--mut);margin:0 0 22px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:28px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:28px}
label{display:block;color:var(--cy);letter-spacing:3px;font-size:13px;font-weight:700;margin-bottom:6px}
.hint{color:#55677a;font-size:13px;margin-bottom:10px}
textarea,input{width:100%;background:#03060b;border:1px solid var(--line);border-radius:16px;color:var(--tx);padding:18px 20px;font:16px Consolas,monospace}
textarea{height:190px;resize:vertical}input{height:62px}
.row{display:grid;grid-template-columns:1fr 60px 1fr;gap:10px;align-items:end;margin-top:26px}
.arrow{text-align:center;color:var(--cy);font-size:26px;padding-bottom:16px}
button{width:100%;margin-top:30px;height:68px;border-radius:16px;border:1px solid #0a6aa8;background:linear-gradient(90deg,#04162b,#05202a);color:#fff;font-weight:800;letter-spacing:4px;font-size:17px;cursor:pointer}
button:hover{border-color:var(--cy)}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:22px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:24px;min-height:150px;position:relative}
.stat small{color:var(--mut);letter-spacing:3px;font-size:12px}.stat .v{font-size:34px;font-weight:900;margin-top:20px}
.stat em{position:absolute;right:20px;bottom:14px;color:#0e3a52;font-style:normal;letter-spacing:3px;font-size:12px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
.box{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:26px}
.tag{display:inline-block;width:38px;height:38px;line-height:36px;text-align:center;border:1px solid var(--cy);border-radius:9px;color:var(--cy);font-weight:800;margin-right:12px}
h3{display:flex;align-items:center;letter-spacing:3px;font-size:17px;margin:0 0 8px;text-transform:uppercase}
.item{display:flex;justify-content:space-between;align-items:center;background:#03060b;border:1px solid #0a1d2a;border-radius:12px;padding:20px;margin-top:12px}
.badge{width:40px;height:40px;border-radius:50%;border:1px solid #0a6aa8;background:#06283a;color:var(--cy);display:flex;align-items:center;justify-content:center}
.msg{background:#03060b;border:1px solid #0a1d2a;border-radius:12px;padding:22px;margin-top:14px;color:var(--mut)}
.path{font-size:20px;color:var(--cy);font-weight:700}
.vgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:18px;margin-top:16px}
.v{background:#03060b;border:1px solid #0a1d2a;border-radius:18px;padding:26px 12px;text-align:center}
.circle{width:74px;height:74px;margin:0 auto 16px;border:1px solid var(--cy);border-radius:50%;display:flex;align-items:center;justify-content:center;color:var(--cy);font-weight:800;font-size:20px}
.v b{font-size:20px}.v div{color:var(--mut);font-size:13px;margin-top:8px}
.chips span{display:inline-block;border:1px solid var(--line);background:#050b12;color:#8fb3cc;border-radius:8px;padding:12px 18px;margin:6px 10px 0 0;font-size:14px;letter-spacing:1px;text-transform:uppercase}
.err{color:var(--warn);margin:8px 0}
@media(max-width:800px){.grid2,.stats,.row{grid-template-columns:1fr}.arrow{display:none}header{padding:16px 20px}}
#networkGraph{height:540px;min-height:360px;border:1px solid #12354a;border-radius:16px;background:radial-gradient(circle at center,#081b2a,#03070d 72%);overflow:hidden}.graph-toolbar{display:flex;gap:18px;align-items:center;flex-wrap:wrap;margin:14px 0;color:#32d6a0;font-size:13px}.graph-toolbar .red-key{color:#ff6578}.graph-toolbar .path-key{color:#35d8ff}.graph-toolbar button{width:auto;height:auto;margin:0;padding:9px 13px;font-size:11px;letter-spacing:1px;border-radius:8px}.graph-help{color:#71899d;font-size:12px;margin-top:12px}@media(max-width:700px){ #networkGraph{height:420px}.graph-toolbar{gap:10px}}</style><script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script></head><body>
<header><div class="logo">&#9672; CYBER<b>NET</b></div><span>Network Connectivity &amp; Security Analyzer</span><div><a href="/traffic" style="color:#00d4ff;margin-right:16px">TRAFFIC ANALYZER ↗</a><span class="on">&#9679; SYSTEM ONLINE</span></div></header>
<main>
<form method="post" action="/">
<section><div class="num">01</div><h2>Network Input</h2><p class="sub">Enter devices and their connections.</p>
<div class="panel">
 <div class="grid2">
  <div><label>DEVICES</label><div class="hint">One device per line</div><textarea name="devices">{{ f.devices }}</textarea></div>
  <div><label>CONNECTIONS</label><div class="hint">Format: Device1,Device2,Weight,yes/no (yes = authorized)</div><textarea name="connections">{{ f.connections }}</textarea></div>
 </div>
 <div class="row">
  <div><label>START DEVICE</label><input name="start" value="{{ f.start }}"></div>
  <div class="arrow">&rarr;</div>
  <div><label>DESTINATION DEVICE</label><input name="dest" value="{{ f.dest }}"></div>
 </div>
 <button type="submit">ANALYZE NETWORK &nbsp;&rarr;</button>
</div></section>
</form>

{% if r %}
<section><div class="num">02</div><h2>Network Analysis</h2>
{% for e in r.errors %}<div class="err">&#9888; {{ e }}</div>{% endfor %}
<div class="stats">
 <div class="stat"><small>TOTAL DEVICES</small><div class="v">{{ r.total }}</div><em>NODE</em></div>
 <div class="stat"><small>CONNECTIONS</small><div class="v">{{ r.links }}</div><em>EDGE</em></div>
 <div class="stat"><small>CONNECTIVITY</small>
   <div class="v {{ 'ok' if r.connected else 'warn' }}">{{ 'CONNECTED' if r.connected else 'DISCONNECTED' }}</div><em>GRAPH</em></div>
 <div class="stat"><small>SECURITY</small>
   <div class="v {{ {'SAFE':'ok','WARNING':'warn','RISK':'bad'}[r.overall] }}">{{ r.overall }}</div><em>LOGIC</em></div>
</div></section>

<section class="grid2">
 <div class="box"><h3><span class="tag">A</span>Device Degree</h3><p class="sub">Number of connections for each device.</p>
  {% for d in r.devices %}<div class="item"><span>{{ d }}</span><span class="badge">{{ r.degree[d] }}</span></div>{% endfor %}</div>
 <div class="box"><h3><span class="tag">B</span>Critical Device</h3>
  <p class="sub">Most connected device, and devices whose failure disconnects the network.</p>
  <div class="msg"><b>Highest degree:</b>
   {% if r.most %}<span class="path">{{ r.most|join(', ') }}</span>{% else %}none{% endif %}</div>
  <div class="msg"><b>Single point of failure (articulation point):</b>
   {% if r.crit %}<span class="path bad">{{ r.crit|join(', ') }}</span>{% else %}<span class="ok">none</span>{% endif %}</div>
  {% if not r.connected %}<div class="msg warn">Separate components:
   {% for c in r.comps %}[{{ c|join(', ') }}] {% endfor %}</div>{% endif %}
 </div>
</section>

<section class="grid2">
 <div class="box"><h3><span class="tag">C</span>Shortest Path</h3><p class="sub">Shortest route between selected devices.</p>
  <div class="msg" style="text-align:center">
  {% if r.path %}<div class="path">{{ r.path|join(' &rarr; ')|safe }}</div><div style="margin-top:8px">Total weight: {{ r.path_weight }}</div>
  {% else %}{{ r.path_msg or 'No path found' }}{% endif %}</div></div>
 <div class="box"><h3><span class="tag">D</span>Security Analysis</h3><p class="sub">Basic Boolean and logical security rules.</p>
  {% if r.alerts %}
   {% for a in r.alerts %}<div class="msg bad">&#9888; {{ a }}</div>{% endfor %}
  {% else %}<div class="msg"><b class="ok">NETWORK SAFE</b><br>All entered connections are authorized.</div>{% endif %}
  {% for d in r.devices %}<div class="item"><span>{{ d }}</span>
   <span class="{{ {'SAFE':'ok','WARNING':'warn','HIGH RISK':'bad'}[r.status[d]] }}">{{ r.status[d] }}</span></div>{% endfor %}
 </div>
</section>

<section class="box"><h3><span class="tag">E</span>Interactive Network Graph</h3><p class="sub">Drag devices, zoom, and inspect each weighted connection. Green = authorized, red dashed = unauthorized, cyan = Dijkstra shortest path.</p>
 <div class="graph-toolbar"><span>● Authorized</span><span class="red-key">● Unauthorized</span><span class="path-key">● Shortest path</span><button type="button" id="fitGraph">FIT GRAPH</button><button type="button" id="togglePhysics">PAUSE LAYOUT</button></div>
 <div id="networkGraph" role="img" aria-label="Interactive network graph showing devices and their connections"></div>
 <div class="graph-help">Tip: drag a node to rearrange the network. Hover over a connection to inspect its weight and authorization status.</div>
</section>
<script>
(function () {
  const nodeColors = { "SAFE":"#0b3342", "WARNING":"#493510", "HIGH RISK":"#4a1723" };
  const borderColors = { "SAFE":"#25d9ff", "WARNING":"#ffc45c", "HIGH RISK":"#ff6578" };
  const shortestPath = {{ (r.path or [])|tojson }};
  const pathLinks = new Set();
  for (let i = 0; i < shortestPath.length - 1; i++) {
    pathLinks.add([shortestPath[i], shortestPath[i + 1]].sort().join("::"));
  }
  const nodes = new vis.DataSet([
    {% for d in r.devices %}
    { id: {{ loop.index0 }}, label: {{ d|tojson }}, title: {{ (d ~ ' · ' ~ r.status[d] ~ ' · degree ' ~ r.degree[d])|tojson }}, color: { background: nodeColors[{{ r.status[d]|tojson }}], border: borderColors[{{ r.status[d]|tojson }}], highlight: { background: "#123f55", border: "#ffffff" } }, font: { color: "#edf7ff", size: 16, face: "Segoe UI" }, shape: "dot", size: 25, borderWidth: 3 }
    {% if not loop.last %},{% endif %}
    {% endfor %}
  ]);
  const edges = new vis.DataSet([
    {% for e in r.edges %}
    { from: {{ r.devices.index(e[0]) }}, to: {{ r.devices.index(e[1]) }}, label: {{ ('weight ' ~ ('%.2f'|format(e[2])))|tojson }}, title: {{ ((e[0] ~ ' ↔ ' ~ e[1] ~ ' | weight: ' ~ e[2] ~ ' | ' ~ ('AUTHORIZED' if e[3] else 'UNAUTHORIZED')))|tojson }}, color: { color: pathLinks.has([{{ e[0]|tojson }}, {{ e[1]|tojson }}].sort().join("::")) ? "#35d8ff" : ({{ 'true' if e[3] else 'false' }} ? "#32d6a0" : "#ff6578"), highlight: "#ffffff", hover: "#ffffff" }, width: pathLinks.has([{{ e[0]|tojson }}, {{ e[1]|tojson }}].sort().join("::")) ? 5 : 2, dashes: {{ 'false' if e[3] else 'true' }}, font: { color: "#a9c3d5", size: 12, strokeWidth: 0, align: "top" } }
    {% if not loop.last %},{% endif %}
    {% endfor %}
  ]);
  const container = document.getElementById("networkGraph");
  const network = new vis.Network(container, { nodes, edges }, {
    autoResize: true, interaction: { hover: true, navigationButtons: true, keyboard: true },
    physics: { enabled: true, stabilization: { iterations: 180 }, barnesHut: { gravitationalConstant: -3500, springLength: 155, springConstant: 0.035 } },
    nodes: { shadow: { enabled: true, color: "#00bfff", size: 14, x: 0, y: 0 } },
    edges: { smooth: { type: "dynamic" }, selectionWidth: 3 },
    configure: { enabled: false }
  });
  document.getElementById("fitGraph").addEventListener("click", () => network.fit({ animation: { duration: 500, easingFunction: "easeInOutQuad" } }));
  const physicsButton = document.getElementById("togglePhysics");
  physicsButton.addEventListener("click", () => {
    const enabled = network.physics.physicsEnabled;
    network.setOptions({ physics: { enabled: !enabled } });
    physicsButton.textContent = enabled ? "RESUME LAYOUT" : "PAUSE LAYOUT";
  });
  network.once("stabilizationIterationsDone", () => network.fit({ animation: { duration: 500 } }));
})();
</script>

<section class="box chips"><div class="num" style="margin-bottom:6px">DISCRETE MATHEMATICS USED</div>
 <span>Graph Theory</span><span>Sets</span><span>Relations</span><span>Connectivity</span>
 <span>Degree of Vertex</span><span>BFS</span><span>Shortest Path</span><span>Boolean Logic</span></section>
{% endif %}
</main></body></html>"""


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        form = {
            "devices": request.form.get("devices", ""),
            "connections": request.form.get("connections", ""),
            "start": request.form.get("start", ""),
            "dest": request.form.get("dest", ""),
        }
        result = analyze(form["devices"], form["connections"], form["start"], form["dest"])
    else:
        form = {"devices": DEFAULT_DEVICES, "connections": DEFAULT_CONNECTIONS,
                "start": "PC2", "dest": "Server"}
        result = analyze(form["devices"], form["connections"], form["start"], form["dest"])
    return render_template_string(PAGE, f=form, r=result)


if __name__ == "__main__":
    app.run(debug=True)


TRAFFIC_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CyberNet Traffic Intelligence</title>
<style>:root{color-scheme:dark;--panel:#0b1423;--line:#17344a;--cyan:#35d8ff;--muted:#94a9bc;--red:#ff6578;--amber:#ffc45c}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% 0,#0d2b43,#050914 45%);color:#edf7ff;font:15px Segoe UI,Arial}header{padding:22px 5%;border-bottom:1px solid var(--line);display:flex;justify-content:space-between}a{color:var(--cyan);text-decoration:none}main{max-width:1150px;margin:auto;padding:38px 22px 70px}.eyebrow{color:var(--cyan);letter-spacing:3px;font-size:12px}h1{font-size:clamp(30px,5vw,48px);margin:8px 0}.sub,.note{color:var(--muted);line-height:1.6}.panel,.metric,.result{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:22px;margin-top:18px}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}.cols{display:grid;grid-template-columns:1fr 1fr;gap:15px}.metric small{color:var(--muted)}.metric strong{display:block;font-size:25px;margin-top:12px}label{display:block;color:var(--cyan);font-weight:bold;margin:14px 0 8px}textarea,input{width:100%;background:#050b15;color:#edf7ff;border:1px solid var(--line);border-radius:10px;padding:13px;font:14px Consolas}textarea{min-height:190px}input{max-width:230px}button{background:linear-gradient(90deg,#07314a,#07536a);border:1px solid #167c9d;color:white;padding:14px 22px;border-radius:10px;font-weight:800;cursor:pointer;margin-top:16px}.warn{color:var(--amber)}.bad{color:var(--red)}.good{color:#60e3b1}ul{line-height:1.9;color:var(--muted)}.note{font-size:13px}@media(max-width:760px){.grid{grid-template-columns:repeat(2,1fr)}.cols{grid-template-columns:1fr}}</style></head><body>
<header><b>◈ CYBER<span style="color:var(--cyan)">NET</span> / TRAFFIC INTELLIGENCE</b><a href="/">← GRAPH ANALYZER</a></header><main>
<div class="eyebrow">MODULE 02 / NETWORK PERFORMANCE &amp; DEFENSIVE ANALYTICS</div><h1>Network Traffic Analyzer</h1><p class="sub">Analyze aggregated flow records, packet volume, throughput, latency, unusual traffic and rate-limiting simulations.</p>
<div class="panel"><form method="post"><label>FLOW DATA — ONE RECORD PER LINE</label><p class="note">CSV: Source,Destination,Packets,Bytes,DurationSeconds,LatencyMs,Protocol</p>
<textarea name="traffic" placeholder="PC1,Server,1200,850000,10,24,TCP&#10;PC2,Server,900,620000,10,31,TCP&#10;PC3,API,15000,9000000,10,180,UDP">{{ raw }}</textarea>
<div class="cols"><div><label>LINK BANDWIDTH (Mbps)</label><input name="bandwidth" type="number" min=".1" step=".1" value="{{ s.bandwidth }}"></div><div><label>LATENCY ALERT THRESHOLD (ms)</label><input name="latency" type="number" min="0" value="{{ s.latency }}"></div>
<div><label>PACKET ALERT THRESHOLD / SOURCE</label><input name="packet_limit" type="number" min="1" value="{{ s.packet_limit }}"></div><div><label>BUCKET CAPACITY / RATE</label><div class="cols"><input name="bucket_capacity" type="number" min="1" value="{{ s.bucket_capacity }}"><input name="refill_rate" type="number" min="1" value="{{ s.refill_rate }}"></div></div></div><button>ANALYZE TRAFFIC →</button></form></div>
{% if r %}<div class="eyebrow" style="margin-top:30px">ANALYSIS OUTPUT</div><div class="grid">
<div class="metric"><small>FLOW RECORDS</small><strong>{{ r.flow_count }}</strong></div><div class="metric"><small>TOTAL PACKETS</small><strong>{{ "{:,}".format(r.total_packets) }}</strong></div><div class="metric"><small>THROUGHPUT</small><strong>{{ "%.3f"|format(r.throughput_mbps) }} Mbps</strong></div><div class="metric"><small>BANDWIDTH USE</small><strong>{{ "%.1f"|format(r.utilization) }}%</strong></div>
<div class="metric"><small>DATA TRANSFERRED</small><strong>{{ "%.2f"|format(r.total_bytes/1000000) }} MB</strong></div><div class="metric"><small>AVERAGE LATENCY</small><strong>{{ "%.1f"|format(r.avg_latency) }} ms</strong></div><div class="metric"><small>UNIQUE SOURCES</small><strong>{{ r.source_count }}</strong></div><div class="metric"><small>ANOMALY FLAGS</small><strong>{{ r.anomalies|length }}</strong></div></div>
{% for e in r.errors %}<p class="warn">⚠ {{ e }}</p>{% endfor %}<div class="cols"><div class="result"><h3>Unusual Traffic Signals</h3>{% if r.anomalies %}<ul>{% for x in r.anomalies %}<li><b>{{ x.source }}</b>: {{ x.reason }}</li>{% endfor %}</ul>{% else %}<p class="good">No anomaly rule triggered.</p>{% endif %}</div>
<div class="result"><h3>Possible Flood Pattern</h3>{% if r.flood_sources %}<ul>{% for x in r.flood_sources %}<li class="bad">{{ x.source }}: {{ "{:,}".format(x.packets) }} packets exceeded your threshold.</li>{% endfor %}</ul>{% else %}<p class="good">No source exceeded the packet threshold.</p>{% endif %}<p class="note">A heuristic warning only; high traffic may be legitimate.</p></div></div>
<div class="cols"><div class="result"><h3>Token Bucket Simulation</h3><p>Admitted: <b class="good">{{ r.token.admitted }}</b> · Not admitted: <b class="bad">{{ r.token.dropped }}</b></p><p class="note">Capacity {{ r.token.capacity }} tokens; refill {{ r.token.rate }}/second.</p></div>
<div class="result"><h3>Leaky Bucket Simulation</h3><p>Drained: <b class="good">{{ r.leaky.drained }}</b> · Queued: <b>{{ r.leaky.queued }}</b> · Overflow: <b class="bad">{{ r.leaky.dropped }}</b></p><p class="note">Capacity {{ r.leaky.capacity }}; drain rate {{ r.leaky.rate }}/second.</p></div></div>
<p class="note">Throughput = total bits / supplied duration; utilization = throughput / configured bandwidth. Anomaly flags compare source byte totals with a median/MAD threshold. Bucket results are batch simulations, not live router queues. This page does not capture packets or confirm a DoS/DDoS attack.</p>{% endif %}</main></body></html>"""

@app.route("/traffic", methods=["GET","POST"])
def traffic():
    raw = ""
    settings = {"bandwidth":100,"latency":200,"packet_limit":10000,"bucket_capacity":5000,"refill_rate":1000}
    result = None
    if request.method == "POST":
        raw = request.form.get("traffic","")
        for name in settings:
            try: settings[name] = float(request.form.get(name, settings[name]))
            except (TypeError, ValueError): pass
        result = analyze_traffic(raw, settings["bandwidth"], settings["latency"], settings["packet_limit"], settings["bucket_capacity"], settings["refill_rate"])
    return render_template_string(TRAFFIC_PAGE, raw=raw, s=settings, r=result)
