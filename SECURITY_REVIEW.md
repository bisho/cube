# Security Review Report — Cube

**Repo:** cube (time series visualization)  
**Scan type:** At-rest codebase review  
**Date:** 2026-05-11  

## Summary

| Severity | Count |
|----------|-------|
| CRITICAL | 1 |
| HIGH | 2 |
| MEDIUM | 2 |

---

## Findings

### 1. [CRITICAL] Complete Absence of Authentication on All API Endpoints

**Location:** `lib/cube/server/server.js:44-130`, `lib/cube/server/collector.js:1-46`, `lib/cube/server/evaluator.js:1-39`

**Description:**  
The entire Cube API — including event ingestion (collector), metric/event querying (evaluator), and board manipulation (visualizer) — has zero authentication or authorization. All HTTP, WebSocket, and UDP endpoints accept requests from any source without credentials. The collector additionally binds to `0.0.0.0` (all interfaces), making it externally accessible.

**Impact:**  
A network-adjacent or internet-exposed attacker gains full read/write access to the entire system:
- Read all historical event data and computed metrics (confidentiality breach)
- Inject arbitrary events into any collection (integrity compromise)
- Overwrite existing events using the `id` field promotion to `_id` (integrity compromise)
- Create unlimited MongoDB collections causing storage exhaustion (availability)
- Modify/delete visualization boards (integrity)

**Attack Path:**
1. Attacker identifies Cube collector service on port 1080 (default, bound to 0.0.0.0)
2. Attacker sends `POST /1.0/event` with arbitrary JSON payload — no auth required
3. Attacker queries all metrics via `GET /1.0/metric?expression=...&start=...&stop=...&step=...` — no auth required
4. Attacker sends WebSocket messages to `/1.0/event/get` to stream all events — no auth required
5. Complete CIA triad compromise achieved without any credentials

**Evidence:**
- `bin/collector-config.js:3` — `"mongo-host": "0.0.0.0"` (binds to all interfaces)
- `lib/cube/server/collector.js:11` — `endpoint.exact("POST", "/1.0/event", poster)` (no auth middleware)
- `lib/cube/server/evaluator.js:18` — `endpoint.exact("GET", "/1.0/metric", metricGet)` (no auth middleware)
- `lib/cube/server/server.js:108-121` — HTTP request handler dispatches to endpoints without any authentication check

**Remediation:**  
Implement authentication middleware on all endpoints. At minimum:
- Add API key or token-based authentication for the collector (event ingestion)
- Add read authentication for the evaluator (metric/event queries)
- Bind services to `127.0.0.1` by default instead of `0.0.0.0`
- Consider network-level controls (firewall rules, VPC) as defense-in-depth

---

### 2. [HIGH] Unauthenticated Event Injection with Arbitrary Document Overwrite

**Location:** `lib/cube/server/event.js:26-91`

**Description:**  
The event `putter` endpoint accepts a user-supplied `id` field and directly promotes it to MongoDB's `_id` primary key. Combined with the `events.save()` call (which performs an upsert), an attacker can overwrite any existing event document by specifying its `_id`. Additionally, the `data` field is stored directly without any sanitization or schema validation.

**Impact:**  
- Overwrite any existing event, corrupting historical data used for metrics and visualizations
- Inject arbitrary data structures into MongoDB, potentially including MongoDB operator keys (`$where`, `$regex`, etc.) that could be exploited by downstream queries
- Create unlimited collections by sending events with distinct `type` values (type regex only validates format `^[a-z][a-zA-Z0-9_]+$`, not against an allowlist)

**Attack Path:**
1. Attacker identifies an existing event `_id` (or guesses common patterns)
2. Attacker sends: `POST /1.0/event` with body `[{"type":"mytype","time":"2026-01-01","id":"TARGET_ID","data":{"malicious":"payload"}}]`
3. MongoDB `save()` performs an upsert, overwriting the existing document with `_id: "TARGET_ID"`
4. Historical metrics computed from this event are now corrupted
5. Attacker can also exhaust database storage by creating collections: `[{"type":"aaaa","time":"2026-01-01","data":{}}]`, `[{"type":"aaab","time":"2026-01-01","data":{}}]`, etc.

**Evidence:**
- `lib/cube/server/event.js:59` — `if ("id" in request) event._id = request.id;`
- `lib/cube/server/event.js:61` — `events.save(event);` (upsert behavior)
- `lib/cube/server/event.js:40` — `db.collection(type + "_events", ...)` (dynamic collection from user input)
- `lib/cube/server/event.js:56` — `var event = {t:time, d:request.data};` (unsanitized data storage)

**Remediation:**
- Remove the ability for clients to specify `_id` via the `id` field, or use `insert` instead of `save` to prevent overwrites
- Validate the `data` field against a schema or at minimum reject keys starting with `$`
- Implement an allowlist for valid `type` values instead of relying solely on regex format validation
- Add rate limiting on collection creation

---

### 3. [HIGH] MongoDB $regex Injection Enabling Denial of Service (ReDoS)

**Location:** `lib/cube/server/event-expression.peg:109`, `lib/cube/server/metric-expression.peg:187`, `lib/cube/server/event-expression.js:2867`

**Description:**  
The expression filter language supports a `re` (regex) operator that passes user-supplied string values directly as MongoDB `$regex` filter values. An attacker can provide a regex with catastrophic backtracking patterns (e.g., `(a+)+$`) that will cause MongoDB's regex engine to consume excessive CPU, resulting in denial of service.

**Impact:**  
- Denial of service against the MongoDB backend via CPU exhaustion from evil regex patterns
- All Cube queries (metrics and events) become unresponsive during the attack
- A single malicious query can tie up MongoDB processing for minutes

**Attack Path:**
1. Attacker connects to the evaluator WebSocket at `/1.0/event/get` or issues HTTP `GET /1.0/metric`
2. Attacker crafts an expression with an evil regex filter: `mytype.re(field, "(a+)+$")`
3. The PEG parser passes the string `(a+)+$` directly as the value for MongoDB's `$regex` operator
4. MongoDB attempts to evaluate this regex against stored documents — catastrophic backtracking occurs
5. MongoDB CPU spikes to 100%, all other queries are starved

**Evidence:**
- `lib/cube/server/event-expression.peg:109` — `/ "re" { return filterRegularExpression; }`
- `lib/cube/server/event-expression.peg:9` — `filterRegularExpression = filter("$regex")`
- `lib/cube/server/event-expression.peg:16-25` — `filter` function sets `f[op] = v` directly (passes user string as `$regex` value)
- `lib/cube/server/event.js:148` — `expression.filter(filter)` applies the filter to MongoDB query
- `lib/cube/server/event.js:156` — `collection(expression.type).events.find(filter, ...)` executes the query

**Remediation:**
- Remove the `re` filter operator entirely, or
- Sanitize/validate regex patterns before passing them to MongoDB (reject quantifier nesting, limit length)
- Set MongoDB query timeout (`maxTimeMS`) on all queries to limit DoS impact
- Implement rate limiting on query endpoints

---

### 4. [MEDIUM] Host Header Injection Leading to Open Redirect

**Location:** `lib/cube/server/visualizer.js:62`

**Description:**  
When creating a new board, the server uses `request.headers["host"]` directly in a 302 redirect `Location` header without any validation. An attacker can set a malicious `Host` header value to redirect users to an attacker-controlled domain.

**Impact:**  
- Phishing: Attacker can redirect users to a look-alike malicious site
- Credential theft: Users may enter credentials on the attacker's site thinking they're on the legitimate Cube instance
- Session hijacking: If cookies are set, they may be sent to the attacker's domain

**Attack Path:**
1. Attacker crafts a URL to the Cube root endpoint (`/`)
2. Attacker sets the HTTP `Host` header to `evil.com` (or uses DNS rebinding)
3. Server processes the request, creates a board, and responds with: `Location: http://evil.com/abc123/edit`
4. Victim's browser follows the redirect to `evil.com`
5. Attacker serves a phishing page mimicking the Cube interface

**Evidence:**
- `lib/cube/server/visualizer.js:62` — `response.writeHead(302, {"Location": "http://" + request.headers["host"] + "/" + id + "/edit"});`

**Remediation:**
- Use a configured base URL instead of the `Host` header for redirect construction
- Validate the `Host` header against an allowlist of expected hostnames
- Use relative redirects (`Location: /abc123/edit`) instead of absolute URLs

---

### 5. [MEDIUM] Wildcard CORS Enables Cross-Origin Data Theft and Event Injection

**Location:** `lib/cube/server/collector.js:36,40`, `lib/cube/server/evaluator.js:4-7`

**Description:**  
Both the collector and evaluator set `Access-Control-Allow-Origin: *` on all responses. This allows any website to make cross-origin requests to the Cube API, reading metric data or injecting events from any domain.

**Impact:**  
- Any website visited by a user on the same network as Cube can silently read all metrics and event data (cross-origin data theft)
- Any website can inject events into the collector from a user's browser without their knowledge
- Enables drive-by attacks where visiting a malicious page compromises Cube data

**Attack Path:**
1. Victim visits `evil-site.com` while on the same network as a Cube deployment
2. `evil-site.com` JavaScript executes: `fetch('http://cube-host:1081/1.0/metric?expression=sum(mytype)&start=...&stop=...&step=...')`
3. Browser allows the response due to `Access-Control-Allow-Origin: *`
4. Attacker's JavaScript reads all metric data and exfiltrates it
5. Alternatively, attacker injects events: `fetch('http://cube-host:1080/1.0/event', {method:'POST', body:'[...]'})`

**Evidence:**
- `lib/cube/server/collector.js:36` — `"Access-Control-Allow-Origin": "*"` on error responses
- `lib/cube/server/collector.js:40` — `"Access-Control-Allow-Origin": "*"` on success responses  
- `lib/cube/server/evaluator.js:6` — `"Access-Control-Allow-Origin": "*"` on all metric query responses

**Remediation:**
- Replace wildcard CORS with an explicit allowlist of trusted origins
- At minimum, restrict to the specific domain(s) hosting the Cube frontend
- Consider removing CORS headers entirely if the API is only accessed from the same origin or server-side
