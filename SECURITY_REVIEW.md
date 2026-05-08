# Security Review — bisho/cube

**Scan type:** At-rest codebase review  
**Date:** 2026-05-08  

---

## Summary

3 validated findings — **1 Critical**, **1 High**, **1 Medium**

This is a Node.js time-series data collection and visualization system backed by MongoDB. The codebase has **zero authentication or authorization mechanisms** on any endpoint, combined with direct user-controlled input flowing into MongoDB query operators.

| Severity | Finding |
|----------|---------|
| CRITICAL | Complete absence of authentication on all API endpoints |
| HIGH | NoSQL injection via user-controlled MongoDB query operators (`$regex`) |
| MEDIUM | Host Header Injection in board creation redirect |

---

## Finding 1: Complete Absence of Authentication on All API Endpoints

**Severity:** CRITICAL  
**Location:** `lib/cube/server/collector.js:4-19`, `lib/cube/server/evaluator.js:9-20`, `lib/cube/server/server.js:64-155`  
**Verified:** Yes

### Description

The entire Cube application has zero authentication or authorization on any endpoint. All data ingestion (collector) and data querying (evaluator) endpoints are fully accessible to any network client without credentials, tokens, or any form of identity verification.

### Impact

An attacker with network access can:
- **Write arbitrary events** to any event type, corrupting all time-series data
- **Read all stored events and metrics**, exfiltrating potentially sensitive operational data
- **Modify or delete visualization boards**, disrupting dashboards
- **Fill disk/exhaust MongoDB resources** via unlimited event ingestion

### Attack Path

1. Attacker discovers the Cube instance (e.g., port scan finds HTTP on 1080/1081 or UDP on 1180)
2. Attacker sends `POST /1.0/event` with arbitrary JSON payload — data is stored directly to MongoDB
3. Attacker queries `GET /1.0/metric?expression=...&start=...&stop=...&step=...` to exfiltrate all stored metrics
4. Attacker connects via WebSocket to `/board` and modifies any board's pieces
5. Attacker sends UDP packets to port 1180 with forged events — no connection handshake required

### Evidence

- `collector.js:4-19` — registers POST/WS/UDP endpoints with no auth middleware
- `evaluator.js:9-20` — registers GET/WS endpoints with no auth middleware
- `server.js:108-121` — HTTP request handler routes directly to endpoints, no auth layer
- `server.js:64-105` — WebSocket connect handler has no auth check
- `server.js:124-129` — UDP handler parses and dispatches without any validation
- `collector-config.js:3` — MongoDB host bound to `0.0.0.0` (all interfaces)

### Remediation

Add authentication middleware to all endpoints. At minimum:
- Require an API key or bearer token on all HTTP/WebSocket endpoints
- Implement IP allowlisting for the UDP listener
- Bind services to `127.0.0.1` rather than `0.0.0.0` in production
- Add rate limiting to prevent resource exhaustion

---

## Finding 2: NoSQL Injection via User-Controlled MongoDB Query Operators

**Severity:** HIGH  
**Location:** `lib/cube/server/event-expression.js:2855-2897`, `lib/cube/server/event.js:147-156`  
**Verified:** Yes

### Description

The expression parser allows users to inject MongoDB query operators directly into database queries. The `re` (regex) filter operator passes user-supplied strings directly as MongoDB `$regex` values without sanitization. This enables ReDoS (Regular Expression Denial of Service) attacks on the MongoDB instance.

### Impact

- **Denial of Service:** An attacker can submit catastrophically backtracking regex patterns that cause MongoDB to consume 100% CPU, denying service to all users
- **Information Extraction:** Carefully crafted regex patterns can be used to enumerate and extract data character-by-character via timing side-channels

### Attack Path

1. Attacker connects to WebSocket at `/1.0/event/get` or sends GET to `/1.0/metric/get`
2. Attacker crafts an expression using the `re` filter operator: `myType(field).re(field, "(a+)+$")`
3. The parser produces a filter function that sets `{field: {$regex: "(a+)+"}}` on the MongoDB query
4. MongoDB executes the regex against stored documents, causing catastrophic backtracking
5. Service is degraded or completely denied for all users

### Evidence

- `event-expression.js:2867` — `filterRegularExpression = filter("$regex")` maps user input to `$regex`
- `event-expression.js:2879-2897` — `filter()` function directly sets operator values on query objects
- `event.js:147-148` — `expression.filter(filter)` applies user-controlled filters to the MongoDB query
- `metric.js:54-55` — same pattern in metric queries
- No sanitization, escaping, or regex complexity limits anywhere in the pipeline

### Remediation

- Escape or validate user-supplied regex patterns before passing to `$regex`
- Implement query timeouts (`maxTimeMS`) on all MongoDB operations
- Consider removing the `re` filter operator entirely, or restricting it to literal substring matches
- Add input length limits on expression strings

---

## Finding 3: Host Header Injection in Board Creation Redirect

**Severity:** MEDIUM  
**Location:** `lib/cube/server/visualizer.js:62`  
**Verified:** Yes

### Description

The `createBoard` function constructs a redirect URL using the raw `Host` header from the HTTP request without any validation. An attacker can forge the `Host` header to redirect users to a malicious domain.

### Impact

- **Phishing:** If the application sits behind a cache or proxy, cache poisoning can cause legitimate users to be redirected to an attacker-controlled domain
- **Credential theft:** The attacker's domain can mimic the application's login page to steal credentials

### Attack Path

1. Attacker sends `GET /` (or any request that triggers board creation) with header `Host: evil.com`
2. Server responds with `302 Location: http://evil.com/BOARDID/edit`
3. If a reverse proxy/CDN caches this response, subsequent legitimate users requesting `/` receive the poisoned redirect
4. Users are redirected to the attacker's server, which serves a phishing page

### Evidence

- `visualizer.js:62` — `"Location": "http://" + request.headers["host"] + "/" + id + "/edit"`

### Remediation

- Use a configured canonical hostname instead of the request's `Host` header for redirect URLs
- Validate the `Host` header against an allowlist of expected hostnames
- Use relative redirects (`Location: /BOARDID/edit`) where possible

---

## Findings JSON

```json
{
  "findings": [
    {
      "severity": "critical",
      "location": "lib/cube/server/collector.js:4-19, lib/cube/server/server.js:64-155",
      "description": "The entire application has zero authentication or authorization. All data ingestion and querying endpoints are fully accessible to any network client.",
      "impact": "An attacker can write arbitrary events (corrupting all data), read all stored events/metrics (data exfiltration), modify boards, and exhaust resources via unlimited ingestion.",
      "verified": true,
      "attack_path": "1. Attacker discovers Cube on port 1080/1081/1180\n2. POST /1.0/event with arbitrary JSON → stored to MongoDB\n3. GET /1.0/metric to exfiltrate all metrics\n4. WebSocket /board to modify dashboards\n5. UDP packets to port 1180 for unauthenticated data injection",
      "evidence": ["lib/cube/server/collector.js:4-19", "lib/cube/server/evaluator.js:9-20", "lib/cube/server/server.js:108-121", "lib/cube/server/server.js:124-129", "bin/collector-config.js:3"],
      "remediation": "Add authentication middleware (API key/bearer token) to all endpoints. Bind to 127.0.0.1 in production. Add rate limiting.",
      "poc_video_notes": "PoC video not feasible — no running instance to demonstrate against safely."
    },
    {
      "severity": "high",
      "location": "lib/cube/server/event-expression.js:2855-2897",
      "description": "The expression parser passes user-supplied strings directly as MongoDB $regex values, enabling ReDoS attacks on the database server.",
      "impact": "Denial of service via catastrophic regex backtracking in MongoDB. Potential timing-based data extraction.",
      "verified": true,
      "attack_path": "1. Connect to /1.0/event/get or GET /1.0/metric/get\n2. Submit expression with re() filter containing evil regex like (a+)+$\n3. Filter function sets {$regex: '(a+)+'} on MongoDB query\n4. MongoDB CPU exhausted by backtracking\n5. All service denied",
      "evidence": ["lib/cube/server/event-expression.js:2867", "lib/cube/server/event-expression.js:2879-2897", "lib/cube/server/event.js:147-148"],
      "remediation": "Validate/escape regex input, add maxTimeMS to queries, consider removing the re filter operator.",
      "poc_video_notes": "PoC video not feasible — no running MongoDB instance to demonstrate against safely."
    },
    {
      "severity": "medium",
      "location": "lib/cube/server/visualizer.js:62",
      "description": "Board creation redirect uses raw Host header from request without validation, enabling Host header injection for cache poisoning attacks.",
      "impact": "Cache poisoning can redirect legitimate users to attacker-controlled domains for phishing or credential theft.",
      "verified": true,
      "attack_path": "1. Send GET / with Host: evil.com header\n2. Server responds 302 Location: http://evil.com/BOARDID/edit\n3. Cached response poisons subsequent legitimate requests\n4. Users redirected to attacker phishing site",
      "evidence": ["lib/cube/server/visualizer.js:62"],
      "remediation": "Use configured canonical hostname or relative redirects instead of request Host header.",
      "poc_video_notes": "PoC video not feasible — requires a running instance with a caching proxy to demonstrate cache poisoning."
    }
  ]
}
```
