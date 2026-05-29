# PortScan

PortScan is a local browser-based reconnaissance tool built with Node.js, Express, and vanilla HTML/CSS/JavaScript. It includes TCP port scanning, subdomain discovery, and virtual host discovery, and it runs entirely on localhost without paid services or external accounts.

## Prerequisites

- Node.js 18 LTS or newer

## Installation

```bash
npm install
```

## Running

Start the server with:

```bash
node server.js
```

Then open:

```text
http://localhost:3000
```

## Public Deployment Hardening

If you publish this app on a domain, set these environment variables on the host:

```bash
PORTSCAN_BASIC_AUTH_USER=your-user
PORTSCAN_BASIC_AUTH_PASSWORD=your-strong-password
PORTSCAN_RATE_LIMIT_MAX=20
PORTSCAN_RATE_LIMIT_WINDOW_MS=60000
PORTSCAN_MAX_PORTS_PER_SCAN=2048
PORTSCAN_MAX_SUBDOMAIN_WORDLIST=200
PORTSCAN_MAX_VHOST_WORDLIST=200
PORTSCAN_BODY_LIMIT=32kb
```

When basic auth is configured, the browser will prompt for credentials before showing the app. The health endpoint stays unauthenticated for uptime checks. The rate limiter and request ceilings are enforced on the server so oversized scans and huge wordlists are rejected before they run.

## Usage

1. Enter a target host such as `127.0.0.1` or a hostname you are authorized to test.
2. Set the port range, timeout, and concurrency.
3. Optionally enable streaming to watch results arrive in real time.
4. Click **Start Scan**.
5. Review open ports, expand the full results panel, and export the output if needed.
6. Switch to the subdomain or virtual host tab to run the new discovery workflows.
7. Use the history panel to rerun recent jobs quickly.

## API Reference

### `POST /api/scan`

Batch scan request body:

```json
{
  "target": "127.0.0.1",
  "startPort": 1,
  "endPort": 1024,
  "timeout": 1000,
  "concurrency": 50
}
```

Successful response:

```json
{
  "target": "127.0.0.1",
  "totalScanned": 1024,
  "openPorts": [
    { "port": 22, "status": "open", "service": "SSH" }
  ],
  "allResults": [
    { "port": 21, "status": "closed", "service": "FTP" }
  ],
  "durationMs": 3420
}
```

Validation failures return HTTP 400 with:

```json
{ "error": "<message>" }
```

### `GET /api/scan/stream`

Server-Sent Events endpoint for real-time progress. Query parameters match the batch API: `target`, `startPort`, `endPort`, `timeout`, and `concurrency`.

Progress event example:

```text
data: {"type":"progress","port":80,"status":"open","scanned":80,"total":1024}
```

Done event example:

```text
data: {"type":"done","openPorts":[...],"durationMs":3200}
```

### `GET /api/services`

Returns the built-in well-known port map.

### `POST /api/subdomains`

Subdomain discovery request body:

```json
{
  "domain": "example.com",
  "useCrtSh": true,
  "useBruteforce": true,
  "concurrency": 50,
  "timeoutMs": 5000,
  "wordlist": ["www", "api", "dev"]
}
```

Successful response:

```json
{
  "domain": "example.com",
  "found": [
    { "subdomain": "www.example.com", "ips": ["93.184.216.34"] }
  ],
  "stats": {
    "totalCandidates": 3,
    "resolved": 1,
    "fromCrtSh": 0,
    "fromBruteforce": 3,
    "durationMs": 120
  }
}
```

### `POST /api/vhosts`

Virtual host discovery request body:

```json
{
  "targetIp": "127.0.0.1",
  "port": 80,
  "ssl": false,
  "concurrency": 20,
  "timeoutMs": 3000,
  "wordlist": ["www", "admin", "api"]
}
```

Successful response:

```json
{
  "targetIp": "127.0.0.1",
  "port": 80,
  "ssl": false,
  "found": [
    {
      "hostname": "www",
      "statusCode": 200,
      "confidence": "high",
      "title": "PortScan"
    }
  ],
  "stats": {
    "totalTested": 3,
    "active": 1,
    "durationMs": 90
  }
}
```

### `GET /health`

Returns:

```json
{ "status": "ok", "uptime": 123 }
```

## Ethical & Legal Notice

Use this tool only on systems you own or systems where you have explicit permission to test. Unauthorized port scanning can be illegal and may violate acceptable-use policies, local laws, or contractual obligations.

## How It Works

PortScan performs TCP scans by attempting to open a socket connection to each port. If the connection succeeds, the port is reported as open. If the remote host refuses the connection, it is reported as closed. If the connection times out or another network condition prevents a clear result, it is reported as filtered. The scanning logic lives on the backend because browsers cannot open arbitrary TCP sockets directly, and the Node.js `net` module provides the required low-level control.

TCP and UDP scanning are different techniques. TCP scanning checks whether a TCP listener is reachable. UDP scanning would require a different probing strategy because UDP is connectionless and frequently silent when filtered.

## Extending the Project

- Add UDP scanning support.
- Implement banner grabbing for service fingerprinting.
- Add OS fingerprinting heuristics.
- Create saved scan profiles for repeatable workflows.
- Add PDF export for scan reports.