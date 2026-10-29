# url_jail

Requires Rust 1.89+ or Python 3.9+.

SSRF-safe URL validation for Rust and Python.

## The Problem

Your application fetches a user-provided URL:

```python
response = requests.get(user_url)
```

An attacker submits `http://169.254.169.254/latest/meta-data/iam/credentials`.

**Result**: Your server leaks its AWS credentials to the attacker.

This is Server-Side Request Forgery (SSRF), the vulnerability behind:
- [CVE-2024-0243](https://nvd.nist.gov/vuln/detail/CVE-2024-0243): LangChain RecursiveUrlLoader (CVSS 8.6)
- [CVE-2025-2828](https://nvd.nist.gov/vuln/detail/CVE-2025-2828): LangChain RequestsToolkit (CVSS 9.1)
- Capital One 2019 breach (100M+ records)

### "I'll just block 169.254.169.254"

Attackers encode IPs in ways your blocklist won't catch:

| Attack | Your Blocklist | url_jail |
|--------|----------------|----------|
| `http://0x7f000001/` (hex) | Passes | Blocked |
| `http://0177.0.0.1/` (octal) | Passes | Blocked |
| `http://2130706433/` (decimal) | Passes | Blocked |
| `http://127.1/` (short-form) | Passes | Blocked |
| `http://[::ffff:127.0.0.1]/` (IPv6-mapped) | Passes | Blocked |
| `http://metadata.google.internal/` | Maybe | Blocked |
| DNS rebinding | Passes | Blocked* |

\* When using `get_sync()` or the returned `Validated.ip` directly.

**url_jail validates after DNS resolution.** Encoding tricks don't work.

## The Solution

**Python (recommended):**
```python
from url_jail import get_sync

body = get_sync(user_url)  # Validates URL and all redirects
```

**Python (with existing HTTP client):**
```python
from url_jail.adapters import safe_session

s = safe_session()
response = s.get(user_url)  # SSRF-safe requests.Session
```

**Rust:**
```rust
use url_jail::{validate, Policy};
use reqwest::Client;

let v = validate("https://example.com/api", Policy::PublicOnly).await?;

let client = Client::builder()
    .resolve(&v.host, v.to_socket_addr())
    .build()?;

let response = client.get(&v.url).send().await?;
```

## Installation

```bash
pip install url_jail

# With HTTP client adapters
pip install url_jail[requests]  # or [httpx], [aiohttp], [urllib3], [all]
```

```toml
[dependencies]
url_jail = "0.3"

# Enable fetch() for redirect chain validation
url_jail = { version = "0.3", features = ["fetch"] }
```

## Policies

| Policy | Allows | Blocks |
|--------|--------|--------|
| `PublicOnly` | Globally reachable IPs only | Private and other non-public ranges, loopback, link-local, metadata |
| `AllowPrivate` | Private + public | Loopback, metadata (for internal services) |

## HTTP Client Adapters (Python)

```python
# requests
from url_jail.adapters import safe_session
s = safe_session()
response = s.get(user_url)

# httpx (sync)
from url_jail.adapters import safe_httpx_client
client = safe_httpx_client()
response = client.get(user_url)

# httpx (async)
from url_jail.adapters import safe_httpx_async_client
async with safe_httpx_async_client() as client:
    response = await client.get(user_url)

# aiohttp
from url_jail.adapters import safe_aiohttp_session
async with safe_aiohttp_session() as session:
    async with session.get(user_url) as response:
        body = await response.text()

# urllib3
from url_jail.adapters import safe_urllib3_pool
pool = safe_urllib3_pool()
response = pool.request("GET", user_url)
```

## Verify a Rust Fetch Path

The optional `verify` feature tests the asynchronous callback your application
actually uses for untrusted URLs. A case passes only when the callback refuses
the URL and the controlled local service observes no TCP connection.

```toml
url_jail = { version = "0.3", features = ["verify"] }
```

```rust,no_run
use url_jail::{verify_fetcher, Policy, validate};

# async fn example() -> std::io::Result<()> {
let report = verify_fetcher(|url| async move {
    validate(&url, Policy::PublicOnly).await.map(|_| ())
}).await?;

assert!(report.passed());
# Ok(())
# }
```

The initial suite covers literal loopback and decimal IPv4 forms. It proves
only that those blocked cases do not establish a local TCP connection; it does
not demonstrate that the callback can fetch an allowed public URL. It runs only
against loopback and complements, rather than replaces, network egress policy.

Python exposes the same Rust-backed test cases for synchronous callbacks:

```python
from url_jail import verify_fetcher
from myapp.preview import fetch_preview

report = verify_fetcher(fetch_preview)
assert report.passed
for case in report.cases:
    print(case.name, case.passed, case.connections)
```

An exception after a TCP connection is not a passing result. A case passes only
if the local listener received no TCP connection. This verifies blocked-path
behavior, not availability of public fetches. Async callbacks are not supported
by this synchronous API.

The verifier propagates listener failures and Python control-flow exceptions. It observes connections for a bounded 100 ms after each callback; requests scheduled after that window are outside this smoke test.

## Advanced: Custom Blocklist

```rust
use url_jail::{PolicyBuilder, Policy};

let policy = PolicyBuilder::new(Policy::AllowPrivate)
    .block_cidr("10.0.0.0/8")
    .block_host("*.internal.example.com")
    .build();
```

## Error Handling

```rust
use url_jail::{validate_sync, Policy, Error};

match validate_sync("http://127.0.0.1/", Policy::PublicOnly) {
    Ok(v) => println!("Safe: {}", v.ip),
    Err(e) if e.is_blocked() => {
        // Security rejection (SSRF, hostname, redirect)
        println!("Blocked: {}", e);
    }
    Err(e) if e.is_retriable() => {
        // Temporary error (DNS, timeout) - retry with caution
        println!("Temporary: {}", e);
    }
    Err(e) => println!("Error: {}", e),
}
```

| Method | Returns `true` for |
|--------|-------------------|
| `is_blocked()` | `SsrfBlocked`, `HostnameBlocked`, `RedirectBlocked` |
| `is_retriable()` | `DnsError`, `Timeout`, `HttpError` |
| `url()` | Extracts the URL that caused the error |

## What's Blocked

- Cloud metadata endpoints (AWS, GCP, Azure, Alibaba)
- With `PublicOnly`, every address that is not globally reachable per the IANA special-purpose registries: private (10.x, 172.16.x, 192.168.x, fc00::/7), shared address space (100.64.x), benchmarking (198.18.x), documentation, multicast, reserved and similar ranges
- Loopback (127.x, ::1)
- Link-local (169.254.x, fe80::)
- IP encoding tricks: octal (`0177.0.0.1`), decimal (`2130706433`), hex (`0x7f000001`), short-form (`127.1`)
- IPv4-mapped IPv6 (`::ffff:127.0.0.1`) and IPv6 transition addresses that embed an IPv4 address (6to4, NAT64, Teredo)

## Features

| Feature | Description |
|---------|-------------|
| `fetch` | `fetch()` / `get_sync()` with redirect validation |
| `tracing` | Logging for validation decisions |

## Integration with Tenuo

Use url_jail as a building block in Tenuo-authorized AI agents:

```python
from tenuo import Authorizer
from url_jail import get_sync, SsrfBlocked

# Agent tool that fetches URLs safely
def fetch_url(url: str) -> str:
    """Fetch URL content. SSRF-safe via url_jail."""
    try:
        return get_sync(url)
    except SsrfBlocked as e:
        return f"Blocked: {e}"

# Register with Tenuo authorizer
authorizer = Authorizer()
authorizer.register_tool("fetch_url", fetch_url)
```

## Related Projects

| Project | Description |
|---------|-------------|
| [tenuo](https://github.com/tenuo-ai/tenuo) | Capability-based authorization for LLM agents |
| [proc_jail](https://github.com/tenuo-ai/proc_jail) | Safe process execution guard |
| [path_jail](https://github.com/tenuo-ai/path_jail) | Path traversal protection |
| [safe_unzip](https://github.com/tenuo-ai/safe_unzip) | Zip bomb and path traversal safe extraction |

## License

MIT OR Apache-2.0
