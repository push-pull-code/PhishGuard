# API integration

PhishGuard is designed for URL triage in reporting queues and local analyst
workflows. Use the combined verdict and the observed evidence when deciding
whether a person should review a URL.

## Local API setup

Use Python 3.12. The backend can be installed independently of the Streamlit
demo. From the repository root on macOS or Linux:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r backend/requirements.txt
python backend/main.py
```

In Windows PowerShell:

```powershell
py -3.12 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
& .\.venv\Scripts\python.exe backend/main.py
```

The local server binds to `http://127.0.0.1:8000`. Visit
[interactive API docs](http://127.0.0.1:8000/docs) while it is running.
An absent model reports `degraded` on `GET /health/`. Scanning still returns
the evidence available in that mode.

## Single scan from PowerShell

```powershell
$scan = Invoke-RestMethod -Method Post `
    -Uri 'http://127.0.0.1:8000/scan/' `
    -ContentType 'application/json' `
    -Body (@{ url = 'https://example.org/account' } | ConvertTo-Json -Compress)
$scan.final
```

## Batch triage from Python

The backend requirements already include HTTPX. The batch endpoint accepts
up to 20 URLs per request and returns results in submission order.

```python
import httpx

urls = ["https://example.org/account", "https://example.net/help"]
with httpx.Client(base_url="http://127.0.0.1:8000", timeout=20, trust_env=False) as client:
    response = client.post("/scan/batch", json={"urls": urls})
    response.raise_for_status()

for index, scan in enumerate(response.json()["results"], start=1):
    if "error" in scan:
        print(index, "scan unavailable")
        continue
    print(index, scan["final"]["threat_level"], scan["ml"]["available"])
```

| Field | Meaning |
| --- | --- |
| `final.threat_level` | Combined verdict, including `indeterminate` when evidence is insufficient |
| `final.reasons` | Observed signals and model-availability details |
| `ml.available` | Whether this request produced an ML score |
| `ml.confidence` | Model score or `null` when unavailable |
| `cached` and `coalesced` | Whether the result reused completed or in-flight work |

Single-scan requests can use `?refresh=true` to bypass a completed cache
entry. Handle HTTP `422` as an invalid request and retry HTTP `503` with
backoff. A batch can also report an error for an individual item.

## External lookups

The environment variable `ENABLED_ENRICHMENT` controls which sources the
server accepts. For example, an operator can set `ENABLED_ENRICHMENT=dns`
before starting the API. The caller can then explicitly request DNS:

```json
{"url": "https://example.org/account", "enrichment": ["dns"]}
```

DNS receives the hostname and WHOIS receives the registered domain.
VirusTotal, URLhaus and PhishTank can receive an eligible full URL. The
scanner skips external lookups for non-public hosts and skips reputation
lookups for URLs containing user information, queries or fragments. Access
tokens and provider terms vary. See
[the environment example](../backend/.env.example) and
[data and model setup](DATA_AND_MODELS.md).

For shared deployment, terminate TLS at the entry point, set
`PHISHGUARD_API_TOKEN` and list the accepted names in `ALLOWED_HOSTS`.
Clients pass the configured token in
`Authorization: Bearer <token>`. Set `ALLOWED_ORIGINS` only for separate
web origins that need browser access. Keep the token in deployment
configuration.
