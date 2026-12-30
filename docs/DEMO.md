# Demo guide

[← README](../README.md) · [Technical report](REPORT.md) · [Architecture](ARCHITECTURE.md) · [Feature reference](FEATURES.md)

The Streamlit app is the fastest way to see everything PhishGuard does. It runs
with or without the backend.

---

## Run it

```bash
pip install -r backend/requirements.txt -r requirements-demo.txt
streamlit run app/streamlit_app.py --server.address 127.0.0.1
```

Opens on <http://localhost:8501>.

### Two modes

The sidebar tells you which one you are in.

| Mode | When | What you get |
|---|---|---|
| **Local** | No loopback backend reachable | Analysis runs in-process. A verified local model enables ML confidence. |
| **API** | `python backend/main.py` is running | The above, plus live LRU-cache and request-coalescing metrics on the **Cache & latency** page. |

To get API mode, start the backend in a second terminal first:

```bash
python backend/main.py          # terminal 1
streamlit run app/streamlit_app.py --server.address 127.0.0.1   # terminal 2
```

A shared API uses HTTPS and a bearer token. Set `PHISHGUARD_API_TOKEN` in the
demo environment and use `PHISHGUARD_API` to supply the base URL.
Offline scans stay in-process when the configured API is remote.

```bash
PHISHGUARD_API=https://scanner.example.org streamlit run app/streamlit_app.py --server.address 127.0.0.1
```

> **Why two modes?** `services/scanner.py` is framework-free, so both the API
> and the demo call the same function. That is what lets this deploy to
> Streamlit Cloud as one self-contained app with no second process — and it
> means the demo can never drift from the API.

---

## A five-minute tour

### 1 · Scan a URL

The front door. Click the **Obfuscated / structural** preset
`http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login` and look at:

- The **risk gauge** — 0–100, banded at 35 and 65.
- **Contribution to the risk score** — one bar per evidence source, so you can
  see whether the verdict came from the model, a reputation feed, or the domain
  forensics.
- **Features that stood out** — the ensemble spans 135 dimensions and has no
  readable decision path, so this shows which *inputs* were unusual rather than
  inventing an explanation.
- **Obfuscation unwrapped** — try `http://0xc0a80101/secure/login.php` and watch
  the hex host decode to `192.168.1.1` before scoring.

Note the **Evidence** section: a feed without an API key reports *unavailable*
and is dropped from the weighted score. It is never silently read as "clean".

### 2 · Bulk scan

Paste a list, get a sortable table with a risk column and a verdict
distribution. Network lookups are off by default — 20 WHOIS queries would
dominate the wall time and teach you nothing the single-URL view has not
already shown. Tick **Full scan** to include them.

Exports to CSV.

### 3 · Feature explorer

The page that makes "135 features" concrete. Put a phishing URL in **A** and a
legitimate one in **B**, then open **Biggest differences**: a diverging bar
chart mirrored around zero, so you can see which side each feature leans to at a
glance.

The **By group** tab shows how the 135 break down, and **All 135 features** is
downloadable as CSV.

### 4 · Model report

Every number from the last training run, read live from
`ml/artifacts/metrics.json` — nothing hardcoded.

The tab worth your time is **Why two splits**. The same model is evaluated two
ways:

- **Random split** — the protocol most published URL-classification papers use,
  and the only one comparable to them. Optimistic, because URLs from one host
  land on both sides.
- **Grouped by domain** — no registered domain appears in both halves. This is
  the situation a browser extension is actually in.

The gap between them is memorisation that a random split hides.

### 5 · Cache & latency

The page that makes an invisible optimisation visible. A cache is hard to demo,
because when it works nothing happens.

Press **Run benchmark**: it scans a URL cold with the cache bypassed, then three
more times warm, and plots the four latencies side by side. Underneath, **where
the cold scan's time went** splits model inference from live intelligence —
usually about 40 ms against several hundred, which is the whole argument for
caching.

In API mode the page also shows live hit rate, LRU occupancy, coalesced request
count and p50/p95 latency from `GET /metrics`.

### 6 · How it works

Prose walkthrough of the three layers, and an honest account of what was wrong
with the first version of this project.

---

## Deploying to Streamlit Cloud

1. Push to GitHub.
2. On [share.streamlit.io](https://share.streamlit.io), point a new app at
   `app/streamlit_app.py`.
3. Set **Python 3.12** and use the root `requirements.txt`.

The app runs in local mode. Supply a verified model with deployment rights
to enable ML scoring. The default remains offline. Network enrichment
requires both source configuration and a selection on the scan form.

---

## Troubleshooting

| Symptom | Cause |
|---|---|
| The result is **Indeterminate** | Review the available evidence and see [Data and models](DATA_AND_MODELS.md) if you need a verified local model. |
| **Model report** is empty | `ml/artifacts/metrics.json` missing — same fix |
| Stuck in local mode | Backend not running, or `PHISHGUARD_API` points elsewhere. Check `curl http://localhost:8000/health/` |
| WHOIS always unavailable | Port 43 blocked by your network. Expected on most cloud hosts |
| VirusTotal always unavailable | No `VIRUSTOTAL_API_KEY` in `backend/.env`, or the free tier's 4 req/min limit |

---

## Related

- [README](../README.md) — setup and quickstart
- [ARCHITECTURE.md](ARCHITECTURE.md) — what the demo is exercising
- [REPORT.md](REPORT.md) — where the numbers on the report page come from
- [FEATURES.md](FEATURES.md) — all 135 features
