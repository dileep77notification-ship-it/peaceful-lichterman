# Personal Macro Indicator Dashboard

A single-user macro economic dashboard for India + global indicators.
Fetches data from RBI, MoSPI, FRED, and NSE, stores it in a local DuckDB file,
computes derived metrics, and presents everything via a Streamlit dashboard
deployable to Streamlit Community Cloud — all free to run.

---

## What it tracks

| Category | Indicators |
|---|---|
| Monetary Policy | Repo rate, Reverse repo, CRR, SLR |
| Inflation | CPI, WPI |
| Growth | GDP growth (YoY), IIP growth (YoY) |
| Global | US Fed funds rate, USD/INR, Brent crude, Gold |
| Equity | Nifty 50, Bank Nifty |
| Fund flows | FII net flow, DII net flow |

---

## Project layout

```
macro-dashboard/
  pipeline/
    db.py           schema, connection, upsert, ingestion log, raw archive
    seed.py         indicator definitions (idempotent)
    normalise.py    shared parsing utilities
    fetch_rbi.py    RBI monetary policy rates
    fetch_mospi.py  MoSPI GDP/IIP/CPI/WPI via data.gov.in
    fetch_fred.py   FRED API — global macro series
    fetch_nse.py    NSE equity indices and FII/DII flows
    derived.py      YoY, MoM, 3-month MA computation
    replay.py       CLI replay tool
  dashboard/
    app.py          Streamlit entry point
    charts.py       multi-indicator chart data layer
    scorecard.py    scorecard + staleness data layer
  data/
    macro.duckdb    committed to repo, updated daily by CI
  raw/              gitignored — raw API responses archived here
  tests/
    test_db.py
    test_fetchers.py
    test_derived.py
    test_dashboard.py
    fixtures/       sample raw responses for parser tests
  .github/
    workflows/
      daily_fetch.yml   cron schedule + DB commit
  .planr/           planning documents (PRD, tech stack, roadmap)
```

---

## Local setup

### 1. Clone and install

```bash
git clone https://github.com/<you>/macro-dashboard.git
cd macro-dashboard
pip install -r requirements.txt
```

### 2. Initialise the database

```bash
python -m pipeline.db init
python -m pipeline.seed
```

This creates `data/macro.duckdb` with the schema and all 16 indicator definitions.

### 3. Run the pipeline manually

```bash
python -m pipeline.fetch_rbi
python -m pipeline.fetch_mospi
python -m pipeline.fetch_fred      # requires FRED_API_KEY — see below
python -m pipeline.fetch_nse
python -m pipeline.derived
```

Each script is fully idempotent — safe to run multiple times.

### 4. Launch the dashboard

```bash
streamlit run dashboard/app.py
```

Opens at http://localhost:8501

---

## FRED API key

FRED is free. Get a key at https://fred.stlouisfed.org/docs/api/api_key.html

Set it locally:

```bash
echo "FRED_API_KEY=your_key_here" > .env
```

In GitHub Actions, add it as a repository secret named `FRED_API_KEY` under
Settings > Secrets and variables > Actions.

Without a key, `fetch_fred.py` falls back to built-in demo values so the
rest of the pipeline still works.

---

## Replay a broken parse

If a source changes its format and you need to re-parse without re-fetching:

```bash
python pipeline/replay.py --indicator cpi_inflation --date 20250321
```

This reads `raw/2025-03-21/mospi_combined.json`, re-runs the parser, and
upserts the corrected rows into `data_points`. Raw files are archived at
`raw/YYYY-MM-DD/<slug>.<ext>` on every fetch run.

---

## GitHub Actions scheduling

The workflow at `.github/workflows/daily_fetch.yml` runs at 07:00 IST daily
(01:30 UTC). It runs all four fetchers sequentially, computes derived metrics,
then commits the updated `data/macro.duckdb` back to `main`.

On any job failure, GitHub sends an email notification automatically via the
default Actions notification setting — no extra configuration needed.

To trigger manually: Actions tab > Daily macro data fetch > Run workflow.

**Required repository secret:** `FRED_API_KEY`

---

## Streamlit Community Cloud deployment

1. Push the repo to GitHub (ensure `data/macro.duckdb` is committed).
2. Go to https://share.streamlit.io and connect your GitHub account.
3. Select the repo, set the main file path to `dashboard/app.py`.
4. Deploy. No secrets needed in the dashboard (it reads the committed DB file).

The dashboard auto-redeploys on every push to `main`, so it reflects fresh
data within minutes of each daily pipeline run.

---

## Running tests

```bash
pytest tests/ -v
```

78 tests covering schema idempotency, parser correctness, derived metric
computation, staleness logic, and dashboard data loading.

---

## Adding a new indicator

1. Add a row to `INDICATORS` in `pipeline/seed.py` with a unique `slug`.
2. Add fetch logic to the relevant `fetch_*.py` (or create a new one).
3. Run `python -m pipeline.seed` to insert the new indicator.
4. If it should appear in the scorecard, add its slug to `SCORECARD_SLUGS`
   in `pipeline/seed.py` and update `dashboard/scorecard.py`.
5. Run `pytest tests/` — no schema changes needed.

---

## Data sources

| Source | URL | Notes |
|---|---|---|
| RBI | rbi.org.in | HTML scrape, no auth |
| MoSPI | data.gov.in | Free JSON API, public key |
| FRED | fred.stlouisfed.org | Free API, key required |
| NSE | nseindia.com | Public JSON endpoints |

All data is for personal research use only.
