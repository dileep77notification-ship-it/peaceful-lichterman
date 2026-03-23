# Tech Stack
# Project: Personal Macro Indicator Dashboard

## Language
Python 3.12 throughout. No JavaScript build step.

## Data Pipeline
- httpx: async HTTP client for all fetches
- pandas: parsing, normalisation, derived metric computation
- BeautifulSoup4: HTML scraping for RBI / NSE pages
- pdfplumber: extracting tables from MoSPI PDF releases
- openpyxl: parsing MoSPI Excel data releases
- tenacity: retry logic with exponential backoff on fetch failures

## Database
- DuckDB 0.10+: embedded analytical database, single .duckdb file
- No ORM. Raw SQL via duckdb Python client.
- Schema: indicators, data_points, derived_metrics, ingestion_log
- Unique constraint on data_points(indicator_id, date) enforces idempotency
- INSERT OR IGNORE pattern on all pipeline writes

## Scheduling and CI
- GitHub Actions: cron workflow triggers daily fetch scripts
- Workflow failure sends email via GitHub notifications (built-in)
- Secrets stored in GitHub Actions secrets (FRED_API_KEY if needed)

## Storage
- /raw/YYYYMMDD/<indicator_slug>.json|html|xlsx saved before any parsing
- .gitignore covers /raw/ to avoid bloating the repo
- DuckDB file committed to repo under /data/macro.duckdb (kept small, indicators only)
- Optional: Cloudflare R2 free tier for raw archive if local disk is insufficient

## Frontend
- Streamlit 1.35+: dashboard framework, pure Python
- plotly: interactive time-series charts within Streamlit
- st.plotly_chart for multi-indicator overlays
- st.date_input for date range picker
- st.multiselect for indicator selection
- Custom stale-data badge via st.warning / st.metric delta

## Deployment
- Streamlit Community Cloud: free tier, connects directly to GitHub repo
- App reads /data/macro.duckdb from repo on startup
- GitHub Actions push step commits updated DuckDB file after each successful run

## Project Layout
macro-dashboard/
  .planr/
    prd.md
    tech-stack.md
    roadmap.md
  pipeline/
    __init__.py
    db.py           # DuckDB connection, schema init
    fetch_rbi.py
    fetch_mospi.py
    fetch_fred.py
    fetch_nse.py
    normalise.py
    derived.py
    replay.py       # CLI replay tool
  dashboard/
    app.py          # Streamlit entry point
    charts.py
    scorecard.py
  data/
    macro.duckdb
  raw/              # gitignored
  .github/
    workflows/
      daily_fetch.yml
  requirements.txt
  README.md
