Project: Personal Macro Indicator Dashboard

---

Phase 1 – Requirements Ingestion

Source files loaded:
  .planr/prd.md
  .planr/tech-stack.md

Product vision

A single-user, free-to-run macro economic dashboard that ingests Indian and global
indicators from public sources (RBI, MoSPI, FRED, NSE/BSE), stores them in a local
DuckDB file, computes derived metrics, and presents them via a Streamlit dashboard
deployable to Streamlit Community Cloud. The design priority is reliability over
sophistication: every fetch is idempotent, every failure is visible, and every raw
response is archived for replay.

Key user stories

US-01  Fetch RBI monetary policy indicators                          2 pts
US-02  Fetch MoSPI macro releases (GDP, IIP, CPI, WPI)              3 pts
US-03  Fetch FRED global context data                                2 pts
US-04  Fetch NSE/BSE market data and FII/DII flows                   2 pts
US-05  Archive raw responses before parsing                          2 pts
US-06  Write ingestion_log rows with status tracking                 2 pts
US-07  DuckDB schema with idempotent write constraints               3 pts
US-08  Compute and store derived metrics (YoY, MoM, MA)             2 pts
US-09  Streamlit multi-indicator line chart with date picker         3 pts
US-10  Stale-data badge on indicators past expected frequency        2 pts
US-11  Summary scorecard of top 8 indicators                        2 pts
US-12  GitHub Actions daily schedule with failure email             2 pts
US-13  CLI replay tool for re-parsing saved raw files               1 pt
US-14  Streamlit Community Cloud deployment                         2 pts

Constraints

  - No paid APIs or paid infrastructure
  - Single DuckDB file, no database server
  - Python-only pipeline, no Node/TypeScript
  - GitHub Actions free tier for scheduling
  - All pipeline writes use INSERT OR IGNORE
  - /raw/ directory is gitignored; DuckDB file committed under /data/

High-level architecture choices

  Sources → fetch scripts → /raw/ archive → parse/normalise → DuckDB →
  derived metrics → Streamlit dashboard → Streamlit Community Cloud
  Scheduling via GitHub Actions cron. Replay via CLI script.

---

Phase 2 – Development Planning

Total story points: 30
Context window capacity: 200,000 tokens input / 100,000 tokens output
Batching decision: Holistic single build

All 30 story points fit comfortably within one context window pass.
Stories are grouped into four batches by dependency order: foundation first,
then data sources, then derived layer, then dashboard and deployment.
Each batch is independently mergeable and testable before the next begins.

Planned Batches

Batch  Story IDs                    Focus                            Cumulative pts
1      US-07, US-05, US-06, US-13  Foundation: schema, raw archive,  10
                                    ingestion log, replay CLI
2      US-01, US-02, US-03, US-04  Data sources: all four fetch       19
                                    scripts with retry and logging
3      US-08, US-12                 Derived metrics and GitHub         23
                                    Actions scheduling
4      US-09, US-10, US-11, US-14  Dashboard, stale badges,           30
                                    scorecard, deployment

---

Phase 3 – Iterative Build

Batch 1 – Foundation (US-07, US-05, US-06, US-13)
Story points: 10  |  Cumulative: 10

1. Load requirements
   Target stories: schema definition, raw archive pattern, ingestion log,
   replay CLI. No external API calls in this batch. Fully testable offline.

2. Database schema  [pipeline/db.py]

   Create the DuckDB file at data/macro.duckdb on first run.

   Table: indicators
     id          VARCHAR PRIMARY KEY,
     slug        VARCHAR UNIQUE NOT NULL,
     name        VARCHAR NOT NULL,
     category    VARCHAR,
     unit        VARCHAR,
     frequency   VARCHAR,   -- 'daily' | 'monthly' | 'quarterly' | 'annual'
     source      VARCHAR,
     description TEXT,
     is_active   BOOLEAN DEFAULT true

   Table: data_points
     id           VARCHAR PRIMARY KEY DEFAULT (uuid()),
     indicator_id VARCHAR NOT NULL REFERENCES indicators(id),
     date         DATE NOT NULL,
     value        DOUBLE,
     is_preliminary BOOLEAN DEFAULT false,
     revision_number INTEGER DEFAULT 0,
     source_url   TEXT,
     ingested_at  TIMESTAMPTZ DEFAULT now(),
     UNIQUE (indicator_id, date)

   Table: derived_metrics
     id           VARCHAR PRIMARY KEY DEFAULT (uuid()),
     indicator_id VARCHAR NOT NULL REFERENCES indicators(id),
     date         DATE NOT NULL,
     metric_type  VARCHAR NOT NULL,   -- 'yoy' | 'mom' | 'ma_3m' | 'ma_12m'
     value        DOUBLE,
     computed_at  TIMESTAMPTZ DEFAULT now(),
     UNIQUE (indicator_id, date, metric_type)

   Table: ingestion_log
     id           VARCHAR PRIMARY KEY DEFAULT (uuid()),
     indicator_id VARCHAR,
     source       VARCHAR,
     status       VARCHAR NOT NULL,   -- 'running' | 'done' | 'failed'
     rows_written INTEGER DEFAULT 0,
     error        TEXT,
     raw_path     TEXT,
     started_at   TIMESTAMPTZ DEFAULT now(),
     finished_at  TIMESTAMPTZ

   Seed the indicators table with all 14 indicator slugs covering
   RBI, MoSPI, FRED, and NSE/BSE data series.

3. Backend  [pipeline/db.py]

   Functions:
     get_conn()          returns a duckdb.DuckDBPyConnection to data/macro.duckdb
     init_schema()       runs CREATE TABLE IF NOT EXISTS for all four tables
     upsert_points()     executes INSERT OR IGNORE INTO data_points ...
     log_start()         inserts ingestion_log row with status='running', returns job_id
     log_done()          updates row to status='done' with rows_written and finished_at
     log_fail()          updates row to status='failed' with error and finished_at

   Raw archive  [pipeline/db.py or inline in each fetcher]

     def save_raw(slug: str, content: bytes, ext: str) -> str:
       path = f"raw/{date.today().isoformat()}/{slug}.{ext}"
       Path(path).parent.mkdir(parents=True, exist_ok=True)
       Path(path).write_bytes(content)
       return path

   Every fetch script calls save_raw before any parsing. The returned path
   is stored in ingestion_log.raw_path.

4. Frontend
   No frontend work in this batch.

5. UX refinement and batch tests
   Write pytest tests in tests/test_db.py:
     - init_schema creates all four tables
     - upsert_points with duplicate (indicator_id, date) does not raise and does not duplicate
     - log_start / log_done / log_fail round-trip correctly
     - save_raw writes file to correct path

6. Replay CLI  [pipeline/replay.py]

   Usage: python pipeline/replay.py --indicator <slug> --date <YYYYMMDD>

   Steps:
     1. Resolve raw file path from raw/<date>/<slug>.*
     2. Import the appropriate fetcher module by slug
     3. Call fetcher.parse(raw_bytes) directly, bypassing the HTTP step
     4. Call upsert_points() with parsed rows
     5. Print rows written / skipped

7. Merge batch 1 to main. Verify schema file is committed. DuckDB file
   initialised and committed at data/macro.duckdb.

---

Batch 2 – Data Sources (US-01, US-02, US-03, US-04)
Story points: 9  |  Cumulative: 19

1. Load requirements
   Four independent fetch scripts. Each follows the same pattern:
     log_start → HTTP fetch → save_raw → parse → upsert_points → log_done
   Failures call log_fail and re-raise so GitHub Actions marks the run failed.
   Retry logic via tenacity: 3 attempts, exponential backoff, 30s max wait.

2. Schema additions
   No schema changes. Seed data: add all indicator rows to indicators table
   via an idempotent seed script (pipeline/seed.py) that uses INSERT OR IGNORE.

3. Backend – fetch scripts

   pipeline/fetch_rbi.py  [US-01]
     Indicators: repo_rate, reverse_repo, crr, slr
     Source: RBI website monetary policy page (HTML scrape)
     Parser: BeautifulSoup, extract rate table, map to indicator slugs
     Frequency: event-driven but checked daily; write only when value changes

   pipeline/fetch_mospi.py  [US-02]
     Indicators: gdp_growth_yoy, iip_growth_yoy, cpi_inflation, wpi_inflation
     Source: data.gov.in API (free, JSON) and MoSPI press release Excel files
     Parser: pandas read_excel / read_json, extract latest release date and value
     Frequency: monthly releases; script is idempotent across re-runs

   pipeline/fetch_fred.py  [US-03]
     Indicators: fed_funds_rate, usd_inr, brent_crude, gold_usd
     Source: FRED API (free tier, API key stored in GitHub secret FRED_API_KEY)
     Parser: requests JSON response, map series_id to indicator slug
     Frequency: daily for market series, monthly for rate series

   pipeline/fetch_nse.py  [US-04]
     Indicators: nifty50, banknifty, fii_net_flow, dii_net_flow
     Source: NSE public JSON endpoints (no auth required)
     Parser: JSON parsing, handle NSE date format (DD-Mon-YYYY)
     Frequency: daily on market days; skip gracefully on holidays

   pipeline/normalise.py
     Shared utility functions used by all fetch scripts:
       clean_value(v)         strips commas, handles negative parentheses, returns float
       parse_date(s, fmt)     returns datetime.date, raises on unrecognised format
       to_data_point_rows()   returns list of dicts matching data_points schema

4. Frontend
   No frontend work in this batch.

5. UX refinement and batch tests
   Write tests/test_fetchers.py using recorded fixture files in tests/fixtures/:
     - Each parser function tested against a saved sample raw response
     - Normalise functions tested for edge cases (null, comma-separated, parenthesis negatives)
     - Idempotency: running upsert_points twice with same data produces one row

6. Merge batch 2 to main. Run all four fetch scripts locally to populate
   data/macro.duckdb with real data. Commit updated DuckDB file.

---

Batch 3 – Derived Metrics and Scheduling (US-08, US-12)
Story points: 4  |  Cumulative: 23

1. Load requirements
   Derived metrics run after every successful fetch. GitHub Actions wires
   the daily schedule and failure notifications.

2. Schema
   derived_metrics table already created in Batch 1.
   No changes needed.

3. Backend  [pipeline/derived.py]  [US-08]

   compute_derived(indicator_id: str, conn) runs after each fetch:

   YoY: for each row in data_points, join to row 12 months prior
        value = (current - prior) / abs(prior) * 100
        metric_type = 'yoy'

   MoM: same logic, 1 month prior
        metric_type = 'mom'

   3-month MA: rolling average over current + 2 prior months
        metric_type = 'ma_3m'

   All three computed in a single DuckDB SQL pass using window functions.
   Results written to derived_metrics with INSERT OR REPLACE.

   compute_all_derived(conn) loops over all active indicators and calls
   compute_derived. Called at end of each fetch script's success path.

4. GitHub Actions workflow  [.github/workflows/daily_fetch.yml]  [US-12]

   Schedule: cron '30 1 * * *'  (07:00 IST = 01:30 UTC)

   Jobs (run sequentially to avoid DuckDB file write conflicts):
     fetch-rbi:    python -m pipeline.fetch_rbi
     fetch-mospi:  python -m pipeline.fetch_mospi
     fetch-fred:   python -m pipeline.fetch_fred
     fetch-nse:    python -m pipeline.fetch_nse
     commit-db:    git add data/macro.duckdb && git commit -m "data: daily update $(date +%Y-%m-%d)" && git push

   On any job failure GitHub sends an email to the repo owner automatically
   via the default Actions notification setting. No additional configuration needed.

   Secrets required:
     FRED_API_KEY    set in repo Settings > Secrets > Actions

5. Batch tests
   tests/test_derived.py:
     - YoY computed correctly for known input values
     - MoM computed correctly
     - 3-month MA computed correctly
     - compute_all_derived runs without error on seeded DuckDB
   tests/test_workflow.py:
     - Validate daily_fetch.yml parses as valid YAML
     - Verify all four fetch scripts are referenced

6. Merge batch 3 to main. Trigger workflow manually via Actions UI.
   Verify DuckDB file is updated and committed by the workflow.

---

Batch 4 – Dashboard and Deployment (US-09, US-10, US-11, US-14)
Story points: 7  |  Cumulative: 30

1. Load requirements
   Streamlit app reads data/macro.duckdb. Three UI sections:
   scorecard (top 8 indicators), multi-indicator chart, stale-data alerts.
   Deploy to Streamlit Community Cloud pointing at the GitHub repo.

2. Schema
   No schema changes. Dashboard is read-only.

3. Backend  [dashboard/charts.py, dashboard/scorecard.py]

   dashboard/charts.py
     load_series(indicator_ids, date_from, date_to, conn)
       Returns a pandas DataFrame with columns: date, indicator_slug, value
       Queries data_points joined to indicators
     load_derived(indicator_ids, metric_type, conn)
       Returns derived_metrics rows for the selected indicators and metric type

   dashboard/scorecard.py
     load_scorecard(conn)
       Returns latest value, MoM change, and YoY change for the top 8 indicators
       defined in a SCORECARD_SLUGS constant list
     load_staleness(conn)
       Queries ingestion_log for last successful run per indicator
       Returns dict mapping slug to (last_success_date, expected_frequency_days, is_stale)
       is_stale = True when (today - last_success_date).days > expected_frequency_days * 1.5

4. Frontend  [dashboard/app.py]  [US-09, US-10, US-11]

   Page layout (single-page, no tabs):

   Section 1: Scorecard  [US-11]
     st.columns(4) grid showing 8 st.metric() cards
     Each card: indicator name, current value with unit, delta = MoM change
     Red delta = deteriorating direction (defined per indicator in indicators table)

   Section 2: Stale-data alerts  [US-10]
     For each stale indicator: st.warning(f"{name}: last updated {last_date}")
     Shown only when at least one indicator is stale. Hidden otherwise.

   Section 3: Multi-indicator chart  [US-09]
     st.multiselect: choose indicators from full list
     st.date_input (range): choose start and end date
     st.radio: Raw value / YoY / MoM / 3-month MA
     plotly express line chart: one trace per selected indicator
     Chart renders via st.plotly_chart(use_container_width=True)

   Sidebar:
     Last updated timestamp from max(ingested_at) in data_points
     Link to GitHub repo

5. Deployment  [US-14]

   requirements.txt lists all dependencies with pinned versions.

   Streamlit Community Cloud setup:
     Connect repo at streamlit.io/cloud
     Set main file path: dashboard/app.py
     No secrets needed (DuckDB file is in repo, no paid APIs in dashboard)
     App URL: share.streamlit.io/<user>/macro-dashboard/main/dashboard/app.py

   The daily GitHub Actions workflow commits the updated DuckDB file to main.
   Streamlit Community Cloud auto-redeploys on each push to main.
   Dashboard therefore reflects fresh data within minutes of the daily run.

6. Batch tests
   tests/test_dashboard.py:
     - load_series returns correct shape for known indicator and date range
     - load_scorecard returns exactly 8 rows
     - load_staleness correctly flags an indicator with last_success 10 days ago
       as stale when frequency is daily
     - Streamlit app imports without error (import dashboard.app)

7. Merge batch 4 to main. Deploy to Streamlit Community Cloud.
   Verify live URL loads scorecard and chart with real data.

---

Phase 4 – Final Integration

Merge verification
  All four batches are on main. Run full test suite: pytest tests/ -v
  Expected: all tests pass against data/macro.duckdb with real populated data.

End-to-end verification against PRD requirements

  US-01 through US-04: trigger each fetch script manually, verify rows appear
    in data_points and ingestion_log shows status='done'
  US-05: confirm /raw/YYYYMMDD/ files exist for each script run
  US-06: confirm ingestion_log captures start, finish, row count, and failed status
    on a deliberately broken fetch (e.g., disconnect network mid-run)
  US-07: confirm INSERT OR IGNORE: run any fetch script twice, verify row count
    in data_points does not increase on second run
  US-08: confirm derived_metrics has yoy, mom, ma_3m rows for all active indicators
  US-09: open dashboard, select 3 indicators, set date range, verify chart renders
  US-10: manually set a last_success date to 30 days ago in ingestion_log,
    verify stale badge appears in dashboard
  US-11: verify scorecard shows 8 cards with correct values and deltas
  US-12: inspect GitHub Actions run history, verify daily workflow succeeded,
    verify DuckDB commit appears in git log
  US-13: run replay CLI against a saved raw file, verify rows updated in data_points
  US-14: verify Streamlit Community Cloud URL is live and shows current data

Performance tuning

  DuckDB query optimisation:
    Add index on data_points(indicator_id, date DESC)
    Add index on derived_metrics(indicator_id, date DESC, metric_type)
    Run ANALYZE on data/macro.duckdb after initial population
  Streamlit caching:
    Wrap load_series and load_scorecard with @st.cache_data(ttl=3600)
    Connection wrapped with @st.cache_resource
  Chart performance:
    Cap plotly series at 500 points for overview; pass full resolution only
    when date range is under 2 years

Residual issues to resolve before declaring ready

  Verify NSE fetch handles market holiday gracefully (no exception, zero rows written,
  ingestion_log shows status='done' with rows_written=0)
  Verify MoSPI parser handles delayed release (data.gov.in sometimes lags 2-3 days)
  Confirm DuckDB file size stays under 10 MB after 1 year of daily data (expected: ~2 MB)

Documentation

  README.md sections:
    Project overview and screenshot
    Local setup: pip install -r requirements.txt, python -m pipeline.db init
    Running fetch scripts manually
    Running the replay CLI
    GitHub Actions setup: adding FRED_API_KEY secret
    Streamlit Community Cloud deployment steps
    Adding a new indicator: step-by-step (indicators seed + new fetch function)

  .planr/ directory documents all planning artefacts (prd.md, tech-stack.md, roadmap.md)

Deployment declaration

  Conditions for deployment-ready status:
    All 14 user stories verified end-to-end
    Full test suite passes with zero failures
    GitHub Actions daily workflow has completed at least 3 consecutive successful runs
    Streamlit Community Cloud URL is live and loading in under 3 seconds
    README.md is complete

  On meeting all conditions: application is declared deployment ready.

End of roadmap.
