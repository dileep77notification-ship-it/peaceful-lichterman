# Product Requirements Document
# Project: Personal Macro Indicator Dashboard

## Product Vision

A personal-use macro economic indicator dashboard inspired by tijorifinance.com/in/macro.
The system ingests Indian and global macro data from free public sources, normalises it,
stores it locally, and presents it as an interactive time-series dashboard. There is a
single user (the owner). No auth, no multi-tenancy, no licensing constraints on data usage.
The entire stack must be free or near-free to run.

## User Stories

US-01 (2 pts)
As the owner I want a scheduled job that fetches RBI monetary policy indicators
(repo rate, reverse repo, CRR, SLR) so that I always have current central bank data.

US-02 (3 pts)
As the owner I want a scheduled job that fetches MoSPI macro data
(GDP growth, IIP, CPI, WPI) from publicly available PDFs and Excel releases
so that I can track the real economy.

US-03 (2 pts)
As the owner I want a scheduled job that fetches FRED API data
(US Fed funds rate, DXY proxy, global commodity indices) so that I can
monitor global macro context.

US-04 (2 pts)
As the owner I want a scheduled job that fetches NSE/BSE market data
(Nifty 50, Bank Nifty, FII/DII flows) so that I can correlate equity
markets with macro conditions.

US-05 (2 pts)
As the owner I want every fetch script to save the raw response to
/raw/YYYYMMDD/ before parsing so that I can replay parsing without re-fetching.

US-06 (2 pts)
As the owner I want every fetch run to write a row to an ingestion_log table
with status (running / done / failed) and row count so that I can detect
silent failures.

US-07 (3 pts)
As the owner I want a DuckDB schema with tables: indicators, data_points,
derived_metrics, and ingestion_log, with a unique constraint on
(indicator_id, date) so that re-runs never create duplicates.

US-08 (2 pts)
As the owner I want derived metrics (YoY, MoM, 3-month MA) computed and
stored in derived_metrics after each successful fetch so that the
dashboard can query pre-computed values.

US-09 (3 pts)
As the owner I want a Streamlit dashboard that shows a multi-indicator
line chart with a date-range picker so that I can visualise any
combination of indicators over any period.

US-10 (2 pts)
As the owner I want the dashboard to display a stale-data badge on any
indicator whose last successful ingestion is older than its expected
frequency so that I immediately know when data is missing.

US-11 (2 pts)
As the owner I want the dashboard to show a summary scorecard of current
values and their MoM / YoY change for the top 8 indicators so that I
get a one-glance macro snapshot.

US-12 (2 pts)
As the owner I want GitHub Actions workflows to run all fetch scripts on
a daily schedule and email me on failure so that the pipeline is
fully automated with zero manual intervention.

US-13 (1 pt)
As the owner I want a CLI command `python pipeline/replay.py --indicator <slug> --date <YYYYMMDD>`
that re-parses a saved raw file and re-writes data_points so that I can
fix a broken parser without re-fetching.

US-14 (2 pts)
As the owner I want the Streamlit app deployable to Streamlit Community Cloud
reading the DuckDB file committed to the repo (or a small cloud store)
so that I can access the dashboard from any device.

## Constraints

- No paid APIs. All data from RBI website, MoSPI data.gov.in releases, FRED free tier, NSE public endpoints.
- Single-file DuckDB database. No database server.
- Python only for pipeline. No Node/TypeScript in the backend.
- GitHub Actions free tier for scheduling (2000 minutes/month).
- Streamlit Community Cloud for hosting (free tier).
- Raw archive must be git-ignored (large files). Store in local /raw/ or object store.
- All writes use INSERT OR IGNORE to stay idempotent.

## High-Level Architecture

Sources -> Python fetch scripts -> /raw/ archive + DuckDB ingestion_log ->
parse + normalise -> DuckDB data_points -> derived metrics computation ->
DuckDB derived_metrics -> Streamlit dashboard

Scheduling: GitHub Actions cron workflows
Replay: CLI script reads from /raw/, re-runs parser, upserts data_points
Deployment: Streamlit Community Cloud reads DuckDB file from repo or R2 bucket
