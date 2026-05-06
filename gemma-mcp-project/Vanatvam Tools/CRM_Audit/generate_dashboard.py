# bigin-audit/generate_dashboard.py
from __future__ import annotations

import json
from datetime import datetime


def generate_dashboard(deals: list[dict], run_time: datetime) -> str:
    ts = run_time.strftime("%Y-%m-%d %H:%M UTC")
    data_json = json.dumps(deals, default=str, ensure_ascii=False)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Vanatvam CRM Audit — {ts}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:system-ui,sans-serif;background:#f5f5f5;color:#222}}
header{{background:#1a1a2e;color:#fff;padding:14px 24px;display:flex;justify-content:space-between;align-items:center}}
header h1{{font-size:1.15rem;font-weight:600}}
header .ts{{font-size:0.82rem;opacity:.7}}
.stats{{display:flex;gap:10px;padding:14px 24px;flex-wrap:wrap}}
.stat{{background:#fff;border-radius:8px;padding:10px 18px;min-width:110px;box-shadow:0 1px 3px rgba(0,0,0,.1)}}
.stat .val{{font-size:1.9rem;font-weight:700}}
.stat .lbl{{font-size:0.78rem;color:#666;text-transform:uppercase;letter-spacing:.03em}}
.stat.critical .val{{color:#dc2626}}.stat.warning .val{{color:#d97706}}.stat.ok .val{{color:#16a34a}}
.filters{{background:#fff;padding:10px 24px;display:flex;flex-wrap:wrap;gap:10px;border-bottom:1px solid #e5e5e5;align-items:flex-end}}
.filters label{{font-size:0.78rem;color:#555;display:flex;flex-direction:column;gap:3px}}
.filters select,.filters input{{font-size:0.88rem;padding:5px 8px;border:1px solid #ccc;border-radius:5px;background:#fff}}
.charts{{display:grid;grid-template-columns:1fr 1fr;gap:14px;padding:14px 24px}}
.chart-card{{background:#fff;border-radius:8px;padding:14px;box-shadow:0 1px 3px rgba(0,0,0,.1);position:relative;height:260px}}
.chart-card h3{{font-size:0.85rem;color:#555;margin-bottom:8px}}
.chart-card canvas{{max-height:220px}}
#count{{padding:6px 24px;font-size:0.82rem;color:#666}}
.table-wrap{{padding:0 24px 28px;overflow-x:auto}}
table{{width:100%;border-collapse:collapse;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.1);font-size:0.86rem}}
th{{background:#1a1a2e;color:#fff;padding:10px 12px;text-align:left;cursor:pointer;user-select:none;white-space:nowrap;font-weight:500}}
th:hover{{background:#16213e}}
td{{padding:9px 12px;border-bottom:1px solid #f0f0f0;white-space:nowrap}}
tr:last-child td{{border-bottom:none}}
tr:hover td{{background:#fafafa}}
.sev{{display:inline-block;padding:2px 8px;border-radius:12px;font-size:0.76rem;font-weight:600}}
.sev-CRITICAL{{background:#fee2e2;color:#991b1b}}
.sev-WARNING{{background:#fef3c7;color:#92400e}}
.sev-OK{{background:#dcfce7;color:#166534}}
.sev-DEAD_PIPELINE{{background:#f3f4f6;color:#6b7280}}
@media(max-width:768px){{.charts{{grid-template-columns:1fr}}}}
</style>
</head>
<body>
<header>
  <h1>Vanatvam CRM Audit</h1>
  <span class="ts">Generated: {ts}</span>
</header>
<div class="stats" id="stats"></div>
<div class="filters">
  <label>Project<select id="f-project"><option value="">All</option></select></label>
  <label>Stage<select id="f-stage"><option value="">All</option></select></label>
  <label>Category<select id="f-category"><option value="">All</option></select></label>
  <label>Owner<select id="f-owner"><option value="">All</option></select></label>
  <label>Severity<select id="f-severity"><option value="">All</option></select></label>
  <label>Month<select id="f-month"><option value="">All</option></select></label>
  <label>Year<select id="f-year"><option value="">All</option></select></label>
  <label>Search<input id="f-search" type="text" placeholder="Name / owner…" style="width:150px"></label>
</div>
<div class="charts">
  <div class="chart-card"><h3>Deals by Project</h3><canvas id="chart-project"></canvas></div>
  <div class="chart-card"><h3>Deals by Severity</h3><canvas id="chart-severity"></canvas></div>
  <div class="chart-card"><h3>Deals by Owner</h3><canvas id="chart-owner"></canvas></div>
  <div class="chart-card"><h3>Deals by Month (created)</h3><canvas id="chart-month"></canvas></div>
</div>
<div id="count"></div>
<div class="table-wrap">
<table>
  <thead><tr>
    <th onclick="sortBy('name')">Name</th>
    <th onclick="sortBy('project')">Project</th>
    <th onclick="sortBy('stage')">Stage</th>
    <th onclick="sortBy('owner')">Owner</th>
    <th onclick="sortBy('severity')">Severity</th>
    <th onclick="sortBy('elapsed_hours')">Elapsed (hrs)</th>
    <th onclick="sortBy('last_activity')">Last Activity</th>
    <th>Breach Rule</th>
  </tr></thead>
  <tbody id="tbody"></tbody>
</table>
</div>
<script>
const DATA={data_json};
const SEV_ORDER={{CRITICAL:0,WARNING:1,DEAD_PIPELINE:2,OK:3}};
const SEV_COL={{CRITICAL:'#dc2626',WARNING:'#d97706',OK:'#16a34a',DEAD_PIPELINE:'#9ca3af'}};
const CHART_COLORS=['#6366f1','#8b5cf6','#ec4899','#14b8a6','#f59e0b','#10b981','#3b82f6','#ef4444','#a855f7','#22c55e'];
let sortKey='severity',sortAsc=true,charts={{}};

function uniq(arr,k){{return[...new Set(arr.map(d=>d[k]||'').filter(Boolean))].sort()}}
function mo(iso){{return iso?iso.slice(0,7):''}}
function cnt(arr,k){{const m={{}};arr.forEach(d=>{{const v=d[k]||'Unknown';m[v]=(m[v]||0)+1}});return m}}

function populate(id,vals){{
  const s=document.getElementById(id);
  vals.forEach(v=>{{const o=document.createElement('option');o.value=o.textContent=v;s.appendChild(o)}});
}}

function filters(){{
  return{{
    project:document.getElementById('f-project').value,
    stage:document.getElementById('f-stage').value,
    category:document.getElementById('f-category').value,
    owner:document.getElementById('f-owner').value,
    severity:document.getElementById('f-severity').value,
    month:document.getElementById('f-month').value,
    year:document.getElementById('f-year').value,
    search:document.getElementById('f-search').value.toLowerCase(),
  }};
}}

function applyFilters(){{
  const f=filters();
  return DATA.filter(d=>{{
    if(f.project&&d.project!==f.project)return false;
    if(f.stage&&d.stage!==f.stage)return false;
    if(f.category&&d.category!==f.category)return false;
    if(f.owner&&d.owner!==f.owner)return false;
    if(f.severity&&d.severity!==f.severity)return false;
    if(f.month&&mo(d.created_time)!==f.month)return false;
    if(f.year&&(d.created_time||'').slice(0,4)!==f.year)return false;
    if(f.search&&!((d.name||'').toLowerCase().includes(f.search)||(d.owner||'').toLowerCase().includes(f.search)))return false;
    return true;
  }});
}}

function mkChart(id,type,labels,data,colors){{
  if(charts[id])charts[id].destroy();
  const ctx=document.getElementById(id).getContext('2d');
  charts[id]=new Chart(ctx,{{
    type,
    data:{{labels,datasets:[{{label:'',data,backgroundColor:colors||CHART_COLORS,borderColor:type==='line'?'#6366f1':undefined,borderWidth:type==='line'?2:0,fill:false,tension:.3}}]}},
    options:{{
      responsive:true,maintainAspectRatio:false,
      plugins:{{legend:{{display:type==='doughnut'}}}},
      scales:type!=='doughnut'?{{x:{{ticks:{{font:{{size:10}}}}}},y:{{beginAtZero:true}}}}:undefined,
      indexAxis:type==='bar'?'y':undefined,
    }}
  }});
}}

function renderStats(d){{
  const s=cnt(d,'severity');
  document.getElementById('stats').innerHTML=[
    ['Total',d.length,''],['CRITICAL',s.CRITICAL||0,'critical'],
    ['WARNING',s.WARNING||0,'warning'],['OK',s.OK||0,'ok'],
  ].map(([l,v,c])=>`<div class="stat ${{c}}"><div class="val">${{v}}</div><div class="lbl">${{l}}</div></div>`).join('');
}}

function renderCharts(d){{
  const pc=cnt(d,'project'),pL=Object.keys(pc).slice(0,15);
  mkChart('chart-project','bar',pL,pL.map(k=>pc[k]));
  const sl=['CRITICAL','WARNING','OK','DEAD_PIPELINE'].filter(k=>cnt(d,'severity')[k]);
  mkChart('chart-severity','doughnut',sl,sl.map(k=>cnt(d,'severity')[k]||0),sl.map(k=>SEV_COL[k]));
  const oc=cnt(d,'owner'),oL=Object.keys(oc).sort((a,b)=>oc[b]-oc[a]).slice(0,15);
  mkChart('chart-owner','bar',oL,oL.map(k=>oc[k]));
  const mc={{}};d.forEach(x=>{{const m=mo(x.created_time);if(m)mc[m]=(mc[m]||0)+1}});
  const mL=Object.keys(mc).sort().slice(-12);
  mkChart('chart-month','line',mL,mL.map(k=>mc[k]||0));
}}

function renderTable(d){{
  const s=[...d].sort((a,b)=>{{
    let av=a[sortKey]??'',bv=b[sortKey]??'';
    if(sortKey==='severity'){{av=SEV_ORDER[av]??99;bv=SEV_ORDER[bv]??99}}
    if(typeof av==='number')return sortAsc?av-bv:bv-av;
    return sortAsc?String(av).localeCompare(String(bv)):String(bv).localeCompare(String(av));
  }});
  document.getElementById('count').textContent=`Showing ${{s.length}} of ${{DATA.length}} deals`;
  document.getElementById('tbody').innerHTML=s.map(d=>{{
    const sev=d.severity||'OK';
    const hrs=d.elapsed_hours!=null?d.elapsed_hours.toFixed(1):'—';
    const la=d.last_activity?d.last_activity.slice(0,16).replace('T',' '):'—';
    return`<tr><td>${{d.name||''}}</td><td>${{d.project||''}}</td><td>${{d.stage||''}}</td><td>${{d.owner||''}}</td><td><span class="sev sev-${{sev}}">${{sev}}</span></td><td>${{hrs}}</td><td>${{la}}</td><td>${{d.breach_rule||'—'}}</td></tr>`;
  }}).join('');
}}

function sortBy(k){{if(sortKey===k)sortAsc=!sortAsc;else{{sortKey=k;sortAsc=true}}render()}}

function render(){{const f=applyFilters();renderStats(f);renderCharts(f);renderTable(f)}}

populate('f-project',uniq(DATA,'project'));
populate('f-stage',uniq(DATA,'stage'));
populate('f-category',uniq(DATA,'category'));
populate('f-owner',uniq(DATA,'owner'));
populate('f-severity',['CRITICAL','WARNING','OK','DEAD_PIPELINE']);
const months=[...new Set(DATA.map(d=>mo(d.created_time)).filter(Boolean))].sort();
populate('f-month',months);
const years=[...new Set(DATA.map(d=>(d.created_time||'').slice(0,4)).filter(Boolean))].sort();
populate('f-year',years);
document.querySelectorAll('.filters select,.filters input').forEach(el=>el.addEventListener('change',render));
document.getElementById('f-search').addEventListener('input',render);
render();
</script>
</body>
</html>"""
