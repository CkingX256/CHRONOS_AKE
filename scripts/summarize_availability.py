#!/usr/bin/env python3
"""Run-cluster bootstrap and prespecified-session Wilson summaries for E8."""
from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np

PROJECT=Path(__file__).resolve().parents[1]; MASTER_SEED=20260822

def wilson(success,total,z=1.959963984540054):
    p=success/total; d=1+z*z/total; c=(p+z*z/(2*total))/d; r=z*math.sqrt(p*(1-p)/total+z*z/(4*total*total))/d; return [c-r,c+r]
def ci(values): return [float(np.quantile(values,.025)),float(np.quantile(values,.975))]

def main()->int:
    root=PROJECT/"results"/"E8"; cells=sorted(path for path in root.glob("cell-*") if path.is_dir())
    if len(cells)!=12: raise SystemExit(f"E8 requires 12 cells, found {len(cells)}")
    combined={}
    for cell_index,cell in enumerate(cells):
        config=json.loads((cell/"config.json").read_text(encoding="utf-8")); summary=json.loads((cell/"summary.json").read_text(encoding="utf-8")); runs=[]
        for raw in sorted(cell.glob("run-*/raw.jsonl")): runs.append([json.loads(line) for line in raw.read_text(encoding="utf-8").splitlines() if line])
        if len(runs)!=30 or any(len(rows)!=100 for rows in runs): raise RuntimeError(f"incomplete E8 cell {cell}")
        run_means=np.array([np.mean([row["quorum_available"] for row in rows]) for rows in runs]); rng=np.random.default_rng(MASTER_SEED+cell_index); samples=rng.integers(0,30,size=(10000,30)); boot=run_means[samples].mean(axis=1)
        primary=[bool(rows[0]["quorum_available"]) for rows in runs]; lat_by_run=[np.array([row["latency_ms"] for row in rows if row["success"]]) for rows in runs]; all_lat=np.concatenate([v for v in lat_by_run if v.size])
        latency={}
        for name,q in (("median",.5),("p95",.95),("p99",.99)):
            values=[]
            for sample in samples:
                chosen=[lat_by_run[i] for i in sample if lat_by_run[i].size]
                if chosen: values.append(float(np.quantile(np.concatenate(chosen),q)))
            latency[name]={"milliseconds":float(np.quantile(all_lat,q)),"cluster_bootstrap_95ci":ci(np.array(values))}
        result={"classification":"NETWORK EMULATED","cluster_unit":"independent Mininet topology/process run","runs":30,"sessions":3000,"empirical_quorum_availability":float(run_means.mean()),"run_cluster_bootstrap_95ci":ci(boot),"primary_bernoulli_session_index":0,"primary_successes":sum(primary),"primary_total":30,"primary_wilson_95ci":wilson(sum(primary),30),"analytic_binomial_quorum_availability":summary["analytic_quorum_availability"],"absolute_error":abs(float(run_means.mean())-summary["analytic_quorum_availability"]),"latency":latency,"bootstrap_replicates":10000}
        (cell/"statistical_summary.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8"); combined[cell.name]=result
    (root/"statistical_summary.json").write_text(json.dumps({"experiment":"E8","cells":combined},indent=2)+"\n",encoding="utf-8"); print("summarized 12 E8 cells"); return 0
if __name__=="__main__": raise SystemExit(main())
