#!/usr/bin/env python3
"""Bootstrap run-level pass and latency summaries for stateful E5-E7/E9-E12."""
from __future__ import annotations

import json, math
from pathlib import Path
import numpy as np

PROJECT=Path(__file__).resolve().parents[1]; EXPERIMENTS=("E5","E6","E7","E9","E10","E11","E12"); MASTER_SEED=20260822
EXPECTED={"E5":7,"E6":4,"E7":3,"E9":1,"E10":1,"E11":7,"E12":5}
def wilson(s,n,z=1.959963984540054):
    p=s/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; r=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d; return [c-r,c+r]
def ci(values): return [float(np.quantile(values,.025)),float(np.quantile(values,.975))]

def main():
    combined={}
    for experiment in EXPERIMENTS:
        root=PROJECT/"results"/experiment; cells=sorted(path for path in root.glob("cell-*") if path.is_dir())
        if len(cells)!=EXPECTED[experiment]: raise RuntimeError(f"{experiment}: expected {EXPECTED[experiment]} cells, found {len(cells)}")
        exp={}
        for cell_index,cell in enumerate(cells):
            records=[json.loads(path.read_text(encoding="utf-8")) for path in sorted(cell.glob("run-*/complete.json"))]
            if len(records)!=30: raise RuntimeError(f"{cell}: expected 30 runs")
            passed=np.array([record.get("complete") is True for record in records],dtype=float); lat=[]
            for record in records:
                value=record.get("latency_ms")
                if value is None and experiment not in {"E5","E6"}:
                    run=cell/f"run-{int(record['run_index']):03d}"/"raw.jsonl"; row=json.loads(run.read_text(encoding="utf-8").splitlines()[0]); value=row.get("latency_ms",0)+row.get("oracle",{}).get("cpu_ms",0)
                lat.append(float(value or 0))
            lat=np.array(lat); rng=np.random.default_rng(MASTER_SEED+1000*EXPERIMENTS.index(experiment)+cell_index); samples=rng.integers(0,30,size=(10000,30)); pass_boot=passed[samples].mean(axis=1); quantiles={}
            for name,q in (("median",.5),("p95",.95),("p99",.99)):
                boot=np.quantile(lat[samples],q,axis=1); quantiles[name]={"milliseconds":float(np.quantile(lat,q)),"run_cluster_bootstrap_95ci":ci(boot)}
            result={"classification":"NETWORK EMULATED","cluster_unit":"independent topology/restart trial","runs":30,"passes":int(passed.sum()),"pass_fraction":float(passed.mean()),"pass_run_cluster_bootstrap_95ci":ci(pass_boot),"primary_wilson_95ci":wilson(int(passed.sum()),30),"latency":quantiles,"bootstrap_replicates":10000}
            (cell/"statistical_summary.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8"); exp[cell.name]=result
        (root/"statistical_summary.json").write_text(json.dumps({"experiment":experiment,"cells":exp},indent=2)+"\n",encoding="utf-8"); combined[experiment]=exp
    (PROJECT/"results"/"stateful_statistical_summary.json").write_text(json.dumps(combined,indent=2)+"\n",encoding="utf-8"); print("summarized stateful experiments"); return 0
if __name__=="__main__": raise SystemExit(main())
