#!/usr/bin/env python3
"""Rebuild the eight manuscript figure groups only from audited summaries/raw data."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

PROJECT = Path(__file__).resolve().parents[1]
FIGURES = PROJECT / "figures"
PROFILES = ("CHRONOS_FAST", "CHRONOS_SYNC", "ALWAYS_STRONG4", "FAST_ONLY_FAIL_CLOSED")


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cells(experiment: str, expected: int) -> list[tuple[Path, dict, dict]]:
    root = PROJECT / "results" / experiment
    paths = sorted(path for path in root.glob("cell-*") if path.is_dir())
    if len(paths) != expected:
        raise RuntimeError(f"{experiment}: expected {expected} cells, found {len(paths)}")
    output = []
    for path in paths:
        summary_path = path / "statistical_summary.json"
        if not summary_path.exists():
            summary_path = path / "summary.json"
        config = load(path / "config.json")
        summary = load(summary_path)
        if summary.get("overall_passed") is False:
            raise RuntimeError(f"failed cell cannot produce primary figure: {path}")
        output.append((path, config, summary))
    return output


def save(fig, name: str, hashes: dict[str, str]) -> None:
    fig.tight_layout()
    for suffix in ("pdf", "png"):
        path = FIGURES / f"{name}.{suffix}"
        fig.savefig(path, dpi=220 if suffix == "png" else None, bbox_inches="tight")
        hashes[path.name] = sha(path)
    plt.close(fig)


def e1_figures(hashes):
    data = cells("E1", 112)
    selected = [(c, s) for _p, c, s in data if int(c["retries"]) == 2]
    fig, ax = plt.subplots(figsize=(7.1, 4.1))
    for profile in PROFILES:
        points = sorted((float(c["loss"]), s) for c, s in selected if c["profile"] == profile)
        x = np.array([p[0] for p in points]); y = np.array([p[1]["empirical_success"] for p in points])
        lower = np.array([p[1]["run_cluster_bootstrap_95ci"][0] for p in points]); upper = np.array([p[1]["run_cluster_bootstrap_95ci"][1] for p in points])
        ax.plot(x, y, marker="o", label=profile); ax.fill_between(x, lower, upper, alpha=.12)
        ax.plot(x, [p[1]["analytic_profile_success"] for p in points], linestyle="--", linewidth=.8)
    ax.set(xlabel="End-to-end IID object loss", ylabel="Session delivery probability", ylim=(-.03,1.03)); ax.grid(alpha=.25); ax.legend(fontsize=7)
    save(fig,"empirical_vs_analytic_delivery",hashes)
    fig, ax = plt.subplots(figsize=(7.1,4.1))
    for profile in PROFILES:
        points=sorted((float(c["loss"]),s) for c,s in selected if c["profile"]==profile)
        ax.plot([p[0] for p in points],[p[1]["latency"]["p95"]["milliseconds"] for p in points],marker="o",label=profile)
    ax.set(xlabel="End-to-end IID object loss",ylabel="Successful-session p95 latency (ms)"); ax.grid(alpha=.25); ax.legend(fontsize=7)
    save(fig,"latency_vs_loss",hashes)


def e3_delay(hashes):
    data=cells("E3",76); matrix=load(PROJECT/"results"/"E3"/"matrix.json")["cells"]
    by_index={int(path.name.split("-")[1]):(config,summary) for path,config,summary in data}
    fig,ax=plt.subplots(figsize=(7.1,4.1))
    for profile in PROFILES:
        points=[]
        for index,definition in enumerate(matrix):
            if definition.get("factor")=="delay" and definition["profile"]==profile:
                _config,summary=by_index[index]; points.append((float(definition["value"]),summary["latency"]["p95"]["milliseconds"]))
        points.sort(); ax.plot([p[0] for p in points],[p[1] for p in points],marker="o",label=profile)
    ax.set(xlabel="Configured one-way delay (ms)",ylabel="Successful-session p95 latency (ms)"); ax.grid(alpha=.25); ax.legend(fontsize=7)
    save(fig,"latency_vs_delay",hashes)


def e4_burst(hashes):
    data=cells("E4",24); order=("LAN-like","satellite-like","intermittent-like")
    fig,axes=plt.subplots(2,2,figsize=(8.3,6),sharey=True); axes=axes.flat
    for ax,profile in zip(axes,PROFILES):
        for model,marker in (("iid","o"),("gilbert","s")):
            values=[]
            for name in order:
                matches=[s for _p,c,s in data if c["profile"]==profile and c["loss_model"]==model and c["gilbert_profile"]==name]
                values.append(matches[0]["empirical_success"])
            ax.plot(range(3),values,marker=marker,label=model)
        ax.set_title(profile,fontsize=9); ax.set_xticks(range(3),["LAN","satellite","intermittent"],rotation=15); ax.grid(alpha=.25); ax.set_ylim(-.03,1.03)
    axes[0].legend(); fig.supylabel("Session delivery probability"); fig.supxlabel("Configured emulation style (IID is stationary-loss matched)")
    save(fig,"burst_loss",hashes)


def categorical_pass(experiment,expected,name,label_field,hashes):
    data=cells(experiment,expected); labels=[]; values=[]
    for _path,config,summary in data:
        label=config.get(label_field) or config.get("cell",{}).get("name") or summary.get("cell",{}).get("name")
        labels.append(str(label)); values.append(summary.get("pass_fraction", summary.get("runs_complete",0)/summary.get("runs_requested",1)))
    fig,ax=plt.subplots(figsize=(8,4.2)); ax.bar(range(len(values)),values,color="#3B7EA1"); ax.set_xticks(range(len(labels)),labels,rotation=35,ha="right"); ax.set(ylabel="Fraction of independent runs passing oracle",ylim=(0,1.05)); ax.grid(axis="y",alpha=.25)
    save(fig,name,hashes)


def e8_availability(hashes):
    data=cells("E8",12); fig,ax=plt.subplots(figsize=(7.1,4.1))
    for f in (1,2,3):
        points=sorted((float(c["cell"]["online_probability"]),s) for _p,c,s in data if int(c["cell"]["f"])==f)
        ax.plot([p[0] for p in points],[p[1]["empirical_quorum_availability"] for p in points],marker="o",label=f"f={f} empirical")
        ax.plot([p[0] for p in points],[p[1].get("analytic_quorum_availability",p[1].get("analytic_binomial_quorum_availability")) for p in points],linestyle="--",label=f"f={f} binomial")
    ax.set(xlabel="Independent authority online probability",ylabel="Quorum availability",ylim=(-.03,1.03)); ax.grid(alpha=.25); ax.legend(fontsize=7,ncol=2)
    save(fig,"qer_availability",hashes)


def e7_latency(hashes):
    data=cells("E7",3); labels=[]; med=[]; p95=[]
    for path,config,_summary in data:
        rows=[]
        for raw in path.glob("run-*/raw.jsonl"): rows += [json.loads(line) for line in raw.read_text(encoding="utf-8").splitlines() if line]
        values=np.array([row["latency_ms"] + row.get("oracle",{}).get("cpu_ms",0) for row in rows]); labels.append(f"f={config['cell']['f']}"); med.append(float(np.median(values))); p95.append(float(np.quantile(values,.95)))
    fig,ax=plt.subplots(figsize=(6.5,4)); x=np.arange(len(labels)); ax.bar(x-.18,med,.36,label="median"); ax.bar(x+.18,p95,.36,label="p95"); ax.set_xticks(x,labels); ax.set(ylabel="Network plus oracle time (ms)"); ax.grid(axis="y",alpha=.25); ax.legend()
    save(fig,"qer_latency",hashes)


def main()->int:
    FIGURES.mkdir(parents=True,exist_ok=True); hashes={}
    e1_figures(hashes); e3_delay(hashes); e4_burst(hashes)
    categorical_pass("E5",7,"pending_faults","fault",hashes)
    e8_availability(hashes); e7_latency(hashes)
    categorical_pass("E11",7,"crash_recovery","scenario",hashes)
    manifest={"classification":"NETWORK EMULATED figures generated from retained summaries/raw data","sha256":hashes,"source_summary_sha256":{}}
    for experiment in (f"E{i}" for i in range(13)):
        for path in sorted((PROJECT/"results"/experiment).glob("**/*summary.json")):
            manifest["source_summary_sha256"][path.relative_to(PROJECT).as_posix()]=sha(path)
    (FIGURES/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n",encoding="utf-8"); print(json.dumps({"figure_files":len(hashes)},indent=2)); return 0
if __name__=="__main__": raise SystemExit(main())
