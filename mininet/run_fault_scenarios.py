#!/usr/bin/env python3
"""Real-Mininet wrapper for E7--E12 state and availability scenarios."""
from __future__ import annotations

import argparse, csv, gzip, hashlib, json, math, os, shutil, signal, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path
from mininet.clean import cleanup
from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import OVSBridge
from netem import configure_egress
from topology import ChronosTopo

HERE=Path(__file__).resolve().parent; PROJECT=HERE.parent; MASTER_SEED=20260822
E11_POINTS=("replay_before_commit","replay_after_commit","release_after_commit","pending_anchor_after_commit","active_anchor_after_commit","root_install_after_commit","signonce_after_commit")
E12_SCENARIOS=("normal","skew_plus_20","skew_minus_20","rollback_minus_120","boundary_40")

def now(): return datetime.now(timezone.utc).isoformat()
def derive(experiment,cell,index): return int.from_bytes(hashlib.sha256(f"{MASTER_SEED}|{experiment}|{cell}|{index}".encode()).digest()[:8],"big")
def binomial_tail(n,q,p): return sum(math.comb(n,k)*p**k*(1-p)**(n-k) for k in range(q,n+1))

def cells(experiment):
    if experiment=="E7": return [{"name":f"f{f}","f":f} for f in (1,2,3)]
    if experiment=="E8": return [{"name":f"f{f}-p{str(p).replace('.','p')}","f":f,"online_probability":p} for f in (1,2,3) for p in (.50,.70,.90,.99)]
    if experiment=="E9": return [{"name":"expiry-recovery","f":1}]
    if experiment=="E10": return [{"name":"sync-qer-barrier","f":1}]
    if experiment=="E11": return [{"name":point,"f":1,"scenario":point} for point in E11_POINTS]
    if experiment=="E12": return [{"name":scenario,"f":1,"scenario":scenario} for scenario in E12_SCENARIOS]
    raise ValueError(experiment)

def stages(experiment,f):
    q=2*f+1
    if experiment in {"E7","E8"}: return ",".join([f"REC_{i}" for i in range(q)]+[f"VOTE_{i}" for i in range(q)]+["INSTALL"])
    if experiment=="E9": return ",".join(["AUTHORIZATION"]+[f"REC_{i}" for i in range(q)]+[f"VOTE_{i}" for i in range(q)]+["INSTALL","FAST"])
    if experiment=="E10": return "SYNC_PREP,QER_REQUEST,SYNC_COMMIT,QER_REVALIDATE"
    if experiment=="E11": return "CRASH_POINT,RECOVER"
    return "LEASE,PEER_TRAFFIC"

def stop(process):
    if process.poll() is None: process.send_signal(signal.SIGTERM)
    try: return process.communicate(timeout=5)
    except subprocess.TimeoutExpired: process.kill(); return process.communicate()

def oracle_command(experiment,cell,state_dir,output):
    command=[sys.executable,str(PROJECT/"scripts"/"state_oracles.py"),"--experiment",experiment,"--root",str(state_dir),"--output",str(output)]
    if experiment=="E7": command += ["--f",str(cell["f"])]
    if experiment in {"E11","E12"}: command += ["--scenario",cell["scenario"]]
    return command

def run_trial(out,state_root,experiment,cell,index,sessions):
    run_dir=out/f"run-{index:03d}"; done=run_dir/"complete.json"
    source_path=PROJECT/"SOURCE_MANIFEST.json"; source_hash=json.loads(source_path.read_text(encoding="utf-8")).get("source_tree_sha256") if source_path.exists() else None
    if done.exists():
        saved=json.loads(done.read_text(encoding="utf-8"))
        if saved.get("source_tree_sha256")!=source_hash or saved.get("cell")!=cell: raise RuntimeError("resume cell/source mismatch")
        return saved
    run_dir.mkdir(parents=True,exist_ok=True); state_dir=state_root/(source_hash or "missing-source-hash")/experiment/cell["name"]/f"run-{index:03d}"; state_dir.mkdir(parents=True,exist_ok=True)
    run_seed=derive(experiment,cell["name"],index); f=cell["f"]; n=3*f+1; q=2*f+1
    cleanup(); net=Mininet(topo=ChronosTopo(authorities=n),controller=None,switch=OVSBridge,link=TCLink,autoSetMacs=True)
    node=capture=client=oracle=None; result={"experiment":experiment,"cell":cell,"run_index":index,"run_seed":run_seed,"source_tree_sha256":source_hash,"started_at":now(),"complete":False}
    try:
        net.start(); hosts={h.name:h for h in net.hosts}; ns={name:h.cmd("readlink /proc/self/ns/net").strip() for name,h in hosts.items()}
        result.update({"namespace_ids":ns,"namespace_separation":len(set(ns.values()))==len(ns),"ping_loss_percent":net.pingAll(),"qdisc":configure_egress(hosts["A"],10,1,10,0)})
        pcap=run_dir/"udp.pcap"; capture=hosts["B"].popen(["tcpdump","-U","-s","256","-i","any","udp","-w",str(pcap)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        node=hosts["B"].popen([sys.executable,str(HERE/"node.py"),"--name","B","--log",str(run_dir/"B-node.jsonl")],stdout=subprocess.PIPE,stderr=subprocess.PIPE); time.sleep(.5)
        oracle_result=None; objects_path=None
        if experiment!="E8":
            oracle_output=state_dir/"oracle.json"; oracle=hosts["R1"].popen(oracle_command(experiment,cell,state_dir/"durable",oracle_output),stdout=subprocess.PIPE,stderr=subprocess.PIPE); ostdout,ostderr=oracle.communicate(timeout=120); (run_dir/"oracle.stdout.log").write_bytes(ostdout); (run_dir/"oracle.stderr.log").write_bytes(ostderr)
            if oracle.returncode: raise RuntimeError(f"oracle failed {oracle.returncode}")
            oracle_result=json.loads(oracle_output.read_text(encoding="utf-8")); shutil.copy2(oracle_output,run_dir/"oracle.json")
            if oracle_result.get("wire_objects"):
                objects_path=run_dir/"wire_objects.json"; objects_path.write_text(json.dumps(oracle_result["wire_objects"],indent=2)+"\n",encoding="utf-8")
        raw=run_dir/"raw.jsonl"; command=[sys.executable,str(HERE/"multi_object_probe.py"),"--address",hosts["B"].IP(),"--experiment",experiment,"--seed",str(run_seed),"--sessions",str(sessions),"--stages",stages(experiment,f),"--retries","2","--raw",str(raw),"--n",str(n),"--q",str(q)]
        if experiment=="E8": command += ["--online-probability",str(cell["online_probability"])]
        if objects_path is not None: command += ["--objects-json",str(objects_path)]
        client=hosts["A"].popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE); cstdout,cstderr=client.communicate(timeout=max(120,sessions*5)); (run_dir/"client.stdout.log").write_bytes(cstdout); (run_dir/"client.stderr.log").write_bytes(cstderr)
        if client.returncode: raise RuntimeError(f"probe failed {client.returncode}")
        if experiment!="E8":
            rows=[json.loads(line) for line in raw.read_text(encoding="utf-8").splitlines() if line]
            rows[0]["oracle"]=oracle_result; rows[0]["success"]=bool(rows[0]["network_ok"] and oracle_result.get("oracle_passed")); raw.write_text("\n".join(json.dumps(row,sort_keys=True) for row in rows)+"\n",encoding="utf-8")
        stop(node); node=None; time.sleep(1)
        rows=[json.loads(line) for line in raw.read_text(encoding="utf-8").splitlines() if line]
        network_ok=all(row.get("network_ok") is True for row in rows)
        oracle_ok=oracle_result is None or oracle_result.get("oracle_passed") is True
        result.update({"sessions":len(rows),"network_ok":network_ok,"oracle":oracle_result,"ended_at":now()}); result["complete"]=bool(result["namespace_separation"] and result["ping_loss_percent"]==0 and network_ok and oracle_ok)
    finally:
        for process,name in ((client,"client"),(oracle,"oracle"),(node,"node")):
            if process is not None and process.poll() is None:
                stdout,stderr=stop(process); (run_dir/f"{name}.forced.stdout.log").write_bytes(stdout); (run_dir/f"{name}.forced.stderr.log").write_bytes(stderr)
        if capture is not None:
            if capture.poll() is None: capture.send_signal(signal.SIGINT)
            try: _out,err=capture.communicate(timeout=5)
            except subprocess.TimeoutExpired: capture.kill(); _out,err=capture.communicate()
            (run_dir/"tcpdump.stderr.log").write_bytes(err or b"")
        net.stop(); cleanup(); pcap=run_dir/"udp.pcap"
        if pcap.exists():
            tshark=subprocess.run(["tshark","-r",str(pcap),"-T","fields","-e","frame.len"],text=True,capture_output=True); lengths=[int(line) for line in tshark.stdout.splitlines() if line.strip().isdigit()]; result["pcap"]={"snaplen":256,"packets":len(lengths),"wire_bytes":sum(lengths),"tshark_returncode":tshark.returncode}
            with pcap.open("rb") as src,gzip.open(str(pcap)+".gz","wb") as dst: shutil.copyfileobj(src,dst)
            pcap.unlink()
        done.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    return result

def aggregate(out,experiment,cell,runs,sessions,records,fs):
    source_path=PROJECT/"SOURCE_MANIFEST.json"; source_hash=json.loads(source_path.read_text(encoding="utf-8")).get("source_tree_sha256") if source_path.exists() else None
    config={"experiment":experiment,"cell":cell,"runs":runs,"sessions":sessions,"master_seed":MASTER_SEED,"state_filesystem":fs,"loss":.01,"retries":2,"source_tree_sha256":source_hash}; (out/"config.json").write_text(json.dumps(config,indent=2)+"\n",encoding="utf-8"); (out/"environment.json").write_text(json.dumps({"captured_at":now(),"git_commit":None,"state_filesystem":fs,"source_tree_sha256":source_hash},indent=2)+"\n",encoding="utf-8"); (out/"stdout.log").touch(); (out/"stderr.log").touch()
    rows=[]
    for path in sorted(out.glob("run-*/raw.jsonl")): rows += [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    fields=("experiment","run_seed","session","online","quorum_available","success","network_ok","latency_ms")
    with (out/"raw.csv").open("w",newline="",encoding="utf-8") as stream:
        writer=csv.DictWriter(stream,fieldnames=fields); writer.writeheader(); writer.writerows({key:row.get(key) for key in fields} for row in rows)
    summary={"experiment":experiment,"cell":cell,"classification":"NETWORK EMULATED","runs_requested":runs,"runs_complete":sum(r.get("complete") is True for r in records),"sessions":len(rows),"successes":sum(row.get("success") is True for row in rows),"overall_passed":len(records)==runs and all(r.get("complete") is True for r in records)}
    if experiment=="E8": summary["analytic_quorum_availability"]=binomial_tail(3*cell["f"]+1,2*cell["f"]+1,cell["online_probability"]); summary["empirical_quorum_availability"]=sum(row.get("quorum_available") is True for row in rows)/len(rows)
    summary["ended_at"]=now(); summary["artifact_hashes"]={str(path.relative_to(out)).replace("\\","/"):hashlib.sha256(path.read_bytes()).hexdigest() for path in out.rglob("*") if path.is_file() and path.name!="summary.json"}; (out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8"); return summary

def main():
    p=argparse.ArgumentParser(); p.add_argument("--experiment",choices=("E7","E8","E9","E10","E11","E12"),required=True); p.add_argument("--runs",type=int,default=30); p.add_argument("--sessions",type=int); p.add_argument("--cell",type=int); p.add_argument("--state-root",type=Path,default=Path("/var/tmp/chronos-ake-closure-state")); args=p.parse_args(); args.state_root.mkdir(parents=True,exist_ok=True); fs=subprocess.run(["findmnt","-n","-o","FSTYPE","-T",str(args.state_root)],text=True,capture_output=True,check=True).stdout.strip();
    if fs not in {"ext2","ext3","ext4"}: raise RuntimeError(f"state root is {fs}, not ext4")
    matrix=cells(args.experiment); selected=[(args.cell,matrix[args.cell])] if args.cell is not None else list(enumerate(matrix)); root=PROJECT/"results"/args.experiment; root.mkdir(parents=True,exist_ok=True); (root/"matrix.json").write_text(json.dumps({"experiment":args.experiment,"cells":matrix},indent=2)+"\n",encoding="utf-8"); failures=[]
    sessions=args.sessions or (100 if args.experiment=="E8" else 1)
    for i,cell in selected:
        out=root/f"cell-{i:03d}-{cell['name']}"; out.mkdir(parents=True,exist_ok=True); records=[run_trial(out,args.state_root,args.experiment,cell,j,sessions) for j in range(args.runs)]; summary=aggregate(out,args.experiment,cell,args.runs,sessions,records,fs)
        if not summary["overall_passed"]: failures.append(i)
    (root/"dispatcher_summary.json").write_text(json.dumps({"selected_cells":len(selected),"failures":failures,"all_passed":not failures},indent=2)+"\n",encoding="utf-8"); return 0 if not failures else 2
if __name__=="__main__": raise SystemExit(main())
