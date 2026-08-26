#!/usr/bin/env python3
"""E5 canonical Sync fault matrix over real namespace UDP processes."""
from __future__ import annotations

import argparse, csv, gzip, hashlib, json, os, shutil, signal, sqlite3, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path
from mininet.clean import cleanup
from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import OVSBridge

HERE = Path(__file__).resolve().parent; PROJECT = HERE.parent
sys.path.insert(0, str(PROJECT / "reference"))
from chronos.crypto import canonical_hash  # noqa: E402
from chronos.protocol import AuthoritySet, Device, bootstrap_pair  # noqa: E402
from netem import configure_egress  # noqa: E402
from topology import ChronosTopo  # noqa: E402

FAULTS = ("drop_M1", "drop_M2", "drop_FinalA", "delay_FinalA", "duplicate_FinalA", "reorder_M2_Final", "temporary_partition")

def now(): return datetime.now(timezone.utc).isoformat()
def seed(fault, index): return int.from_bytes(hashlib.sha256(f"20260822|E5|{fault}|{index}".encode()).digest()[:8], "big")

def stop(process):
    if process.poll() is None: process.send_signal(signal.SIGTERM)
    try: return process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill(); return process.communicate()

def prepare(root: Path, run_seed: int) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    authorities = AuthoritySet(root / "authorities", f=1)
    a = Device("A", authorities.public_keys, root / "a.sqlite")
    b = Device("B", authorities.public_keys, root / "b.sqlite")
    pair, genesis, _ = bootstrap_pair(a, b, authorities, expiry=200)
    a.append_delta(pair, canonical_hash("E5-A", run_seed)); b.append_delta(pair, canonical_hash("E5-B", run_seed))
    keys = root / "authority_keys.json"
    keys.write_text(json.dumps({str(k): v.hex() for k, v in authorities.public_keys.items()}), encoding="utf-8")
    result = {"pair_id": pair.hex(), "genesis": genesis.anchor_hash.hex(), "a_public": a.history_public.hex(), "b_public": b.history_public.hex(), "keys": str(keys)}
    a.store.close(); b.store.close()
    for authority in authorities.authorities: authority.store.close()
    return result

def db_state(path: Path) -> dict:
    db = sqlite3.connect(path)
    row = db.execute("SELECT active_anchor,pending_anchor,generation FROM anchors").fetchone()
    value = {"active_anchor_cbor_sha256": hashlib.sha256(bytes(row[0])).hexdigest(), "pending": row[1] is not None, "generation": row[2], "integrity": db.execute("PRAGMA integrity_check").fetchone()[0]}
    db.close(); return value

def run(out: Path, state_root: Path, fault: str, index: int) -> dict:
    run_dir = out / f"run-{index:03d}"; complete = run_dir / "complete.json"
    source_path=PROJECT/"SOURCE_MANIFEST.json"; source_hash=json.loads(source_path.read_text(encoding="utf-8")).get("source_tree_sha256") if source_path.exists() else None
    if complete.exists():
        saved=json.loads(complete.read_text(encoding="utf-8"))
        if saved.get("source_tree_sha256")!=source_hash or saved.get("fault")!=fault: raise RuntimeError("resume fault/source mismatch")
        return saved
    run_dir.mkdir(parents=True, exist_ok=True); state_dir = state_root / (source_hash or "missing-source-hash") / "E5" / fault / f"run-{index:03d}"
    run_seed = seed(fault, index); setup = prepare(state_dir, run_seed)
    cleanup(); net = Mininet(topo=ChronosTopo(authorities=4), controller=None, switch=OVSBridge, link=TCLink, autoSetMacs=True)
    capture = node = client = None; result = {"experiment":"E5","fault":fault,"run_index":index,"run_seed":run_seed,"source_tree_sha256":source_hash,"started_at":now(),"complete":False}
    try:
        net.start(); hosts={h.name:h for h in net.hosts}; namespaces={n:h.cmd("readlink /proc/self/ns/net").strip() for n,h in hosts.items()}
        result.update({"namespace_ids":namespaces,"namespace_separation":len(set(namespaces.values()))==len(namespaces),"ping_loss_percent":net.pingAll()})
        result["qdisc"] = {
            "A_egress": configure_egress(hosts["A"],10,1,10,0),
            "B_egress": configure_egress(hosts["B"],10,1,10,0),
        }
        pcap=run_dir/"udp.pcap"; capture=hosts["B"].popen(["tcpdump","-U","-s","256","-i","any","udp","-w",str(pcap)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        node=hosts["B"].popen([sys.executable,str(HERE/"sync_node.py"),"--state",str(state_dir/"b.sqlite"),"--keys",setup["keys"],"--peer-history-public",setup["a_public"],"--fault",fault,"--log",str(run_dir/"B-node.jsonl")],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        time.sleep(.5)
        client=hosts["A"].popen([sys.executable,str(HERE/"sync_client.py"),"--address",hosts["B"].IP(),"--state",str(state_dir/"a.sqlite"),"--keys",setup["keys"],"--peer-history-public",setup["b_public"],"--pair-id",setup["pair_id"],"--fault",fault,"--seed",str(run_seed),"--raw",str(run_dir/"client.jsonl")],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        cstdout,cstderr=client.communicate(timeout=20); (run_dir/"client.stdout.log").write_bytes(cstdout); (run_dir/"client.stderr.log").write_bytes(cstderr)
        if client.returncode: raise RuntimeError(f"sync client failed {client.returncode}")
        stop(node); node=None; time.sleep(1)
        client_row=json.loads((run_dir/"client.jsonl").read_text(encoding="utf-8")); astate=db_state(state_dir/"a.sqlite"); bstate=db_state(state_dir/"b.sqlite")
        a_new=astate["generation"]==1; b_new=bstate["generation"]==1; pending=bstate["pending"]
        expected={
            "drop_M1": (False,False,False), "drop_M2": (False,False,True), "drop_FinalA": (True,False,True),
            "delay_FinalA": (True,True,False), "duplicate_FinalA": (True,True,False),
            "reorder_M2_Final": (True,True,False), "temporary_partition": (True,True,False),
        }[fault]
        oracle=(a_new,b_new,pending)==expected and not (b_new and not a_new)
        if fault=="reorder_M2_Final": oracle=oracle and client_row.get("pre_final_rejected") is True
        if fault=="duplicate_FinalA": oracle=oracle and client_row.get("duplicate_status") != "accepted"
        result.update({"client":client_row,"latency_ms":client_row.get("latency_ms"),"active_a_new":a_new,"active_b_new":b_new,"pending_b":pending,"premature_count":int(b_new and not a_new),"a_state":astate,"b_state":bstate,"oracle_passed":oracle,"ended_at":now()})
        result["complete"]=bool(result["namespace_separation"] and result["ping_loss_percent"]==0 and oracle and astate["integrity"]=="ok" and bstate["integrity"]=="ok")
    finally:
        if client is not None and client.poll() is None: stop(client)
        if node is not None:
            nout,nerr=stop(node); (run_dir/"node.stdout.log").write_bytes(nout); (run_dir/"node.stderr.log").write_bytes(nerr)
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
        snap=run_dir/"state_snapshot"; snap.mkdir(exist_ok=True)
        for name in ("a.sqlite","b.sqlite"):
            shutil.copy2(state_dir/name,snap/name); os.chmod(snap/name,0o444)
        complete.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8"); (run_dir/"raw.jsonl").write_text(json.dumps(result,sort_keys=True)+"\n",encoding="utf-8")
    return result

def main() -> int:
    parser=argparse.ArgumentParser(); parser.add_argument("--fault",choices=FAULTS,required=True); parser.add_argument("--runs",type=int,default=30); parser.add_argument("--state-root",type=Path,default=Path("/var/tmp/chronos-ake-closure-state")); parser.add_argument("--out",type=Path); args=parser.parse_args()
    fs=subprocess.run(["findmnt","-n","-o","FSTYPE","-T",str(args.state_root)],text=True,capture_output=True); args.state_root.mkdir(parents=True,exist_ok=True); fs=subprocess.run(["findmnt","-n","-o","FSTYPE","-T",str(args.state_root)],text=True,capture_output=True,check=True).stdout.strip()
    if fs not in {"ext2","ext3","ext4"}: raise RuntimeError(f"state root is {fs}, not ext4")
    out=args.out or PROJECT/"results"/"E5"/f"cell-{FAULTS.index(args.fault):03d}-{args.fault}"; out.mkdir(parents=True,exist_ok=True)
    records=[run(out,args.state_root,args.fault,i) for i in range(args.runs)]
    source_path=PROJECT/"SOURCE_MANIFEST.json"; source_hash=json.loads(source_path.read_text(encoding="utf-8")).get("source_tree_sha256") if source_path.exists() else None
    config={"experiment":"E5","fault":args.fault,"runs":args.runs,"sessions":1,"state_filesystem":fs,"source_tree_sha256":source_hash}; (out/"config.json").write_text(json.dumps(config,indent=2)+"\n",encoding="utf-8"); (out/"environment.json").write_text(json.dumps({"captured_at":now(),"git_commit":None,"state_filesystem":fs,"source_tree_sha256":source_hash},indent=2)+"\n",encoding="utf-8"); (out/"stdout.log").touch(); (out/"stderr.log").touch()
    with (out/"raw.csv").open("w",newline="",encoding="utf-8") as stream:
        writer=csv.DictWriter(stream,fieldnames=("experiment","fault","run_index","run_seed","complete","oracle_passed","premature_count","latency_ms")); writer.writeheader(); writer.writerows({k:r.get(k) for k in writer.fieldnames} for r in records)
    summary={"experiment":"E5","fault":args.fault,"classification":"NETWORK EMULATED","runs_requested":args.runs,"runs_complete":sum(r.get("complete") is True for r in records),"premature_count":sum(r.get("premature_count",0) for r in records),"overall_passed":len(records)==args.runs and all(r.get("complete") is True for r in records),"ended_at":now()}; summary["artifact_hashes"]={str(path.relative_to(out)).replace("\\","/"):hashlib.sha256(path.read_bytes()).hexdigest() for path in out.rglob("*") if path.is_file() and path.name!="summary.json"}; (out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
    return 0 if summary["overall_passed"] else 2

if __name__=="__main__": raise SystemExit(main())
