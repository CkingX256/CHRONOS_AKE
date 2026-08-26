#!/usr/bin/env python3
"""Send scenario-defined canonical objects through a real UDP socket."""
from __future__ import annotations

import argparse, json, random, sys, time
from pathlib import Path
HERE=Path(__file__).resolve().parent; PROJECT=HERE.parent
sys.path.insert(0,str(HERE)); sys.path.insert(0,str(PROJECT/"reference"))
from messages import encode, object_id  # noqa: E402
from chronos.cbor import loads  # noqa: E402
from transport import UDPTransport  # noqa: E402

def main()->int:
    p=argparse.ArgumentParser(); p.add_argument("--address",required=True); p.add_argument("--experiment",required=True); p.add_argument("--seed",type=int,required=True); p.add_argument("--sessions",type=int,required=True); p.add_argument("--stages",required=True); p.add_argument("--retries",type=int,default=2); p.add_argument("--timeout",type=float,default=.4); p.add_argument("--raw",type=Path,required=True); p.add_argument("--online-probability",type=float); p.add_argument("--n",type=int); p.add_argument("--q",type=int); p.add_argument("--objects-json",type=Path); args=p.parse_args()
    base_stages=tuple(s for s in args.stages.split(",") if s); exact_objects=None
    if args.objects_json is not None:
        exact_objects=json.loads(args.objects_json.read_text(encoding="utf-8"))
        base_stages=tuple(item["kind"] for item in exact_objects)
    transport=UDPTransport(timeout=args.timeout); rows=[]
    for session in range(args.sessions):
        rng=random.Random(f"{args.seed}|{session}"); online=None; available=True; stages=base_stages
        if args.online_probability is not None:
            online=sum(rng.random()<args.online_probability for _ in range(args.n)); available=online>=args.q
            stages=tuple([f"REC_{i}" for i in range(args.q)]+[f"VOTE_{i}" for i in range(args.q)]+["INSTALL"]) if available else ("UNAVAILABLE",)
        started=time.monotonic_ns(); delivered=[]; network_ok=True
        for stage_index,stage in enumerate(stages):
            oid=object_id(args.experiment,args.seed,session,stage)
            body=loads(bytes.fromhex(exact_objects[stage_index]["cbor_hex"])) if exact_objects is not None else {"session":session,"seed":args.seed,"online":online,"n":args.n,"q":args.q}
            wire=encode(stage,oid,body)
            ok,latency,_reply=transport.send_object((args.address,47000),wire,args.retries)
            delivered.append({"stage":stage,"delivered":ok,"latency_ms":latency,"wire_bytes":len(wire)})
            if not ok: network_ok=False; break
        rows.append({"experiment":args.experiment,"run_seed":args.seed,"session":session,"online":online,"quorum_available":available,"success":bool(available and network_ok),"network_ok":network_ok,"latency_ms":(time.monotonic_ns()-started)/1e6,"stages":delivered,"metrics":transport.metric_dict()})
    args.raw.write_text("\n".join(json.dumps(row,sort_keys=True) for row in rows)+"\n",encoding="utf-8"); transport.close(); return 0
if __name__=="__main__": raise SystemExit(main())
