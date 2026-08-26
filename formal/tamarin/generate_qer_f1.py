#!/usr/bin/env python3
"""Generate the bounded f=1 QER state-machine theory."""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "chronos_qer_f1.spthy"
SCHEMA = json.loads((ROOT.parents[1] / "reference" / "protocol_schema.json").read_text(encoding="utf-8"))
VERSION = str(SCHEMA["schema_version"])
TAGS = SCHEMA["domain_tags"]

THEORY = r'''/* CHRONOS Two-Phase QER: f=1,n=4,q=3; selected quorum R1,R2,R3. */
theory CHRONOS_QER_F1
begin

builtins: hashing
functions: qkdf/3, sig/2, pk/1, cipher/3

rule Setup_QER:
  [ Fr(~pair), Fr(~anchor), Fr(~skA), Fr(~skB)
  , Fr(~sk1), Fr(~sk2), Fr(~sk3), Fr(~sk4) ]
  --[ QERSetup(~pair) ]->
  [ !DevKey('A',~pair,~skA), !DevKey('B',~pair,~skB)
  , !DevPk('A',~pair,pk(~skA)), !DevPk('B',~pair,pk(~skB))
  , !AuthKey('R1',~pair,~sk1), !AuthKey('R2',~pair,~sk2)
  , !AuthKey('R3',~pair,~sk3), !AuthKey('R4',~pair,~sk4)
  , !CertifiedAnchor(~pair,h(~anchor))
  , IntentOnce(~pair), ManifestOnce(~pair,'V1')
  , FinalSignOnce('R2',~pair,'V1'), FinalSignOnce('R3',~pair,'V1')
  , FinalSignOnce('R4',~pair,'V1')
  , RevealDevAOnce(~pair), RevealDevBOnce(~pair)
  , RevealR2Once(~pair), RevealR3Once(~pair), RevealR4Once(~pair)
  ]

rule Reveal_Device_A:
  [ !DevKey('A',pair,skA), RevealDevAOnce(pair) ]
  --[ DevReveal('A',pair) ]-> [ !DevCompromisedA(pair), Out(skA) ]

rule Reveal_Device_B:
  [ !DevKey('B',pair,skB), RevealDevBOnce(pair) ]
  --[ DevReveal('B',pair) ]-> [ !DevCompromisedB(pair), Out(skB) ]

rule Reveal_Authority_R2:
  [ !AuthKey('R2',pair,sk2), RevealR2Once(pair) ]
  --[ AuthReveal('R2',pair) ]-> [ Out(sk2) ]

rule Reveal_Authority_R3:
  [ !AuthKey('R3',pair,sk3), RevealR3Once(pair) ]
  --[ AuthReveal('R3',pair) ]-> [ Out(sk3) ]

rule Reveal_Authority_R4:
  [ !AuthKey('R4',pair,sk4), RevealR4Once(pair) ]
  --[ AuthReveal('R4',pair) ]-> [ Out(sk4) ]

rule Authorize_Recovery:
  let intent = <'CHRONOS-QER-INTENT','1',pair,'V1',anchor,'ACT','EXP','AUTH',~nonce,<'R1','R2','R3'>>
  in
  [ !CertifiedAnchor(pair,anchor), IntentOnce(pair), Fr(~nonce) ]
  --[ RecoveryAuthorized(pair,'V1',anchor,intent) ]->
  [ AuthorizedIntent(pair,'V1',anchor,intent) ]

rule Prepare_Ordered_Records:
  let rec1 = <'CHRONOS-QER-RECORD','1','R1',intent,h(<'QER-SHARE-COMMIT','1',~rho1>),cipher(~rho1,pkA,'A'),cipher(~rho1,pkB,'B')>
      rec2 = <'CHRONOS-QER-RECORD','1','R2',intent,h(<'QER-SHARE-COMMIT','1',~rho2>),cipher(~rho2,pkA,'A'),cipher(~rho2,pkB,'B')>
      rec3 = <'CHRONOS-QER-RECORD','1','R3',intent,h(<'QER-SHARE-COMMIT','1',~rho3>),cipher(~rho3,pkA,'A'),cipher(~rho3,pkB,'B')>
  in
  [ AuthorizedIntent(pair,'V1',anchor,intent)
  , !DevPk('A',pair,pkA), !DevPk('B',pair,pkB)
  , !AuthKey('R1',pair,sk1), !AuthKey('R2',pair,sk2), !AuthKey('R3',pair,sk3)
  , Fr(~rho1), Fr(~rho2), Fr(~rho3) ]
  --[ SharePrepared('R1',intent,rec1), SharePrepared('R2',intent,rec2), SharePrepared('R3',intent,rec3) ]->
  [ Records(pair,'V1',anchor,intent,rec1,rec2,rec3,~rho1,~rho2,~rho3,
            sig(rec1,sk1),sig(rec2,sk2),sig(rec3,sk3))
  , ShareResident('R2',intent,~rho2), ShareResident('R3',intent,~rho3) ]

rule Erase_R2_Share:
  [ ShareResident('R2',intent,rho) ]
  --[ ShareErased('R2',intent) ]-> [ ]

rule Erase_R3_Share:
  [ ShareResident('R3',intent,rho) ]
  --[ ShareErased('R3',intent) ]-> [ ]

rule Reveal_Resident_R2:
  [ ShareResident('R2',intent,rho) ]
  --[ ResidentShareReveal('R2',intent,rho) ]-> [ Out(rho) ]

rule Reveal_Resident_R3:
  [ ShareResident('R3',intent,rho) ]
  --[ ResidentShareReveal('R3',intent,rho) ]-> [ Out(rho) ]

rule Certify_Manifest_SignOnce:
  let manifest = h(<'QER-FINAL','1',intent,h(rec1),h(rec2),h(rec3)>)
      ikm = <'CHRONOS-QER-ORDERED-SHARES','1',rho1,rho2,rho3>
      salt = h(<'CHRONOS-QER-ROOT-SALT','1',pair,'V1',anchor,manifest>)
      info = <'CHRONOS-QER-PAIR-ROOT','1',pair,'V1',anchor,manifest,
              <'R1','R2','R3'>,<h(rec1),h(rec2),h(rec3)>>
      root = qkdf(ikm,salt,info)
  in
  [ Records(pair,'V1',anchor,intent,rec1,rec2,rec3,rho1,rho2,rho3,
            sig(rec1,sk1),sig(rec2,sk2),sig(rec3,sk3))
  , !AuthKey('R1',pair,sk1), !AuthKey('R2',pair,sk2), !AuthKey('R3',pair,sk3)
  , ManifestOnce(pair,'V1'), FinalSignOnce('R2',pair,'V1'), FinalSignOnce('R3',pair,'V1') ]
  --[ FinalVote('R1',pair,'V1',manifest), FinalVote('R2',pair,'V1',manifest)
    , FinalVote('R3',pair,'V1',manifest), QERAccepted(pair,'V1',manifest)
    , QERRootSecret(pair,intent,root) ]->
  [ !CertifiedBundle(pair,'V1',intent,manifest,rec1,rec2,rec3,root)
  , HonestBundleReady(pair,manifest,root) ]

rule Install_A:
  [ !CertifiedBundle(pair,version,intent,manifest,rec1,rec2,rec3,root), !DevKey('A',pair,skA) ]
  --[ QERInstallA(pair,version,manifest,root) ]-> [ ]

rule Install_B:
  [ !CertifiedBundle(pair,version,intent,manifest,rec1,rec2,rec3,root), !DevKey('B',pair,skB) ]
  --[ QERInstallB(pair,version,manifest,root) ]-> [ ]

rule Honest_Install_Witness:
  [ HonestBundleReady(pair,manifest,root) ]
  --[ HonestQERInstallA(pair,manifest,root), HonestQERInstallB(pair,manifest,root) ]-> [ ]

rule Leak_Archived_Root_After_Device_Reveal:
  [ !CertifiedBundle(pair,version,intent,manifest,rec1,rec2,rec3,root), !DevCompromisedA(pair) ]
  --[ ArchivedCiphertextExposure('A',pair,root) ]-> [ Out(root) ]

rule Leak_Archived_Root_B_After_Device_Reveal:
  [ !CertifiedBundle(pair,version,intent,manifest,rec1,rec2,rec3,root), !DevCompromisedB(pair) ]
  --[ ArchivedCiphertextExposure('B',pair,root) ]-> [ Out(root) ]

lemma qer_honest_execution:
  exists-trace
  "Ex pair m root #a #b. HonestQERInstallA(pair,m,root) @ #a & HonestQERInstallB(pair,m,root) @ #b"

lemma qer_non_equivocation:
  "All pair version m1 m2 #i #j.
   QERAccepted(pair,version,m1) @ #i & QERAccepted(pair,version,m2) @ #j
   ==> (m1 = m2 | (Ex auth #r. AuthReveal(auth,pair) @ #r & (#r < #i | #r < #j)))"

lemma qer_same_manifest_same_root:
  "All pair version m kA kB #i #j.
   QERInstallA(pair,version,m,kA) @ #i & QERInstallB(pair,version,m,kB) @ #j ==> kA = kB"

lemma qer_root_secrecy:
  "All pair intent root #i #j. QERRootSecret(pair,intent,root) @ #i & K(root) @ #j
   ==> ((Ex #r. DevReveal('A',pair) @ #r & #r < #j)
       | (Ex #r. DevReveal('B',pair) @ #r & #r < #j)
       | (Ex auth rho #r. ResidentShareReveal(auth,intent,rho) @ #r & #r < #j))"

end
'''

for literal, schema_key in {
    "CHRONOS-QER-INTENT": "qer_intent",
    "CHRONOS-QER-RECORD": "qer_record",
    "QER-SHARE-COMMIT": "qer_share_commit",
    "QER-FINAL": "qer_final",
    "CHRONOS-QER-PAIR-ROOT": "qer_root",
    "CHRONOS-QER-ROOT-SALT": "qer_root_salt",
    "CHRONOS-QER-ORDERED-SHARES": "qer_ordered_shares",
}.items():
    if schema_key not in TAGS:
        raise SystemExit(f"schema is missing domain tag {schema_key}")
    THEORY = THEORY.replace(literal, TAGS[schema_key])
if VERSION != "1":
    THEORY = THEORY.replace("'1'", f"'{VERSION}'")
OUT.write_bytes(THEORY.encode("utf-8"))
print(f"generated {OUT} ({len(THEORY.encode('utf-8'))} bytes)")
