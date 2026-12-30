import json,struct
from pathlib import Path
import oracle_manager as O
from node_runtime import make_fixture,nonpush
signer,sender,recipient,tm,state,code=make_fixture();sp=O.point(sender);rp=O.point(recipient)
a,b='11'*32,'22'*32
op=bytes.fromhex(a)[::-1]+struct.pack('<I',0)
rr=O.report_for(signer,sender,rp,op,55001);amount=100000000
t,prev=O.candidate(a,0,state,amount,tm.step(state),amount-O.FEE,code,rr,recipient,sp)
bad,prev2=O.candidate(b,0,state,amount,tm.step(state),amount-O.FEE,code,rr,recipient,sp,report_signer_outpoint=op)
assert O.model_verify(t,prev,amount) and not O.model_verify(bad,prev2,amount)
parity=[]
for tid in (a,b):
 opx=bytes.fromhex(tid)[::-1]+struct.pack('<I',0);iv=O.invoice(opx)
 pub1=O.compressed(O.child_public(sender,rp,iv));pub2=O.compressed(O.point(O.child_private(recipient,sp,iv)));assert pub1==pub2
 parity.append({'invoice':iv,'sender_derived':pub1.hex(),'recipient_derived':pub2.hex()})
assert parity[0]['sender_derived']!=parity[1]['sender_derived']
d={'scope':'offline model only, actual stock node pending','correct_parent_accepted':True,'wrong_parent_refused':True,'exact_rabin_report':{'price':rr.price,'signature':str(rr.sig),'padding':rr.pad,'public':rr.pub.hex(),'outpoint':rr.outpoint.hex()},'correct_raw':O.TX.ser_tx(t).hex(),'wrong_raw':O.TX.ser_tx(bad).hex(),'code':code.hex(),'modulus':str(signer.n),'sender_root':O.compressed(sp).hex(),'recipient_root':O.compressed(rp).hex(),'public_parity':parity,'nonpush':nonpush(prev)}
Path('v003_exact_replay_control.json').write_text(json.dumps(d,indent=2)+'\n')
print('exact signed unchanged report: correct parent accepted; wrong parent refused; BRC42 2/2')
