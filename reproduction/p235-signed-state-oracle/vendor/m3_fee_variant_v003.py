"""Independent new fixed-fee recorded-state variant of original P235 CV_v02.
Not the reviewer's unavailable 30-op/62-byte patch. Original modules unchanged.
Five-component state extends original four with fixed-width little-endian nominal value.
The initial funder still has to match the recorded amount to the actual output.
"""
import m3_native_v001 as m
from m3_consensus_v002 import candidate
import script015_v01 as V
from script015_v01 import Script
import covenant_v02 as CV,chronicle_v02 as CH,secp256k1_v01 as EC,tx015_v01 as TX
import struct,hashlib,json,os,traceback
from pathlib import Path
OUT=Path(os.environ["M3_RESULT"])
R={"scope":"independently authored recorded-state fixed nominal fee 2000; not reviewer source; initial funding value must be independently verified; payout branch unchanged"}
def snap():OUT.write_text(json.dumps(R,indent=2,default=m.safe_json)+"\n")
FEE=2000
def code_fee(tm,k,beneficiary_pub):
 s=Script()
 # move nominal amount from top to alt before original q test
 s.op(V.OP_TOALTSTACK)
 s.op(V.OP_DUP).data(tm.acc).op(V.OP_EQUAL).op(V.OP_IF)
 s.op(V.OP_FROMALTSTACK).op(V.OP_DROP)
 s.op(V.OP_2DROP).op(V.OP_2DROP).data(beneficiary_pub).op(V.OP_CHECKSIG)
 s.op(V.OP_ELSE)
 CV.CHECK_FIELDS(s)
 s.op(V.OP_FROMALTSTACK)
 s.op(V.OP_SIZE).num(8).op(V.OP_EQUALVERIFY)
 # old amount retained; new amount must stay nonnegative, match output field.
 s.op(V.OP_DUP).num(FEE).op(V.OP_SUB)
 s.op(V.OP_DUP).num(0).op(V.OP_GREATERTHANOREQUAL).op(V.OP_VERIFY)
 # val depth 8 from new; after duplicating new, depth 9.
 s.op(V.OP_DUP).num(9).op(V.OP_PICK).op(V.OP_NUMEQUALVERIFY)
 # fixed eight-byte LE representation; new numeric necessarily nonnegative
 s.data(b"\0"*8).op(V.OP_CAT).num(8).op(V.OP_LEFT)
 s.op(V.OP_TOALTSTACK).op(V.OP_TOALTSTACK) # alt: new8, old8
 s.op(V.OP_2OVER).op(V.OP_2OVER);CV.ENC4(s)
 s.op(V.OP_FROMALTSTACK);CV.H(s);s.op(V.OP_CAT)
 s.op(V.OP_TOALTSTACK) # alt: new8, enc_old5
 for _ in range(k):CV.STEP(s,tm)
 CV.ENC4(s)
 s.op(V.OP_FROMALTSTACK).op(V.OP_FROMALTSTACK);CV.H(s)
 s.op(V.OP_ROT).op(V.OP_SWAP).op(V.OP_CAT).op(V.OP_SWAP)
 s.op(V.OP_TOALTSTACK) # restore enc_old5 to original position
 # exact retained original preimage and signature tail
 s.op(V.OP_OVER).op(V.OP_CAT)
 s.op(V.OP_FROMALTSTACK).op(V.OP_ROT).op(V.OP_CAT)
 CV.CSX(s);s.op(V.OP_TOALTSTACK);CV.CSX(s)
 s.op(V.OP_SWAP).data(struct.pack("<I",CH.SIGHASH_ALL_CHRONICLE_FORKID)).op(V.OP_CAT).op(V.OP_CAT)
 s.op(V.OP_CAT)
 s.data(b"\x01").op(V.OP_SWAP).op(V.OP_CAT)
 s.op(V.OP_CAT);s.op(V.OP_FROMALTSTACK).op(V.OP_SWAP).op(V.OP_CAT);s.op(V.OP_CAT)
 s.data(b"\x01").op(V.OP_SWAP).op(V.OP_CAT);s.op(V.OP_CAT)
 CH.SIGN_CHRONICLE(s)
 s.op(V.OP_1).op(V.OP_ENDIF)
 return CH.translate(s.bytes())
def lock(st,value,code):
 return CV.locking_script(st,b"")+CV.pd4(struct.pack("<q",value))+code
def spend(parent,vout,nxt,outval,recorded_next,code):
 t=TX.Tx(2,[TX.TxIn(bytes.fromhex(parent)[::-1],vout,b"",0xffffffff)],[TX.TxOut(outval,lock(nxt,recorded_next,code))],0)
 t.vin[0].script_sig=CV.unlocking_covenant(2,bytes.fromhex(parent)[::-1]+struct.pack("<I",vout),0xffffffff,outval,0,code)
 return TX.ser_tx(t)
def opcount(code):
 pc=0;count=0
 while pc<len(code):
  ok,op,_v,pc=V.get_op(code,pc)
  m.require(ok,"truncated opcode")
  if op>V.OP_16:count+=1
 return count
def main():
 net=m.rpc("getnetworkinfo");chain=m.rpc("getblockchaininfo");m.require(net["subversion"]=="/Bitcoin SV:1.2.3/" and chain["chain"]=="regtest" and chain["blocks"]==0 and m.rpc("getconnectioncount")==0,"not exact fresh isolated node")
 addr=m.rpc("getnewaddress");m.rpc("generatetoaddress",105,addr)
 abc=CV.abc_machine();st=(b"",b"abbcc",b"a",abc.q0);nxt=abc.step(abc.step(st));nxt2=abc.step(abc.step(nxt))
 code=code_fee(abc,2,EC.pubkey_bytes(0xBEEF));original=CH.translate(CH.build_code_015(abc,2,EC.pubkey_bytes(0xBEEF)))
 R.update(node=net["subversion"],connections_before=0,code_hex=code.hex(),original_bytes=len(original),code_bytes=len(code),original_nonpush=opcount(original),code_nonpush=opcount(code),code_sha256=hashlib.sha256(code).hexdigest(),rows=[])
 R["coinbase_only_control"]=candidate(None,addr,"M3F-CONTROL");snap();m.require(R["coinbase_only_control"]["accepted"],"coinbase-only control refused")
 def one(label,funded,recorded,outval,nextval):
  source=m.fund(addr,lock(st,recorded,code),funded)
  raw=spend(source["txid"],source["vout"],nxt,outval,nextval,code)
  row={"label":label,"source":source,"recorded_prior":recorded,"recorded_next":nextval,"input_value":funded,"output_value":outval,"arithmetic_fee":funded-outval,"candidate_raw":raw.hex(),"candidate_txid":m.txid(raw),"version":2}
  R["rows"].append(row);snap()
  row["block_trial"]=candidate(raw,addr,label)
  if row["block_trial"]["accepted"]:
   got=m.rpc("getrawtransaction",row["candidate_txid"],True)
   m.require(got["blockhash"]==row["block_trial"]["header_hash"] and m.sat(got["vout"][0]["value"])==outval and got["vout"][0]["scriptPubKey"]["hex"]==lock(nxt,nextval,code).hex() and m.rpc("getrawtransaction",row["candidate_txid"],False)==raw.hex(),"confirmed state, value or bytes mismatch")
   m.require(m.rpc("gettxout",source["txid"],source["vout"],True) is None,"prior unspent")
   row["confirmed_fee"]=funded-outval
  else:m.require(m.rpc("gettxout",source["txid"],source["vout"],True) is not None,"rejected input consumed")
  snap();print(label,row["block_trial"]["result"],"accepted",row["block_trial"]["accepted"],"fee",row.get("confirmed_fee"),flush=True)
  return row
 a=one("fee-control-positive",100_000_000,100_000_000,99_998_000,99_998_000)
 m.require(a["block_trial"]["accepted"],"new positive fee control refused")
 # Second step from actual confirmed positive output: verify dynamic nominal state
 raw=spend(a["candidate_txid"],0,nxt2,99_996_000,99_996_000,code)
 b={"label":"fee-control-second-positive","source":{"txid":a["candidate_txid"],"vout":0,"raw":a["candidate_raw"],"value":99_998_000},"recorded_prior":99_998_000,"recorded_next":99_996_000,"input_value":99_998_000,"output_value":99_996_000,"arithmetic_fee":2000,"candidate_raw":raw.hex(),"candidate_txid":m.txid(raw),"version":2}
 R["rows"].append(b);b["block_trial"]=candidate(raw,addr,b["label"]);snap();m.require(b["block_trial"]["accepted"],"second dynamic fee control refused")
 got=m.rpc("getrawtransaction",b["candidate_txid"],True)
 m.require(got["blockhash"]==b["block_trial"]["header_hash"] and m.sat(got["vout"][0]["value"])==99_996_000 and got["vout"][0]["scriptPubKey"]["hex"]==lock(nxt2,99_996_000,code).hex() and m.rpc("getrawtransaction",b["candidate_txid"],False)==raw.hex(),"second state/value readback mismatch")
 b["confirmed_fee"]=2000;snap();print(b["label"],"accepted True fee2000",flush=True)
 for label,val,nextval in [("fee-control-low-1",1,1),("fee-control-low-0",0,0),("fee-control-wrong-next-state",99_998_000,99_997_999)]:
  row=one(label,100_000_000,100_000_000,val,nextval)
  m.require(not row["block_trial"]["accepted"],"negative fee state control accepted")
 # Deliberate mismatching initial recorded amount tests the exact boundary:
 # this is not fee protection in absence of verified funding.
 mismatch=one("fee-control-initial-funding-mismatch",100_000_000,99_999_000,99_997_000,99_997_000)
 m.require(mismatch["block_trial"]["accepted"] and mismatch["confirmed_fee"]==3000,"funding mismatch boundary unexpected")
 R["connections_after"]=m.rpc("getconnectioncount");m.require(R["connections_after"]==0,"unexpected peers")
 R["complete"]=True;snap()
if __name__=="__main__":
 try:main()
 except Exception as e:R["error"]=str(e);R["traceback"]=traceback.format_exc();snap();raise
