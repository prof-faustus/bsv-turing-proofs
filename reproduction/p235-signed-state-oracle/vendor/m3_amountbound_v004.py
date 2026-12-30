"""Independent BSV-specific dual-signature bound-value variant.
Keep v003 nominal-state check and original Chronicle SIGHASH_ALL enforcement.
Add a separately generated signature checked with stock FORKID 0x41 BIP143
digest. The auxiliary preimage's prevout amount is extracted as the 8 bytes
beginning 52 bytes from its end and compared byte-for-byte to nominal state.
Actual node supplies amount_ to its digest; no introspection opcode assumed.
Original theorem/archived modules untouched; new variant only.
"""
import m3_native_v001 as m
from m3_consensus_v002 import candidate
import m3_fee_variant_v003 as f
import script015_v01 as V
from script015_v01 import Script,bn_getvch
import covenant_v02 as CV,chronicle_v02 as CH,secp256k1_v01 as EC,tx015_v01 as TX
import struct,hashlib,json,os,traceback
from pathlib import Path
OUT=Path(os.environ["M3_RESULT"])
R={"scope":"new BSV-specific ForkID 0x41 previous-output amount verification plus v003 0x61 successor/nominal guard; current stock source and native cases, not original release theorem or reviewer patch"}
def snap():OUT.write_text(json.dumps(R,indent=2,default=m.safe_json)+"\n")
def sign_forkid(s):
 # exact guarded reversal and public G signature construction from SIGN_CHRONICLE,
 # except the appended hash-type byte selects BIP143 (0x41, no Chronicle bit).
 s.op(V.OP_HASH256); CH.REV_GUARDED(s,32)
 s.data(b"\0").op(V.OP_CAT)
 s.data(bn_getvch(EC.GX)).op(V.OP_ADD)
 s.data(bn_getvch(EC.N)).op(V.OP_MOD)
 CH.REV_GUARDED(s,33)
 s.op(V.OP_SIZE).op(V.OP_SWAP).op(V.OP_CAT)
 s.data(b"\x02").op(V.OP_SWAP).op(V.OP_CAT)
 s.data(b"\x02\x20"+EC.GX.to_bytes(32,"big")).op(V.OP_SWAP).op(V.OP_CAT)
 s.op(V.OP_SIZE).op(V.OP_SWAP).op(V.OP_CAT)
 s.data(b"\x30").op(V.OP_SWAP).op(V.OP_CAT)
 s.data(b"\x41").op(V.OP_CAT)
 s.data(CV.PUB_G).op(V.OP_CHECKSIGVERIFY)
def code_bound(tm,k,beneficiary_pub):
 s=Script()
 # Nonaccepting stack: [auxpre version outpoint seq val locktime CODE U V h q amount]
 # Accepting payout retains the original one-signature branch: skip this prefix.
 s.num(1).op(V.OP_PICK).data(tm.acc).op(V.OP_EQUAL).op(V.OP_NOTIF)
 s.num(11).op(V.OP_ROLL) # move auxpre from bottom of exact required 12 elements
 s.op(V.OP_DUP).op(V.OP_SIZE).num(52).op(V.OP_SUB).num(8).op(V.OP_SUBSTR)
 s.num(2).op(V.OP_PICK).op(V.OP_EQUALVERIFY) # actual amount field vs old state bytes
 sign_forkid(s)
 s.op(V.OP_ENDIF)
 return CH.translate(s.bytes()) + f.code_fee(tm,k,beneficiary_pub)
def transaction(parent,vout,oldstate,oldnom,nxt,outval,nextnom,aux_amount,code,alter_suffix=False):
 t=TX.Tx(2,[TX.TxIn(bytes.fromhex(parent)[::-1],vout,b"",0xffffffff)],[TX.TxOut(outval,f.lock(nxt,nextnom,code))],0)
 sc=f.lock(oldstate,oldnom,code)
 op=TX.ser_outpoint(t.vin[0]);seq=struct.pack("<I",t.vin[0].seq)
 output=struct.pack("<q",outval)+TX.ser_vec(t.vout[0].spk)
 bip=(struct.pack("<i",t.version)+m.hash256(op)+m.hash256(seq)+op+TX.ser_vec(sc)+struct.pack("<q",aux_amount)+seq+m.hash256(output)+struct.pack("<I",t.locktime)+struct.pack("<I",0x41))
 m.require(bip[-52:-44]==struct.pack("<q",aux_amount),"aux suffix amount extraction mismatch")
 if alter_suffix:
  bip=bip[:-5]+bytes([bip[-5]^1])+bip[-4:] # tamper locktime high byte, amount remains unchanged
 t.vin[0].script_sig=Script().data(bip).bytes()+CV.unlocking_covenant(2,op,t.vin[0].seq,outval,t.locktime,code)
 return TX.ser_tx(t),bip
def main():
 net=m.rpc("getnetworkinfo");chain=m.rpc("getblockchaininfo");m.require(net["subversion"]=="/Bitcoin SV:1.2.3/" and chain["chain"]=="regtest" and chain["blocks"]==0 and m.rpc("getconnectioncount")==0,"not exact fresh isolated node")
 addr=m.rpc("getnewaddress");m.rpc("generatetoaddress",105,addr)
 abc=CV.abc_machine();st=(b"",b"abbcc",b"a",abc.q0);nxt=abc.step(abc.step(st));nxt2=abc.step(abc.step(nxt))
 code=code_bound(abc,2,EC.pubkey_bytes(0xBEEF));priorcode=f.code_fee(abc,2,EC.pubkey_bytes(0xBEEF))
 R.update(node=net["subversion"],connections_before=0,code_hex=code.hex(),prior_code_sha256=hashlib.sha256(priorcode).hexdigest(),prior_bytes=len(priorcode),prior_nonpush=f.opcount(priorcode),code_bytes=len(code),code_nonpush=f.opcount(code),code_sha256=hashlib.sha256(code).hexdigest(),rows=[])
 R["coinbase_only_control"]=candidate(None,addr,"M3B-CONTROL");snap();m.require(R["coinbase_only_control"]["accepted"],"coinbase-only control refused")
 def one(label,funded,recorded,outval,nextnom,aux_amount,tamper=False,source=None,oldstate=st,nextstate=nxt):
  if source is None:source=m.fund(addr,f.lock(oldstate,recorded,code),funded)
  raw,bip=transaction(source["txid"],source["vout"],oldstate,recorded,nextstate,outval,nextnom,aux_amount,code,tamper)
  row={"label":label,"source":source,"recorded_prior":recorded,"recorded_next":nextnom,"aux_amount":aux_amount,"aux_preimage_hex":bip.hex(),"aux_preimage_sha256d":m.hash256(bip).hex(),"aux_tampered":tamper,"input_value":funded,"output_value":outval,"arithmetic_fee":funded-outval,"candidate_raw":raw.hex(),"candidate_txid":m.txid(raw),"version":2}
  R["rows"].append(row);snap()
  row["block_trial"]=candidate(raw,addr,label)
  if row["block_trial"]["accepted"]:
   got=m.rpc("getrawtransaction",row["candidate_txid"],True)
   m.require(got["blockhash"]==row["block_trial"]["header_hash"] and m.sat(got["vout"][0]["value"])==outval and got["vout"][0]["scriptPubKey"]["hex"]==f.lock(nextstate,nextnom,code).hex() and m.rpc("getrawtransaction",row["candidate_txid"],False)==raw.hex(),"confirmed state/value/bytes mismatch")
   m.require(m.rpc("gettxout",source["txid"],source["vout"],True) is None,"prior still unspent")
   row["confirmed_fee"]=funded-outval
  else:m.require(m.rpc("gettxout",source["txid"],source["vout"],True) is not None,"rejected input consumed")
  snap();print(label,row["block_trial"]["result"],"accepted",row["block_trial"]["accepted"],"fee",row.get("confirmed_fee"),flush=True)
  return row
 a=one("bound-positive",100_000_000,100_000_000,99_998_000,99_998_000,100_000_000)
 m.require(a["block_trial"]["accepted"],"bound positive refused")
 b=one("bound-second-positive",99_998_000,99_998_000,99_996_000,99_996_000,99_998_000,source={"txid":a["candidate_txid"],"vout":0,"raw":a["candidate_raw"],"value":99_998_000},oldstate=nxt,nextstate=nxt2)
 m.require(b["block_trial"]["accepted"],"second positive refused")
 for label,funded,nom,outval,nextnom,aux,tamper in [
  ("bound-low1",100_000_000,100_000_000,1,1,100_000_000,False),
  ("bound-low0",100_000_000,100_000_000,0,0,100_000_000,False),
  ("bound-wrong-next-state",100_000_000,100_000_000,99_998_000,99_997_999,100_000_000,False),
  ("bound-mismatch-aux-nominal",100_000_000,99_999_000,99_997_000,99_997_000,99_999_000,False),
  ("bound-mismatch-aux-actual",100_000_000,99_999_000,99_997_000,99_997_000,100_000_000,False),
  ("bound-aux-locktime-tamper",100_000_000,100_000_000,99_998_000,99_998_000,100_000_000,True)
 ]:
  row=one(label,funded,nom,outval,nextnom,aux,tamper)
  m.require(not row["block_trial"]["accepted"],"negative bound value case accepted: "+label)
 R["connections_after"]=m.rpc("getconnectioncount");m.require(R["connections_after"]==0,"unexpected peers")
 R["complete"]=True;snap()
if __name__=="__main__":
 try:main()
 except Exception as e:R["error"]=str(e);R["traceback"]=traceback.format_exc();snap();raise
