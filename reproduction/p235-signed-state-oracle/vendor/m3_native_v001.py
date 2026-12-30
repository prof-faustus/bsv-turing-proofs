"""New reviewer M3 native cases using exact archived covenant modules.
No original module changes; local free regtest only. Stock BSV 1.2.3.
"""
import base64, hashlib, http.client, json, os, struct, time, traceback
from decimal import Decimal
from pathlib import Path
import covenant_v02 as CV
import chronicle_v02 as CH
import secp256k1_v01 as EC
import tx015_v01 as TX
from script015_v01 import Script
PORT=int(os.environ["M3_PORT"])
AUTH=base64.b64encode(("localtest:"+os.environ["M3_PASSWORD"]).encode()).decode()
OUT=Path(os.environ["M3_RESULT"])
report={"case_scope":"R2 M3 new stock native tests; exact CV/CH implementation, not reviewer's unavailable mutation source","rows":[]}
def require(x,label):
    if not x: raise RuntimeError(label)
    return x
def safe_json(x):
    if isinstance(x,Decimal): return str(x)
    raise TypeError(type(x))
def snapshot(): OUT.write_text(json.dumps(report,indent=2,default=safe_json)+"\n")
def call(method,*args):
    c=http.client.HTTPConnection("127.0.0.1",PORT,timeout=60)
    try:
        c.request("POST","/",json.dumps({"jsonrpc":"1.0","id":"p235-M3","method":method,"params":args}),{"Authorization":"Basic "+AUTH,"Content-Type":"application/json"})
        res=c.getresponse()
        d=json.loads(res.read(),parse_float=Decimal)
        return {"http":res.status,"result":d.get("result"),"error":d.get("error")}
    finally:c.close()
def rpc(method,*args):
    d=call(method,*args)
    require(d["error"] is None, str({"method":method,"response":d}))
    return d["result"]
def sat(v):return int(Decimal(str(v))*100_000_000)
def hash256(raw):return hashlib.sha256(hashlib.sha256(raw).digest()).digest()
def le(n,k=4):return int(n).to_bytes(k,"little")
def compact(n):return TX.ser_compact(n)
def push(v):return Script().data(v).bytes()
def scriptnum(n):
    if n==0:return b""
    a=n.to_bytes((n.bit_length()+7)//8,"little")
    return a+b"\0" if a[-1]&128 else a
def txid(raw):return hash256(raw)[::-1].hex()
def make_tx(parent,vout,nxt,outvalue,code,seq=0xffffffff,lt=0,extra=None):
    t=TX.Tx(2,[TX.TxIn(bytes.fromhex(parent)[::-1],vout,b"",seq)],[TX.TxOut(outvalue,CV.locking_script(nxt,code))],lt)
    sig=CV.unlocking_covenant(2,bytes.fromhex(parent)[::-1]+struct.pack("<I",vout),seq,outvalue,lt,code)
    if extra=="prepend":sig=push(b"M3")+sig
    elif extra=="append":sig=sig+push(b"M3")
    t.vin[0].script_sig=sig
    return TX.ser_tx(t)
def fund(addr,lock,value):
    raw=TX.ser_tx(TX.Tx(2,[],[TX.TxOut(value,lock)],0)).hex()
    fx=rpc("fundrawtransaction",raw)
    signed=rpc("signrawtransaction",fx["hex"]);require(signed["complete"],"funding incomplete")
    parent=rpc("sendrawtransaction",signed["hex"])
    block=rpc("generatetoaddress",1,addr)[0]
    ob=rpc("getrawtransaction",parent,True)
    matches=[o for o in ob["vout"] if o["scriptPubKey"]["hex"]==lock.hex() and sat(o["value"])==value]
    require(len(matches)==1 and ob["blockhash"]==block,"actual funding mismatch")
    vout=matches[0]["n"]
    require(sat(rpc("gettxout",parent,vout,True)["value"])==value,"UTXO mismatch")
    return {"txid":parent,"vout":vout,"raw":signed["hex"],"block":block,"value":value}
def block_trial(raw,addr,marker):
    # Same proof-of-work assembly concept as the archived native price fixture;
    # no policy or consensus code changes; only this one named candidate in a new block.
    t=rpc("getblocktemplate",{"rules":[]})
    require(t["transactions"]==[],"mempool not empty")
    h=t["height"];spk=bytes.fromhex(rpc("validateaddress",addr)["scriptPubKey"])
    cbs=push(scriptnum(h))+push(marker.encode())
    cb=le(2)+b"\x01"+b"\0"*32+b"\xff"*4+compact(len(cbs))+cbs+b"\xff"*4+b"\x01"+le(t["coinbasevalue"],8)+compact(len(spk))+spk+le(0)
    root=hash256(hash256(cb)+hash256(raw))
    bits=int(t["bits"],16);target=(bits&0xffffff)<<(8*((bits>>24)-3))
    prefix=le(t["version"]&0xffffffff)+bytes.fromhex(t["previousblockhash"])[::-1]+root+le(t["curtime"])+le(bits)
    for nonce in range(100000):
        header=prefix+le(nonce); hh=hash256(header)
        if int.from_bytes(hh,"little")<=target:break
    else: raise RuntimeError("no regtest PoW")
    block=header+compact(2)+cb+raw
    before=rpc("getbestblockhash")
    require(before==t["previousblockhash"],"tip changed unexpectedly")
    result=call("submitblock",block.hex())
    after=rpc("getbestblockhash")
    return {"header_hash":hh[::-1].hex(),"previous":before,"after":after,"height":h,"nonce":nonce,"bits":t["bits"],"block_hex":block.hex(),"result":result,"accepted":after==hh[::-1].hex()}
def main():
    network=rpc("getnetworkinfo");chain=rpc("getblockchaininfo")
    require(network["subversion"]=="/Bitcoin SV:1.2.3/" and chain["chain"]=="regtest" and chain["blocks"]==0 and rpc("getconnectioncount")==0,"not fresh isolated exact BSV")
    addr=rpc("getnewaddress");rpc("generatetoaddress",105,addr)
    report.update(node=network["subversion"],node_version=network["version"],initial_chain=chain["chain"],initial_height=chain["blocks"],connections_before=rpc("getconnectioncount"))
    code=CH.translate(CH.build_code_015(CV.abc_machine(),2,EC.pubkey_bytes(0xBEEF)))
    require(len(code)==2977,"exact historical code size mismatch")
    abc=CV.abc_machine();state=(b"",b"abbcc",b"a",abc.q0);nxt=abc.step(abc.step(state))
    prior=CV.locking_script(state,code);outscript=CV.locking_script(nxt,code)
    report["code_sha256"]=hashlib.sha256(code).hexdigest()
    report["code_bytes"]=len(code)
    # Reviewer literal prior value and proposed outputs. Separate funded parents are
    # necessary so the first accepted spend cannot invalidate the second candidate.
    for label,amount in [("ordinary-control",99_998_000),("low-value-1",1),("low-value-0",0)]:
        source=fund(addr,prior,100_000_000)
        raw=make_tx(source["txid"],source["vout"],nxt,amount,code)
        require(not rpc("getrawmempool"),"unexpected mempool")
        row={"label":label,"source":source,"candidate_raw":raw.hex(),"candidate_txid":txid(raw),"version":2,"input_value":100_000_000,"output_value":amount,"arithmetic_fee":100_000_000-amount,"successor_script_sha256":hashlib.sha256(outscript).hexdigest()}
        report["rows"].append(row);snapshot()
        t0=time.monotonic_ns();row["default_submit"]=call("sendrawtransaction",raw.hex());row["rpc_elapsed_ns"]=time.monotonic_ns()-t0
        if row["default_submit"]["error"] is None:
            require(row["default_submit"]["result"]==row["candidate_txid"],"txid mismatch")
            mp=rpc("getmempoolentry",row["candidate_txid"])
            require(sat(mp["fee"])==row["arithmetic_fee"],"mempool fee mismatch")
            row["mempool_paid_fee"]=sat(mp["fee"])
            block=rpc("generatetoaddress",1,addr)[0]
            row["mined_block"]=block
        else:
            require(rpc("gettxout",source["txid"],source["vout"],True) is not None,"rejected candidate consumed funding")
            require(not rpc("getrawmempool"),"rejected candidate unexpectedly in mempool")
            # Default policy and consensus are distinct; native block submission is
            # recorded separately, using unchanged stock rules and local regtest PoW.
            try:
                row["block_trial"]=block_trial(raw,addr,label)
                if row["block_trial"]["accepted"]:row["mined_block"]=row["block_trial"]["header_hash"]
            except Exception as e:row["block_trial_setup_error"]=str(e)
        if "mined_block" in row:
            got=rpc("getrawtransaction",row["candidate_txid"],True)
            require(got["blockhash"]==row["mined_block"] and got["confirmations"]>=1,"readback block mismatch")
            require(len(got["vin"])==len(got["vout"])==1,"readback topology mismatch")
            require(got["vin"][0]["txid"]==source["txid"] and got["vin"][0]["vout"]==source["vout"],"readback parent mismatch")
            require(sat(got["vout"][0]["value"])==amount and got["vout"][0]["scriptPubKey"]["hex"]==outscript.hex(),"readback successor mismatch")
            require(rpc("getrawtransaction",row["candidate_txid"],False)==raw.hex(),"raw readback mismatch")
            row["confirmed_value"]=sat(got["vout"][0]["value"]);row["confirmed_fee"]=100_000_000-row["confirmed_value"]
            row["confirmed_original_spent"]=rpc("gettxout",source["txid"],source["vout"],True) is None
        print(label,"default",row["default_submit"]["error"],"mined",row.get("mined_block"),"fee",row.get("confirmed_fee"),"block setup error",row.get("block_trial_setup_error"),flush=True)
        snapshot()
    # Reviewer's exact byte placement and exact sequence/locktime values were not
    # supplied; report named explicit variants, never attribute them to reviewer.
    # Each variation is compared against an otherwise exact baseline on that same
    # unspent parent, but only the variant is submitted.
    for label,seq,lt,extra in [("id-prepended-push",0xffffffff,0,"prepend"),("id-appended-push",0xffffffff,0,"append"),("id-sequence-locktime",0xfffffffe,1,None)]:
        source=fund(addr,prior,1_000_000)
        base=make_tx(source["txid"],source["vout"],nxt,998_000,code)
        raw=make_tx(source["txid"],source["vout"],nxt,998_000,code,seq,lt,extra)
        require(txid(base)!=txid(raw),"variant identifier unchanged")
        row={"label":label,"source":source,"baseline_raw":base.hex(),"baseline_txid":txid(base),"candidate_raw":raw.hex(),"candidate_txid":txid(raw),"version":2,"sequence":seq,"locktime":lt,"extra_push_position":extra,"input_value":1_000_000,"output_value":998_000,"arithmetic_fee":2000}
        report["rows"].append(row);snapshot()
        require(not rpc("getrawmempool"),"mempool not empty")
        row["default_submit"]=call("sendrawtransaction",raw.hex())
        if row["default_submit"]["error"] is None:
            require(row["default_submit"]["result"]==row["candidate_txid"],"native id mismatch")
            row["mined_block"]=rpc("generatetoaddress",1,addr)[0]
            got=rpc("getrawtransaction",row["candidate_txid"],True)
            require(got["blockhash"]==row["mined_block"] and got["vin"][0]["txid"]==source["txid"] and sat(got["vout"][0]["value"])==998_000,"variant readback mismatch")
            require(rpc("getrawtransaction",row["candidate_txid"],False)==raw.hex(),"variant raw readback mismatch")
            # Correct next successor on old hypothetical parent vs actual confirmed variant.
            nxt2=abc.step(abc.step(nxt))
            oldchild=make_tx(row["baseline_txid"],0,nxt2,996_000,code)
            newchild=make_tx(row["candidate_txid"],0,nxt2,996_000,code)
            row["child_original_parent_raw"]=oldchild.hex();row["child_actual_parent_raw"]=newchild.hex()
            row["child_original_parent"]=call("sendrawtransaction",oldchild.hex())
            row["child_actual_parent"]=call("sendrawtransaction",newchild.hex())
            if row["child_actual_parent"]["error"] is None:
                require(row["child_actual_parent"]["result"]==txid(newchild),"actual child id mismatch")
                row["child_mined_block"]=rpc("generatetoaddress",1,addr)[0]
                ch=rpc("getrawtransaction",txid(newchild),True)
                require(ch["blockhash"]==row["child_mined_block"] and ch["vin"][0]["txid"]==row["candidate_txid"] and sat(ch["vout"][0]["value"])==996_000,"actual child readback mismatch")
        else:
            require(rpc("gettxout",source["txid"],source["vout"],True) is not None,"rejected id variant consumed funding")
        print(label,"default",row["default_submit"]["error"],"mined",row.get("mined_block"),"actual child",row.get("child_actual_parent"),flush=True)
        snapshot()
    report["connections_after"]=rpc("getconnectioncount");require(report["connections_after"]==0,"peers appeared")
    report["complete"]=True;snapshot()
if __name__=="__main__":
    try:main()
    except Exception as e:
        report["error"]=str(e);report["traceback"]=traceback.format_exc();snapshot();raise
