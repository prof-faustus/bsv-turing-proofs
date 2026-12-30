"""Reviewer M3 exact 100M input, 1/0 output stock native block-level trials.
Separate from default mempool tests. Fresh loopback-only isolated regtest.
No private key or real funds; original covenant modules unchanged.
"""
import m3_native_v001 as m
import hashlib,time
from pathlib import Path
import json,traceback
from decimal import Decimal
import os
OUT=Path(os.environ["M3_RESULT"])
R={"case_scope":"New M3 low-value consensus candidates; use actual local tip and supported submitblock without getblocktemplate or peers. No fee-ceiling mutation source supplied.","rows":[]}
def snap(): OUT.write_text(json.dumps(R,indent=2,default=m.safe_json)+"\n")
def candidate(raw,addr,marker):
    tip=m.rpc("getbestblockhash")
    h=m.rpc("getblockheader",tip,True)
    require=m.require; require(h["hash"]==tip,"header mismatch")
    height=h["height"]+1
    # Coinbase deliberately claims only 1 test sat, safely below the actual local
    # subsidy at these heights, and claims none of the tested transaction's fee.
    # First prove identical construction for a coinbase-only control.
    spk=bytes.fromhex(m.rpc("validateaddress",addr)["scriptPubKey"])
    cbscript=m.push(m.scriptnum(height))+m.push(marker.encode())
    cb=m.le(2)+b"\x01"+b"\0"*32+b"\xff"*4+m.compact(len(cbscript))+cbscript+b"\xff"*4+b"\x01"+m.le(1,8)+m.compact(len(spk))+spk+m.le(0)
    txs=[cb]+([] if raw is None else [raw])
    root=m.hash256(cb) if raw is None else m.hash256(m.hash256(cb)+m.hash256(raw))
    bits=int(h["bits"],16);target=(bits&0xffffff)<<(8*((bits>>24)-3))
    timestamp=max(int(time.time()),int(h["time"])+1)
    prefix=m.le(h["version"]&0xffffffff)+bytes.fromhex(tip)[::-1]+root+m.le(timestamp)+m.le(bits)
    for nonce in range(100000):
        header=prefix+m.le(nonce);hh=m.hash256(header)
        if int.from_bytes(hh,"little")<=target:break
    else:raise RuntimeError("regtest proof not found")
    block=header+m.compact(len(txs))+b"".join(txs)
    result=m.call("submitblock",block.hex())
    after=m.rpc("getbestblockhash")
    o={"height":height,"previous":tip,"previous_header":h,"header_hash":hh[::-1].hex(),"after":after,"nonce":nonce,"bits":h["bits"],"timestamp":timestamp,"block_hex":block.hex(),"txids":[m.txid(x) for x in txs],"coinbase_claim":1,"result":result,"accepted":after==hh[::-1].hex()}
    if o["accepted"]:
        got=m.rpc("getblock",after,0)
        require(got==block.hex(),"native block readback mismatch")
        o["raw_readback_exact"]=True
    return o
def main():
    net=m.rpc("getnetworkinfo");chain=m.rpc("getblockchaininfo")
    m.require(net["subversion"]=="/Bitcoin SV:1.2.3/" and chain["chain"]=="regtest" and chain["blocks"]==0 and m.rpc("getconnectioncount")==0,"not exact fresh isolated stock")
    addr=m.rpc("getnewaddress");m.rpc("generatetoaddress",105,addr)
    R.update(node=net["subversion"],node_version=net["version"],connections_before=m.rpc("getconnectioncount"))
    R["coinbase_only_control"]=candidate(None,addr,"M3-CONTROL")
    snap();m.require(R["coinbase_only_control"]["accepted"],"coinbase-only proof-of-work control refused")
    abc=m.CV.abc_machine();code=m.CH.translate(m.CH.build_code_015(abc,2,m.EC.pubkey_bytes(0xBEEF)))
    m.require(len(code)==2977,"historic code size mismatch")
    st=(b"",b"abbcc",b"a",abc.q0);nxt=abc.step(abc.step(st));prior=m.CV.locking_script(st,code);nextscript=m.CV.locking_script(nxt,code)
    R["code_sha256"]=hashlib.sha256(code).hexdigest()
    for label,val in [("ordinary-consensus-control",99_998_000),("low-value-1-consensus",1),("low-value-0-consensus",0)]:
        source=m.fund(addr,prior,100_000_000)
        raw=m.make_tx(source["txid"],source["vout"],nxt,val,code)
        m.require(not m.rpc("getrawmempool"),"unexpected mempool")
        row={"label":label,"source":source,"version":2,"input_value":100_000_000,"output_value":val,"arithmetic_fee":100_000_000-val,"candidate_raw":raw.hex(),"candidate_txid":m.txid(raw)}
        R["rows"].append(row);snap()
        row["block_trial"]=candidate(raw,addr,label)
        if row["block_trial"]["accepted"]:
            got=m.rpc("getrawtransaction",row["candidate_txid"],True)
            m.require(got["blockhash"]==row["block_trial"]["header_hash"] and got["confirmations"]>=1 and len(got["vin"])==len(got["vout"])==1,"actual confirmed readback mismatch")
            m.require(got["vin"][0]["txid"]==source["txid"] and got["vin"][0]["vout"]==source["vout"] and m.sat(got["vout"][0]["value"])==val and got["vout"][0]["scriptPubKey"]["hex"]==nextscript.hex(),"confirmed parent, value, script mismatch")
            m.require(m.rpc("getrawtransaction",row["candidate_txid"],False)==raw.hex(),"candidate raw readback mismatch")
            m.require(m.rpc("gettxout",source["txid"],source["vout"],True) is None,"funded input not consumed")
            row["confirmed_fee"]=100_000_000-val
            row["confirmed_value"]=val
        else:
            m.require(m.rpc("gettxout",source["txid"],source["vout"],True) is not None,"refused candidate altered funding")
        snap()
        print(label,row["block_trial"]["result"],"accepted",row["block_trial"]["accepted"],"fee",row.get("confirmed_fee"),flush=True)
        if label=="ordinary-consensus-control":m.require(row["block_trial"]["accepted"],"ordinary covenant block control refused")
    R["connections_after"]=m.rpc("getconnectioncount");m.require(R["connections_after"]==0,"peers appeared")
    R["complete"]=True;snap()
if __name__=="__main__":
    try:main()
    except Exception as e:R["error"]=str(e);R["traceback"]=traceback.format_exc();snap();raise
