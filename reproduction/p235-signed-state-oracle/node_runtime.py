"""Native isolated BSV/Bitcoin Core regtest comparator for P235.
Never connects to a remote host or mainnet/testnet; require fresh isolated regtest.
No node process starts here: use the separately audited disposable launcher.
"""
from __future__ import annotations
import base64, hashlib, http.client, json, os, struct, time, subprocess
from decimal import Decimal
from pathlib import Path
from collections import Counter
import oracle_manager as O
from oracle_manager import TX,V,Script,CV,CH,EC,require
def rpc_safe(x):
    if isinstance(x,Decimal):return str(x)
    raise TypeError(type(x))
def sat(x):return int(Decimal(str(x))*100000000)
def sha256d(x):return TX.sha256d(x)
def rawtxid(x):return sha256d(bytes.fromhex(x))[::-1].hex()
def write(path,d):Path(path).write_text(json.dumps(d,indent=2,default=rpc_safe)+"\n",encoding='utf8')
class RPC:
    def __init__(self,port,user,password):
        require(1<=port<=65535 and password and user,"explicit local RPC credentials")
        self.port=port;self.auth=base64.b64encode((user+":"+password).encode()).decode()
    def call(self,method,*args):
        c=http.client.HTTPConnection("127.0.0.1",self.port,timeout=120)
        try:
            c.request("POST","/",json.dumps({"jsonrpc":"1.0","id":"p235-worked-oracle","method":method,"params":args}),{"Authorization":"Basic "+self.auth,"Content-Type":"application/json"})
            r=c.getresponse();b=json.loads(r.read(),parse_float=Decimal)
            return {"http":r.status,"result":b.get("result"),"error":b.get("error")}
        finally:c.close()
    def get(self,m,*a):
        x=self.call(m,*a);require(x["error"] is None,f"{m}: {x['error']}");return x["result"]
def isolated():
    require(os.environ.get("ORACLE_ISOLATED_REGTEST")=="1","launcher must attest isolated regtest")
    links=json.loads(subprocess.check_output(["ip","-j","link","show"],text=True));require({x["ifname"] for x in links}=={"lo"} and len(links)==1 and "UP" in links[0]["flags"],"loopback-only Linux netlink namespace required")
    require({x.split(":")[0].strip() for x in Path("/proc/net/dev").read_text().splitlines()[2:] if ":" in x}=={"lo"},"namespace proc interface mismatch")
    require(not json.loads(subprocess.check_output(["ip","-j","route","show"],text=True)) and not json.loads(subprocess.check_output(["ip","-j","-6","route","show"],text=True)),"namespace route table not empty")
    routes=Path("/proc/net/route").read_text().splitlines()
    require(len(routes)==1,"no nonlocal route")
def identify(r,chain):
    net=r.get("getnetworkinfo");bc=r.get("getblockchaininfo")
    require(bc["chain"]=="regtest" and bc["blocks"]==0 and r.get("getconnectioncount")==0,"fresh regtest with zero peers required")
    if chain=="bsv":require(net["subversion"]=="/Bitcoin SV:1.2.3/","not exact BSV1.2.3")
    else:require(net["subversion"].startswith("/Satoshi:"),"not stock Bitcoin Core")
    return {"network":net["subversion"],"version":net["version"],"chain":bc["chain"],"height_before":0,"peers_before":0,"tip":bc["bestblockhash"]}
def get_address(r,chain):
    return r.get("getnewaddress") if chain=="bsv" else r.get("getnewaddress","","legacy")
def script_for(r,chain,a):
    if chain=="bsv":return bytes.fromhex(r.get("validateaddress",a)["scriptPubKey"])
    return bytes.fromhex(r.get("getaddressinfo",a)["scriptPubKey"])
def setup_wallet(r,chain):
    if chain=="btc" and not r.get("listwallets"):
        r.get("createwallet","p235-oracle-regtest")
    used=set()
    for i in range(105):
        a=get_address(r,chain);require(a not in used,"bootstrap address reused");used.add(a)
        r.get("generatetoaddress",1,a)
    return {"bootstrap_blocks":105,"distinct_mining_addresses":len(used)}
def signed_funding(r,chain,locking,value):
    # Single legacy matured synthetic input. Explicit P2PKH change; no policy assumptions.
    u=next(x for x in r.get("listunspent",101) if sat(x["amount"])>value+10000)
    a=get_address(r,chain);change=script_for(r,chain,a)
    t=TX.Tx(2,[TX.TxIn(bytes.fromhex(u["txid"])[::-1],u["vout"])],[TX.TxOut(value,locking),TX.TxOut(sat(u["amount"])-value-10000,change)],0)
    signed=r.get("signrawtransaction",TX.ser_tx(t).hex()) if chain=="bsv" else r.get("signrawtransactionwithwallet",TX.ser_tx(t).hex())
    require(signed["complete"],"funding signing incomplete")
    return signed["hex"],rawtxid(signed["hex"]),a
def compact(n):return TX.ser_compact(n)
def target(bits):return (bits&0x7fffff) << (8*((bits>>24)-3))
def consensus_trial(r,chain,raw,label):
    # Authorized local-regtest consensus test, no mempool policy alteration.
    require(r.get("getconnectioncount")==0 and r.get("getrawmempool")==[],"isolated empty-mempool required")
    before=r.get("getbestblockhash");tip=r.get("getblockheader",before,True);require(tip["hash"]==before,"tip header mismatch")
    height=tip["height"]+1;a=get_address(r,chain);sp=script_for(r,chain,a)
    sig=Script().data(O.bn_getvch(height)).data(("P235-"+label)[:48].encode()).bytes()
    cb=TX.ser_tx(TX.Tx(2,[TX.TxIn(b'\0'*32,0xffffffff,sig)],[TX.TxOut(1,sp)],0))
    rawb=bytes.fromhex(raw) if raw is not None else b""
    root=sha256d(sha256d(cb)+sha256d(rawb)) if raw is not None else sha256d(cb);bits=int(tip["bits"],16);stamp=max(int(time.time()),int(tip["time"])+1)
    prefix=struct.pack("<I",tip["version"]&0xffffffff)+bytes.fromhex(before)[::-1]+root+struct.pack("<II",stamp,bits)
    for nonce in range(1000000):
        head=prefix+struct.pack("<I",nonce)
        if int.from_bytes(sha256d(head),"little")<=target(bits):break
    else:raise RuntimeError("regtest PoW not found")
    block=head+compact(2 if raw is not None else 1)+cb+rawb;bid=sha256d(head)[::-1].hex()
    start=time.monotonic_ns();response=r.call("submitblock",block.hex());elapsed=time.monotonic_ns()-start;after=r.get("getbestblockhash")
    if after==bid:require(r.get("getblock",bid,0)==block.hex(),"handcrafted raw block readback")
    return {"policy_independent_consensus_attempt":True,"previous_header":tip,"bits":tip["bits"],"timestamp":stamp,"raw_readback_exact":after==bid,"submitblock_rpc_ns":elapsed,"header":head.hex(),"block_hash":bid,"height":height,"before":before,"after":after,"accepted":after==bid,"rpc":response,"candidate_block":block.hex(),"fresh_coinbase_address":a}
def proof_verify(raw,expect_txid,expect_block):
    # Partial Merkle tree independent of RPC verification; validate one actual header + inclusion.
    b=bytes.fromhex(raw);require(len(b)>85,"short proof")
    head=b[:80];require(sha256d(head)[::-1].hex()==expect_block,"header identity")
    bits=struct.unpack_from("<I",head,72)[0];require(int.from_bytes(sha256d(head),"little")<=target(bits),"header work")
    n=struct.unpack_from("<I",b,80)[0];require(0<n<1000000,"proof tx count")
    p=84
    def readc():
        nonlocal p
        require(p<len(b),"short compact");x=b[p];p+=1
        if x<253:return x
        k={253:2,254:4,255:8}[x];require(p+k<=len(b),"short compact body")
        v=int.from_bytes(b[p:p+k],"little");p+=k;require(v>={253:253,254:65536,255:2**32}[x],"nonminimal compact");return v
    nh=readc();require(nh<=n and p+32*nh<=len(b),"hash count")
    hs=[b[p+32*i:p+32*(i+1)] for i in range(nh)];p+=32*nh
    nf=readc();require(nf>0 and p+nf==len(b),"flag count")
    flags=b[p:];usedh=usedb=0;matches=[]
    def width(h):return (n+(1<<h)-1)>>h
    h=0
    while width(h)>1:h+=1
    def walk(h,pos):
        nonlocal usedh,usedb
        require(usedb<len(flags)*8,"proof bits exhausted")
        flag=(flags[usedb//8]>>(usedb%8))&1;usedb+=1
        if h==0 or not flag:
            require(usedh<len(hs),"proof hashes exhausted")
            z=hs[usedh];usedh+=1
            if h==0 and flag:matches.append(z[::-1].hex())
            return z
        a=walk(h-1,pos*2)
        if pos*2+1<width(h-1):
            c=walk(h-1,pos*2+1);require(a!=c,"merkle mutation")
        else:c=a
        return sha256d(a+c)
    root=walk(h,0);require(root==head[36:68] and usedh==len(hs) and (usedb+7)//8==len(flags),"merkle root/consumption")
    require(expect_txid in matches,"candidate not matched")
    return {"proof_hex":raw,"matched_txids":matches,"header":head.hex(),"header_hash":expect_block,"header_work":True,"merkle_root":root[::-1].hex(),"header_inclusion_verified":True,"chain_cumulative_work_not_proven":True}
def mine_confirm(r,chain,raw,expected_script,expected_value,policy):
    require(policy["error"] is None,"mining only admitted transaction")
    tid=rawtxid(raw);require(policy["result"]==tid,"admission txid mismatch")
    a=get_address(r,chain);start=time.monotonic_ns();block=r.get("generatetoaddress",1,a)[0];elapsed=time.monotonic_ns()-start
    rec=confirmed(r,tid,block,raw,expected_script,expected_value,a);rec["mining_rpc_ns"]=elapsed;return rec
def confirmed(r,tid,block,raw,expected_script,expected_value,miner=None):
    ob=r.get("getrawtransaction",tid,True);require(ob["blockhash"]==block,"confirmed block mismatch")
    matches=[x for x in ob["vout"] if x["scriptPubKey"]["hex"]==expected_script.hex() and sat(x["value"])==expected_value]
    require(len(matches)==1,"confirmed output mismatch")
    require(r.get("getrawtransaction",tid,False)==raw,"exact raw readback")
    active=r.get("gettxout",tid,matches[0]["n"],True);require(active is not None and sat(active["value"])==expected_value and active["scriptPubKey"]["hex"]==expected_script.hex(),"new UTXO not active")
    pr=r.get("gettxoutproof",[tid],block);pf=proof_verify(pr,tid,block)
    rpcp=r.call("verifytxoutproof",pr)
    if rpcp["error"] is None:require(tid in rpcp["result"],"node proof verification disagreement")
    return {"txid":tid,"vout":matches[0]["n"],"raw":raw,"block":block,"value":expected_value,"miner_address":miner,"active_successor_gettxout":active,"spv":pf,"node_proof_check":rpcp}
def fund(r,chain,script,value):
    raw,tid,change=signed_funding(r,chain,script,value)
    policy=r.call("sendrawtransaction",raw)
    row={"funding_raw":raw,"funding_txid":tid,"policy":policy,"change_address":change}
    if policy["error"] is None:
        row["confirmed"]=mine_confirm(r,chain,raw,script,value,policy)
    else:
        row["consensus"]=consensus_trial(r,chain,raw,"fund")
        if row["consensus"]["accepted"]:
            row["confirmed"]=confirmed(r,tid,row["consensus"]["block_hash"],raw,script,value)
    return row
def key_address(pub):
    # Conventional regtest P2PKH encoding of the event signer identity; covenant
    # output itself is bare spendable Script, not a P2PKH payment output.
    body=b'\x6f'+hashlib.new("ripemd160",hashlib.sha256(pub).digest()).digest()
    v=body+sha256d(body)[:4];n=int.from_bytes(v,'big');abc="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";s=""
    while n:n,k=divmod(n,58);s=abc[k]+s
    return "1"*(len(v)-len(v.lstrip(b'\0')))+s
def make_fixture():
    O.brc42_vector()
    oracle=O.RabinSigner();sender,recipient=O.random_scalar(),O.random_scalar()
    tm=CV.counter_machine();state=(b"",b"",b"0",tm.q0);code=O.build_code(tm,oracle.n,O.compressed(O.point(O.random_scalar())))
    O.prove_no_return(code)
    return oracle,sender,recipient,tm,state,code
def nonpush(script):
    n=0;p=0
    while p<len(script):
        ok,op,_,p=V.get_op(script,p);require(ok,"truncated script");n+=int(op>0x60)
    return n
def evaluate(r,chain,fixture,out,negative=True):
    signer,sender,recipient,tm,state,code=fixture;sp=O.point(sender);rp=O.point(recipient)
    result={"experiment":"worked signed-state oracle","scope":"new synthetic worked oracle program and fixed-code Turing machine gate; finite regtest evidence only", "node":identify(r,chain),"code_hex":code.hex(),"code_sha256":hashlib.sha256(code).hexdigest(),"code_bytes":len(code),"report_domain":O.DOMAIN.hex(),"oracle_modulus":str(signer.n),"rabin_key_backend":signer.backend,"bootstrap":setup_wallet(r,chain),"rows":[]}
    result["brc42_roots"]={"sender_public":O.compressed(sp).hex(),"recipient_public":O.compressed(rp).hex(),"official_vectors_pass":True}
    result["handcrafted_coinbase_control"]=consensus_trial(r,chain,None,"positive-control");write(out,result)
    require(result["handcrafted_coinbase_control"]["accepted"],"handcrafted block assembler positive control failed")
    amount=100000000;initial=O.lock(state,amount,code)
    f=fund(r,chain,initial,amount);result["funding"]=f;write(out,result)
    if "confirmed" not in f:
        result["scope_stop"]="same locking script funding rejected; no spend or consensus claim beyond exact recorded result";write(out,result);return result
    parent=f["confirmed"]["txid"];vout=f["confirmed"]["vout"];keys=set();scripts=set()
    def row(label,price,expected,**opts):
        nonlocal state,amount,parent,vout
        op=bytes.fromhex(parent)[::-1]+struct.pack("<I",vout)
        rport=O.report_for(signer,sender,rp,op,price)
        sender_child=O.compressed(O.child_public(sender,rp,O.invoice(op)));recipient_child=O.compressed(O.point(O.child_private(recipient,sp,O.invoice(op))))
        require(sender_child==recipient_child==rport.pub,"BRC42 derivation mismatch")
        exact_report=opts.pop("exact_report",None)
        if exact_report is not None:rport=exact_report;opts["report_signer_outpoint"]=rport.outpoint
        nxt=tm.step(state);na=amount-O.FEE
        if opts.pop("wrong_state",False):nxt=state
        if opts.pop("wrong_tape",False):nxt=(nxt[0]+b'1',nxt[1],nxt[2],nxt[3])
        if opts.pop("wrong_value",False):na=1
        if opts.pop("zero_value",False):na=0
        if opts.pop("domain_substitution",False):
            sig,pad=signer.sign(b'WRONG-DOMAIN'+op+price.to_bytes(8,'little')+rport.pub);rport=O.SignedReport(price,sig,pad,rport.pub,op)
        if opts.pop("wrong_issuer",False):
            other=O.RabinSigner();sig,pad=other.sign(O.message(op,price,rport.pub));rport=O.SignedReport(price,sig,pad,rport.pub,op)
        if opts.pop("invalid_signature",False):rport=O.SignedReport(price,(rport.sig+1)%signer.n,rport.pad,rport.pub,op)
        if opts.pop("high_suffix",False):opts['raw_price_bytes']=price.to_bytes(8,'little')+b'\x01'
        if 'report_parent' in opts:
            wrongop=opts.pop('report_parent');sig,pad=signer.sign(O.message(wrongop,price,rport.pub));rport=O.SignedReport(price,sig,pad,rport.pub,wrongop)
        if opts.pop("replay",False):
            wrongop=b'\x22'*36;sig,pad=signer.sign(O.message(wrongop,price,rport.pub));rport=O.SignedReport(price,sig,pad,rport.pub,wrongop)
        if opts.pop("forged",False):rport=O.SignedReport(rport.price,0,int.from_bytes(hashlib.sha256(O.message(op,rport.price,rport.pub)).digest(),'little'),rport.pub,op)
        t,prev=O.candidate(parent,vout,state,amount,nxt,na,code,rport,recipient,sp,**opts)
        raw=TX.ser_tx(t).hex()
        start=time.monotonic_ns();policy=r.call("sendrawtransaction",raw);elapsed=time.monotonic_ns()-start
        x={"label":label,"expected_BSV":expected,"candidate_raw":raw,"candidate_txid":rawtxid(raw),"prior":parent,"vout":vout,"price":price,"report_outpoint":rport.outpoint.hex(),"rabin_signature":str(rport.sig),"padding":rport.pad,"event_invoice":O.invoice(op),"event_key":rport.pub.hex(),"event_signer_identity_address":key_address(rport.pub),"prior_script_sha256":hashlib.sha256(prev).hexdigest(),"next_script_sha256":hashlib.sha256(t.vout[0].spk).hexdigest(),"input_value":amount,"output_value":na,"input_count":len(t.vin),"output_count":len(t.vout),"candidate_bytes":len(bytes.fromhex(raw)),"candidate_nonpush_prev":nonpush(prev),"candidate_nonpush_next":nonpush(t.vout[0].spk),"fee_satoshis_for_one_input":amount-sum(o.value for o in t.vout) if len(t.vin)==1 else None,"brc42_sender_child":sender_child.hex(),"brc42_recipient_child":recipient_child.hex(),"exact_replayed_report":exact_report is not None,"admission_ns":elapsed,"policy":policy}
        expected_script=t.vout[0].spk
        if policy["error"] is None:
            x["confirmed"]=mine_confirm(r,chain,raw,expected_script,na,policy)
        elif (chain=="btc" and label.startswith("matched-price-")) or (chain=="bsv" and not expected):
            x["consensus"]=consensus_trial(r,chain,raw,"oracle-step")
            if x["consensus"]["accepted"]:
                x["confirmed"]=confirmed(r,rawtxid(raw),x["consensus"]["block_hash"],raw,expected_script,na)
        accepted="confirmed" in x
        x["confirmed_state_transition"]=accepted
        if accepted:
            require(r.get("gettxout",parent,vout,True) is None,"old UTXO remains")
            require(rport.pub not in keys,"event child reused");keys.add(rport.pub)
            require(x["next_script_sha256"] not in scripts,"successor script reused");scripts.add(x["next_script_sha256"])
            parent=x["confirmed"]["txid"];vout=x["confirmed"]["vout"];state=nxt;amount=na
        else:require(r.get("gettxout",parent,vout,True) is not None,"rejected candidate consumed source")
        result["rows"].append(x);write(out,result)
        if chain=="bsv":require(accepted==expected,f"BSV unexpected result {label}: {policy}")
    if chain=="btc":
        row("matched-price-low",49999,False)
        row("matched-price-equal",50000,False)
        row("matched-price-high",55001,True)
        if not result["rows"][-1]["confirmed_state_transition"]:
            result["scope_stop"]="BTC exact same locking code/ordinary high-price successor refused; policy and independent consensus attempt recorded, no further price result conflated."
    else:
        for lbl,price,k in [("low-price",49999,{}),("equal-price",50000,{}),("wrong-state",55001,{"wrong_state":True}),("wrong-tape",55001,{"wrong_tape":True}),("wrong-value",55001,{"wrong_value":True}),("zero-value",55001,{"zero_value":True}),("wrong-child",55001,{"wrong_child":True}),("substitute-valid-child",55001,{"alternate_child":True}),("wrong-domain",55001,{"domain_substitution":True}),("wrong-issuer",55001,{"wrong_issuer":True}),("invalid-rabin-signature",55001,{"invalid_signature":True}),("price-high-suffix",49999,{"high_suffix":True}),("wrong-report-outpoint",55001,{"replay":True}),("tampered-preimage",55001,{"tamper_aux":True}),("oversize-padding-forgery",55001,{"forged":True}),("extra-input-missing-prevout",55001,{"extra_input":True}),("extra-output",55001,{"extra_output":True}),("substituted-code",55001,{"wrong_code":b'\x51'}),("prepended-extra-item",55001,{"extra_push":"prepend"}),("appended-extra-item",55001,{"extra_push":"append"})]:
            row(lbl,price,False,**k)
        # Distinct live parent with distinct recorded nominal/tape script, same fixed code.
        otherstate=tm.step(tm.step(state));otheramount=amount+4321
        otherfund=fund(r,chain,O.lock(otherstate,otheramount,code),otheramount)
        require("confirmed" in otherfund,"distinct live parent funding refused")
        other=otherfund["confirmed"]
        result["distinct_live_parent"]=otherfund;write(out,result)
        otherop=bytes.fromhex(other["txid"])[::-1]+struct.pack("<I",other["vout"])
        row("signed-live-parent-replay",55001,False,report_parent=otherop)
        exact=O.report_for(signer,sender,rp,otherop,55001)
        control,control_prev=O.candidate(other["txid"],other["vout"],otherstate,otheramount,tm.step(otherstate),otheramount-O.FEE,code,exact,recipient,sp)
        require(O.model_verify(control,control_prev,otheramount),"exact report correct-parent model control")
        result["exact_report_original_parent_control"]={"raw":TX.ser_tx(control).hex(),"report":{"price":exact.price,"signature":str(exact.sig),"padding":exact.pad,"child_public":exact.pub.hex(),"outpoint":exact.outpoint.hex()},"parent_live":True,"model_control_only":True}
        row("unchanged-other-parent-report-replay",55001,False,exact_report=exact)
        require(r.get("gettxout",other["txid"],other["vout"],True) is not None,"other parent consumed")
        craw=TX.ser_tx(control).hex();cp=r.call("sendrawtransaction",craw)
        require(cp["error"] is None,"correct-parent exact report policy refused")
        cconfirm=mine_confirm(r,chain,craw,control.vout[0].spk,otheramount-O.FEE,cp)
        require(r.get("gettxout",other["txid"],other["vout"],True) is None,"correct-parent source not consumed")
        result["exact_report_original_parent_control"].update({"policy":cp,"confirmed":cconfirm,"model_control_only":False});write(out,result)
        # Valid independent legacy P2PKH extra input with a separate synthetic key.
        control_key=O.child_private(recipient,sp,"P235-control-extra-input/"+otherop.hex())
        control_spk=O.p2pkh(O.compressed(O.point(control_key)))
        extra_fund=fund(r,chain,control_spk,25000)
        require("confirmed" in extra_fund,"extra-input funding refused")
        u=extra_fund["confirmed"]
        result["extra_input_funding"]=extra_fund;write(out,result)
        row("valid-signed-extra-input",55001,False,extra_parent={"txid":u["txid"],"vout":u["vout"],"value":25000,"key":control_key,"script":control_spk})
        require(r.get("gettxout",u["txid"],u["vout"],True) is not None,"extra input consumed")
        # Separate deliberately misfunded nominal state; both actual and nominal preimages rejected.
        nominal=amount+777;actual=nominal+1;mstate=tm.step(otherstate)
        mf=fund(r,chain,O.lock(mstate,nominal,code),actual)
        require("confirmed" in mf,"misfunded negative fixture funding refused")
        u=mf["confirmed"];uop=bytes.fromhex(u["txid"])[::-1]+struct.pack("<I",u["vout"])
        rr=O.report_for(signer,sender,rp,uop,55001)
        result["misfunded_control"]={"funding":mf,"nominal":nominal,"actual":actual,"cases":[]};write(out,result)
        for auxval in (nominal,actual):
            t,prev=O.candidate(u["txid"],u["vout"],mstate,nominal,tm.step(mstate),nominal-O.FEE,code,rr,recipient,sp,aux_value=auxval)
            raw=TX.ser_tx(t).hex();policy=r.call("sendrawtransaction",raw)
            require(policy["error"] is not None,"misfunded policy unexpectedly accepted")
            trial=consensus_trial(r,chain,raw,"misfunded-"+str(auxval))
            require(not trial["accepted"],"misfunded consensus accepted")
            require(r.get("gettxout",u["txid"],u["vout"],True) is not None,"misfunded input consumed")
            result["misfunded_control"]["cases"].append({"aux_amount":auxval,"candidate_raw":raw,"candidate_txid":rawtxid(raw),"policy":policy,"consensus":trial,"confirmed":False})
            write(out,result)
        # Withholding test: no report/no spend for three blocks, prior still live.
        before=r.get("getblockchaininfo")["blocks"];withheld=[r.get("generatetoaddress",1,get_address(r,chain))[0] for _ in range(3)]
        require(r.get("getblockchaininfo")["blocks"]==before+3 and r.get("gettxout",parent,vout,True) is not None and r.get("getrawmempool")==[],"withheld state changed")
        result["withholding"]={"blocks":withheld,"prior_txid":parent,"vout":vout,"prior_unspent":True,"no_report_submitted":True};write(out,result)
        # Two genuinely signed high reports and two valid child-authorised candidates for same prior.
        # Mine the sequence/locktime variant only; competing prior spend must be refused afterward.
        original_parent=parent;original_vout=vout;op=bytes.fromhex(parent)[::-1]+struct.pack("<I",vout)
        alternate_report=O.report_for(signer,sender,rp,op,55001)
        competing,prev=O.candidate(parent,vout,state,amount,tm.step(state),amount-O.FEE,code,alternate_report,recipient,sp)
        competing_raw=TX.ser_tx(competing).hex();hypothetical=rawtxid(competing_raw)
        require(O.model_verify(competing,prev,amount),"competing valid synthetic model control")
        row("advance-0-confirmed-v2-variant",55002,True,sequence=0xfffffffe,locktime=1)
        require(parent!=hypothetical and parent!=original_parent,"variant identity")
        cp=r.call("sendrawtransaction",competing_raw);require(cp["error"] is not None,"conflicting spent prior accepted")
        ct=consensus_trial(r,chain,competing_raw,"conflicting-prior");require(not ct["accepted"],"conflicting spent prior consensus accepted")
        result["conflicting_reports"]={"original_parent":original_parent,"original_vout":original_vout,"first_price":55001,"second_price":55002,"competing_raw":competing_raw,"competing_txid":hypothetical,"competing_report":{"price":alternate_report.price,"sig":str(alternate_report.sig),"padding":alternate_report.pad,"pub":alternate_report.pub.hex(),"outpoint":alternate_report.outpoint.hex()},"confirmed_variant_txid":parent,"both_reports_cryptographically_signed":True,"policy":cp,"consensus":ct}
        # Correctly signed child of unconfirmed alternative ID cannot spend the actual parent.
        fakeop=bytes.fromhex(hypothetical)[::-1]+struct.pack("<I",0);fr=O.report_for(signer,sender,rp,fakeop,55003)
        fake,_=O.candidate(hypothetical,0,state,amount,tm.step(state),amount-O.FEE,code,fr,recipient,sp)
        fake_raw=TX.ser_tx(fake).hex();fp=r.call("sendrawtransaction",fake_raw);require(fp["error"] is not None,"hypothetical child accepted")
        fc=consensus_trial(r,chain,fake_raw,"hypothetical-child");require(not fc["accepted"],"hypothetical child consensus accepted")
        require(r.get("gettxout",parent,vout,True) is not None,"actual parent consumed by hypothetical child")
        result["hypothetical_parent_child"]={"raw":fake_raw,"txid":rawtxid(fake_raw),"actual_confirmed_parent":parent,"hypothetical_parent":hypothetical,"policy":fp,"consensus":fc,"actual_parent_unspent":True};write(out,result)
        for i in range(1,8):row("advance-"+str(i),55002+i,True)
    result["final_successor"]={"txid":parent,"vout":vout,"gettxout":r.get("gettxout",parent,vout,True)};require(result["final_successor"]["gettxout"] is not None,"final successor not active");result["distinct_confirmed_event_keys"]=len(keys);result["distinct_successor_scripts"]=len(scripts);result["peers_after"]=r.get("getconnectioncount");require(result["peers_after"]==0,"peers appeared");result["complete"]=True;write(out,result);return result
def credentials(prefix,port):
    return RPC(port,os.environ.get(prefix+"_RPC_USER","localtest"),os.environ[prefix+"_RPC_PASSWORD"])
def run(chain,port,out):
    isolated();fix=make_fixture();r=credentials("ORACLE",port);evaluate(r,chain,fix,out)
def dual(bsv_port,btc_port,outdir):
    isolated();require(bsv_port!=btc_port,"distinct RPC ports");out=Path(outdir);out.mkdir(parents=True,exist_ok=False)
    fix=make_fixture();b=credentials("ORACLE_BSV",bsv_port);c=credentials("ORACLE_BTC",btc_port)
    rs=evaluate(b,"bsv",fix,out/"bsv_actual.json");rc=evaluate(c,"btc",fix,out/"btc_actual.json")
    require(rs["code_sha256"]==rc["code_sha256"],"exact code differed")
    write(out/"comparison.json",{"same_exact_code_sha256":rs["code_sha256"],"bsv":rs["node"],"btc":rc["node"],"bsv_confirmed":sum(x["confirmed_state_transition"] for x in rs["rows"]),"bsv_refused":sum(not x["confirmed_state_transition"] for x in rs["rows"]),"btc_confirmed":sum(x["confirmed_state_transition"] for x in rc["rows"]),"btc_refused":sum(not x["confirmed_state_transition"] for x in rc["rows"]),"btc_funding_policy":rc["funding"]["policy"],"btc_funding_consensus":rc["funding"].get("consensus"),"btc_rows":rc["rows"],"bsv_step_metrics":[{k:x.get(k) for k in ("label","candidate_bytes","candidate_nonpush_prev","candidate_nonpush_next","fee_satoshis_for_one_input","admission_ns","confirmed_state_transition")} | {"mining_rpc_ns":x.get("confirmed",{}).get("mining_rpc_ns")} for x in rs["rows"]],"scope":"actual separate isolated regtest nodes; no public performance, historical Manager or full theorem proof"})

