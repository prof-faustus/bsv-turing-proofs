"""P235 worked oracle-gated fixed-code Turing transition. Synthetic regtest only.
The actual BSV locking script checks authenticated event/outpoint/price/derived key,
threshold, child transaction signature, prior value and fixed-code machine successor.
No OP_RETURN, no batched application events, no source backdating.
"""
from __future__ import annotations
import argparse, hashlib, hmac, json, os, secrets, struct, sys
from pathlib import Path
from dataclasses import dataclass
sys.path.insert(0,str(Path(__file__).parent/'vendor'))
# Archived code builders import runtime variables; offline never connects to RPC.
os.environ.setdefault("M3_PORT","0")
os.environ.setdefault("M3_PASSWORD","offline-not-a-real-password")
os.environ.setdefault("M3_RESULT",str(Path("/tmp/p235_oracle_unused.json")))
import script015_v01 as V
from script015_v01 import Script,bn_getvch
import covenant_v02 as CV, chronicle_v02 as CH, tx015_v01 as TX
import secp256k1_v01 as EC, m3_amountbound_v004 as B, m3_fee_variant_v003 as F
try:
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:
    rsa=None
DOMAIN=b'P235-ORACLE-EVENT-V001\x00'
THRESHOLD=50000
FEE=2000
SIGTYPE=0x61

def require(ok,message):
    if not ok: raise RuntimeError(message)

def compressed(pt):
    require(pt is not None and EC.on_curve(pt),"invalid curve point")
    x,y=pt
    return bytes([2+(y&1)])+x.to_bytes(32,'big')

def point(d):
    require(0<d<EC.N,"private scalar out of range")
    return EC.mul(d,EC.G)

def invoice(outpoint):
    require(len(outpoint)==36,"outpoint width")
    return "P235-ORACLE-EVENT-V001/"+outpoint.hex()

def brc42_tweak(private,public,identifier):
    shared=compressed(EC.mul(private,public))
    return int.from_bytes(hmac.new(shared,identifier.encode("utf8"),hashlib.sha256).digest(),"big")%EC.N

def child_public(sender,recipient_public,identifier):
    return EC.add(recipient_public,EC.mul(brc42_tweak(sender,recipient_public,identifier),EC.G))

def child_private(recipient,sender_public,identifier):
    d=(recipient+brc42_tweak(recipient,sender_public,identifier))%EC.N
    require(d!=0,"zero child")
    return d

def brc42_vector():
    sender=int("583755110a8c059de5cd81b8a04e1be884c46083ade3f779c1e022f6f89da94c",16)
    r=EC.parse_pubkey(bytes.fromhex("02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc"))
    expect="03c1bf5baadee39721ae8c9882b3cf324f0bf3b9eb3fc1b8af8089ca7a7c2e669f"
    require(compressed(child_public(sender,r,"IBioA4D/OaE=")).hex()==expect,"BRC42 public vector")
    r=int("6a1751169c111b4667a6539ee1be6b7cd9f6e9c8fe011a5f2fe31e03a15e0ede",16)
    sp=EC.parse_pubkey(bytes.fromhex("033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1"))
    expect=int("761656715bbfa172f8f9f58f5af95d9d0dfd69014cfdcacc9a245a10ff8893ef",16)
    require(child_private(r,sp,"f3WCaUmnN9U=")==expect,"BRC42 private vector")
    return True

def random_scalar():return secrets.randbelow(EC.N-1)+1

def deterministic_nonce(d,z):
    # RFC6979 HMAC-SHA256; retry only on invalid scalar.
    v=b'\x01'*32;k=b'\0'*32;x=d.to_bytes(32,'big')+(z%EC.N).to_bytes(32,'big')
    k=hmac.new(k,v+b'\0'+x,hashlib.sha256).digest();v=hmac.new(k,v,hashlib.sha256).digest()
    k=hmac.new(k,v+b'\1'+x,hashlib.sha256).digest();v=hmac.new(k,v,hashlib.sha256).digest()
    while True:
        v=hmac.new(k,v,hashlib.sha256).digest();n=int.from_bytes(v,'big')
        if 0<n<EC.N:return n
        k=hmac.new(k,v+b'\0',hashlib.sha256).digest();v=hmac.new(k,v,hashlib.sha256).digest()

def sign_child(d,digest,hash_type=SIGTYPE):
    z=int.from_bytes(digest,'big');k=deterministic_nonce(d,z)
    r=EC.mul(k,EC.G)[0]%EC.N;s=pow(k,-1,EC.N)*(z+r*d)%EC.N
    require(r and s,"invalid signature")
    return EC.der_encode(r,min(s,EC.N-s))+bytes([hash_type])

def _probable_blum_prime(bits=1024):
    # Fallback solely for synthetic test keys when cryptography is unavailable.
    # 32 independently sampled Miller-Rabin witnesses, no production use.
    while True:
        n=secrets.randbits(bits)|(1<<(bits-1))|3
        if any(n%p==0 for p in (3,5,7,11,13,17,19,23,29,31,37,41,43,47)):continue
        d=n-1;k=0
        while d%2==0:d//=2;k+=1
        ok=True
        for _ in range(32):
            x=pow(secrets.randbelow(n-3)+2,d,n)
            if x in (1,n-1):continue
            for __ in range(k-1):
                x=x*x%n
                if x==n-1:break
            else:ok=False;break
        if ok:return n

class RabinSigner:
    """Synthetic fixture key only; not a production oracle signer.
    Report signature convention matches DS7 modular relation, with bound padding.
    """
    def __init__(self):
        if rsa is None:
            self.p=_probable_blum_prime();self.q=_probable_blum_prime()
            while self.q==self.p:self.q=_probable_blum_prime()
            self.backend='synthetic 32-round probable-prime fallback'
        else:
            while True:
                r=rsa.generate_private_key(public_exponent=65537,key_size=2048).private_numbers()
                if (r.p%4,r.q%4)==(3,3):self.p,self.q=r.p,r.q;break
            self.backend='cryptography synthetic RSA key generation'
        self.n=self.p*self.q
    def sign(self,msg):
        h=int.from_bytes(hashlib.sha256(msg).digest(),'little')%self.n
        for pad in range(65536):
            y=(h-pad)%self.n
            rp=pow(y,(self.p+1)//4,self.p);rq=pow(y,(self.q+1)//4,self.q)
            if rp*rp%self.p==y%self.p and rq*rq%self.q==y%self.q:
                s=(rp+self.p*((rq-rp)*pow(self.p,-1,self.q)%self.q))%self.n
                require((s*s+pad)%self.n==h,"rabin signature relation")
                return s,pad
        raise RuntimeError("no bounded signature padding")

def message(outpoint,price,childpub):
    require(len(outpoint)==36 and len(childpub)==33 and 0<=price<2**63,"report widths")
    return DOMAIN+outpoint+price.to_bytes(8,'little')+childpub

@dataclass(frozen=True)
class SignedReport:
    price:int
    sig:int
    pad:int
    pub:bytes
    outpoint:bytes
    def validate(self,modulus):
        return 0<=self.sig<modulus and 0<=self.pad<65536 and \
            (self.sig*self.sig+self.pad)%modulus==int.from_bytes(hashlib.sha256(message(self.outpoint,self.price,self.pub)).digest(),'little')%modulus

def report_for(signer,sender,recipient_public,outpoint,price):
    pub=compressed(child_public(sender,recipient_public,invoice(outpoint)))
    sig,pad=signer.sign(message(outpoint,price,pub))
    return SignedReport(price,sig,pad,pub,outpoint)

def gate(modulus,tm):
    """0.1.5-numbered prefix translated to Chronicle; actual stack contract.
    At entry [aux, version, outpoint, sequence, value, locktime, CODE,
              price, rabinSig, padding, childPub, childTxSig, U,V,h,q,amount].
    For nonaccepting states, verify child tx signature and report, then restore
    exactly [aux,version,outpoint,sequence,value,locktime,CODE,U,V,h,q,amount].
    The existing amount-bounded covenant independently verifies the successor.
    """
    s=Script()
    s.num(1).op(V.OP_PICK).data(tm.acc).op(V.OP_EQUAL).op(V.OP_NOTIF)
    s.op(V.OP_DEPTH).num(17).op(V.OP_EQUALVERIFY)
    for _ in range(5):s.op(V.OP_TOALTSTACK)
    # childPub retained for authenticated report; CHECKSIGVERIFY checks actual spending tx.
    s.op(V.OP_OVER).op(V.OP_SIZE).num(33).op(V.OP_EQUALVERIFY).op(V.OP_TOALTSTACK)
    s.op(V.OP_SWAP).op(V.OP_CHECKSIGVERIFY)
    # Stack [aux,v,op,seq,val,lt,CODE,price,rabinSig,padding].
    s.op(V.OP_DUP).num(0).num(65536).op(V.OP_WITHIN).op(V.OP_VERIFY)
    s.op(V.OP_OVER).num(0).data(bn_getvch(modulus)).op(V.OP_WITHIN).op(V.OP_VERIFY)
    s.op(V.OP_TOALTSTACK).op(V.OP_DUP).op(V.OP_MUL).op(V.OP_FROMALTSTACK).op(V.OP_ADD).data(bn_getvch(modulus)).op(V.OP_MOD)
    # Stack [aux,v,op,seq,val,lt,CODE,price,residue].
    s.op(V.OP_OVER).op(V.OP_DUP).num(0).op(V.OP_ADD).op(V.OP_EQUALVERIFY)
    s.op(V.OP_OVER).op(V.OP_SIZE).num(8).op(V.OP_LESSTHANOREQUAL).op(V.OP_VERIFY).num(0).op(V.OP_GREATERTHANOREQUAL).op(V.OP_VERIFY)
    s.op(V.OP_OVER).data(b'\0'*8).op(V.OP_CAT).num(8).op(V.OP_LEFT)
    s.num(7).op(V.OP_PICK).op(V.OP_SWAP).op(V.OP_CAT)
    s.data(DOMAIN).op(V.OP_SWAP).op(V.OP_CAT)
    s.op(V.OP_FROMALTSTACK).op(V.OP_CAT).op(V.OP_SHA256).data(b'\0').op(V.OP_CAT).data(bn_getvch(modulus)).op(V.OP_MOD).op(V.OP_NUMEQUALVERIFY)
    s.num(THRESHOLD).op(V.OP_GREATERTHAN).op(V.OP_VERIFY)
    for _ in range(5):s.op(V.OP_FROMALTSTACK)
    s.op(V.OP_ENDIF)
    return CH.translate(s.bytes())

def build_code(tm,modulus,beneficiary):
    return gate(modulus,tm)+B.code_bound(tm,1,beneficiary)

def lock(state,amount,code):
    require(0<=amount<2**63,"state amount")
    return F.lock(state,amount,code)

def bip143(tx,script,amount,index=0):
    op=TX.ser_outpoint(tx.vin[index]);seq=struct.pack("<I",tx.vin[index].seq)
    return (struct.pack("<i",tx.version)+TX.sha256d(b"".join(TX.ser_outpoint(v) for v in tx.vin))+
        TX.sha256d(b"".join(struct.pack("<I",v.seq) for v in tx.vin))+op+TX.ser_vec(script)+struct.pack("<q",amount)+seq+
        TX.sha256d(b"".join(struct.pack("<q",o.value)+TX.ser_vec(o.spk) for o in tx.vout))+struct.pack("<I",tx.locktime)+struct.pack("<I",0x41))

def candidate(parent,vout,state,amount,newstate,newamount,code,report,recipient,sender_public,
              *,tamper_aux=False,wrong_child=False,extra_input=False,extra_output=False,wrong_code=None,alternate_child=False,raw_price_bytes=None,aux_value=None,extra_parent=None,sequence=0xffffffff,locktime=0,extra_push=None,report_signer_outpoint=None):
    op=bytes.fromhex(parent)[::-1]+struct.pack("<I",vout)
    prev=lock(state,amount,code)
    outcode=wrong_code if wrong_code is not None else code
    tx=TX.Tx(2,[TX.TxIn(bytes.fromhex(parent)[::-1],vout,b'',sequence)],[TX.TxOut(newamount,lock(newstate,newamount,outcode))],locktime)
    if extra_parent is not None:tx.vin.append(TX.TxIn(bytes.fromhex(extra_parent['txid'])[::-1],extra_parent['vout']))
    elif extra_input:tx.vin.append(TX.TxIn(b'\x55'*32,0))
    if extra_output:tx.vout.append(TX.TxOut(1,b'\x51'))
    aux=bip143(tx,prev,amount if aux_value is None else aux_value)
    if tamper_aux:aux=aux[:-5]+bytes([aux[-5]^1])+aux[-4:]
    # Signer uses derived child; consumer sees signature/public key, not child/master scalar.
    child=child_private(recipient,sender_public,invoice(op if report_signer_outpoint is None else report_signer_outpoint))
    pub=report.pub
    if wrong_child:child=(child+1)%EC.N or 1
    if alternate_child:
        child=(child+1)%EC.N or 1;pub=compressed(point(child))
    sig=sign_child(child,TX.signature_hash(prev,tx,0,SIGTYPE))
    raw=(Script().data(aux).bytes()+CV.unlocking_covenant(2,op,tx.vin[0].seq,newamount,tx.locktime,code)+
        Script().data(bn_getvch(report.price) if raw_price_bytes is None else raw_price_bytes).data(bn_getvch(report.sig)).data(bn_getvch(report.pad)).data(pub).data(sig).bytes())
    if extra_push=='prepend':raw=Script().data(b'extra').bytes()+raw
    elif extra_push=='append':raw+=Script().data(b'extra').bytes()
    elif extra_push is not None:raise ValueError('extra_push')
    tx.vin[0].script_sig=raw
    if extra_parent is not None:
        extra_pub=compressed(point(extra_parent['key']))
        extra_script=p2pkh(extra_pub)
        require(extra_script==extra_parent['script'],'extra input script identity')
        extra_digest=TX.sha256d(bip143(tx,extra_script,extra_parent['value'],1))
        extra_sig=sign_child(extra_parent['key'],extra_digest,0x41)
        require(EC.verify(EC.parse_pubkey(extra_pub),int.from_bytes(extra_digest,'big'),extra_sig[:-1]),'valid second input signature')
        tx.vin[1].script_sig=Script().data(extra_sig).data(extra_pub).bytes()
    return tx,prev

def p2pkh(pub):
    h=hashlib.new('ripemd160',hashlib.sha256(pub).digest()).digest()
    return bytes([V.OP_DUP,V.OP_HASH160,20])+h+bytes([V.OP_EQUALVERIFY,V.OP_CHECKSIG])

def prove_no_return(script):
    pc=0
    while pc<len(script):
        ok,op,_,pc=V.get_op(script,pc);require(ok,"truncated script")
        require(op!=V.OP_RETURN,"OP_RETURN forbidden")

def txid(tx):return TX.txid(tx)[::-1].hex()

def model_verify(t,prev,actual_amount):
    # Independent local preflight; not a BSV or BTC node.
    import script_model_ctx as S
    def oldnum(b):
        p=0;out=bytearray();m={v:k for k,v in CH.MAP_015_TO_CHRONICLE.items()}
        while p<len(b):
            start=p;ok,op,_v,p=V.get_op(b,p)
            if not ok:raise ValueError("truncated")
            out+=bytes([m[op]]) if op in m else b[start:p]
        return bytes(out)
    def check(sig,pub):
        if not sig or sig[-1] not in (0x41,SIGTYPE):return False
        pt=EC.parse_pubkey(pub)
        if pt is None:return False
        h=TX.signature_hash(prev,t,0,SIGTYPE) if sig[-1]==SIGTYPE else TX.sha256d(bip143(t,prev,actual_amount))
        return EC.verify(pt,int.from_bytes(h,'big'),sig[:-1])
    try:
        ok,stack,alt=S.eval_script(t.vin[0].script_sig)
        if alt or not ok:return False
        ok,st,alt=S.eval_script(oldnum(prev),initial_stack=stack,checksig=check)
        return bool(ok and not alt)
    except (V.ScriptException,S.ScriptException,V.NotModelled,S.NotModelled,ValueError,IndexError,OverflowError):return False

def offline(out):
    brc42_vector()
    signer=RabinSigner();a,b=random_scalar(),random_scalar();sp=point(a);rp=point(b)
    tm=CV.counter_machine();state=(b"",b"",b"0",tm.q0);amount=100000000
    code=build_code(tm,signer.n,compressed(point(random_scalar())))
    prove_no_return(code)
    parent='11'*32;vout=0;rows=[];keys=set()
    def event(label,price,**opts):
        op=bytes.fromhex(parent)[::-1]+struct.pack("<I",vout)
        r=report_for(signer,a,rp,op,price);require(r.validate(signer.n),"invalid test report")
        nxt=tm.step(state);na=amount-FEE
        if opts.pop('wrong_state',False):nxt=state
        if opts.pop('wrong_tape',False):nxt=(nxt[0]+b'1',nxt[1],nxt[2],nxt[3])
        if opts.pop('wrong_value',False):na=1
        if opts.pop('zero_value',False):na=0
        if opts.pop('domain_substitution',False):
            sig,pad=signer.sign(b'WRONG-DOMAIN'+op+price.to_bytes(8,'little')+r.pub);r=SignedReport(price,sig,pad,r.pub,op)
        if opts.pop('wrong_issuer',False):
            other=RabinSigner();sig,pad=other.sign(message(op,price,r.pub));r=SignedReport(price,sig,pad,r.pub,op)
        if opts.pop('invalid_signature',False):r=SignedReport(price,(r.sig+1)%signer.n,r.pad,r.pub,op)
        if opts.pop('high_suffix',False):opts['raw_price_bytes']=price.to_bytes(8,'little')+b'\x01'
        if opts.pop('replay',False):
            wrongop=b'\x22'*36;sig,pad=signer.sign(message(wrongop,price,r.pub));r=SignedReport(price,sig,pad,r.pub,wrongop)
        if opts.pop('forged',False):r=SignedReport(r.price,0,int.from_bytes(hashlib.sha256(message(op,r.price,r.pub)).digest(),'little'),r.pub,op)
        t,prev=candidate(parent,vout,state,amount,nxt,na,code,r,b,sp,**opts)
        ok=model_verify(t,prev,amount)
        row={"label":label,"expected":label.startswith("advance"),"accepted_model":ok,"raw":TX.ser_tx(t).hex(),"txid":txid(t),"report_price":price,"rabin_signature":str(r.sig),"padding":r.pad,"report_outpoint":r.outpoint.hex(),"event_invoice":invoice(op),"event_public_key":r.pub.hex(),"prev_script_sha256":hashlib.sha256(prev).hexdigest(),"next_script_sha256":hashlib.sha256(t.vout[0].spk).hexdigest(),"input_value":amount,"output_value":na}
        rows.append(row)
        require(ok==row["expected"],f"unexpected model {label} {ok}")
        return t,r,nxt,na
    for i in range(8):
        t,r,nxt,na=event("advance-"+str(i),55001+i,**({"sequence":0xfffffffe,"locktime":1} if i==0 else {}))
        require(r.pub not in keys,"BRC42 event key reused");keys.add(r.pub)
        parent=txid(t);state=nxt;amount=na
    for lbl,price,k in [("threshold-low",49999,{}),("threshold-equal",50000,{}),("wrong-state",55001,{"wrong_state":True}),("wrong-tape",55001,{"wrong_tape":True}),("wrong-value",55001,{"wrong_value":True}),("zero-value",55001,{"zero_value":True}),("wrong-child-signature",55001,{"wrong_child":True}),("substitute-valid-child",55001,{"alternate_child":True}),("wrong-domain",55001,{"domain_substitution":True}),("wrong-issuer",55001,{"wrong_issuer":True}),("invalid-rabin-signature",55001,{"invalid_signature":True}),("price-high-suffix",49999,{"high_suffix":True}),("report-replay",55001,{"replay":True}),("tampered-aux",55001,{"tamper_aux":True}),("oversize-padding-forgery",55001,{"forged":True}),("extra-input",55001,{"extra_input":True}),("extra-output",55001,{"extra_output":True}),("substituted-code",55001,{"wrong_code":b'\x51'}),("prepended-extra-item",55001,{"extra_push":"prepend"}),("appended-extra-item",55001,{"extra_push":"append"})]:
        event(lbl,price,**k)
    result={"scope":"offline separate-evaluation transaction-signature model preflight, NOT actual BSV/BTC consensus; finite 8 transitions and negative checks, no real funds","brc42_official_public_private_vectors":True,"code_hex":code.hex(),"code_sha256":hashlib.sha256(code).hexdigest(),"code_bytes":len(code),"rows":rows,"distinct_event_keys":len(keys),"signed_report_domain":DOMAIN.hex(),"oracle_modulus":str(signer.n),"rabin_key_backend":signer.backend,"true":sum(r["accepted_model"] for r in rows),"false":sum(not r["accepted_model"] for r in rows)}
    Path(out).write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in {"code_hex","rows"}},indent=2))

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest="mode",required=True)
    a=sub.add_parser("offline");a.add_argument("--out",required=True)
    n=sub.add_parser("node");n.add_argument("--chain",choices=["bsv","btc"],required=True);n.add_argument("--port",type=int,required=True);n.add_argument("--out",required=True)
    d=sub.add_parser("dual");d.add_argument("--bsv-port",type=int,required=True);d.add_argument("--btc-port",type=int,required=True);d.add_argument("--outdir",required=True)
    args=p.parse_args()
    if args.mode=="offline":offline(args.out)
    elif args.mode=="node":
        import node_runtime
        node_runtime.run(args.chain,args.port,args.out)
    else:
        import node_runtime
        node_runtime.dual(args.bsv_port,args.btc_port,args.outdir)

if __name__=="__main__":main()

