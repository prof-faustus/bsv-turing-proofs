"""Replay archived synthetic Script/model transactions and independent SPV parser fixture."""
import json,struct,hashlib,sys
from pathlib import Path
import oracle_manager as O
from oracle_manager import TX,V,CV,require
from node_runtime import proof_verify,target,sha256d
def dser(raw):
    b=bytes.fromhex(raw);p=0
    def take(n):
        nonlocal p
        require(p+n<=len(b),"truncated raw")
        x=b[p:p+n];p+=n;return x
    def compact():
        x=take(1)[0]
        if x<253:return x
        return int.from_bytes(take({253:2,254:4,255:8}[x]),"little")
    ver=struct.unpack("<i",take(4))[0];ins=[]
    for _ in range(compact()):
        h=take(32);n=int.from_bytes(take(4),"little");s=take(compact());seq=int.from_bytes(take(4),"little");ins.append(TX.TxIn(h,n,s,seq))
    outs=[]
    for _ in range(compact()):
        val=struct.unpack("<q",take(8))[0];s=take(compact());outs.append(TX.TxOut(val,s))
    lt=int.from_bytes(take(4),"little");require(p==len(b),"trailing transaction bytes")
    t=TX.Tx(ver,ins,outs,lt);require(TX.ser_tx(t)==b,"transaction inverse")
    return t
def replay(path):
    d=json.loads(Path(path).read_text());tm=CV.counter_machine();state=(b"",b"",b"0",tm.q0);amount=100000000
    code=bytes.fromhex(d["code_hex"]);require(hashlib.sha256(code).hexdigest()==d["code_sha256"],"code digest")
    O.prove_no_return(code);parent="11"*32;keys=set()
    pos=neg=0
    for r in d["rows"]:
        t=dser(r["raw"]);prev=O.lock(state,amount,code)
        require(O.txid(t)==r["txid"] and hashlib.sha256(prev).hexdigest()==r["prev_script_sha256"],"raw identity")
        require(hashlib.sha256(t.vout[0].spk).hexdigest()==r["next_script_sha256"],"successor bytes")
        require(t.vin[0].prev_hash[::-1].hex()==parent and t.vin[0].prev_n==0,"parent relation")
        actual=O.model_verify(t,prev,amount);require(actual==r["expected"]==r["accepted_model"],r["label"])
        if actual:
            pos+=1;nxt=tm.step(state);amount-=O.FEE
            require(t.vout[0].value==amount and t.vout[0].spk==O.lock(nxt,amount,code) and len(t.vin)==len(t.vout)==1,"successor invariant")
            pub=bytes.fromhex(r["event_public_key"]);op=bytes.fromhex(r["report_outpoint"])
            require(r["event_invoice"]==O.invoice(op) and op==TX.ser_outpoint(t.vin[0]),"report outpoint")
            rr=O.SignedReport(r["report_price"],int(r["rabin_signature"]),int(r["padding"]),pub,op)
            require(rr.validate(int(d["oracle_modulus"])) and rr.price>O.THRESHOLD and pub not in keys,"report signature/key uniqueness")
            keys.add(pub);parent=O.txid(t);state=nxt
        else:neg+=1
    require(pos==d["true"] and neg==d["false"] and len(keys)==pos,"counts")
    return {"archived_synthetic_model_replay":True,"positive":pos,"negative":neg,"unique_event_keys":len(keys),"actual_stock_node":False}
def proof_fixture():
    left=sha256d(b"synthetic-left");right=sha256d(b"synthetic-right");root=sha256d(left+right);bits=0x207fffff
    p=struct.pack("<I",1)+b"\0"*32+root+struct.pack("<II",1700000000,bits)
    for n in range(100):
        h=p+struct.pack("<I",n)
        if int.from_bytes(sha256d(h),"little")<=target(bits):break
    else:raise RuntimeError("PoW fixture")
    proof=h+struct.pack("<I",2)+b"\x02"+left+right+b"\x01\x05"
    tid=right[::-1].hex();bid=sha256d(h)[::-1].hex()
    require(proof_verify(proof.hex(),tid,bid)["header_inclusion_verified"],"proof positive")
    for raw,tx,block in [(proof[:85]+bytes([proof[85]^1])+proof[86:],tid,bid),(proof.hex(),left[::-1].hex(),bid),(proof.hex(),tid,"00"*32)]:
        if isinstance(raw,bytes):raw=raw.hex()
        try:proof_verify(raw,tx,block)
        except (ValueError,RuntimeError,IndexError,struct.error):pass
        else:raise RuntimeError("tampered proof accepted")
    return {"synthetic_merkle_fixture_pass":True,"rejected_tamper_controls":3,"actual_stock_node_proof":False}
if __name__=="__main__":
    r={"replay":replay(sys.argv[1]),"spv_fixture":proof_fixture()};print(json.dumps(r,indent=2))

