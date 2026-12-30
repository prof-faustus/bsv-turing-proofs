from pathlib import Path
import hashlib,json
p=Path('/tmp/p235_oracle_v001')
old=(p/'vendor/script015_v01.py').read_text(encoding='utf8')
g=[
("def eval_script(script, trace=None):","def eval_script(script, trace=None, initial_stack=None, checksig=None):"),
("stack, altstack, vfExec = [], [], []","stack, altstack, vfExec = list(initial_stack or []), [], []"),
("""            elif opcode in (OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG,
                            OP_CHECKMULTISIGVERIFY):
                raise NotModelled(NAME[opcode])""",
"""            elif opcode in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
                if len(stack)<2 or checksig is None:
                    return False,stack,altstack
                pub=stack.pop();sig=stack.pop()
                verdict=bool(checksig(sig,pub))
                if opcode==OP_CHECKSIGVERIFY:
                    if not verdict:return False,stack,altstack
                else:stack.append(VCH_TRUE if verdict else VCH_FALSE)
            elif opcode in (OP_CHECKMULTISIG,OP_CHECKMULTISIGVERIFY):
                raise NotModelled(NAME[opcode])"""),
("if nBegin < 0 or nEnd < nBegin:","if nBegin < 0 or nEnd < nBegin or nBegin >= len(v) or nEnd > len(v):")]
s=old
for a,b in g:
 assert s.count(a)==1,(a,s.count(a))
 s=s.replace(a,b)
back=s
for a,b in g[::-1]:assert back.count(b)==1;back=back.replace(b,a)
assert back==old
(p/'script_model_ctx.py').write_text(s,encoding='utf8')
(p/'model_guard.json').write_text(json.dumps({'origin':'DS7 native/script015_v01.py; original untouched','source_sha':hashlib.sha256(old.encode()).hexdigest(),'derived_sha':hashlib.sha256(s.encode()).hexdigest(),'full_inverse':True,'source_guards':g,'scope':'independent local transaction-signature check and separate evaluation preflight; NOT stock BSV or BTC consensus'},indent=2))

