import hashlib,json,sys
from pathlib import Path
import oracle_manager as O
from node_runtime import proof_verify,rawtxid,nonpush,sha256d
from replay_offline import dser
p=Path(sys.argv[1]);b=json.loads((p/'bsv_actual.json').read_text());c=json.loads((p/'btc_actual.json').read_text())
def ck(x,m):
 if not x:raise RuntimeError(m)
n=0
for r in [b,c]:
 code=bytes.fromhex(r['code_hex']);ck(hashlib.sha256(code).hexdigest()==r['code_sha256'],'code hash');O.prove_no_return(code)
 ck(r['handcrafted_coinbase_control']['accepted'] and r['handcrafted_coinbase_control']['raw_readback_exact'],'positive native block assembler control')
 def confirm(z):
  global n
  ck(rawtxid(z['raw'])==z['txid'],'raw txid')
  ck(proof_verify(z['spv']['proof_hex'],z['txid'],z['block'])['header_inclusion_verified'],'proof')
  ck(z['active_successor_gettxout'] is not None,'active')
  n+=1
 if 'confirmed' in r['funding']:confirm(r['funding']['confirmed'])
 for row in r['rows']:
  t=dser(row['candidate_raw']);ck(rawtxid(row['candidate_raw'])==row['candidate_txid'],'candidate txid')
  ck(len(bytes.fromhex(row['candidate_raw']))==row['candidate_bytes'],'byte count')
  ck(nonpush(t.vout[0].spk)==row['candidate_nonpush_next'],'opcode count')
  ck(row['brc42_sender_child']==row['brc42_recipient_child'],'derived pair recorded')
  if row['confirmed_state_transition']:
   confirm(row['confirmed'])
   ck(len(t.vin)==len(t.vout)==1,'one transition')
   ck(row['fee_satoshis_for_one_input']==row['input_value']-t.vout[0].value,'fee')
   O.prove_no_return(t.vout[0].spk)
  else:ck(row['policy']['error'] is not None and not row['consensus']['accepted'],'negative native evidence')
 if 'final_successor' in r:ck(r['final_successor']['gettxout'] is not None,'final active')
ck(b['code_hex']==c['code_hex'],'same exact code')
ck(b['complete'] and sum(x['confirmed_state_transition'] for x in b['rows'])==8,'eight state steps')
ck(b['distinct_confirmed_event_keys']==8 and b['peers_after']==0,'key/peer')
ctl=b['exact_report_original_parent_control'];confirm(ctl['confirmed'])
for x in b['misfunded_control']['cases']:ck(not x['consensus']['accepted'],'misfunded')
for k in ('conflicting_reports','hypothetical_parent_child'):ck(not b[k]['consensus']['accepted'],'conflict')
print(json.dumps({'confirmed_proofs_rechecked':n,'bsv_main_confirmations':sum(bool(x['confirmed_state_transition']) for x in b['rows']),'bsv_main_refusals':sum(not x['confirmed_state_transition'] for x in b['rows']),'correct_parent_control_confirmed':True,'btc_rows':len(c['rows']),'btc_funding_confirmed':'confirmed' in c['funding'],'same_code_sha256':b['code_sha256'],'no_public_chain_claim':True},indent=2))