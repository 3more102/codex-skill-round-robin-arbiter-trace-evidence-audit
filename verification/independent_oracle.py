import json, tempfile, subprocess, sys
from pathlib import Path
from collections import Counter
import random
script=sys.argv[1]
fields=['rows','accepted','idle_rows','grant_errors','accept_errors','pointer_errors','missing_pointer_witnesses','unresolved_priority_rows']
def choose(mask,n,p):
 if p is None:return None
 requests=[i for i in range(n) if (mask>>i)&1]
 return min(requests,key=lambda i:(i-p)%n) if requests else None
def ref(case,claims):
 n=case['num_requesters'];p=case['initial_pointer'];counts=dict.fromkeys(fields,0);outs=[]
 for r in case['rows']:
  step,m,g,a,w=r['step'],r['request_mask'],r['grant'],r['accepted'],r.get('pointer_after')
  req={i for i in range(n) if m&(1<<i)};old=p;expected=choose(m,n,p);legal=(g in req) if g is not None else not req
  priority=None if old is None else g==expected
  accepted_ok=(not a) or (g in req)
  if a:p=(g+1)%n if old is not None and accepted_ok else None
  ok=None if w is None else False if w not in range(n) else None if p is None else w==p
  vals=(1,int(a),int(not req),int(not legal or priority is False),int(not accepted_ok),int(ok is False),int(w is None),int(old is None))
  for f,v in zip(fields,vals):counts[f]+=v
  outs.append(dict(step=step,request_mask=m,grant=g,accepted=a,pointer_before=old,expected_grant=expected,grant_legal=legal,priority_valid=priority,accepted_valid=accepted_ok,expected_pointer_after=p,observed_pointer_after=w,pointer_valid=ok))
 missing=[f for f in fields if f not in claims]
 bad=[{'field':f,'claimed':claims[f],'observed':counts[f]} for f in fields if f in claims and claims[f]!=counts[f]]
 status='FAIL' if bad or any(counts[f] for f in fields[3:6]) else 'REVIEW' if missing or not outs or counts['missing_pointer_witnesses'] or counts['unresolved_priority_rows'] else 'PASS'
 return dict(id=case['id'],num_requesters=n,initial_pointer=case['initial_pointer'],counts=counts,rows=outs,missing_claims=missing,contradictions=bad,status=status)
rng=random.Random(408);results=[];totals=Counter()
with tempfile.TemporaryDirectory() as td:
 path=Path(td)/'trace.json'
 for k in range(240):
  n=([2,3,7,16,31,64,127,128])[k%8];p=(k*7+1)%n;init=p;rows=[]
  mode=k%6
  for j in range(7):
   m=0 if j==0 else rng.getrandbits(n) | (1<<(j%n))
   g=choose(m,n,p);a=(g is not None and j%2==1)
   if mode==2 and j==2:g=(g+n)%n if g is None else n  # illegal non-accepted grant
   if mode==3 and j==3:g=None;a=True                 # illegal accepted grant, unknown downstream
   old=p
   if a:p=(g+1)%n if p is not None and g is not None and 0<=g<n and m&(1<<g) else None
   w=p
   if mode==1 and j==2:w=None
   if mode==4 and j==4:w=(p+1)%n
   rows.append(dict(step=500+k*10+j,request_mask=m,grant=g,accepted=a,pointer_after=w))
  case={'id':f'Case{k}','num_requesters':n,'initial_pointer':init,'rows':rows}
  claims=ref(case,{})['counts'].copy()
  if mode==5:claims['accepted']+=1
  case['claims']=claims
  e=ref(case,claims);report={'schema_version':1,'status':e['status'],'cases':[e]}
  path.write_text(json.dumps({'schema_version':1,'cases':[case]}))
  a=subprocess.run([sys.executable,script,str(path)],capture_output=True);b=subprocess.run([sys.executable,script,str(path)],capture_output=True)
  assert a.returncode==b.returncode=={'PASS':0,'FAIL':1,'REVIEW':2}[e['status']] and a.stdout==b.stdout and json.loads(a.stdout)==report,(k,a.stdout,report)
  totals[e['status']]+=1;results.append(report)
 for k in range(30):
  c={'id':'Bad','num_requesters':3,'initial_pointer':0,'rows':[{'step':0,'request_mask':1,'grant':0,'accepted':True,'pointer_after':1},{'step':2,'request_mask':1,'grant':0,'accepted':True,'pointer_after':1}]}
  if k%3==1:c['rows'][1]['step']=1;c['rows'][1]['request_mask']=8
  if k%3==2:c['rows'][1]['step']=1;c['rows'][1]['accepted']=1
  path.write_text(json.dumps({'schema_version':1,'cases':[c]}))
  a=subprocess.run([sys.executable,script,str(path)],capture_output=True);b=subprocess.run([sys.executable,script,str(path)],capture_output=True)
  assert a.returncode==b.returncode==3 and a.stdout==b.stdout and json.loads(a.stdout)['status']=='INVALID'
  totals['INVALID']+=1;results.append(json.loads(a.stdout))
print(json.dumps({'counts':dict(totals),'valid_rows':1680,'reports':results},sort_keys=True,separators=(',',':')))
