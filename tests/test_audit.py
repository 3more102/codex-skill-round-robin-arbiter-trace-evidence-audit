"""Native CLI tests with independent sorted-request-distance oracle."""
import importlib.util
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

CLI=Path(__file__).resolve().parents[1]/".agents/skills/round-robin-arbiter-trace-evidence-audit/scripts/audit.py"
spec=importlib.util.spec_from_file_location("helper",CLI)
helper=importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
CLAIMS=("rows","accepted","idle_rows","grant_errors","accept_errors","pointer_errors",
        "missing_pointer_witnesses","unresolved_priority_rows")


def oracle(n,initial,rows):
    pointer=initial;reports=[];counts={k:0 for k in CLAIMS};counts["rows"]=len(rows)
    for row in rows:
        reqs=[i for i,c in enumerate(reversed(f"{row['request_mask']:0{n}b}")) if c=="1"]
        before=pointer
        expected=min(reqs,key=lambda i:(i-before)%n) if reqs and before is not None else None
        g=row["grant"]; accepted=row["accepted"]; witness=row.get("pointer_after")
        legal=(g in reqs) if reqs else g is None
        priority=(g==expected) if before is not None else None
        av=(not accepted or (g is not None and legal))
        if accepted:
            pointer=(g+1 if g<n-1 else 0) if before is not None and av else None
        pv=(False if witness is not None and witness not in range(n) else
            None if witness is None or pointer is None else pointer==witness)
        counts["accepted"]+=accepted;counts["idle_rows"]+=not reqs
        counts["grant_errors"]+=not legal or priority is False
        counts["accept_errors"]+=not av;counts["pointer_errors"]+=pv is False
        counts["missing_pointer_witnesses"]+=witness is None
        counts["unresolved_priority_rows"]+=before is None
        reports.append(dict(step=row["step"],request_mask=row["request_mask"],grant=g,
            accepted=accepted,pointer_before=before,expected_grant=expected,grant_legal=legal,
            priority_valid=priority,accepted_valid=av,expected_pointer_after=pointer,
            observed_pointer_after=witness,pointer_valid=pv))
    return counts,reports


def case(n=3,initial=2,rows=None,name="p",claim=True):
    if rows is None:
        rows=[dict(step=10,request_mask=3,grant=0,accepted=True,pointer_after=1),
              dict(step=11,request_mask=6,grant=1,accepted=False,pointer_after=1),
              dict(step=12,request_mask=4,grant=2,accepted=True,pointer_after=0)]
    p=dict(id=name,num_requesters=n,initial_pointer=initial,rows=rows)
    if claim:p["claims"]=oracle(n,initial,rows)[0]
    return p


def doc(*cases):return dict(schema_version=1,cases=list(cases or (case(),)))


class AuditTest(unittest.TestCase):
    def invoke(self,value=None,raw=None):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/"input"
            p.write_bytes(raw if raw is not None else json.dumps(value).encode())
            cp=subprocess.run([sys.executable,str(CLI),str(p)],capture_output=True,text=True,timeout=5)
            self.assertEqual(cp.stderr,"")
            return cp.returncode,json.loads(cp.stdout)

    def invalid(self,value=None,raw=None):
        rc,out=self.invoke(value,raw)
        self.assertEqual((rc,out["status"]),(3,"INVALID"))

    def test_complete_pass(self):
        rc,out=self.invoke(doc())
        self.assertEqual((rc,[p["expected_pointer_after"] for p in out["cases"][0]["rows"]]),(0,[1,1,0]))

    def test_idle_hold(self):
        self.assertEqual(self.invoke(doc(case(rows=[dict(step=0,request_mask=0,grant=None,accepted=False,pointer_after=2)])))[0],0)

    def test_one_requester_wrap(self):
        self.assertEqual(self.invoke(doc(case(1,0,[dict(step=0,request_mask=1,grant=0,accepted=True,pointer_after=0)])))[0],0)

    def test_max_requesters(self):
        self.assertEqual(self.invoke(doc(case(128,127,[dict(step=0,request_mask=1<<127,grant=127,accepted=True,pointer_after=0)])))[0],0)

    def test_wrong_priority_legal_actual_advance(self):
        p=case(rows=[dict(step=0,request_mask=7,grant=1,accepted=True,pointer_after=2),
                     dict(step=1,request_mask=5,grant=2,accepted=False,pointer_after=2)])
        rc,out=self.invoke(doc(p));c=out["cases"][0]
        self.assertEqual(rc,1);self.assertTrue(c["rows"][0]["grant_legal"])
        self.assertFalse(c["rows"][0]["priority_valid"])
        self.assertEqual(c["rows"][1]["pointer_before"],2)
        self.assertTrue(c["rows"][1]["priority_valid"])

    def test_wrong_unaccepted_grant_holds_pointer(self):
        p=case(rows=[dict(step=0,request_mask=7,grant=1,accepted=False,pointer_after=2),
                     dict(step=1,request_mask=7,grant=2,accepted=True,pointer_after=0)])
        rc,out=self.invoke(doc(p))
        self.assertEqual((rc,out["cases"][0]["rows"][1]["pointer_before"]),(1,2))

    def test_accept_null_idle_failure(self):
        p=case(rows=[dict(step=0,request_mask=0,grant=None,accepted=True,pointer_after=2)])
        rc,out=self.invoke(doc(p));row=out["cases"][0]["rows"][0]
        self.assertEqual(rc,1);self.assertTrue(row["grant_legal"]);self.assertFalse(row["accepted_valid"])
        self.assertIsNone(row["expected_pointer_after"])

    def test_illegal_accept_unknown_pointer_no_recovery(self):
        p=case(rows=[dict(step=0,request_mask=1,grant=1,accepted=True,pointer_after=2),
                     dict(step=1,request_mask=1,grant=0,accepted=True,pointer_after=1),
                     dict(step=2,request_mask=1,grant=0,accepted=False,pointer_after=1)])
        rc,out=self.invoke(doc(p));c=out["cases"][0]
        self.assertEqual((rc,c["counts"]["unresolved_priority_rows"]),(1,2))
        for row in c["rows"][1:]:
            self.assertIsNone(row["pointer_before"]);self.assertIsNone(row["priority_valid"])
            self.assertIsNone(row["expected_pointer_after"])

    def test_out_of_range_grant_evidence_fail(self):
        p=case(rows=[dict(step=0,request_mask=1,grant=-1,accepted=False,pointer_after=2)])
        self.assertEqual(self.invoke(doc(p))[0],1)

    def test_out_of_range_pointer_witness_fail(self):
        p=case(rows=[dict(step=0,request_mask=1,grant=0,accepted=True,pointer_after=3)])
        rc,out=self.invoke(doc(p))
        self.assertEqual((rc,out["cases"][0]["counts"]["pointer_errors"]),(1,1))

    def test_pointer_wrong_hold(self):
        p=case(rows=[dict(step=0,request_mask=1,grant=0,accepted=False,pointer_after=1)])
        self.assertEqual(self.invoke(doc(p))[1]["cases"][0]["rows"][0]["pointer_valid"],False)

    def test_missing_witness_review(self):
        p=case(rows=[dict(step=0,request_mask=1,grant=0,accepted=True)])
        self.assertEqual(self.invoke(doc(p))[0],2)

    def test_explicit_null_witness_review(self):
        p=case(rows=[dict(step=0,request_mask=1,grant=0,accepted=True,pointer_after=None)])
        self.assertEqual(self.invoke(doc(p))[0],2)

    def test_empty_rows_review(self):
        self.assertEqual(self.invoke(doc(case(rows=[])))[0],2)

    def test_missing_claim_review(self):
        rc,out=self.invoke(doc(case(claim=False)))
        self.assertEqual((rc,out["cases"][0]["missing_claims"]),(2,list(CLAIMS)))

    def test_contradiction(self):
        p=case();p["claims"]["rows"]=2
        rc,out=self.invoke(doc(p))
        self.assertEqual((rc,out["cases"][0]["contradictions"]),(1,[dict(field="rows",claimed=2,observed=3)]))

    def test_gap_invalid(self):
        p=case();p["rows"][1]["step"]+=1
        self.invalid(doc(p))

    def test_duplicate_step_invalid(self):
        p=case();p["rows"][1]["step"]=10
        self.invalid(doc(p))

    def test_aggregate_review(self):
        self.assertEqual(self.invoke(doc(case(name="a"),case(name="b",claim=False)))[0],2)

    def test_aggregate_fail(self):
        p=case(name="b");p["claims"]["rows"]=0
        self.assertEqual(self.invoke(doc(case(name="a",claim=False),p))[0],1)

    def test_seeded_independent_oracle(self):
        rng=random.Random(4007);cases=[];expected=[]
        for i in range(96):
            n=rng.randrange(1,21);initial=rng.randrange(n);pointer=initial;rows=[]
            count=0 if i%13==0 else rng.randrange(1,18)
            for j in range(count):
                reqs=[k for k in range(n) if rng.randrange(3)==0]
                mask=sum(2**k for k in reqs)
                preferred=min(reqs,key=lambda k:(k-pointer)%n) if reqs else None
                accepted=preferred is not None and rng.randrange(3)!=0
                p_after=(preferred+1)%n if accepted else pointer
                rows.append(dict(step=20+j,request_mask=mask,grant=preferred,accepted=accepted,pointer_after=p_after))
                pointer=p_after
            if rows and i%5==0:rows[0]["grant"]=-1;rows[0]["accepted"]=True
            if len(rows)>1 and i%7==0:rows[1]["pointer_after"]=n
            if len(rows)>2 and i%11==0:del rows[2]["pointer_after"]
            p=case(n,initial,rows,f"p{i}",False)
            counts,reports=oracle(n,initial,rows)
            p["claims"]=dict(counts)
            if i%17==0:del p["claims"]["rows"]
            if i%19==0:p["claims"]["accepted"]+=1
            status=("FAIL" if any(counts[k] for k in ("grant_errors","accept_errors","pointer_errors")) or i%19==0 else
                    "REVIEW" if not rows or counts["missing_pointer_witnesses"] or counts["unresolved_priority_rows"] or i%17==0 else "PASS")
            expected.append((counts,reports,status));cases.append(p)
        for start in (0,48):
            rc,out=self.invoke(doc(*cases[start:start+48]))
            self.assertEqual(rc,1)
            self.assertEqual([(p["counts"],p["rows"],p["status"]) for p in out["cases"]],expected[start:start+48])

    def test_num_requesters_invalid(self):
        p=case();p["num_requesters"]=129;self.invalid(doc(p))

    def test_initial_pointer_invalid(self):
        p=case();p["initial_pointer"]=3;self.invalid(doc(p))

    def test_request_mask_outside_domain_invalid(self):
        p=case();p["rows"][0]["request_mask"]=8;self.invalid(doc(p))

    def test_request_mask_bool_invalid(self):
        p=case();p["rows"][0]["request_mask"]=True;self.invalid(doc(p))

    def test_grant_type_invalid(self):
        for v in (True,"1",1.0):
            p=case();p["rows"][0]["grant"]=v;self.invalid(doc(p))

    def test_accepted_type_invalid(self):
        p=case();p["rows"][0]["accepted"]=1;self.invalid(doc(p))

    def test_pointer_type_invalid(self):
        p=case();p["rows"][0]["pointer_after"]=False;self.invalid(doc(p))

    def test_step_type_invalid(self):
        p=case();p["rows"][0]["step"]=False;self.invalid(doc(p))

    def test_claim_bool_invalid(self):
        p=case();p["claims"]["accepted"]=True;self.invalid(doc(p))

    def test_claim_count_bound(self):
        p=case();p["claims"]["accepted"]=4097;self.invalid(doc(p))

    def test_unknown_claim(self):
        p=case();p["claims"]["extra"]=0;self.invalid(doc(p))

    def test_null_claim(self):
        p=case();p["claims"]=None;self.invalid(doc(p))

    def test_extra_row_field(self):
        p=case();p["rows"][0]["extra"]=0;self.invalid(doc(p))

    def test_missing_required_row_field(self):
        p=case();del p["rows"][0]["grant"];self.invalid(doc(p))

    def test_duplicate_id(self):
        self.invalid(doc(case(),case()))

    def test_empty_cases(self):
        self.invalid(dict(schema_version=1,cases=[]))

    def test_case_bound(self):
        self.invalid(doc(*(case(name=f"p{i}") for i in range(129))))

    def test_row_bound(self):
        p=case();p["rows"]=[dict(step=i,request_mask=0,grant=None,accepted=False,pointer_after=0) for i in range(4097)]
        self.invalid(doc(p))

    def test_wrong_version(self):
        d=doc();d["schema_version"]=True;self.invalid(d)

    def test_duplicate_json_key(self):
        self.invalid(raw=b'{"schema_version":1,"schema_version":1}')

    def test_bad_number_tokens(self):
        for v in (b'NaN',b'Infinity',b'1.0',b'9'*40):
            self.invalid(raw=b'{"schema_version":'+v+b'}')

    def test_bad_utf8(self):
        self.invalid(raw=b'\xff')

    def test_deep_json(self):
        self.invalid(raw=b'['*2000+b']'*2000)

    def test_oversize(self):
        self.invalid(raw=b' '*((1<<20)+1))

    def test_nonregular(self):
        with tempfile.TemporaryDirectory() as directory:
            d=Path(directory);f=d/"file";f.write_text("{}")
            l=d/"link";l.symlink_to(f);q=d/"fifo";os.mkfifo(q)
            for path in (l,q,d):
                p=subprocess.run([sys.executable,str(CLI),str(path)],capture_output=True,timeout=3)
                self.assertEqual(p.returncode,3)

    def test_changed_before_open(self):
        with tempfile.TemporaryDirectory() as directory:
            f=Path(directory)/"file";f.write_text("{}");orig=os.open
            def change(path,*args):
                f.write_text('{"new":1}')
                return orig(path,*args)
            with patch.object(helper.os,"open",change):
                with self.assertRaisesRegex(helper.Invalid,"before open"):helper.read_stable(f)

    def test_changed_during_read(self):
        with tempfile.TemporaryDirectory() as directory:
            f=Path(directory)/"file";f.write_text("{}");orig=os.read;modified=False
            def change(fd,n):
                nonlocal modified
                if not modified:
                    modified=True;f.write_text('{"new":1}')
                return orig(fd,n)
            with patch.object(helper.os,"read",change):
                with self.assertRaisesRegex(helper.Invalid,"during read"):helper.read_stable(f)

    def test_replaced_final_path(self):
        with tempfile.TemporaryDirectory() as directory:
            f=Path(directory)/"file";f.write_text("{}");g=Path(directory)/"new";g.write_text("{}");orig=os.read
            def change(fd,n):
                chunk=orig(fd,n)
                if not chunk:os.replace(g,f)
                return chunk
            with patch.object(helper.os,"read",change):
                with self.assertRaisesRegex(helper.Invalid,"during read"):helper.read_stable(f)


if __name__=="__main__":unittest.main()
