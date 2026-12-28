#!/usr/bin/env python3
"""Exact read-only cyclic round-robin arbiter observation audit."""
import argparse
import json
import os
import re
import stat
import sys

MAX_BYTES=1<<20
MAX_ROWS=4096
MAX_VALUE=10**39-1
IDENTIFIER=re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}")
CLAIMS=("rows","accepted","idle_rows","grant_errors","accept_errors","pointer_errors",
        "missing_pointer_witnesses","unresolved_priority_rows")
EXIT={"PASS":0,"FAIL":1,"REVIEW":2}
LEVEL={"PASS":0,"REVIEW":1,"FAIL":2}


class Invalid(ValueError):
    pass


def fingerprint(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def read_stable(path):
    if os.name!="posix" or not hasattr(os,"O_NOFOLLOW") or not hasattr(os,"O_NONBLOCK"):
        raise Invalid("POSIX no-follow/nonblocking read required")
    before=os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size>MAX_BYTES:
        raise Invalid("not a bounded regular file")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        opened=os.fstat(fd)
        if fingerprint(before)!=fingerprint(opened):
            raise Invalid("file changed before open")
        chunks=[]
        remaining=MAX_BYTES+1
        while remaining:
            chunk=os.read(fd,min(remaining,65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining-=len(chunk)
        raw=b"".join(chunks)
        after=os.fstat(fd)
        final=os.lstat(path)
        if (fingerprint(opened)!=fingerprint(after) or
                fingerprint(after)!=fingerprint(final) or len(raw)!=opened.st_size):
            raise Invalid("file changed during read")
        if len(raw)>MAX_BYTES:
            raise Invalid("oversized input")
        return raw
    finally:
        os.close(fd)


def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out:
            raise Invalid(f"duplicate JSON key: {k!r}")
        out[k]=v
    return out


def integer(s):
    if len(s.lstrip("-"))>39:
        raise Invalid("oversized integer token")
    return int(s)


def forbidden(s):
    raise Invalid(f"unsupported JSON number: {s[:32]!r}")


def decode(raw):
    try:
        return json.loads(raw.decode("utf-8"),object_pairs_hook=unique_pairs,
                          parse_int=integer,parse_float=forbidden,parse_constant=forbidden)
    except (UnicodeError,json.JSONDecodeError,RecursionError) as exc:
        raise Invalid("invalid UTF-8/JSON") from exc


def exact(obj,required,optional=()):
    if type(obj) is not dict or not set(required)<=obj.keys()<=set(required)|set(optional):
        raise Invalid("object fields do not match schema")


def bounded_int(value,lo,hi):
    if type(value) is not int or not lo<=value<=hi:
        raise Invalid("expected bounded integer")
    return value


def observed_int(value):
    return None if value is None else bounded_int(value,-MAX_VALUE,MAX_VALUE)


def cyclic_grant(mask,n,pointer):
    # Scan in the explicitly specified order, never assuming a stalled grant.
    for offset in range(n):
        index=(pointer+offset)%n
        if mask & (1<<index):
            return index
    return None


def audit(document):
    exact(document,("schema_version","cases"))
    if type(document["schema_version"]) is not int or document["schema_version"]!=1:
        raise Invalid("schema_version must be integer 1")
    cases=document["cases"]
    if type(cases) is not list or not 1<=len(cases)<=128:
        raise Invalid("cases must contain 1–128 entries")
    seen=set()
    total=0
    reports=[]
    for case in cases:
        exact(case,("id","num_requesters","initial_pointer","rows"),("claims",))
        name=case["id"]
        if type(name) is not str or not IDENTIFIER.fullmatch(name) or name in seen:
            raise Invalid("invalid or duplicate case id")
        seen.add(name)
        n=bounded_int(case["num_requesters"],1,128)
        initial=bounded_int(case["initial_pointer"],0,n-1)
        rows=case["rows"]
        if type(rows) is not list or total+len(rows)>MAX_ROWS:
            raise Invalid("row bound exceeded")
        total+=len(rows)
        claims=case.get("claims",{})
        exact(claims,(),CLAIMS)
        for v in claims.values():
            bounded_int(v,0,MAX_ROWS)
        counts={k:0 for k in CLAIMS}
        counts["rows"]=len(rows)
        report_rows=[]
        previous_step=None
        pointer=initial
        for row in rows:
            exact(row,("step","request_mask","grant","accepted"),("pointer_after",))
            step=bounded_int(row["step"],0,10**9)
            if previous_step is not None and step!=previous_step+1:
                raise Invalid("steps must be consecutive in supplied order")
            previous_step=step
            mask=bounded_int(row["request_mask"],0,(1<<n)-1)
            grant=observed_int(row["grant"])
            accepted=row["accepted"]
            if type(accepted) is not bool:
                raise Invalid("accepted must be Boolean")
            observed_pointer=observed_int(row.get("pointer_after"))
            before=pointer
            expected=cyclic_grant(mask,n,before) if before is not None else None
            legal=mask==0 if grant is None else 0<=grant<n and bool(mask&(1<<grant))
            priority=grant==expected if before is not None else None
            accepted_valid=not accepted or (grant is not None and legal)
            if accepted:
                pointer=(grant+1)%n if before is not None and accepted_valid else None
            if observed_pointer is None:
                pointer_valid=None
            elif not 0<=observed_pointer<n:
                pointer_valid=False
            elif pointer is None:
                pointer_valid=None
            else:
                pointer_valid=observed_pointer==pointer
            counts["accepted"]+=accepted
            counts["idle_rows"]+=mask==0
            counts["grant_errors"]+=not legal or priority is False
            counts["accept_errors"]+=not accepted_valid
            counts["pointer_errors"]+=pointer_valid is False
            counts["missing_pointer_witnesses"]+=observed_pointer is None
            counts["unresolved_priority_rows"]+=before is None
            report_rows.append(dict(step=step,request_mask=mask,grant=grant,accepted=accepted,
                                    pointer_before=before,expected_grant=expected,grant_legal=legal,
                                    priority_valid=priority,accepted_valid=accepted_valid,
                                    expected_pointer_after=pointer,observed_pointer_after=observed_pointer,
                                    pointer_valid=pointer_valid))
        missing=[k for k in CLAIMS if k not in claims]
        contradictions=[dict(field=k,claimed=claims[k],observed=counts[k])
                        for k in CLAIMS if k in claims and claims[k]!=counts[k]]
        failed=any(counts[k] for k in ("grant_errors","accept_errors","pointer_errors")) or bool(contradictions)
        review=(not rows or bool(missing) or counts["missing_pointer_witnesses"]>0 or
                counts["unresolved_priority_rows"]>0)
        status="FAIL" if failed else "REVIEW" if review else "PASS"
        reports.append(dict(id=name,num_requesters=n,initial_pointer=initial,counts=counts,
                            rows=report_rows,missing_claims=missing,contradictions=contradictions,status=status))
    return dict(schema_version=1,status=max((p["status"] for p in reports),key=LEVEL.get),cases=reports)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence")
    args=parser.parse_args()
    try:
        out=audit(decode(read_stable(args.evidence)))
    except (Invalid,OSError) as exc:
        print(json.dumps({"status":"INVALID","error":str(exc)},sort_keys=True))
        return 3
    print(json.dumps(out,sort_keys=True,indent=2))
    return EXIT[out["status"]]


if __name__=="__main__":
    sys.exit(main())
