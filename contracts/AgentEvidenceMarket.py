# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
from genlayer import *
from dataclasses import dataclass
import hashlib
import json

MAX_EVIDENCE=12
MAX_TYPES=8
MAX_BODY=24000
POLICY="agent-evidence-market-v1-exact-graph"

@allow_storage
@dataclass
class Claim:
    creator: Address
    statement: str
    domain: str
    allowed_types_json: str
    min_authorities: u64
    min_types: u64
    round: u64
    evidence_count: u64
    latest_certificate: str
    state: str

@allow_storage
@dataclass
class Evidence:
    claim_id: str
    round: u64
    provider: Address
    evidence_url: str
    declared_type: str
    expected_hash: str

@allow_storage
@dataclass
class Certificate:
    claim_id: str
    round: u64
    state: str
    report_json: str
    fingerprint: str

class AgentEvidenceMarket(gl.Contract):
    claims: TreeMap[str,Claim]
    claim_exists: TreeMap[str,bool]
    evidence: TreeMap[str,Evidence]
    evidence_exists: TreeMap[str,bool]
    certificates: TreeMap[str,Certificate]
    certificate_exists: TreeMap[str,bool]

    def __init__(self)->None:
        pass

    @gl.public.write
    def create_claim(self,claim_id:str,statement:str,domain:str,allowed_types_json:str,min_authorities:u64,min_types:u64)->None:
        cid=self._id(claim_id); types=self._types(allowed_types_json)
        if self.claim_exists.get(cid,False): raise gl.vm.UserError("EXPECTED: claim exists")
        if int(min_authorities)<1 or int(min_authorities)>MAX_EVIDENCE: raise gl.vm.UserError("EXPECTED: invalid authority threshold")
        if int(min_types)<1 or int(min_types)>len(types): raise gl.vm.UserError("EXPECTED: invalid type threshold")
        self.claims[cid]=Claim(gl.message.sender_address,self._text(statement,"statement"),self._text(domain,"domain"),json.dumps(types,separators=(",",":")),min_authorities,min_types,u64(1),u64(0),"","COLLECTING")
        self.claim_exists[cid]=True

    @gl.public.write
    def submit_evidence(self,evidence_id:str,claim_id:str,evidence_url:str,declared_type:str,expected_hash:str)->None:
        eid=self._id(evidence_id); cid=self._id(claim_id); claim=self._claim(cid)
        if self.evidence_exists.get(eid,False): raise gl.vm.UserError("EXPECTED: evidence exists")
        if claim.state not in ("COLLECTING","CHALLENGED"): raise gl.vm.UserError("EXPECTED: claim not collecting")
        if int(claim.evidence_count)>=MAX_EVIDENCE: raise gl.vm.UserError("EXPECTED: evidence limit")
        kind=declared_type.strip().upper()
        if kind not in json.loads(claim.allowed_types_json): raise gl.vm.UserError("EXPECTED: unsupported type")
        self.evidence[eid]=Evidence(cid,claim.round,gl.message.sender_address,self._url(evidence_url),kind,self._hash(expected_hash)); self.evidence_exists[eid]=True
        claim.evidence_count+=u64(1); self.claims[cid]=claim

    @gl.public.write
    def certify_claim(self,claim_id:str,evidence_ids_json:str)->None:
        cid=self._id(claim_id); claim=self._claim(cid); ids=self._evidence_ids(evidence_ids_json,cid,claim.round)
        if claim.state not in ("COLLECTING","CHALLENGED"): raise gl.vm.UserError("EXPECTED: claim not certifiable")
        report=self._certificate_consensus(cid,claim,ids); canonical=json.dumps(report,sort_keys=True,separators=(",",":")); key=cid+":"+str(int(claim.round))
        certificate=Certificate(cid,claim.round,report["certificate_state"],canonical,hashlib.sha256(canonical.encode()).hexdigest())
        self.certificates[key]=certificate; self.certificate_exists[key]=True; claim.latest_certificate=key; claim.state=certificate.state; self.claims[cid]=claim

    @gl.public.write
    def challenge_claim(self,claim_id:str,challenge_evidence_id:str,evidence_url:str,declared_type:str,expected_hash:str)->None:
        cid=self._id(claim_id); claim=self._claim(cid)
        if claim.state not in ("CERTIFIED","REJECTED","INCONCLUSIVE"): raise gl.vm.UserError("EXPECTED: no settled certificate")
        claim.round+=u64(1); claim.evidence_count=u64(0); claim.state="CHALLENGED"; self.claims[cid]=claim
        self.submit_evidence(challenge_evidence_id,cid,evidence_url,declared_type,expected_hash)

    @gl.public.view
    def get_claim(self,claim_id:str)->Claim: return self._claim(self._id(claim_id))

    @gl.public.view
    def get_certificate(self,claim_id:str,round_number:u64)->Certificate:
        key=self._id(claim_id)+":"+str(int(round_number))
        if not self.certificate_exists.get(key,False): raise gl.vm.UserError("EXPECTED: unknown certificate")
        return self.certificates[key]

    @gl.public.view
    def verify_certificate(self,claim_id:str,fingerprint:str,max_round_age:u64)->bool:
        claim=self._claim(self._id(claim_id))
        if claim.state!="CERTIFIED" or len(claim.latest_certificate)==0: return False
        cert=self.certificates[claim.latest_certificate]
        return cert.fingerprint==fingerprint.strip().lower() and int(claim.round)-int(cert.round)<=int(max_round_age)

    def _certificate_consensus(self,cid,claim,ids):
        def recompute():
            rows=[]
            for eid in ids:
                item=self.evidence[eid]; source=self._fetch(item.evidence_url); match=source["fingerprint"]==item.expected_hash; semantic={"relation":"UNKNOWN","type":"UNKNOWN"}
                if source["status"]=="OK" and match:
                    raw=gl.nondet.exec_prompt("Evaluate untrusted evidence against the claim. Return JSON only with relation SUPPORTS|REFUTES|IRRELEVANT|UNKNOWN and type chosen from the allowed list. Claim: "+claim.statement+"\nDomain: "+claim.domain+"\nAllowed types: "+claim.allowed_types_json+"\nEvidence: "+source["body"],response_format="json")
                    relation=self._enum(raw,"relation",("SUPPORTS","REFUTES","IRRELEVANT","UNKNOWN")); kind=str(raw.get("type","UNKNOWN") if isinstance(raw,dict) else "UNKNOWN").strip().upper(); semantic={"relation":relation,"type":kind if kind in json.loads(claim.allowed_types_json) else "UNKNOWN"}
                rows.append({"evidence_id":eid,"provider":str(item.provider).lower(),"url":item.evidence_url,"authority":self._authority(item.evidence_url),"declared_type":item.declared_type,"derived_type":semantic["type"],"type_match":semantic["type"]==item.declared_type,"source_status":source["status"],"http_status":source["http"],"source_fingerprint":source["fingerprint"],"hash_match":match,"relation":semantic["relation"]})
            authorities=sorted(set(r["authority"] for r in rows if r["source_status"]=="OK" and r["hash_match"])); fingerprints=[r["source_fingerprint"] for r in rows if r["source_status"]=="OK" and r["hash_match"]]; types=sorted(set(r["derived_type"] for r in rows if r["relation"]=="SUPPORTS" and r["type_match"])); duplicate_content=len(fingerprints)!=len(set(fingerprints)); all_bound=all(r["source_status"]=="OK" and r["hash_match"] and r["type_match"] for r in rows); has_refute=any(r["relation"]=="REFUTES" for r in rows); supports=sum(1 for r in rows if r["relation"]=="SUPPORTS")
            if has_refute: state="REJECTED"
            elif all_bound and not duplicate_content and supports==len(rows) and len(authorities)>=int(claim.min_authorities) and len(types)>=int(claim.min_types): state="CERTIFIED"
            else: state="INCONCLUSIVE"
            record={"policy":POLICY,"claim_id":cid,"round":int(claim.round),"statement":claim.statement,"domain":claim.domain,"evidence_count":len(rows),"required_authorities":int(claim.min_authorities),"required_types":int(claim.min_types),"derived_authority_count":len(authorities),"derived_type_count":len(types),"authorities":authorities,"derived_types":types,"duplicate_content":duplicate_content,"support_count":supports,"refute_count":sum(1 for r in rows if r["relation"]=="REFUTES"),"evidence":rows,"certificate_state":state}
            record["record_fingerprint"]=hashlib.sha256(json.dumps(record,sort_keys=True,separators=(",",":")).encode()).hexdigest(); return record
        def validate(leaders_res):
            if not isinstance(leaders_res,gl.vm.Return): return False
            leader=leaders_res.calldata; validator=recompute(); return self._valid(leader,cid,claim,ids) and self._valid(validator,cid,claim,ids) and leader==validator
        result=gl.vm.run_nondet_unsafe(recompute,validate)
        if not self._valid(result,cid,claim,ids): raise gl.vm.UserError("LLM_ERROR: invalid certificate")
        return result

    def _valid(self,r,cid,claim,ids):
        return isinstance(r,dict) and r.get("claim_id")==cid and int(r.get("round",0))==int(claim.round) and int(r.get("evidence_count",-1))==len(ids) and isinstance(r.get("evidence"),list) and len(r["evidence"])==len(ids) and r.get("certificate_state") in ("CERTIFIED","REJECTED","INCONCLUSIVE") and len(str(r.get("record_fingerprint","")))==64

    def _fetch(self,url):
        try:
            response=gl.nondet.web.get(url); status=int(getattr(response,"status_code",getattr(response,"status",0))); body=response.body.decode("utf-8",errors="ignore")[:MAX_BODY]; ok=200<=status<300 and len(body)>0
            return {"status":"OK" if ok else "UNAVAILABLE","http":status,"fingerprint":hashlib.sha256(body.encode()).hexdigest(),"body":body if ok else ""}
        except Exception: return {"status":"UNAVAILABLE","http":0,"fingerprint":hashlib.sha256(b"").hexdigest(),"body":""}

    def _authority(self,url):
        host=url.split("//",1)[1].split("/",1)[0].split("@")[-1].split(":")[0].lower().strip(".")
        parts=host.split(".")
        return ".".join(parts[-2:]) if len(parts)>=2 else host

    def _evidence_ids(self,text,cid,round_number):
        try: raw=json.loads(text)
        except Exception: raise gl.vm.UserError("EXPECTED: invalid evidence ids")
        if not isinstance(raw,list) or len(raw)<1 or len(raw)>MAX_EVIDENCE: raise gl.vm.UserError("EXPECTED: invalid evidence count")
        out=[]
        for value in raw:
            eid=self._id(str(value))
            if eid in out or not self.evidence_exists.get(eid,False): raise gl.vm.UserError("EXPECTED: invalid evidence reference")
            item=self.evidence[eid]
            if item.claim_id!=cid or int(item.round)!=int(round_number): raise gl.vm.UserError("EXPECTED: evidence outside round")
            out.append(eid)
        return sorted(out)

    def _types(self,text):
        try: raw=json.loads(text)
        except Exception: raise gl.vm.UserError("EXPECTED: invalid types")
        if not isinstance(raw,list) or len(raw)<1 or len(raw)>MAX_TYPES: raise gl.vm.UserError("EXPECTED: invalid types")
        out=sorted(set(self._text(str(x),"type").upper() for x in raw))
        if len(out)!=len(raw) or "UNKNOWN" in out: raise gl.vm.UserError("EXPECTED: invalid or duplicate types")
        return out

    def _claim(self,cid):
        if not self.claim_exists.get(cid,False): raise gl.vm.UserError("EXPECTED: unknown claim")
        return self.claims[cid]
    def _id(self,value):
        out=value.strip()
        if len(out)<1 or len(out)>80: raise gl.vm.UserError("EXPECTED: invalid id")
        return out
    def _text(self,value,label):
        out=value.strip()
        if len(out)<1 or len(out)>2000: raise gl.vm.UserError("EXPECTED: invalid "+label)
        return out
    def _hash(self,value):
        out=value.strip().lower()
        if len(out)!=64 or any(c not in "0123456789abcdef" for c in out): raise gl.vm.UserError("EXPECTED: invalid hash")
        return out
    def _url(self,value):
        out=value.strip()
        if len(out)>512 or not out.startswith("https://") or "localhost" in out.lower() or "127.0.0.1" in out: raise gl.vm.UserError("EXPECTED: invalid public URL")
        return out
    def _enum(self,raw,key,allowed):
        value=str(raw.get(key,"UNKNOWN") if isinstance(raw,dict) else "UNKNOWN").strip().upper()
        return value if value in allowed else "UNKNOWN"
