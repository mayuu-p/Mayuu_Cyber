import os,uuid,secrets,hashlib
from pathlib import Path
from datetime import datetime,timedelta,timezone
import jwt
from pwdlib import PasswordHash
from psycopg_pool import ConnectionPool
from psycopg.rows import dict_row
from fastapi import FastAPI,HTTPException,Depends,UploadFile,File,Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,EmailStr,Field
from typing import Literal,Any
from psycopg.types.json import Jsonb

DB=os.environ["DATABASE_URL"]; SECRET=os.environ["JWT_SECRET"]
if len(SECRET.encode())<32: raise RuntimeError("JWT_SECRET must be 32+ bytes")
ISSUER=os.getenv("JWT_ISSUER","mayuu-cyber"); TOKEN_MIN=int(os.getenv("ACCESS_TOKEN_MINUTES","20"))
MAX_BYTES=int(os.getenv("MAX_UPLOAD_MB","15"))*1024*1024
STORE=Path(os.getenv("EVIDENCE_DIR","/data/evidence")); STORE.mkdir(parents=True,exist_ok=True)
pool=ConnectionPool(DB,kwargs={"row_factory":dict_row},min_size=1,max_size=10,open=True)
hasher=PasswordHash.recommended()
app=FastAPI(title="MAYUU CYBER API",version="1.0.0")
app.mount("/static",StaticFiles(directory="static"),name="static")

class Register(BaseModel):
 email:EmailStr
 full_name:str=Field(min_length=2,max_length=160)
 password:str=Field(min_length=12,max_length=128)
class Login(BaseModel):
 email:EmailStr
 password:str
class OrgIn(BaseModel):
 name:str=Field(min_length=2,max_length=180)
 kind:Literal["professional","business"]="professional"
class ReportIn(BaseModel):
 category:Literal["financial_fraud","phishing","impersonation","malware","harassment","other"]
 description:str=Field(min_length=20,max_length=10000)
 contact_email:EmailStr|None=None
class CaseIn(BaseModel):
 organization_id:uuid.UUID
 title:str=Field(min_length=3,max_length=200)
 summary:str=Field(default="",max_length=10000)
 priority:Literal["low","medium","high","critical"]="medium"
class StatusIn(BaseModel):
 status:Literal["open","in_review","contained","closed"]

def db():
 with pool.connection() as c: yield c

def issue_token(uid):
 now=datetime.now(timezone.utc)
 return jwt.encode({"sub":str(uid),"iss":ISSUER,"iat":now,"exp":now+timedelta(minutes=TOKEN_MIN)},SECRET,algorithm="HS256")

def current_user(authorization:str|None=Header(default=None),c=Depends(db)):
 if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401,"Authentication required")
 try:
  p=jwt.decode(authorization[7:],SECRET,algorithms=["HS256"],issuer=ISSUER)
  u=c.execute("SELECT id,email,full_name,active FROM users WHERE id=%s",(p["sub"],)).fetchone()
 except jwt.PyJWTError: raise HTTPException(401,"Invalid or expired token")
 if not u or not u["active"]: raise HTTPException(401,"Account unavailable")
 return u

def member(c,u,org,roles=None):
 m=c.execute("SELECT role FROM memberships WHERE organization_id=%s AND user_id=%s AND active=true",(org,u["id"])).fetchone()
 if not m or (roles and m["role"] not in roles): raise HTTPException(403,"Organization access denied")
 c.execute("SELECT set_config('app.org_id',%s,true)",(str(org),))
 return m["role"]

def log(c,org,u,action,typ,obj,details=None):
 c.execute("INSERT INTO audit_events(organization_id,actor_id,action,object_type,object_id,details) VALUES(%s,%s,%s,%s,%s,%s)",
 (org,u["id"] if u else None,action,typ,str(obj),Jsonb(details or {})))

@app.get("/")
def root(): return FileResponse("static/index.html")
@app.get("/health")
def health(c=Depends(db)):
 c.execute("SELECT 1"); return {"status":"ok","service":"mayuu-cyber"}

@app.post("/auth/register",status_code=201)
def register(x:Register,c=Depends(db)):
 with c.transaction():
  email=x.email.lower()
  if c.execute("SELECT 1 FROM users WHERE email=%s",(email,)).fetchone(): raise HTTPException(409,"Email already registered")
  u=c.execute("INSERT INTO users(email,full_name,password_hash) VALUES(%s,%s,%s) RETURNING id,email,full_name",
  (email,x.full_name,hasher.hash(x.password))).fetchone()
 return {"id":str(u["id"]),"email":u["email"],"full_name":u["full_name"]}

@app.post("/auth/login")
def login(x:Login,c=Depends(db)):
 u=c.execute("SELECT * FROM users WHERE email=%s",(x.email.lower(),)).fetchone()
 if not u or not u["active"] or not hasher.verify(x.password,u["password_hash"]): raise HTTPException(401,"Invalid email or password")
 return {"access_token":issue_token(u["id"]),"token_type":"bearer","expires_in_minutes":TOKEN_MIN}

@app.get("/me")
def me(u=Depends(current_user)): return {"id":str(u["id"]),"email":u["email"],"full_name":u["full_name"]}

@app.post("/organizations",status_code=201)
def create_org(x:OrgIn,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  o=c.execute("INSERT INTO organizations(name,kind,created_by) VALUES(%s,%s,%s) RETURNING id,name,kind",(x.name,x.kind,u["id"])).fetchone()
  c.execute("INSERT INTO memberships(organization_id,user_id,role) VALUES(%s,%s,'org_admin')",(o["id"],u["id"]))
  log(c,o["id"],u,"organization.created","organization",o["id"])
 return {"id":str(o["id"]),"name":o["name"],"kind":o["kind"],"role":"org_admin"}

@app.get("/organizations")
def organizations(u=Depends(current_user),c=Depends(db)):
 rows=c.execute("SELECT o.id,o.name,o.kind,m.role FROM organizations o JOIN memberships m ON m.organization_id=o.id WHERE m.user_id=%s AND m.active=true ORDER BY o.created_at",(u["id"],)).fetchall()
 return [{**r,"id":str(r["id"])} for r in rows]

@app.post("/reports",status_code=201)
def report(x:ReportIn,c=Depends(db)):
 ref="RPT-"+secrets.token_hex(6).upper()
 with c.transaction():
  c.execute("INSERT INTO reports(reference,category,description,contact_email) VALUES(%s,%s,%s,%s)",(ref,x.category,x.description,x.contact_email))
 return {"reference":ref,"status":"submitted","notice":"Platform reference only; not an official police complaint or FIR."}

@app.post("/cases",status_code=201)
def create_case(x:CaseIn,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  member(c,u,x.organization_id,{"org_admin","supervisor","investigator"})
  ref="MC-"+datetime.now(timezone.utc).strftime("%Y%m%d")+"-"+secrets.token_hex(4).upper()
  row=c.execute("INSERT INTO cases(reference,organization_id,title,summary,priority,created_by) VALUES(%s,%s,%s,%s,%s,%s) RETURNING id,reference,status",
  (ref,x.organization_id,x.title,x.summary,x.priority,u["id"])).fetchone()
  log(c,x.organization_id,u,"case.created","case",row["id"])
 return {"id":str(row["id"]),"reference":row["reference"],"status":row["status"]}

@app.get("/cases")
def cases(organization_id:uuid.UUID,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  member(c,u,organization_id)
  rows=c.execute("SELECT id,reference,title,status,priority,created_at FROM cases WHERE organization_id=%s ORDER BY created_at DESC LIMIT 100",(organization_id,)).fetchall()
 return [{**r,"id":str(r["id"]),"created_at":r["created_at"].isoformat()} for r in rows]

@app.get("/dashboard/summary")
def summary(organization_id:uuid.UUID,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  member(c,u,organization_id)
  rows=c.execute("SELECT status,count(*)::int AS n FROM cases WHERE organization_id=%s GROUP BY status",(organization_id,)).fetchall()
  recent=c.execute("SELECT reference,title,status,priority FROM cases WHERE organization_id=%s ORDER BY created_at DESC LIMIT 6",(organization_id,)).fetchall()
 counts={k:0 for k in ("open","in_review","contained","closed")}
 for r in rows: counts[r["status"]]=r["n"]
 return {"counts":counts,"recent_cases":recent}

@app.patch("/cases/{case_id}/status")
def set_status(case_id:uuid.UUID,x:StatusIn,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  rows=c.execute("SELECT organization_id FROM memberships WHERE user_id=%s AND active=true",(u["id"],)).fetchall()
  case=None
  for m in rows:
   member(c,u,m["organization_id"])
   case=c.execute("SELECT id,organization_id,status FROM cases WHERE id=%s AND organization_id=%s",(case_id,m["organization_id"])).fetchone()
   if case: break
  if not case: raise HTTPException(404,"Case not found")
  member(c,u,case["organization_id"],{"org_admin","supervisor","investigator"})
  c.execute("UPDATE cases SET status=%s WHERE id=%s",(x.status,case_id))
  log(c,case["organization_id"],u,"case.status_changed","case",case_id,{"from":case["status"],"to":x.status})
 return {"id":str(case_id),"status":x.status}

@app.post("/cases/{case_id}/evidence",status_code=201)
async def upload(case_id:uuid.UUID,file:UploadFile=File(...),u=Depends(current_user),c=Depends(db)):
 if not file.filename: raise HTTPException(400,"Filename required")
 name=Path(file.filename).name[:255]; key=uuid.uuid4().hex; path=STORE/key
 h=hashlib.sha256(); size=0
 try:
  with c.transaction():
   ms=c.execute("SELECT organization_id FROM memberships WHERE user_id=%s AND active=true",(u["id"],)).fetchall()
   case=None
   for m in ms:
    member(c,u,m["organization_id"])
    case=c.execute("SELECT id,organization_id FROM cases WHERE id=%s",(case_id,)).fetchone()
    if case: break
   if not case: raise HTTPException(404,"Case not found")
   with path.open("xb") as out:
    while chunk:=await file.read(1024*1024):
     size+=len(chunk)
     if size>MAX_BYTES: raise HTTPException(413,"Upload exceeds configured limit")
     h.update(chunk); out.write(chunk)
   digest=h.hexdigest()
   ev=c.execute("INSERT INTO evidence(case_id,uploaded_by,original_name,storage_key,media_type,size_bytes,sha256) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",
   (case_id,u["id"],name,key,(file.content_type or "application/octet-stream")[:120],size,digest)).fetchone()
   payload=str(ev["id"])+str(u["id"])+"received"+digest
   c.execute("INSERT INTO custody_events(evidence_id,actor_id,action,event_hash,note) VALUES(%s,%s,'received',%s,'Initial receipt')",
   (ev["id"],u["id"],hashlib.sha256(payload.encode()).hexdigest()))
   log(c,case["organization_id"],u,"evidence.received","evidence",ev["id"],{"sha256":digest,"size_bytes":size})
 except Exception:
  path.unlink(missing_ok=True); raise
 return {"evidence_id":str(ev["id"]),"sha256":digest,"size_bytes":size,"note":"Hash verifies received bytes only; it does not prove source authenticity or legal admissibility."}

@app.get("/evidence/{evidence_id}/custody")
def custody(evidence_id:uuid.UUID,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  ms=c.execute("SELECT organization_id FROM memberships WHERE user_id=%s AND active=true",(u["id"],)).fetchall()
  rows=[]
  for m in ms:
   member(c,u,m["organization_id"])
   rows=c.execute("SELECT ce.action,ce.event_hash,ce.note,ce.created_at,ce.actor_id FROM custody_events ce JOIN evidence e ON e.id=ce.evidence_id JOIN cases cs ON cs.id=e.case_id WHERE ce.evidence_id=%s AND cs.organization_id=%s ORDER BY ce.created_at",(evidence_id,m["organization_id"])).fetchall()
   if rows: break
 if not rows: raise HTTPException(404,"Evidence not found")
 return [{**r,"actor_id":str(r["actor_id"]),"created_at":r["created_at"].isoformat()} for r in rows]

@app.get("/audit/events")
def audit_events(organization_id:uuid.UUID,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  member(c,u,organization_id,{"org_admin","supervisor"})
  rows=c.execute("SELECT action,object_type,object_id,details,created_at FROM audit_events WHERE organization_id=%s ORDER BY created_at DESC LIMIT 100",(organization_id,)).fetchall()
 return [{**r,"created_at":r["created_at"].isoformat()} for r in rows]


@app.get("/cases/{case_id}")
def case_detail(case_id:uuid.UUID,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  ms=c.execute("SELECT organization_id FROM memberships WHERE user_id=%s AND active=true",(u["id"],)).fetchall()
  row=None
  for m in ms:
   member(c,u,m["organization_id"])
   row=c.execute("SELECT id,reference,title,summary,status,priority,created_at FROM cases WHERE id=%s AND organization_id=%s",
                 (case_id,m["organization_id"])).fetchone()
   if row: break
 if not row: raise HTTPException(404,"Case not found")
 return {**row,"id":str(row["id"]),"created_at":row["created_at"].isoformat()}

@app.get("/cases/{case_id}/evidence")
def case_evidence(case_id:uuid.UUID,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  ms=c.execute("SELECT organization_id FROM memberships WHERE user_id=%s AND active=true",(u["id"],)).fetchall()
  rows=[]
  exists=None
  for m in ms:
   member(c,u,m["organization_id"])
   exists=c.execute("SELECT 1 FROM cases WHERE id=%s AND organization_id=%s",(case_id,m["organization_id"])).fetchone()
   if exists:
    rows=c.execute("SELECT id,original_name,media_type,size_bytes,sha256,created_at FROM evidence WHERE case_id=%s ORDER BY created_at DESC",(case_id,)).fetchall()
    break
  if not exists: raise HTTPException(404,"Case not found")
 return [{**r,"id":str(r["id"]),"created_at":r["created_at"].isoformat()} for r in rows]

@app.post("/evidence/{evidence_id}/verify")
def verify_evidence(evidence_id:uuid.UUID,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  ms=c.execute("SELECT organization_id FROM memberships WHERE user_id=%s AND active=true",(u["id"],)).fetchall()
  ev=None
  for m in ms:
   member(c,u,m["organization_id"])
   ev=c.execute("SELECT e.id,e.storage_key,e.sha256,c.organization_id FROM evidence e JOIN cases c ON c.id=e.case_id WHERE e.id=%s AND c.organization_id=%s",
                (evidence_id,m["organization_id"])).fetchone()
   if ev: break
  if not ev: raise HTTPException(404,"Evidence not found")
  path=STORE/ev["storage_key"]
  if not path.is_file(): raise HTTPException(404,"Evidence bytes unavailable")
  h=hashlib.sha256()
  with path.open("rb") as stream:
   for chunk in iter(lambda:stream.read(1024*1024),b""): h.update(chunk)
  digest=h.hexdigest()
  matched=(digest==ev["sha256"].strip())
  log(c,ev["organization_id"],u,"evidence.integrity_checked","evidence",evidence_id,{"matches_recorded_hash":matched})
 return {"evidence_id":str(evidence_id),"matches_recorded_hash":matched,"computed_sha256":digest,
         "note":"A matching digest confirms byte equality with the recorded receipt hash only."}


# Unified workspace modules: each module stores organization-scoped, auditable records.
MODULES = [
 {"key":"case_management","name":"Cybercrime Case Management","description":"Cases, investigation notes and workflow records."},
 {"key":"banking_fraud","name":"UPI & Banking Fraud Assistant","description":"Transaction references, timelines and fraud documentation."},
 {"key":"phishing","name":"Phishing Investigation","description":"Suspicious URLs, domains, redirects and analysis notes."},
 {"key":"digital_forensics","name":"Digital Evidence Forensics","description":"File metadata, hashes and examination records."},
 {"key":"scam_intelligence","name":"Cyber Scam Intelligence","description":"Reported indicators, campaign patterns and relationships."},
 {"key":"ransomware","name":"Ransomware Incident Response","description":"Incident triage, containment and recovery tracking."},
 {"key":"social_profiles","name":"Fake Social Profile Investigation","description":"Impersonation profile documentation and evidence."},
 {"key":"deepfake","name":"Deepfake & Media Verification","description":"Media examination findings and confidence notes."},
 {"key":"online_harassment","name":"Cyberbullying & Harassment Evidence","description":"Incident timelines and evidence documentation."},
 {"key":"business_security","name":"Small Business Security Control Centre","description":"Assets, security checks, risks and remediation records."}
]
MODULE_SLUGS = {
 "case_management":"cybercrime-cases",
 "banking_fraud":"upi-banking-fraud",
 "phishing":"phishing-investigation",
 "digital_forensics":"digital-forensics",
 "scam_intelligence":"scam-intelligence",
 "ransomware":"ransomware-response",
 "social_profiles":"fake-profile-investigation",
 "deepfake":"deepfake-verification",
 "online_harassment":"cyberbullying-evidence",
 "business_security":"small-business-security"
}
@app.get("/{module_slug}")
def module_page(module_slug:str):
 if module_slug not in MODULE_SLUGS.values(): raise HTTPException(404,"Page not found")
 return FileResponse("static/module.html")
MODULE_KEYS = Literal["case_management","banking_fraud","phishing","digital_forensics","scam_intelligence","ransomware","social_profiles","deepfake","online_harassment","business_security"]

class ModuleRecordIn(BaseModel):
 organization_id: uuid.UUID
 title: str = Field(min_length=3,max_length=200)
 payload: dict[str,Any] = Field(default_factory=dict)
 status: Literal["open","in_progress","resolved","archived"] = "open"

@app.get("/modules")
def list_modules(u=Depends(current_user)):
 return [{**m,"url":"/"+MODULE_SLUGS[m["key"]]} for m in MODULES]

@app.get("/modules/{module_key}/records")
def list_module_records(module_key:MODULE_KEYS,organization_id:uuid.UUID,u=Depends(current_user),c=Depends(db)):
 with c.transaction():
  member(c,u,organization_id)
  rows=c.execute("SELECT id,title,payload,status,created_at,updated_at FROM module_records WHERE organization_id=%s AND module_key=%s ORDER BY created_at DESC LIMIT 100",(organization_id,module_key)).fetchall()
 return [{**r,"id":str(r["id"]),"created_at":r["created_at"].isoformat(),"updated_at":r["updated_at"].isoformat()} for r in rows]

@app.post("/modules/{module_key}/records",status_code=201)
def create_module_record(module_key:MODULE_KEYS,x:ModuleRecordIn,u=Depends(current_user),c=Depends(db)):
 if len(str(x.payload).encode())>20000: raise HTTPException(413,"Record payload exceeds 20 KB")
 with c.transaction():
  member(c,u,x.organization_id,{"org_admin","supervisor","investigator","analyst"})
  row=c.execute("INSERT INTO module_records(organization_id,module_key,title,payload,status,created_by) VALUES(%s,%s,%s,%s,%s,%s) RETURNING id,title,status,created_at",
   (x.organization_id,module_key,x.title,Jsonb(x.payload),x.status,u["id"])).fetchone()
  log(c,x.organization_id,u,"module.record_created",module_key,row["id"],{"title":x.title})
 return {"id":str(row["id"]),"module":module_key,"title":row["title"],"status":row["status"],"created_at":row["created_at"].isoformat()}
