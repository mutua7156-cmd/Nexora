
import os, csv, io, secrets, hashlib, hmac, json
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import FastAPI, Depends, HTTPException, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import create_engine, String, Integer, Float, DateTime, ForeignKey, Text, Boolean
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
from passlib.context import CryptContext
from jose import jwt, JWTError
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware.cors import CORSMiddleware
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

APP_NAME = "NEXORA"
VERSION = "2.0.0"
SECRET_KEY = os.getenv("NEXORA_SECRET_KEY", "CHANGE_THIS_IN_PRODUCTION_" + secrets.token_urlsafe(24))
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./nexora2.db")
TOKEN_HOURS = int(os.getenv("TOKEN_HOURS", "12"))
ENV = os.getenv("ENVIRONMENT", "development")
SESSION_HTTPS_ONLY = os.getenv("SESSION_HTTPS_ONLY", "false").lower() == "true"

if SECRET_KEY.startswith("CHANGE_THIS") and ENV == "production":
    raise RuntimeError("Set a strong NEXORA_SECRET_KEY before production deployment.")

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase): pass

class Organisation(Base):
    __tablename__ = "organisations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    sector: Mapped[str] = mapped_column(String(100), default="Other")
    country: Mapped[str] = mapped_column(String(100), default="")
    plan: Mapped[str] = mapped_column(String(30), default="starter")
    billing_status: Mapped[str] = mapped_column(String(30), default="trial")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organisation_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    full_name: Mapped[str] = mapped_column(String(160))
    role: Mapped[str] = mapped_column(String(30), default="owner")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class Risk(Base):
    __tablename__ = "risks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organisation_id: Mapped[int] = mapped_column(ForeignKey("organisations.id"), index=True)
    title: Mapped[str] = mapped_column(String(220))
    category: Mapped[str] = mapped_column(String(100), default="Operational")
    description: Mapped[str] = mapped_column(Text, default="")
    likelihood: Mapped[int] = mapped_column(Integer)
    impact: Mapped[int] = mapped_column(Integer)
    control_effectiveness: Mapped[int] = mapped_column(Integer, default=0)
    exposure: Mapped[float] = mapped_column(Float, default=0)
    owner: Mapped[str] = mapped_column(String(160), default="")
    status: Mapped[str] = mapped_column(String(30), default="Open")
    review_date: Mapped[str] = mapped_column(String(20), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organisation_id: Mapped[int] = mapped_column(Integer, index=True)
    user_id: Mapped[int] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(String(100))
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class SubscriptionEvent(Base):
    __tablename__ = "subscription_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organisation_id: Mapped[int] = mapped_column(Integer, index=True)
    provider: Mapped[str] = mapped_column(String(30))
    event_id: Mapped[str] = mapped_column(String(180), unique=True)
    event_type: Mapped[str] = mapped_column(String(100))
    payload: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

Base.metadata.create_all(engine)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer(auto_error=False)

app = FastAPI(title="NEXORA 2.0 API", version=VERSION, description="Multi-sector risk intelligence platform")
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY, https_only=SESSION_HTTPS_ONLY, same_site="lax")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:8000").split(","), allow_credentials=True, allow_methods=["GET","POST","PUT","DELETE"], allow_headers=["Authorization","Content-Type"])
if ENV == "production":
    hosts = os.getenv("ALLOWED_HOSTS", "").split(",")
    if hosts and hosts != [""]:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("Password must contain at least 12 characters.")
    return pwd_context.hash(password)

def verify_password(password: str, hashed: str) -> bool:
    return pwd_context.verify(password, hashed)

def make_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user.id), "org": user.organisation_id, "role": user.role,
               "iat": now, "exp": now + timedelta(hours=TOKEN_HOURS)}
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")

def current_user(request: Request, db: Session = Depends(get_db),
                 creds: Optional[HTTPAuthorizationCredentials] = Depends(security)):
    token = request.session.get("token")
    if creds: token = creds.credentials
    if not token: raise HTTPException(401, "Please sign in.")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        user = db.get(User, int(payload["sub"]))
        if not user or not user.active: raise HTTPException(401, "Account unavailable.")
        return user
    except (JWTError, ValueError, KeyError):
        raise HTTPException(401, "Session expired. Please sign in.")

def log_event(db, user, action, detail=""):
    db.add(AuditEvent(organisation_id=user.organisation_id, user_id=user.id, action=action, detail=detail[:2000]))
    db.commit()

def score(likelihood, impact, controls):
    inherent = likelihood * impact
    residual = round(inherent * (1 - controls / 100), 2)
    band = "Critical" if residual >= 16 else "High" if residual >= 10 else "Moderate" if residual >= 5 else "Low"
    return inherent, residual, band

def esc(s):
    import html
    return html.escape(str(s or ""))

def page_shell(user, content, active="Overview"):
    org = user_org(user)
    nav = ""
    for label, href in [("Overview","/dashboard"),("Risk register","/risks"),("New assessment","/risks/new"),("Reports","/reports"),("Billing","/billing"),("Settings","/settings")]:
        nav += f'<a class="navlink {"active" if active==label else ""}" href="{href}">{label}</a>'
    return f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>NEXORA | {esc(active)}</title><link rel="stylesheet" href="/static/style.css"></head><body>
    <aside class="sidebar"><a class="brand" href="/dashboard">NEXORA<span>2.0</span></a><p class="tag">UNIVERSAL RISK INTELLIGENCE</p><div class="org">{esc(org.name)}</div><nav>{nav}</nav>
    <div class="sidebottom"><small>{esc(user.full_name)} · {esc(user.role)}</small><form method="post" action="/logout"><button class="linkbtn">Sign out</button></form></div></aside>
    <main class="main"><header><div><span class="eyebrow">WORKSPACE / {esc(active.upper())}</span><h1>{esc(active)}</h1></div><div class="userpill">{esc(org.plan.upper())} PLAN</div></header>{content}
    <footer>NEXORA 2.0 · Decision-support software · Outputs depend on user inputs and model assumptions.</footer></main></body></html>"""

def user_org(user):
    db = SessionLocal()
    try: return db.get(Organisation, user.organisation_id)
    finally: db.close()

def html_response(body, status_code=200):
    return HTMLResponse(body, status_code=status_code)

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    if request.session.get("token"):
        return RedirectResponse("/dashboard", 303)
    return html_response("""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NEXORA</title><link rel="stylesheet" href="/static/style.css"></head><body class="landing">
    <nav class="topnav"><a class="brand" href="/">NEXORA<span>2.0</span></a><div><a href="/login">Sign in</a><a class="btn small" href="/register">Start free</a></div></nav>
    <section class="hero"><div class="eyebrow">UNIVERSAL RISK INTELLIGENCE</div><h1>See risk clearly.<br><em>Act before it costs.</em></h1><p>NEXORA helps organisations identify, assess, monitor and report risks through one configurable intelligence workspace.</p><div class="actions"><a class="btn" href="/register">Create your workspace</a><a class="btn ghost" href="/login">Customer sign in</a></div><div class="trust">FINANCE · HEALTHCARE · EDUCATION · AGRICULTURE · LOGISTICS · MORE</div></section>
    <section class="featuregrid"><article><b>01 / ASSESS</b><h3>Structured risk register</h3><p>Capture likelihood, impact, controls, owners and review dates.</p></article><article><b>02 / QUANTIFY</b><h3>Transparent scoring</h3><p>Understand inherent and residual risk with explainable calculations.</p></article><article><b>03 / REPORT</b><h3>Decision-ready reporting</h3><p>Review exposure, priorities and trends across your organisation.</p></article></section>
    <footer class="landingfoot">NEXORA 2.0 · A configurable risk management platform. Not a guarantee against loss.</footer></body></html>""")

@app.get("/register", response_class=HTMLResponse)
def register_page():
    return html_response("""<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Create workspace | NEXORA</title><link rel="stylesheet" href="/static/style.css"></head><body class="auth"><form class="authcard" method="post" action="/register"><a class="brand" href="/">NEXORA<span>2.0</span></a><h1>Create your workspace</h1><p>Start with the free Starter plan.</p><label>Your full name<input name="full_name" required maxlength="160"></label><label>Work email<input name="email" type="email" required maxlength="254"></label><label>Organisation name<input name="organisation" required maxlength="180"></label><label>Sector<select name="sector"><option>Other</option><option>Agriculture</option><option>Banking & Finance</option><option>Insurance</option><option>Healthcare</option><option>Education</option><option>Manufacturing</option><option>Retail & Trade</option><option>Technology</option><option>Transport & Logistics</option><option>Public Sector</option><option>Energy</option><option>Professional Services</option></select></label><label>Country<input name="country" value="Kenya" required></label><label>Password (minimum 12 characters)<input name="password" type="password" minlength="12" required></label><button class="btn full">Create account</button><p class="muted">Already registered? <a href="/login">Sign in</a></p></form></body></html>""")

@app.post("/register")
def register(full_name: str=Form(...), email: str=Form(...), organisation: str=Form(...), sector: str=Form("Other"), country: str=Form("Kenya"), password: str=Form(...), request: Request=None, db: Session=Depends(get_db)):
    email = email.strip().lower()
    if db.query(User).filter_by(email=email).first(): raise HTTPException(409, "Email already registered. Sign in instead.")
    try: hashed = hash_password(password)
    except ValueError as e: raise HTTPException(400, str(e))
    org = Organisation(name=organisation.strip(), sector=sector, country=country.strip(), plan="starter", billing_status="trial")
    db.add(org); db.flush()
    user = User(organisation_id=org.id, email=email, password_hash=hashed, full_name=full_name.strip(), role="owner")
    db.add(user); db.commit(); db.refresh(user)
    request.session["token"] = make_token(user)
    log_event(db,user,"account_created",f"Organisation: {org.name}")
    return RedirectResponse("/dashboard",303)

@app.get("/login", response_class=HTMLResponse)
def login_page():
    return html_response("""<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in | NEXORA</title><link rel="stylesheet" href="/static/style.css"></head><body class="auth"><form class="authcard" method="post" action="/login"><a class="brand" href="/">NEXORA<span>2.0</span></a><h1>Welcome back</h1><p>Sign in to your organisation workspace.</p><label>Email<input name="email" type="email" required></label><label>Password<input name="password" type="password" required></label><button class="btn full">Sign in</button><p class="muted">New to NEXORA? <a href="/register">Create an account</a></p></form></body></html>""")

@app.post("/login")
def login(email: str=Form(...), password: str=Form(...), request: Request=None, db: Session=Depends(get_db)):
    user = db.query(User).filter_by(email=email.strip().lower()).first()
    if not user or not user.active or not verify_password(password,user.password_hash):
        raise HTTPException(401,"Invalid email or password.")
    request.session["token"] = make_token(user)
    log_event(db,user,"login")
    return RedirectResponse("/dashboard",303)

@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/",303)

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, user: User=Depends(current_user), db: Session=Depends(get_db)):
    org = db.get(Organisation,user.organisation_id)
    rows = db.query(Risk).filter_by(organisation_id=user.organisation_id).all()
    scores = [(r, *score(r.likelihood,r.impact,r.control_effectiveness)) for r in rows]
    critical = sum(1 for _,_,s,b in scores if b=="Critical")
    high = sum(1 for _,_,s,b in scores if b=="High")
    exposure = sum(r.exposure for r in rows)
    table = "".join(f"<tr><td>{esc(r.title)}</td><td>{esc(r.category)}</td><td>{b}</td><td>{s:.1f}</td><td>{esc(r.status)}</td></tr>" for r,_,s,b in sorted(scores,key=lambda x:x[2],reverse=True)[:8])
    if not table: table='<tr><td colspan="5" class="empty">No risks yet. Create your first risk assessment.</td></tr>'
    content=f"""<div class="grid metrics"><div class="metric"><small>REGISTERED RISKS</small><strong>{len(rows)}</strong></div><div class="metric"><small>CRITICAL</small><strong class="red">{critical}</strong></div><div class="metric"><small>HIGH</small><strong class="amber">{high}</strong></div><div class="metric"><small>RECORDED EXPOSURE</small><strong>{org.country} {exposure:,.0f}</strong></div></div>
    <div class="panel"><div class="panelhead"><div><h2>Risk portfolio</h2><p>Highest residual risk scores in your workspace</p></div><a class="btn small" href="/risks/new">＋ New assessment</a></div><div class="tablewrap"><table><thead><tr><th>RISK</th><th>CATEGORY</th><th>LEVEL</th><th>SCORE</th><th>STATUS</th></tr></thead><tbody>{table}</tbody></table></div></div>
    <div class="twocol"><div class="panel"><h2>Risk scoring</h2><p>Inherent score = likelihood × impact.</p><p>Residual score = inherent score × (1 − control effectiveness).</p><p class="muted">This is an ordinal screening score, not a probability of loss.</p></div><div class="panel"><h2>Workspace</h2><p><b>{esc(org.name)}</b></p><p>{esc(org.sector)} · {esc(org.country)}</p><p>Plan: <b>{esc(org.plan.title())}</b> · Billing: {esc(org.billing_status)}</p><a href="/settings">Manage workspace →</a></div></div>"""
    return html_response(page_shell(user,content,"Overview"))

@app.get("/risks/new", response_class=HTMLResponse)
def new_risk_page(user: User=Depends(current_user)):
    content="""<div class="panel narrow"><h2>New risk assessment</h2><form method="post" action="/risks/new">
    <label>Risk title<input name="title" required maxlength="220"></label><label>Category<select name="category"><option>Financial</option><option>Operational</option><option>Strategic</option><option>Cybersecurity</option><option>Climate / Environmental</option><option>Compliance / Legal</option><option>Health & Safety</option><option>Supply Chain</option><option>Reputational</option><option>Other</option></select></label>
    <label>Description<textarea name="description" rows="4"></textarea></label><div class="formgrid"><label>Likelihood (1–5)<input name="likelihood" type="number" min="1" max="5" value="3" required></label><label>Impact (1–5)<input name="impact" type="number" min="1" max="5" value="3" required></label><label>Control effectiveness (%)<input name="control_effectiveness" type="number" min="0" max="100" value="20" required></label><label>Estimated financial exposure<input name="exposure" type="number" min="0" step="0.01" value="0"></label></div>
    <label>Risk owner<input name="owner"></label><label>Status<select name="status"><option>Open</option><option>Monitoring</option><option>Mitigating</option><option>Closed</option></select></label><label>Next review date<input name="review_date" type="date"></label><button class="btn">Save risk assessment</button></form></div>"""
    return html_response(page_shell(user,content,"New assessment"))

@app.post("/risks/new")
def create_risk(request: Request, title: str=Form(...), category: str=Form("Operational"), description: str=Form(""), likelihood: int=Form(...), impact: int=Form(...), control_effectiveness: int=Form(0), exposure: float=Form(0), owner: str=Form(""), status: str=Form("Open"), review_date: str=Form(""), user: User=Depends(current_user), db: Session=Depends(get_db)):
    if not 1<=likelihood<=5 or not 1<=impact<=5 or not 0<=control_effectiveness<=100 or exposure<0: raise HTTPException(400,"Invalid risk inputs.")
    r=Risk(organisation_id=user.organisation_id,title=title.strip(),category=category,description=description,likelihood=likelihood,impact=impact,control_effectiveness=control_effectiveness,exposure=exposure,owner=owner,status=status,review_date=review_date)
    db.add(r);db.commit();log_event(db,user,"risk_created",title)
    return RedirectResponse("/risks",303)

@app.get("/risks", response_class=HTMLResponse)
def list_risks(user: User=Depends(current_user), db: Session=Depends(get_db)):
    rows=db.query(Risk).filter_by(organisation_id=user.organisation_id).order_by(Risk.id.desc()).all()
    trs=""
    for r in rows:
        _,s,b=score(r.likelihood,r.impact,r.control_effectiveness)
        trs+=f'<tr><td>{r.id}</td><td>{esc(r.title)}</td><td>{esc(r.category)}</td><td><span class="pill {b.lower()}">{b}</span></td><td>{s:.1f}</td><td>{r.likelihood} × {r.impact}</td><td>{esc(r.status)}</td><td><form method="post" action="/risks/{r.id}/delete"><button class="linkbtn danger">Delete</button></form></td></tr>'
    if not trs: trs='<tr><td colspan="8" class="empty">No risk records. <a href="/risks/new">Add your first risk</a>.</td></tr>'
    content=f'<div class="panel"><div class="panelhead"><div><h2>Risk register</h2><p>{len(rows)} records in this organisation</p></div><a class="btn small" href="/risks/new">＋ Add risk</a></div><div class="tablewrap"><table><thead><tr><th>ID</th><th>Risk</th><th>Category</th><th>Level</th><th>Residual</th><th>Inherent</th><th>Status</th><th></th></tr></thead><tbody>{trs}</tbody></table></div></div>'
    return html_response(page_shell(user,content,"Risk register"))

@app.post("/risks/{risk_id}/delete")
def delete_risk(risk_id:int,user:User=Depends(current_user),db:Session=Depends(get_db)):
    r=db.query(Risk).filter_by(id=risk_id,organisation_id=user.organisation_id).first()
    if not r: raise HTTPException(404,"Risk not found.")
    title=r.title;db.delete(r);db.commit();log_event(db,user,"risk_deleted",title)
    return RedirectResponse("/risks",303)

@app.get("/reports")
def reports(user:User=Depends(current_user),db:Session=Depends(get_db)):
    rows=db.query(Risk).filter_by(organisation_id=user.organisation_id).all()
    out=io.StringIO();w=csv.writer(out)
    w.writerow(["id","title","category","likelihood","impact","control_effectiveness_pct","inherent_score","residual_score","risk_level","financial_exposure","owner","status","review_date"])
    for r in rows:
        i,s,b=score(r.likelihood,r.impact,r.control_effectiveness)
        w.writerow([r.id,r.title,r.category,r.likelihood,r.impact,r.control_effectiveness,i,s,b,r.exposure,r.owner,r.status,r.review_date])
    log_event(db,user,"report_exported",f"{len(rows)} risk records")
    return StreamingResponse(iter([out.getvalue()]),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=nexora_risk_report.csv"})

@app.get("/settings",response_class=HTMLResponse)
def settings(user:User=Depends(current_user),db:Session=Depends(get_db)):
    org=db.get(Organisation,user.organisation_id)
    content=f"""<div class="panel narrow"><h2>Organisation settings</h2><form method="post" action="/settings"><label>Organisation name<input name="name" value="{esc(org.name)}" required></label><label>Sector<input name="sector" value="{esc(org.sector)}"></label><label>Country<input name="country" value="{esc(org.country)}"></label><button class="btn">Save settings</button></form><hr><h3>Account</h3><p>{esc(user.full_name)} · {esc(user.email)} · {esc(user.role)}</p><p class="muted">For security, ask your workspace owner to manage team access. Team invitations are not enabled in this release.</p></div>"""
    return html_response(page_shell(user,content,"Settings"))

@app.post("/settings")
def update_settings(name:str=Form(...),sector:str=Form("Other"),country:str=Form(""),user:User=Depends(current_user),db:Session=Depends(get_db)):
    org=db.get(Organisation,user.organisation_id);org.name=name.strip();org.sector=sector.strip();org.country=country.strip();db.commit();log_event(db,user,"organisation_updated",org.name)
    return RedirectResponse("/settings",303)

PLANS = {
 "starter":{"price":0,"limits":"1 user · 1 workspace · basic risk register"},
 "professional":{"price":1000,"limits":"Up to 5 users · reports · scenario tools"},
 "business":{"price":3500,"limits":"Up to 20 users · advanced reporting · priority support"},
 "enterprise":{"price":0,"limits":"Custom users · negotiated integrations · dedicated support"}
}
@app.get("/billing",response_class=HTMLResponse)
def billing(user:User=Depends(current_user),db:Session=Depends(get_db)):
    org=db.get(Organisation,user.organisation_id)
    cards=""
    for key,p in PLANS.items():
        price="Contact sales" if key=="enterprise" else ("Free" if p["price"]==0 else f'KSh {p["price"]:,}/month')
        cards+=f'<div class="plan"><h3>{key.title()}</h3><strong>{price}</strong><p>{p["limits"]}</p>'
        if key==org.plan: cards+='<span class="pill low">Current plan</span>'
        elif key=="enterprise": cards+='<a class="btn ghost full" href="mailto:sales@nexora.example?subject=Enterprise%20enquiry">Contact sales</a>'
        else: cards+=f'<form method="post" action="/billing/select"><input type="hidden" name="plan" value="{key}"><button class="btn ghost full">Request {key.title()}</button></form>'
        cards+='</div>'
    content=f'<div class="panel"><h2>Subscription and billing</h2><p>Current plan: <b>{esc(org.plan.title())}</b> · Status: <b>{esc(org.billing_status)}</b></p><p class="muted">Prices shown are proposed launch prices and may be updated before public sale.</p><div class="plans">{cards}</div><hr><h3>Payment status</h3><p>Online checkout is not activated until the business has configured a payment provider account and live credentials. Plan requests below are recorded as requests, not charges.</p></div>'
    return html_response(page_shell(user,content,"Billing"))

@app.post("/billing/select")
def select_plan(plan:str=Form(...),user:User=Depends(current_user),db:Session=Depends(get_db)):
    if plan not in PLANS: raise HTTPException(400,"Unknown plan.")
    log_event(db,user,"plan_requested",plan)
    return html_response(page_shell(user,f'<div class="panel narrow"><h2>Plan request recorded</h2><p>Your request for the {esc(plan.title())} plan has been recorded. No payment has been taken. The NEXORA administrator must confirm pricing and activate a payment provider.</p><a class="btn" href="/billing">Return to billing</a></div>',"Billing"))

@app.get("/api/me")
def api_me(user:User=Depends(current_user),db:Session=Depends(get_db)):
    org=db.get(Organisation,user.organisation_id)
    return {"id":user.id,"name":user.full_name,"email":user.email,"role":user.role,"organisation":{"id":org.id,"name":org.name,"sector":org.sector,"country":org.country,"plan":org.plan}}

@app.get("/api/risks")
def api_risks(user:User=Depends(current_user),db:Session=Depends(get_db)):
    rows=db.query(Risk).filter_by(organisation_id=user.organisation_id).all()
    return [{"id":r.id,"title":r.title,"category":r.category,"likelihood":r.likelihood,"impact":r.impact,"control_effectiveness":r.control_effectiveness,"inherent_score":score(r.likelihood,r.impact,r.control_effectiveness)[0],"residual_score":score(r.likelihood,r.impact,r.control_effectiveness)[1],"risk_level":score(r.likelihood,r.impact,r.control_effectiveness)[2],"exposure":r.exposure,"status":r.status} for r in rows]

@app.get("/api/health")
def health():
    return {"status":"ok","product":APP_NAME,"version":VERSION}

@app.get("/admin/audit")
def audit(user:User=Depends(current_user),db:Session=Depends(get_db)):
    if user.role not in ("owner","admin"): raise HTTPException(403,"Owner or admin access required.")
    rows=db.query(AuditEvent).filter_by(organisation_id=user.organisation_id).order_by(AuditEvent.id.desc()).limit(200).all()
    data=[{"time":r.created_at.isoformat(),"user_id":r.user_id,"action":r.action,"detail":r.detail} for r in rows]
    return JSONResponse(data)

@app.get("/privacy",response_class=HTMLResponse)
def privacy():
    return html_response("<h1>NEXORA Privacy Notice</h1><p>Draft template only. The operator must replace this with a reviewed notice identifying the legal entity, purposes, lawful bases, retention periods, processors, data-subject rights and contact details applicable in each operating jurisdiction before collecting customer data.</p>")

@app.get("/terms",response_class=HTMLResponse)
def terms():
    return html_response("<h1>NEXORA Terms</h1><p>Draft template only. Obtain legal review and publish complete terms, service levels, acceptable-use rules, limitation of liability, subscription cancellation and dispute provisions before commercial launch.</p>")

@app.get("/api/openapi-info")
def api_info():
    return {"api_docs":"/docs","health":"/api/health","version":VERSION}
