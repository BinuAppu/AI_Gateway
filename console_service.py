from fastapi import FastAPI, Request, Form, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import desc
from database import get_db, Base, engine
from models import Agent, AuditLog
from crypto_utils import generate_key_pair, generate_secret_key
import uuid

console_app = FastAPI(title="Identity Gateway Console")
console_app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

# Removed duplicate create_all

@console_app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Agent))
    agents = result.scalars().all()
    
    total_agents = len(agents)
    active_agents = sum(1 for a in agents if a.active_status)
    
    logs_result = await db.execute(select(AuditLog))
    total_logs = len(logs_result.scalars().all())
    
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html", 
        context={
            "request": request,
            "agents": agents,
            "total_agents": total_agents,
            "active_agents": active_agents,
            "total_logs": total_logs
        }
    )

@console_app.get("/agents/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse(request=request, name="register.html", context={"request": request})

@console_app.post("/agents/register", response_class=HTMLResponse)
async def register_agent(
    request: Request,
    agent_id: str = Form(...),
    purpose: str = Form(...),
    owner: str = Form(...),
    db: AsyncSession = Depends(get_db)
):
    # Check if agent already exists
    result = await db.execute(select(Agent).where(Agent.agent_id == agent_id))
    if result.scalars().first():
        return templates.TemplateResponse(
            request=request,
            name="register.html", 
            context={
                "request": request,
                "error": "Agent ID already exists."
            }
        )
    
    private_pem, public_pem = generate_key_pair()
    secret_key = generate_secret_key()
    
    new_agent = Agent(
        agent_id=agent_id,
        purpose=purpose,
        owner=owner,
        unique_guid=str(uuid.uuid4()),
        private_key=private_pem,
        secret_key=secret_key
    )
    db.add(new_agent)
    await db.commit()
    
    # After successful DB insert, log the creation
    log = AuditLog(agent_id=agent_id, action="AGENT_REGISTERED", details="Agent created successfully.")
    db.add(log)
    await db.commit()

    return templates.TemplateResponse(
        request=request,
        name="register.html", 
        context={
            "request": request,
            "success": True,
            "agent_id": agent_id,
            "public_key": public_pem,
            "secret_key": secret_key
        }
    )

@console_app.post("/agents/{agent_id}/toggle_status")
async def toggle_status(agent_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Agent).where(Agent.agent_id == agent_id))
    agent = result.scalars().first()
    if agent:
        agent.active_status = not agent.active_status
        log = AuditLog(
            agent_id=agent_id, 
            action="STATUS_CHANGED", 
            details=f"Active status changed to {agent.active_status}"
        )
        db.add(log)
        await db.commit()
    return RedirectResponse(url="/", status_code=303)

@console_app.post("/agents/{agent_id}/kill_switch")
async def toggle_kill_switch(agent_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Agent).where(Agent.agent_id == agent_id))
    agent = result.scalars().first()
    if agent:
        agent.kill_switch = not agent.kill_switch
        log = AuditLog(
            agent_id=agent_id, 
            action="KILL_SWITCH_CHANGED", 
            details=f"Kill switch changed to {agent.kill_switch}"
        )
        db.add(log)
        await db.commit()
    return RedirectResponse(url="/", status_code=303)

@console_app.get("/logs", response_class=HTMLResponse)
async def view_logs(request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AuditLog).order_by(desc(AuditLog.timestamp)).limit(100))
    logs = result.scalars().all()
    return templates.TemplateResponse(request=request, name="logs.html", context={"request": request, "logs": logs})
