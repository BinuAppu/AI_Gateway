from fastapi import FastAPI, Depends, Request, HTTPException, Response
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from pydantic import BaseModel
import httpx

from database import get_db, engine, Base
from models import Agent, AuditLog
from crypto_utils import decrypt_secret, create_access_token, verify_token

proxy_app = FastAPI(title="Identity Gateway Proxy")

class AuthRequest(BaseModel):
    agent_id: str
    encrypted_secret: str

# Removed duplicate create_all

async def log_action(db: AsyncSession, agent_id: str, action: str, details: str):
    log = AuditLog(agent_id=agent_id, action=action, details=details)
    db.add(log)
    await db.commit()

@proxy_app.post("/auth")
async def authenticate_agent(auth_req: AuthRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Agent).where(Agent.agent_id == auth_req.agent_id))
    agent = result.scalars().first()
    
    if not agent:
        await log_action(db, auth_req.agent_id, "AUTH_FAILED", "Agent not found.")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    if agent.kill_switch:
        await log_action(db, auth_req.agent_id, "AUTH_FAILED_BLOCKED", "Kill switch is engaged.")
        raise HTTPException(status_code=403, detail="Agent is blocked by kill switch")
        
    if not agent.active_status:
        await log_action(db, auth_req.agent_id, "AUTH_FAILED", "Agent is inactive.")
        raise HTTPException(status_code=403, detail="Agent is inactive")
        
    try:
        decrypted_secret = decrypt_secret(agent.private_key, auth_req.encrypted_secret)
        if decrypted_secret != agent.secret_key:
            await log_action(db, auth_req.agent_id, "AUTH_FAILED", "Secret mismatch.")
            raise HTTPException(status_code=401, detail="Invalid credentials")
            
        token = create_access_token({"sub": agent.agent_id})
        await log_action(db, auth_req.agent_id, "AUTH_SUCCESS", "JWT token issued.")
        return {"access_token": token, "token_type": "bearer"}
        
    except Exception as e:
        await log_action(db, auth_req.agent_id, "AUTH_FAILED", f"Decryption failed: {str(e)}")
        raise HTTPException(status_code=401, detail="Authentication failed")

async def get_current_agent(request: Request, db: AsyncSession = Depends(get_db)):
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid token")
        
    token = auth_header.split(" ")[1]
    payload = verify_token(token)
    
    if not payload or "sub" not in payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
        
    agent_id = payload["sub"]
    result = await db.execute(select(Agent).where(Agent.agent_id == agent_id))
    agent = result.scalars().first()
    
    if not agent:
        raise HTTPException(status_code=401, detail="Agent not found")
        
    if agent.kill_switch:
        await log_action(db, agent_id, "PROXY_BLOCKED", "Blocked by kill switch.")
        raise HTTPException(status_code=403, detail="Agent is blocked by kill switch")
        
    if not agent.active_status:
        await log_action(db, agent_id, "PROXY_BLOCKED", "Agent is inactive.")
        raise HTTPException(status_code=403, detail="Agent is inactive")
        
    return agent

@proxy_app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
async def proxy_request(
    request: Request, 
    path: str,
    agent: Agent = Depends(get_current_agent), 
    db: AsyncSession = Depends(get_db)
):
    target_url = request.headers.get("X-Target-Url")
    if not target_url:
        await log_action(db, agent.agent_id, "PROXY_FAILED", "Missing X-Target-Url header.")
        raise HTTPException(status_code=400, detail="Missing X-Target-Url header")

    url = f"{target_url.rstrip('/')}/{path}"
    
    # Exclude headers that should not be forwarded
    headers = dict(request.headers)
    headers.pop("host", None)
    headers.pop("authorization", None) # Remove auth token intended for gateway
    headers.pop("x-target-url", None)
    
    body = await request.body()
    
    try:
        async with httpx.AsyncClient() as client:
            proxy_req = client.build_request(
                method=request.method,
                url=url,
                headers=headers,
                content=body,
                params=request.query_params
            )
            response = await client.send(proxy_req)
            
        await log_action(db, agent.agent_id, "PROXY_SUCCESS", f"Proxied {request.method} to {url} ({response.status_code})")
        
        return Response(
            content=response.content,
            status_code=response.status_code,
            headers=dict(response.headers)
        )
    except httpx.RequestError as e:
        await log_action(db, agent.agent_id, "PROXY_ERROR", f"Request error to {url}: {str(e)}")
        raise HTTPException(status_code=502, detail="Bad Gateway")
