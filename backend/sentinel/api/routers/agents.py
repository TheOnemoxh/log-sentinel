import uuid

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from sentinel.api.deps import AdminUser, CurrentUser, SessionDep, forget_agent_keys
from sentinel.models import Agent, Role
from sentinel.schemas import AgentCreated, AgentIn, AgentOut
from sentinel.security import generate_api_key, hash_secret
from sentinel.services.audit import audit

router = APIRouter(prefix="/agents", tags=["agents"])


@router.get("", response_model=list[AgentOut])
async def list_agents(session: SessionDep, user: CurrentUser) -> list[AgentOut]:
    agents = [
        AgentOut.model_validate(a)
        for a in await session.scalars(select(Agent).order_by(Agent.name))
    ]
    if user.role != Role.admin:
        for agent in agents:
            agent.key_prefix = None
    return agents


@router.post("", response_model=AgentCreated, status_code=201)
async def create_agent(
    body: AgentIn, request: Request, session: SessionDep, admin: AdminUser
) -> AgentCreated:
    if await session.scalar(select(Agent).where(Agent.name == body.name)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Agent name already used")
    key, prefix = generate_api_key()
    agent = Agent(name=body.name, key_prefix=prefix, key_hash=hash_secret(key))
    session.add(agent)
    audit(session, "agent.created", actor=admin, target=body.name, request=request)
    await session.commit()
    return AgentCreated(**AgentOut.model_validate(agent).model_dump(), api_key=key)


@router.delete("/{agent_id}", status_code=204)
async def revoke_agent(
    agent_id: uuid.UUID, request: Request, session: SessionDep, admin: AdminUser
) -> None:
    agent = await session.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent not found")
    agent.is_active = False
    audit(session, "agent.revoked", actor=admin, target=agent.name, request=request)
    await session.commit()
    forget_agent_keys(agent.id)
