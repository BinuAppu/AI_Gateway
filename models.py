from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, ForeignKey
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from database import Base

class Agent(Base):
    __tablename__ = "agents"

    id = Column(Integer, primary_key=True, index=True)
    agent_id = Column(String, unique=True, index=True, nullable=False)
    purpose = Column(String, nullable=False)
    owner = Column(String, nullable=False)
    registration_date = Column(DateTime(timezone=True), server_default=func.now())
    unique_guid = Column(String, unique=True, index=True, nullable=False)
    active_status = Column(Boolean, default=True)
    kill_switch = Column(Boolean, default=False)
    private_key = Column(Text, nullable=False)
    secret_key = Column(Text, nullable=False)
    
    audit_logs = relationship("AuditLog", back_populates="agent", cascade="all, delete-orphan")

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    agent_id = Column(String, ForeignKey("agents.agent_id"), nullable=False)
    action = Column(String, nullable=False)
    details = Column(Text, nullable=True)

    agent = relationship("Agent", back_populates="audit_logs")
