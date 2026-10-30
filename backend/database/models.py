from datetime import datetime, timezone
from sqlalchemy import Column, String, Integer, DateTime, Boolean, Float, Text, ForeignKey
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class SessionRecord(Base):
    __tablename__ = "sessions"

    session_id = Column(String(64), primary_key=True, index=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_active_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    user = Column(String(64), default="admin")
    hostname = Column(String(64), default="ubuntu")
    cwd = Column(String(256), default="/home/admin")
    command_count = Column(Integer, default=0)
    summary = Column(Text, nullable=True)

    commands = relationship("CommandRecord", back_populates="session", cascade="all, delete-orphan")


class CommandRecord(Base):
    __tablename__ = "commands"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.session_id"), nullable=False, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    command = Column(Text, nullable=False)
    response = Column(Text, nullable=False)
    cwd = Column(String(256), nullable=False)
    exit_code = Column(Integer, default=0)
    handled_by = Column(String(32), default="deterministic")

    # Security tracking
    is_injection = Column(Boolean, default=False)
    confidence = Column(Float, default=0.0)
    flags = Column(String(256), default="")

    # Classification (Phase 5)
    attack_category = Column(String(64), nullable=True)
    attack_label = Column(String(128), nullable=True)
    classification_confidence = Column(Float, nullable=True)
    mitre_tactic_id = Column(String(32), nullable=True)
    mitre_technique_ids = Column(String(256), nullable=True)  # comma-separated
    is_uncertain = Column(Boolean, nullable=True)

    session = relationship("SessionRecord", back_populates="commands")

