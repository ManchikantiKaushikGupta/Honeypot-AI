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
    fs_state = Column(Text, nullable=True)

    commands = relationship("CommandRecord", back_populates="session", cascade="all, delete-orphan")
    progression = relationship("ProgressionRecord", back_populates="session", uselist=False, cascade="all, delete-orphan")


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

    # Classification (Phase 5 & Ensemble)
    attack_category = Column(String(64), nullable=True)
    attack_label = Column(String(128), nullable=True)
    classification_confidence = Column(Float, nullable=True)
    classification_method = Column(String(32), nullable=True, default="rule-based")
    mitre_tactic_id = Column(String(32), nullable=True)
    mitre_technique_ids = Column(String(256), nullable=True)  # comma-separated
    is_uncertain = Column(Boolean, nullable=True)

    session = relationship("SessionRecord", back_populates="commands")


class ProgressionRecord(Base):
    __tablename__ = "attack_progressions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.session_id"), nullable=False, unique=True, index=True)
    first_observed_at = Column(DateTime, nullable=True)
    last_observed_at = Column(DateTime, nullable=True)
    total_commands = Column(Integer, default=0)
    current_stage = Column(String(64), default="unknown")
    stages_json = Column(Text, default="[]")
    techniques_json = Column(Text, default="[]")
    combinations_json = Column(Text, default="[]")
    shifts_json = Column(Text, default="[]")
    assessment_json = Column(Text, default="{}")
    progression_level = Column(String(64), default="No Activity")
    confidence = Column(Float, default=0.0)
    is_meaningful_attack_sequence = Column(Boolean, default=False)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    session = relationship("SessionRecord", back_populates="progression")


class IOCRecord(Base):
    """Persistent, deduplicated IOC store across sessions."""
    __tablename__ = "ioc_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ioc_key = Column(String(256), unique=True, index=True, nullable=False)  # "type:normalized_value"
    type = Column(String(32), nullable=False)       # ip, domain, url, hash, file_path, tool, filename
    value = Column(String(512), nullable=False)
    hash_type = Column(String(16), nullable=True)   # md5, sha1, sha256
    context = Column(String(128), nullable=True)
    validation_status = Column(String(32), default="unvalidated")  # syntax/scope result; never a maliciousness verdict
    scope = Column(String(24), nullable=True)
    is_inferred = Column(Boolean, default=False)
    source_attribution = Column(String(64), default="command_observation")
    confidence = Column(Float, default=0.0)
    first_seen_session = Column(String(64), nullable=True)
    source_session_count = Column(Integer, default=1)
    source_sessions_json = Column(Text, default="[]")
    evidence_json = Column(Text, default="[]")
    first_seen = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_seen = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    sample_command = Column(Text, nullable=True)   # first command where this IOC was seen


class MitreEvidenceRecord(Base):
    """Per-session MITRE ATT&CK technique evidence."""
    __tablename__ = "mitre_evidence"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.session_id"), nullable=False, index=True)
    technique_id = Column(String(32), nullable=False)   # e.g. T1059.004
    technique_name = Column(String(128), nullable=False)
    tactic_id = Column(String(16), nullable=False)      # e.g. TA0002
    tactic_name = Column(String(64), nullable=False)
    confidence = Column(Float, default=0.0)
    mapping_source = Column(String(32), default="pattern_match")  # pattern_match or category_inference
    evidence_commands_json = Column(Text, default="[]")            # JSON list of commands
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    session = relationship("SessionRecord")


class DeceptionEventRecord(Base):
    """Auditable deception trigger and follow-up observations."""
    __tablename__ = "deception_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.session_id"), nullable=False, index=True)
    strategy = Column(String(64), nullable=False)
    trigger_command = Column(Text, nullable=False)
    decoy_path = Column(String(512), nullable=False)
    interaction_command = Column(Text, nullable=True)
    interaction_commands_json = Column(Text, default="[]")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    interacted_at = Column(DateTime, nullable=True)

