from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, Float, Text, DateTime, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from app.config import settings

# Create SQLite engine (check_same_thread=False required for FastAPI)
engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False} if "sqlite" in settings.database_url else {}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class AuditRun(Base):
    __tablename__ = "audit_runs"

    id = Column(Integer, primary_key=True, index=True)
    repo_name = Column(String, index=True)
    pr_number = Column(Integer, index=True)
    status = Column(String, default="running")  # running, completed, failed
    tokens_used = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)

    findings = relationship("VulnerabilityFinding", back_populates="audit_run")


class VulnerabilityFinding(Base):
    __tablename__ = "vulnerability_findings"

    id = Column(Integer, primary_key=True, index=True)
    audit_run_id = Column(Integer, ForeignKey("audit_runs.id"))
    file_path = Column(String)
    cwe_id = Column(String)
    cvss_score = Column(Float)
    severity = Column(String)
    description_en = Column(Text)
    description_si = Column(Text)
    patch_diff = Column(Text, nullable=True)
    is_verified = Column(Integer, default=0)  # 0 = unverified, 1 = test passed

    audit_run = relationship("AuditRun", back_populates="findings")


class ReflectionLog(Base):
    __tablename__ = "reflection_logs"

    id = Column(Integer, primary_key=True, index=True)
    repo_name = Column(String, index=True)
    cwe_id = Column(String)
    attempt_number = Column(Integer)
    error_trace = Column(Text)
    reflection_note = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)


def init_db():
    # Create all database tables if they do not exist
    Base.metadata.create_all(bind=engine)