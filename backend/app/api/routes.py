from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from app.schemas.audit_schema import ManualScanRequest
from app.tools.github_client import github_tool
from app.agent.graph import sentinel_agent
from app.memory.relational_db import SessionLocal, AuditRun, VulnerabilityFinding, ReflectionLog

router = APIRouter(prefix="/api", tags=["CodeGuard AI API"])


def execute_pr_audit(repo_full_name: str, pr_number: int, base_branch: str = "main") -> dict:
    # Create an audit run record and execute the LangGraph agent on modified Python files
    db = SessionLocal()
    audit_run = AuditRun(repo_name=repo_full_name, pr_number=pr_number, status="running")
    db.add(audit_run)
    db.commit()
    db.refresh(audit_run)
    audit_id = audit_run.id
    db.close()

    try:
        pr_files = github_tool.get_pr_files(repo_full_name, pr_number)
        if not pr_files:
            db = SessionLocal()
            run = db.query(AuditRun).filter(AuditRun.id == audit_id).first()
            if run:
                run.status = "completed_no_python_files"
                db.commit()
            db.close()
            return {"audit_id": audit_id, "message": "No modified Python files found in PR."}

        results = []
        for file_info in pr_files:
            initial_state = {
                "repo_full_name": repo_full_name,
                "pr_number": pr_number,
                "base_branch": base_branch,
                "audit_run_id": audit_id,
                "file_path": file_info["filename"],
                "original_code": file_info["full_content"],
                "code_slices": [],
                "bandit_findings": [],
                "has_vulnerability": False,
                "cwe_id": "NONE",
                "cvss_score": 0.0,
                "severity": "NONE",
                "description_en": "",
                "description_si": "",
                "exploit_test_code": "",
                "patched_code": "",
                "patch_diff": "",
                "verification_passed": False,
                "verification_error": "",
                "retry_count": 0,
                "reflection_notes": [],
                "tokens_used": 0,
                "draft_pr_url": None,
                "status": "started",
            }
            final_state = sentinel_agent.invoke(initial_state)
            results.append({
                "file_path": final_state["file_path"],
                "has_vulnerability": final_state["has_vulnerability"],
                "cwe_id": final_state["cwe_id"],
                "severity": final_state["severity"],
                "verification_passed": final_state["verification_passed"],
                "draft_pr_url": final_state["draft_pr_url"],
                "tokens_used": final_state["tokens_used"],
            })

        return {"audit_id": audit_id, "status": "completed", "results": results}

    except Exception as e:
        db = SessionLocal()
        run = db.query(AuditRun).filter(AuditRun.id == audit_id).first()
        if run:
            run.status = f"failed: {str(e)[:200]}"
            db.commit()
        db.close()
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/scan")
def trigger_manual_scan(payload: ManualScanRequest):
    # Trigger a synchronous security audit on a specific GitHub PR
    return execute_pr_audit(
        repo_full_name=payload.repo_full_name,
        pr_number=payload.pr_number,
        base_branch=payload.base_branch,
    )


@router.post("/webhook/github")
async def github_webhook(request: Request, background_tasks: BackgroundTasks):
    # Receive GitHub pull_request webhook events and dispatch background audit
    event = request.headers.get("X-GitHub-Event", "")
    if event != "pull_request":
        return {"ignored": True, "reason": f"Unsupported event: {event}"}

    body = await request.json()
    action = body.get("action")
    if action not in ("opened", "synchronize", "reopened"):
        return {"ignored": True, "reason": f"Ignored PR action: {action}"}

    repo_full_name = body["repository"]["full_name"]
    pr_number = body["pull_request"]["number"]
    base_branch = body["pull_request"]["base"]["ref"]

    background_tasks.add_task(execute_pr_audit, repo_full_name, pr_number, base_branch)
    return {"accepted": True, "repo": repo_full_name, "pr_number": pr_number}


@router.get("/audits")
def list_audits():
    # Return all audit runs, findings, and reflection logs for the React dashboard
    db = SessionLocal()
    try:
        runs = db.query(AuditRun).order_by(AuditRun.id.desc()).all()
        reflections = db.query(ReflectionLog).order_by(ReflectionLog.id.desc()).limit(20).all()

        audit_list = []
        for run in runs:
            findings_data = [
                {
                    "id": f.id,
                    "file_path": f.file_path,
                    "cwe_id": f.cwe_id,
                    "cvss_score": f.cvss_score,
                    "severity": f.severity,
                    "description_en": f.description_en,
                    "description_si": f.description_si,
                    "patch_diff": f.patch_diff,
                    "is_verified": bool(f.is_verified),
                }
                for f in run.findings
            ]
            audit_list.append({
                "id": run.id,
                "repo_name": run.repo_name,
                "pr_number": run.pr_number,
                "status": run.status,
                "tokens_used": run.tokens_used,
                "created_at": run.created_at.isoformat(),
                "findings": findings_data,
            })

        reflection_list = [
            {
                "id": r.id,
                "repo_name": r.repo_name,
                "cwe_id": r.cwe_id,
                "attempt_number": r.attempt_number,
                "reflection_note": r.reflection_note,
                "created_at": r.created_at.isoformat(),
            }
            for r in reflections
        ]

        return {"audits": audit_list, "reflections": reflection_list}
    finally:
        db.close()


@router.delete("/audits/{audit_id}")
def delete_audit(audit_id: int):
    # Delete a specific audit run and its associated findings from SQLite
    db = SessionLocal()
    try:
        audit = db.query(AuditRun).filter(AuditRun.id == audit_id).first()
        if not audit:
            raise HTTPException(status_code=404, detail="Audit record not found")
        db.delete(audit)
        db.commit()
        return {"deleted": True, "audit_id": audit_id}
    finally:
        db.close()


@router.delete("/reflections")
def clear_reflections():
    # Clear all reflection log entries from SQLite
    db = SessionLocal()
    try:
        db.query(ReflectionLog).delete()
        db.commit()
        return {"cleared": True}
    finally:
        db.close()