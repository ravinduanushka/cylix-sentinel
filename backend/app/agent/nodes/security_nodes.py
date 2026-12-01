import difflib
import json
import re
from app.agent.state import SentinelState
from app.services.llm_router import llm_router
from app.tools.ast_parser import extract_code_slices
from app.tools.sandbox_runner import run_bandit_scan, run_isolated_verification
from app.tools.github_client import github_tool
from app.memory.relational_db import SessionLocal, AuditRun, VulnerabilityFinding, ReflectionLog


def _extract_json(text: str) -> dict:
    # Safely parse JSON block from LLM markdown response
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(0))
        except json.JSONDecodeError:
            pass
    return {}


def _extract_python_code(text: str) -> str:
    # Strip markdown code fences if present
    match = re.search(r"```(?:python)?\n(.*?)```", text, re.DOTALL)
    if match:
        return match.group(1).strip()
    return text.strip()


def recon_node(state: SentinelState) -> dict:
    # Step 1: Parse AST slices and run Bandit static scan
    code = state["original_code"]
    slices = extract_code_slices(code)
    bandit_results = run_bandit_scan(code, state["file_path"])
    return {
        "code_slices": slices,
        "bandit_findings": bandit_results,
        "status": "recon_completed",
    }


def auditor_node(state: SentinelState) -> dict:
    # Step 2: Deep vulnerability audit using high-reasoning LLM
    system_prompt = (
        "You are an expert DevSecOps security auditor. Analyze the Python code, AST slices, "
        "and static analysis hints for real security vulnerabilities (OWASP Top 10 / CWE). "
        "Write clear, plain text descriptions without any markdown backticks (`) or formatting symbols. "
        "Respond strictly in valid JSON with keys: "
        '{"has_vulnerability": bool, "cwe_id": "CWE-XXX", "cvss_score": float, '
        '"severity": "LOW|MEDIUM|HIGH|CRITICAL", "description_en": "..."}'
    )
    user_prompt = (
        f"File: {state['file_path']}\n"
        f"Bandit Hints: {json.dumps(state['bandit_findings'])}\n"
        f"AST Slices: {json.dumps(state['code_slices'])}\n\n"
        f"Full Source Code:\n{state['original_code']}"
    )

    res = llm_router.generate(system_prompt, user_prompt, high_reasoning=True)
    parsed = _extract_json(res["content"])

    has_vuln = bool(parsed.get("has_vulnerability", len(state["bandit_findings"]) > 0))
    desc_en = str(parsed.get("description_en", "Potential security vulnerability detected.")).replace("`", "")

    return {
        "has_vulnerability": has_vuln,
        "cwe_id": parsed.get("cwe_id", "CWE-78" if has_vuln else "NONE"),
        "cvss_score": float(parsed.get("cvss_score", 7.5 if has_vuln else 0.0)),
        "severity": parsed.get("severity", "HIGH" if has_vuln else "NONE"),
        "description_en": desc_en,
        "description_si": "",
        "tokens_used": state["tokens_used"] + res["tokens"],
        "status": "audit_completed",
    }


def exploit_writer_node(state: SentinelState) -> dict:
    # Step 3: Write a deterministic Python security verification test for the exact functions in Target Source Code
    module_name = state["file_path"].split("/")[-1].replace(".py", "")
    system_prompt = (
        "You are a Python security test engineer. Write a short, deterministic Python test script using "
        f"plain `assert` statements (do NOT use `unittest.TestCase`) that imports `{module_name}` and calls ONLY "
        "the exact function names defined in the Target Source Code.\n"
        "- For SQL injection (CWE-89): create a temporary SQLite database inside `tempfile.TemporaryDirectory()`, "
        "insert a sample user row, ALWAYS call `conn.close()` immediately after setup so the file is unlocked on Windows, "
        "verify a normal username returns that row, and verify `' OR '1'='1` returns `None`. Do NOT call `os.remove()`.\n"
        "- For command injection (CWE-78): use `unittest.mock.patch` on `subprocess.check_output` and verify malicious "
        "input raises `ValueError` while a valid hostname succeeds.\n"
        "- For path traversal (CWE-22): use `tempfile.TemporaryDirectory()`, create a valid file inside `base_dir` and a "
        "secret file outside `base_dir`, verify reading the valid file succeeds, and wrap the traversal call "
        "(`../secret.txt`) in `try ... except (ValueError, PermissionError, OSError):` asserting that an exception is raised "
        "and the secret content is NEVER returned.\n"
        "NEVER invent function names that do not exist in Target Source Code. "
        "Return ONLY valid Python code inside ```python blocks."
    )
    user_prompt = (
        f"Module to import: {module_name}\n"
        f"Vulnerability: {state['cwe_id']} - {state['description_en']}\n\n"
        f"Target Source Code:\n{state['original_code']}"
    )

    res = llm_router.generate(system_prompt, user_prompt, high_reasoning=True)
    test_code = _extract_python_code(res["content"])

    return {
        "exploit_test_code": test_code,
        "tokens_used": state["tokens_used"] + res["tokens"],
        "status": "exploit_written",
    }


def patch_engineer_node(state: SentinelState) -> dict:
    # Step 4: Generate secure remediated source code using prior reflection notes if retrying
    reflection_context = ""
    if state["reflection_notes"]:
        reflection_context = (
            "\nPrevious patch attempts failed verification. Fix these exact issues:\n"
            + "\n".join(f"- {note}" for note in state["reflection_notes"])
        )

    system_prompt = (
        "You are a senior security software engineer. Fix the security vulnerability in the given Python file "
        "while preserving all legitimate functionality and function signatures. "
        "NEVER use shell=True, eval(), exec(), or os.system(); always use shell=False with list arguments "
        "and parameterized queries so static analyzers like Bandit report zero HIGH or MEDIUM issues. "
        "Return ONLY the complete, valid remediated Python file inside ```python blocks."
    )
    user_prompt = (
        f"Vulnerability ({state['cwe_id']}): {state['description_en']}\n"
        f"{reflection_context}\n\n"
        f"Original Code:\n{state['original_code']}"
    )

    res = llm_router.generate(system_prompt, user_prompt, high_reasoning=True)
    patched = _extract_python_code(res["content"])

    diff = "\n".join(
        difflib.unified_diff(
            state["original_code"].splitlines(),
            patched.splitlines(),
            fromfile=f"a/{state['file_path']}",
            tofile=f"b/{state['file_path']}",
            lineterm="",
        )
    )

    return {
        "patched_code": patched,
        "patch_diff": diff,
        "tokens_used": state["tokens_used"] + res["tokens"],
        "status": "patch_generated",
    }


def verifier_node(state: SentinelState) -> dict:
    # Step 5: Verify patched code in isolated sandbox and static analyzer
    bandit_after = run_bandit_scan(state["patched_code"], state["file_path"])
    exec_result = run_isolated_verification(
        target_filename=state["file_path"],
        target_code=state["patched_code"],
        test_code=state["exploit_test_code"],
        use_docker=False,
    )

    high_issues = [b for b in bandit_after if b["issue_severity"] in ("HIGH", "MEDIUM")]
    passed = exec_result["passed"] and len(high_issues) == 0

    if passed:
        return {
            "verification_passed": True,
            "verification_error": "",
            "status": "verified",
        }

    # Build reflection feedback for the next retry round
    attempt = state["retry_count"] + 1
    error_detail = exec_result["stderr"] or exec_result["stdout"] or f"Remaining Bandit issues: {high_issues}"
    reflection_note = f"Attempt {attempt} failed: {error_detail[:400]}"

    # Persist reflection log in SQLite
    db = SessionLocal()
    try:
        db.add(
            ReflectionLog(
                repo_name=state["repo_full_name"],
                cwe_id=state["cwe_id"],
                attempt_number=attempt,
                error_trace=error_detail[:1000],
                reflection_note=reflection_note,
            )
        )
        db.commit()
    finally:
        db.close()

    return {
        "verification_passed": False,
        "verification_error": error_detail,
        "retry_count": attempt,
        "reflection_notes": state["reflection_notes"] + [reflection_note],
        "status": "verification_failed_retrying",
    }


def reporter_node(state: SentinelState) -> dict:
    # Step 6: Save findings to SQLite and open Draft PR on GitHub if verified
    draft_url = None

    if state["has_vulnerability"] and state["verification_passed"]:
        pr_title = f"[CodeGuard AI] Security Fix: {state['cwe_id']} in {state['file_path']}"
        pr_body = (
            f"### Automated Security Remediation by CodeGuard AI\n\n"
            f"- **Vulnerability:** `{state['cwe_id']}` ({state['severity']} | CVSS {state['cvss_score']})\n"
            f"- **Summary:** {state['description_en']}\n"
            f"- **Sandbox Verification:** Passed after {state['retry_count'] + 1} attempt(s)\n\n"
            f"*Please review the diff below and merge when ready.*"
        )
        pr_info = github_tool.create_fix_branch_and_pr(
            repo_full_name=state["repo_full_name"],
            base_branch=state["base_branch"],
            pr_number=state["pr_number"],
            file_path=state["file_path"],
            patched_content=state["patched_code"],
            pr_title=pr_title,
            pr_body=pr_body,
        )
        draft_url = pr_info["draft_pr_url"]

    # Update SQLite records
    db = SessionLocal()
    try:
        if state["has_vulnerability"]:
            db.add(
                VulnerabilityFinding(
                    audit_run_id=state["audit_run_id"],
                    file_path=state["file_path"],
                    cwe_id=state["cwe_id"],
                    cvss_score=state["cvss_score"],
                    severity=state["severity"],
                    description_en=state["description_en"],
                    description_si=state["description_si"],
                    patch_diff=state["patch_diff"],
                    is_verified=1 if state["verification_passed"] else 0,
                )
            )
        audit = db.query(AuditRun).filter(AuditRun.id == state["audit_run_id"]).first()
        if audit:
            audit.status = "completed"
            audit.tokens_used = state["tokens_used"]
        db.commit()
    finally:
        db.close()

    return {
        "draft_pr_url": draft_url,
        "status": "completed",
    }