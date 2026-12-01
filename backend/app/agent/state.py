from typing import TypedDict, Optional


class SentinelState(TypedDict):
    # Target repository and PR metadata
    repo_full_name: str
    pr_number: int
    base_branch: str
    audit_run_id: int

    # File and static analysis context
    file_path: str
    original_code: str
    code_slices: list[dict]
    bandit_findings: list[dict]

    # Security audit & exploit generation
    has_vulnerability: bool
    cwe_id: str
    cvss_score: float
    severity: str
    description_en: str
    description_si: str
    exploit_test_code: str

    # Patching & Reflexion loop tracking
    patched_code: str
    patch_diff: str
    verification_passed: bool
    verification_error: str
    retry_count: int
    reflection_notes: list[str]

    # Cost control & final reporting
    tokens_used: int
    draft_pr_url: Optional[str]
    status: str