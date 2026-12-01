from pydantic import BaseModel


class ManualScanRequest(BaseModel):
    repo_full_name: str
    pr_number: int
    base_branch: str = "main"