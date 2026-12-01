from github import Github, GithubException
from app.config import settings


class GitHubToolClient:
    def __init__(self):
        # Initialize authenticated GitHub client using fine-grained PAT
        self.client = Github(settings.github_token)

    def get_pr_files(self, repo_full_name: str, pr_number: int) -> list[dict]:
        # Fetch modified Python files and their full source content from a PR
        repo = self.client.get_repo(repo_full_name)
        pr = repo.get_pull(pr_number)
        head_sha = pr.head.sha

        changed_files = []
        for file in pr.get_files():
            if file.status == "removed" or not file.filename.endswith(".py"):
                continue

            file_content = repo.get_contents(file.filename, ref=head_sha).decoded_content.decode("utf-8")
            changed_files.append({
                "filename": file.filename,
                "status": file.status,
                "patch": file.patch or "",
                "full_content": file_content,
                "head_sha": head_sha,
            })

        return changed_files

    def create_fix_branch_and_pr(
        self,
        repo_full_name: str,
        base_branch: str,
        pr_number: int,
        file_path: str,
        patched_content: str,
        pr_title: str,
        pr_body: str,
    ) -> dict:
        # Create an isolated fix branch, commit the verified patch, and open a Draft PR
        repo = self.client.get_repo(repo_full_name)
        fix_branch = f"fix/sentinel-pr-{pr_number}"

        base_ref = repo.get_git_ref(f"heads/{base_branch}")
        base_sha = base_ref.object.sha

        try:
            repo.create_git_ref(ref=f"refs/heads/{fix_branch}", sha=base_sha)
        except GithubException:
            # Branch already exists; continue updating file on existing branch
            pass

        commit_message = f"security(sentinel): remediate vulnerability in {file_path}"
        try:
            existing_file = repo.get_contents(file_path, ref=fix_branch)
            repo.update_file(
                path=file_path,
                message=commit_message,
                content=patched_content,
                sha=existing_file.sha,
                branch=fix_branch,
            )
        except GithubException as exc:
            if exc.status != 404:
                raise
            # File was newly added in the PR and does not exist on base_branch yet
            repo.create_file(
                path=file_path,
                message=commit_message,
                content=patched_content,
                branch=fix_branch,
            )

        draft_pr = repo.create_pull(
            title=pr_title,
            body=pr_body,
            head=fix_branch,
            base=base_branch,
            draft=True,
        )

        return {
            "fix_branch": fix_branch,
            "draft_pr_number": draft_pr.number,
            "draft_pr_url": draft_pr.html_url,
        }


github_tool = GitHubToolClient()