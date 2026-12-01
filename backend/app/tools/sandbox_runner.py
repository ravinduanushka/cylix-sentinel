import json
import subprocess
import sys
import tempfile
from pathlib import Path


def run_bandit_scan(source_code: str, filename: str = "target.py") -> list[dict]:
    # Run Bandit static security analysis inside an isolated temporary folder
    with tempfile.TemporaryDirectory() as tmp_dir:
        target_path = Path(tmp_dir) / Path(filename).name
        target_path.write_text(source_code, encoding="utf-8")

        result = subprocess.run(
            [sys.executable, "-m", "bandit", "-f", "json", "-q", str(target_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )

        if not result.stdout.strip():
            return []

        try:
            data = json.loads(result.stdout)
            return [
                {
                    "test_id": item.get("test_id"),
                    "issue_severity": item.get("issue_severity"),
                    "issue_confidence": item.get("issue_confidence"),
                    "issue_text": item.get("issue_text"),
                    "line_number": item.get("line_number"),
                }
                for item in data.get("results", [])
            ]
        except json.JSONDecodeError:
            return []


def run_isolated_verification(
    target_filename: str,
    target_code: str,
    test_code: str,
    use_docker: bool = False,
) -> dict:
    # Execute exploit/regression tests against target code in an isolated sandbox
    module_name = Path(target_filename).name

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        (tmp_path / module_name).write_text(target_code, encoding="utf-8")
        (tmp_path / "test_security.py").write_text(test_code, encoding="utf-8")

        if use_docker:
            cmd = [
                "docker", "run", "--rm",
                "--network", "none",
                "--memory", "256m",
                "--cpus", "0.5",
                "-v", f"{tmp_dir}:/workspace:ro",
                "-w", "/workspace",
                "python:3.12-slim",
                "python", "-B", "test_security.py",
            ]
        else:
            cmd = [sys.executable, "-B", "test_security.py"]

        try:
            proc = subprocess.run(
                cmd,
                cwd=tmp_dir,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return {
                "passed": proc.returncode == 0,
                "exit_code": proc.returncode,
                "stdout": proc.stdout[:1500],
                "stderr": proc.stderr[:1500],
            }
        except subprocess.TimeoutExpired:
            return {
                "passed": False,
                "exit_code": -1,
                "stdout": "",
                "stderr": "Execution timed out after 10 seconds.",
            }