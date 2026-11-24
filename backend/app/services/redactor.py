import re

# Regex patterns for common secrets and PII
SECRET_PATTERNS = [
    (r'(?i)(api_key|apikey|secret|password|passwd|token)\s*=\s*["\']([^"\']+)["\']', r'\1="[REDACTED_SECRET]"'),
    (r'ghp_[A-Za-z0-9_]{36}', '[REDACTED_GITHUB_TOKEN]'),
    (r'github_pat_[A-Za-z0-9_]{22,}', '[REDACTED_GITHUB_PAT]'),
    (r'gsk_[A-Za-z0-9]{48,}', '[REDACTED_GROQ_KEY]'),
    (r'hf_[A-Za-z0-9]{30,}', '[REDACTED_HF_TOKEN]'),
    (r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', '[REDACTED_EMAIL]'),
]


def redact_secrets(code_text: str) -> str:
    # Mask sensitive credentials and emails before sending code to LLMs
    sanitized = code_text
    for pattern, replacement in SECRET_PATTERNS:
        sanitized = re.sub(pattern, replacement, sanitized)
    return sanitized