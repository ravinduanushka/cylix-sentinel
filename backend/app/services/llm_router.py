import requests
from groq import Groq
from app.config import settings


class LLMRouter:
    def __init__(self):
        self.groq_client = Groq(api_key=settings.groq_api_key)
        self.primary_reasoning_model = "openai/gpt-oss-120b"
        self.fast_model = "openai/gpt-oss-20b"
        self.hf_fallback_model = "Qwen/Qwen2.5-Coder-32B-Instruct"

    def generate(self, system_prompt: str, user_prompt: str, high_reasoning: bool = True) -> dict:
        model_name = self.primary_reasoning_model if high_reasoning else self.fast_model
        groq_error_msg = ""

        # Attempt 1: Primary Groq Cloud Inference
        try:
            response = self.groq_client.chat.completions.create(
                model=model_name,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.1,
                max_tokens=4096,
            )
            content = response.choices[0].message.content or ""
            tokens = response.usage.total_tokens if response.usage else 0
            return {"content": content, "tokens": tokens, "provider": f"groq:{model_name}"}

        except Exception as groq_err:
            groq_error_msg = str(groq_err)
            print(f"[LLMRouter] Groq primary failed: {groq_error_msg}")

        # Attempt 2: Unified Hugging Face Router OpenAI-compatible Endpoint
        hf_url = "https://router.huggingface.co/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.hf_token}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.hf_fallback_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": 4096,
            "temperature": 0.1,
        }

        try:
            resp = requests.post(hf_url, headers=headers, json=payload, timeout=60)
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            tokens = data.get("usage", {}).get("total_tokens", 1200)
            return {"content": content, "tokens": tokens, "provider": f"huggingface:{self.hf_fallback_model}"}
        except Exception as hf_err:
            raise RuntimeError(f"Groq error: [{groq_error_msg}] | HF error: [{hf_err}]")


llm_router = LLMRouter()