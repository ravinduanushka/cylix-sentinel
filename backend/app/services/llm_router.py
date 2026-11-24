from groq import Groq
from huggingface_hub import InferenceClient
from app.config import settings
from app.services.redactor import redact_secrets


class LLMRouter:
    def __init__(self):
        # Primary high-speed inference client
        self.groq_client = Groq(api_key=settings.groq_api_key)
        # Fallback open-source model client
        self.hf_client = InferenceClient(token=settings.hf_token)

        self.fast_model = "llama-3.1-8b-instant"
        self.reasoning_model = "llama-3.3-70b-versatile"
        self.hf_fallback_model = "Qwen/Qwen2.5-Coder-32B-Instruct"

    def generate(self, system_prompt: str, user_prompt: str, high_reasoning: bool = True) -> dict:
        # Redact any accidental secrets in the code prompt
        safe_user_prompt = redact_secrets(user_prompt)
        model_name = self.reasoning_model if high_reasoning else self.fast_model

        try:
            response = self.groq_client.chat.completions.create(
                model=model_name,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": safe_user_prompt},
                ],
                temperature=0.1,
                max_tokens=2048,
            )
            content = response.choices[0].message.content
            tokens = response.usage.total_tokens if response.usage else 0
            return {"content": content, "tokens": tokens, "provider": "groq"}

        except Exception as e:
            # Fallback to Hugging Face if Groq times out or hits rate limits
            print(f"[LLMRouter] Groq failed ({e}), switching to Hugging Face fallback...")
            combined_prompt = f"{system_prompt}\n\nUser Request:\n{safe_user_prompt}"
            hf_response = self.hf_client.text_generation(
                combined_prompt,
                model=self.hf_fallback_model,
                max_new_tokens=1500,
                temperature=0.1,
            )
            return {"content": hf_response, "tokens": 0, "provider": "huggingface"}


# Singleton router instance
llm_router = LLMRouter()