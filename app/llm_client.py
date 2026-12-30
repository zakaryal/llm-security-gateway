import httpx
from . import config

async def chat(masked_prompt: str) -> str:
    if config.MOCK_LLM:
        # Deliberately contains a fake email so output DLP masking is demoable without a key.
        return "Mock response. For follow-up, contact demo.user@example.com and I will help with: " + masked_prompt
    headers = {"Authorization": f"Bearer {config.LLM_API_KEY}", "Content-Type": "application/json"}
    payload = {"model": config.LLM_MODEL, "messages": [{"role": "user", "content": masked_prompt}]}
    async with httpx.AsyncClient(timeout=60) as client:
        r = await client.post(f"{config.LLM_BASE_URL}/chat/completions", headers=headers, json=payload)
        r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]
