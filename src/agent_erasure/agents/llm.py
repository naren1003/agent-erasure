"""LLM wrappers. FakeLLM is deterministic and free; OllamaLLM talks to a local Ollama server."""


class FakeLLM:
    """Copies the tail of the prompt, so secrets propagate into derived objects (worst case for leakage)."""

    def generate(self, prompt: str) -> str:
        return "SUMMARY: " + prompt[-300:]


class OllamaLLM:
    def __init__(self, model: str = "qwen2.5:3b", url: str = "http://localhost:11434"):
        self.model, self.url = model, url

    def generate(self, prompt: str, temperature: float = 0.0, num_predict: int = 200) -> str:
        import requests
        r = requests.post(
            f"{self.url}/api/generate",
            json={"model": self.model, "prompt": prompt, "stream": False,
                  "options": {"temperature": temperature, "num_predict": num_predict, "seed": 0}},
            timeout=600,
        )
        r.raise_for_status()
        return r.json()["response"]


class CachedLLM:
    """Remembers answers by prompt, so every system under test sees identical texts and the model runs once."""

    def __init__(self, inner):
        self.inner, self.cache = inner, {}

    def generate(self, prompt: str) -> str:
        if prompt not in self.cache:
            self.cache[prompt] = self.inner.generate(prompt)
        return self.cache[prompt]