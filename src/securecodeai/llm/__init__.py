"""The LLM layer: talking to Gemini (or a local Ollama model) and getting back checked JSON.

* settings.py  - reads provider, model and API key from the environment / .env
* client.py    - provider clients (Gemini, Ollama) with retries, caching and usage tracking
* schemas.py   - the exact JSON shapes we ask the model to return
* prompts.py   - the instructions we send
* codebase.py  - collects source files and numbers their lines for the prompt
* cache.py     - stores responses on disk so repeated scans cost nothing
* fake.py      - a scripted stand-in client used by the tests
"""

from securecodeai.llm.client import GeminiClient, LLMClient, LLMError, OllamaClient
from securecodeai.llm.settings import LLMSettings, build_client

__all__ = ["GeminiClient", "LLMClient", "LLMError", "LLMSettings", "OllamaClient", "build_client"]
