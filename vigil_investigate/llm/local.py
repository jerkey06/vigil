"""Adaptador de modelo local: un servidor con la API de chat completions de OpenAI.

Sirve para Ollama (por defecto, http://127.0.0.1:11434), llama.cpp, vLLM o LM Studio. Solo
cuenta como local, y por tanto admitido con la política "solo local", si escucha en loopback.
"""

from typing import Any
from urllib.parse import urlsplit

from vigil_investigate.llm.openrouter import OpenRouterProvider, Post, _urllib_post, is_loopback
from vigil_investigate.llm.stream import OpenStream

DEFAULT_URL = "http://127.0.0.1:11434/v1/chat/completions"


class LocalProvider(OpenRouterProvider):
    name = "local"
    label = "El modelo local"

    def __init__(
        self,
        model: str,
        *,
        url: str = DEFAULT_URL,
        api_key: str | None = None,
        timeout_s: float = 300,
        max_tokens: int | None = None,
        temperature: float | None = None,
        post: Post = _urllib_post,
        stream: OpenStream | None = None,
    ) -> None:
        if urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("VIGIL_LOCAL_LLM_URL debe ser una URL http(s)")
        super().__init__(
            api_key or "",
            model,
            timeout_s=timeout_s,
            max_tokens=max_tokens,
            temperature=temperature,
            post=post,
            url=url,
            stream=stream,
        )
        # shortcut: un servidor en otra máquina (o un servicio de Docker por nombre) cuenta
        # como remoto; si hace falta, que el analista lo declare con una lista de hosts.
        self.remote = not is_loopback(url)

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    def _streaming(self, body: dict[str, Any]) -> None:
        super()._streaming(body)
        body["stream_options"] = {"include_usage": True}  # sin esto no informan los tokens

    def _routing(self, body: dict[str, Any]) -> None:
        pass  # no hay agregador detrás
