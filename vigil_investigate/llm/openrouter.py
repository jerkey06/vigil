"""Adaptador de OpenRouter: un agregador con muchos modelos detrás de una sola clave.

API compatible con chat completions de OpenAI. Referencia: https://openrouter.ai/docs
"""

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from decimal import Decimal, InvalidOperation
from ipaddress import ip_address
from typing import Any

from pydantic import BaseModel

from vigil_investigate.branding import NAME
from vigil_investigate.llm.base import (
    LLMError,
    LLMOutputError,
    LLMResponse,
    Message,
    ToolCall,
    ToolDef,
    Usage,
    validate_structured,
)
from vigil_investigate.llm.stream import OnText, OpenStream, collect, open_stream

URL = "https://openrouter.ai/api/v1/chat/completions"

# (url, cabeceras, cuerpo, timeout) -> (estado HTTP, cuerpo). Inyectable para las pruebas.
Post = Callable[[str, dict[str, str], bytes, float], tuple[int, bytes]]


# Sin proxy: con http_proxy definido, urllib mandaría fuera también lo dirigido a loopback.
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def is_loopback(url: str) -> bool:
    host = urllib.parse.urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _urllib_post(
    url: str, headers: dict[str, str], body: bytes, timeout: float
) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        send = _DIRECT.open if is_loopback(url) else urllib.request.urlopen
        with send(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, TimeoutError) as e:
        reason = getattr(e, "reason", e)
        host = urllib.parse.urlsplit(url).hostname
        raise LLMError(f"no se pudo contactar con {host}: {reason}") from None


def _urllib_stream(url: str, headers: dict[str, str], body: bytes, timeout: float):
    opener = _DIRECT.open if is_loopback(url) else urllib.request.urlopen
    return open_stream(opener, url, headers, body, timeout)


def _message(m: Message) -> dict[str, Any]:
    out: dict[str, Any] = {"role": m.role, "content": m.content}
    if m.tool_calls:
        out["tool_calls"] = [
            {
                "id": c.id,
                "type": "function",
                "function": {"name": c.name, "arguments": json.dumps(c.arguments)},
            }
            for c in m.tool_calls
        ]
    if m.tool_call_id:
        out["tool_call_id"] = m.tool_call_id
    return out


def _arguments(raw: Any) -> dict[str, Any]:
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        raise LLMOutputError("el modelo propuso argumentos que no son JSON") from None
    if not isinstance(value, dict):
        raise LLMOutputError("el modelo propuso argumentos que no son un objeto JSON")
    return value


def _cost_micro(cost: Any) -> int | None:
    try:
        return int((Decimal(str(cost)) * 1_000_000).to_integral_value())
    except (InvalidOperation, ValueError, TypeError):
        return None


class OpenRouterProvider:
    name = "openrouter"
    label = "OpenRouter"  # en los mensajes de error
    remote = True

    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        timeout_s: float = 120,
        max_tokens: int | None = None,
        temperature: float | None = None,
        post: Post = _urllib_post,
        url: str = URL,
        stream: OpenStream | None = None,
    ) -> None:
        self.model = model
        self._api_key = api_key
        self._timeout = timeout_s
        self._max_tokens = max_tokens
        self._temperature = temperature
        self._post = post
        # Con un post propio (pruebas) no se abre ninguna conexión por otro lado.
        self._open_stream = stream or (_urllib_stream if post is _urllib_post else None)
        self._url = url

    def __repr__(self) -> str:  # sin la clave
        return f"{type(self).__name__}(model={self.model!r})"

    @property
    def host(self) -> str | None:
        """A quién se conecta de verdad, para decirle al usuario a dónde van los datos."""
        return urllib.parse.urlsplit(self._url).hostname

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
            "X-Title": NAME,
        }

    def _routing(self, body: dict[str, Any]) -> None:
        # Solo proveedores que soporten herramientas o salida estructurada, sin degradar.
        body["provider"] = {"require_parameters": True}

    def _streaming(self, body: dict[str, Any]) -> None:
        body["stream"] = True  # OpenRouter incluye siempre el uso en el último fragmento

    def stream(
        self, messages: Sequence[Message], tools: Sequence[ToolDef], on_text: OnText
    ) -> LLMResponse:
        """Como complete, y va pasando a on_text el texto recibido hasta el momento."""
        if self._open_stream is None:
            return self.complete(messages, tools)
        body = self._body(messages, tools, None)
        self._streaming(body)
        status, lines = self._open_stream(
            self._url, self._headers(), json.dumps(body).encode(), self._timeout
        )
        return self._parse(status, collect(lines, on_text), None)

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef] = (),
        response_schema: type[BaseModel] | None = None,
    ) -> LLMResponse:
        body = self._body(messages, tools, response_schema)
        status, raw = self._post(
            self._url, self._headers(), json.dumps(body).encode(), self._timeout
        )
        return self._parse(status, raw, response_schema)

    def _body(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef],
        response_schema: type[BaseModel] | None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"model": self.model, "messages": [_message(m) for m in messages]}
        if self._max_tokens is not None:
            body["max_tokens"] = self._max_tokens
        if self._temperature is not None:
            body["temperature"] = self._temperature
        if tools:
            body["tools"] = [{"type": "function", "function": t.model_dump()} for t in tools]
        if response_schema is not None:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": response_schema.__name__,
                    "strict": True,
                    "schema": response_schema.model_json_schema(),
                },
            }
        if tools or response_schema is not None:
            self._routing(body)
        return body

    def _parse(
        self, status: int, raw: bytes, response_schema: type[BaseModel] | None
    ) -> LLMResponse:
        try:
            data = json.loads(raw)
        except ValueError:
            raise LLMError(f"{self.label} respondió HTTP {status} sin JSON") from None
        if not isinstance(data, dict):
            raise LLMError(f"{self.label} respondió HTTP {status} con un formato inesperado")

        # Los errores pueden llegar con HTTP 200 en el cuerpo o en la primera opción.
        choices = data.get("choices") or [{}]
        error = data.get("error") or choices[0].get("error")
        if status != 200 or error:
            message = error.get("message", "") if isinstance(error, dict) else str(error or "")
            raise LLMError(f"{self.label} HTTP {status}: {message[:300] or 'error sin detalle'}")

        try:
            choice = choices[0]
            msg = choice["message"]
            calls = [
                ToolCall(
                    id=c["id"],
                    name=c["function"]["name"],
                    arguments=_arguments(c["function"].get("arguments") or "{}"),
                )
                for c in msg.get("tool_calls") or []
            ]
        except (KeyError, TypeError, IndexError):
            raise LLMError(f"{self.label} respondió con un formato inesperado") from None

        usage = data.get("usage") or {}
        content = msg.get("content")
        return LLMResponse(
            provider=self.name,
            model=data.get("model") or self.model,
            upstream_provider=data.get("provider"),
            content=content,
            tool_calls=calls,
            structured=(
                validate_structured(content, response_schema)
                if response_schema is not None and not calls
                else None
            ),
            finish_reason=choice.get("finish_reason"),
            usage=Usage(
                input_tokens=int(usage.get("prompt_tokens") or 0),
                output_tokens=int(usage.get("completion_tokens") or 0),
                cost_micro=_cost_micro(usage.get("cost")),
            ),
        )
