from typing import Any

from oidc_exchange._oidc_exchange import OidcExchange as _OidcExchange

try:
    from oidc_exchange._asgi import make_asgi_app
except ImportError:
    make_asgi_app = None

try:
    from oidc_exchange._wsgi import make_wsgi_app
except ImportError:
    make_wsgi_app = None


class OidcExchange:
    def __init__(self, *, config: str | None = None, config_string: str | None = None) -> None:
        self._inner = _OidcExchange(config=config, config_string=config_string)

    def handle_request_sync(self, request: dict[str, Any]) -> dict[str, Any]:
        return self._inner.handle_request_sync(request)

    async def handle_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """Executor-backed coroutine; abi3 prevents the native asyncio bridge."""
        import asyncio

        return await asyncio.to_thread(self._inner.handle_request_sync, request)

    def limits(self) -> dict[str, int]:
        return {"max_body_bytes": self._inner.limits()}

    def asgi_app(self) -> Any:
        if make_asgi_app is None:
            raise NotImplementedError("ASGI adapter will be implemented in Task 4.2")
        return make_asgi_app(self)

    def wsgi_app(self, *, input_terminated: bool = False) -> Any:
        """See make_wsgi_app for when to set input_terminated."""
        if make_wsgi_app is None:
            raise NotImplementedError("WSGI adapter will be implemented in Task 4.2")
        return make_wsgi_app(self, input_terminated=input_terminated)

    def shutdown(self) -> None:
        self._inner.shutdown()


__all__ = ["OidcExchange"]
