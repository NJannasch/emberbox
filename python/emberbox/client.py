"""HTTP/SSE client for Emberbox control API (zero external dependencies)."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Iterable


class EmberboxError(RuntimeError):
    """Raised when the Emberbox control API returns an error."""


@dataclass(frozen=True)
class DomainRequest:
    id: str
    session: str
    host: str
    port: int
    created_unix: int = 0


class EmberboxClient:
    """Thin client for `emberbox serve`."""

    def __init__(self, base_url: str, token: str, timeout: float = 60.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {self.token}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base_url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                msg = json.loads(raw).get("error", raw)
            except Exception:
                msg = raw
            raise EmberboxError(f"{method} {path} -> HTTP {e.code}: {msg}") from e

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def list_sessions(self) -> list[dict[str, Any]]:
        return self._request("GET", "/sessions").get("sessions", [])

    def session(
        self,
        name: str,
        *,
        start_url: str = "https://example.com",
        allow: Iterable[str] | None = None,
        ask_mode: bool = False,
        create_if_missing: bool = True,
        stop_on_exit: bool = False,
    ) -> "EmberboxSession":
        return EmberboxSession(
            self,
            name,
            start_url=start_url,
            allow=list(allow) if allow is not None else None,
            ask_mode=ask_mode,
            create_if_missing=create_if_missing,
            stop_on_exit=stop_on_exit,
        )


class EmberboxSession:
    """Context manager & handle for an isolated Emberbox Firecracker session."""

    def __init__(
        self,
        client: EmberboxClient,
        name: str,
        *,
        start_url: str = "https://example.com",
        allow: list[str] | None = None,
        ask_mode: bool = False,
        create_if_missing: bool = True,
        stop_on_exit: bool = False,
    ) -> None:
        self.client = client
        self.name = name
        self._start_url = start_url
        self._allow = allow
        self._ask_mode = ask_mode
        self._create_if_missing = create_if_missing
        self._stop_on_exit = stop_on_exit
        self._info: dict[str, Any] = {}
        self._triage_stop = threading.Event()
        self._triage_thread: threading.Thread | None = None

    @property
    def vnc_url(self) -> str:
        return str(self._info.get("novnc", ""))

    @property
    def mcp_url(self) -> str:
        return str(self._info.get("mcp", ""))

    @property
    def proxy_url(self) -> str:
        return str(self._info.get("proxy", ""))

    def ensure(self) -> dict[str, Any]:
        try:
            info = self.inspect()
        except EmberboxError:
            if not self._create_if_missing:
                raise
            payload: dict[str, Any] = {
                "name": self.name,
                "start_url": self._start_url,
                "auto_start": True,
                "ask_mode": self._ask_mode,
            }
            if self._allow is not None:
                payload["allowlist"] = "\n".join(self._allow) + "\n"
            res = self.client._request("POST", "/sessions", payload)
            self._info = res.get("session", {})
            return self._info

        if self._allow is not None:
            self.set_allowlist(self._allow)
        self.set_ask_mode(self._ask_mode)
        if not info.get("running"):
            self.start()
        return self._info

    def __enter__(self) -> "EmberboxSession":
        self.ensure()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop_triage()
        if self._stop_on_exit:
            self.stop()

    def inspect(self) -> dict[str, Any]:
        self._info = self.client._request("GET", f"/sessions/{self.name}/inspect")
        return self._info

    def start(self) -> dict[str, Any]:
        res = self.client._request("POST", f"/sessions/{self.name}/start")
        self._info = res.get("session", self._info)
        return res

    def stop(self) -> dict[str, Any]:
        res = self.client._request("POST", f"/sessions/{self.name}/stop")
        self._info = res.get("session", self._info)
        return res

    def snapshot(self, snap: str, *, stay_paused: bool = False) -> dict[str, Any]:
        res = self.client._request(
            "POST",
            f"/sessions/{self.name}/snapshot",
            {"snap": snap, "stay_paused": stay_paused},
        )
        self._info = res.get("session", self._info)
        return res

    def restore(self, snap: str) -> dict[str, Any]:
        res = self.client._request("POST", f"/sessions/{self.name}/restore", {"snap": snap})
        self._info = res.get("session", self._info)
        return res

    def get_vnc_password(self) -> str:
        return str(self.client._request("GET", f"/sessions/{self.name}/vnc-password").get("password", ""))

    def set_vnc_password(self, password: str) -> dict[str, Any]:
        return self.client._request("POST", f"/sessions/{self.name}/vnc-password", {"password": password})

    def set_allowlist(self, domains: Iterable[str]) -> dict[str, Any]:
        text = "\n".join(d.strip() for d in domains if d.strip()) + "\n"
        return self.client._request("PUT", f"/sessions/{self.name}/allowlist", {"allowlist": text})

    def set_ask_mode(self, enabled: bool) -> dict[str, Any]:
        return self.client._request("PUT", f"/sessions/{self.name}/ask-mode", {"ask_mode": bool(enabled)})

    def list_requests(self) -> dict[str, Any]:
        return self.client._request("GET", f"/sessions/{self.name}/requests")

    def resolve_request(self, req_id: str, action: str, rule: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"action": action}
        if rule:
            payload["rule"] = rule
        return self.client._request("POST", f"/sessions/{self.name}/requests/{req_id}", payload)

    def on_domain_request(
        self,
        handler: Callable[[DomainRequest], str | tuple[str, str]],
        *,
        poll_interval: float = 0.5,
    ) -> None:
        """Start a background triage loop that passes each Freeze-on-Ask
        DomainRequest to `handler` (human prompt or AI triage agent).

        `handler(req)` should return:
          - `"allow_once"` | `"allow_always"` | `"deny"`, OR
          - `("allow_always", "*.example.com")`
        """
        self.set_ask_mode(True)
        self._triage_stop.clear()

        def _loop() -> None:
            while not self._triage_stop.is_set():
                try:
                    data = self.list_requests()
                    for item in data.get("pending", []):
                        req = DomainRequest(
                            id=item["id"],
                            session=item.get("session", self.name),
                            host=item["host"],
                            port=int(item.get("port", 443)),
                            created_unix=int(item.get("created_unix", 0)),
                        )
                        decision = handler(req)
                        if isinstance(decision, tuple):
                            action, rule = decision[0], decision[1]
                        else:
                            action, rule = decision, None
                        self.resolve_request(req.id, action, rule)
                except Exception:
                    pass
                time.sleep(poll_interval)

        self._triage_thread = threading.Thread(target=_loop, daemon=True)
        self._triage_thread.start()

    def stop_triage(self) -> None:
        self._triage_stop.set()
        if self._triage_thread is not None:
            self._triage_thread.join(timeout=2.0)
            self._triage_thread = None
