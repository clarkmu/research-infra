"""Storage API client over the Unix socket (single file, stdlib only; RI-3b, RI-3c).

Developed and tested in research-infra; vendored into an application only in an approved
integration phase (INT-3, INT-4). It holds no authorization logic: the storage service
decides everything, for the principal the application authenticated (``principal_id`` from
``oidc_rp.ApplicationGrant``), at the moment of each request.

    client = StorageClient("/run/research-infra/storage/api.sock", token=read_token_file(path))
    spaces = client.call("GET", "/v1/spaces", principal=grant.principal_id).json()

Errors are the contract ``error`` body; ``StorageResponse.error`` exposes it. Applications:

* show "File not available. Access may have been revoked." for ``category ==
  'file_unavailable'`` and refresh the listing that showed the item;
* retry only ``retryable`` errors, once or with a short bounded backoff, never in a loop;
* never cache a decision: after any ``share.*``, ``project.*`` or ``ref.*`` event, or any
  ``file_unavailable``, re-read the listing from the service.

References (RI-3c; ARCHITECTURE §13.6). Store ``ref_id`` for anything durable (an
attachment, a share), never a path; show ``last_path`` only as the latest response gives it.

* ``reference_suspended`` (409): the item was replaced (an editor save). The owner may
  confirm the new item: read its metadata, then ``reconfirm_ref(..., identity,
  resume_shares=...)``; a recipient is told the owner must confirm it;
* ``reference_missing`` / ``not_found`` (404): show the standard message and drop the item;
* ``reference_unverifiable`` (503, retryable): retry once after a short delay;
* ``access_revoked`` (403): the recipient's grant was revoked; remove the item from view.
"""
from __future__ import annotations

import base64
import http.client
import json
import socket
from urllib.parse import quote, urlencode


def encode_path(raw: bytes | str) -> str:
    """The ``fs_path.raw`` / ``?path=`` form: unpadded base64url of the exact bytes."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def fs_path(raw: bytes | str) -> dict:
    return {"raw": encode_path(raw)}


def read_token_file(path: str) -> str:
    with open(path, encoding="ascii") as stream:
        return stream.read().strip()


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float):
        super().__init__("storage", timeout=timeout)
        self.socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


class StorageResponse:
    def __init__(self, status: int, headers: dict, body: bytes):
        self.status, self.headers, self.body = status, headers, body

    def json(self):
        return json.loads(self.body) if self.body else None

    @property
    def error(self) -> dict | None:
        if self.status < 400:
            return None
        try:
            return self.json()["error"]
        except (ValueError, KeyError, TypeError):
            return {"code": "operation_failed", "message": "unreadable error", "retryable": False}

    def __repr__(self):
        return f"<StorageResponse {self.status} {self.body[:120]!r}>"


class StorageClient:
    def __init__(self, socket_path: str, token: str | None = None, *, timeout: float = 30.0):
        self.socket_path, self.token, self.timeout = socket_path, token, timeout

    def _headers(self, principal, headers):
        out = {"Accept": "application/json"}
        if self.token:
            out["Authorization"] = f"Bearer {self.token}"
        if principal:
            out["X-Research-Principal"] = principal
        out.update(headers or {})
        return out

    @staticmethod
    def _url(path: str, query: dict | None) -> str:
        return quote(path, safe="/:{}_-") + ("?" + urlencode(query) if query else "")

    def call(self, method: str, path: str, *, principal: str | None = None, json_body=None, body: bytes | None = None,
             query: dict | None = None, headers: dict | None = None) -> StorageResponse:
        connection = _UnixConnection(self.socket_path, self.timeout)
        try:
            hdrs = self._headers(principal, headers)
            payload = body
            if json_body is not None:
                payload = json.dumps(json_body).encode()
                hdrs["Content-Type"] = "application/json"
            connection.request(method, self._url(path, query), body=payload, headers=hdrs)
            response = connection.getresponse()
            return StorageResponse(response.status, {k.lower(): v for k, v in response.getheaders()}, response.read())
        finally:
            connection.close()

    def stream(self, path: str, *, principal: str, query: dict | None = None, chunk: int = 1 << 20):
        """GET streamed: yields (status, headers) first, then body chunks. A body shorter
        than Content-Length means the stream was aborted (torn read or storage failure)."""
        connection = _UnixConnection(self.socket_path, self.timeout)
        try:
            connection.request("GET", self._url(path, query), headers=self._headers(principal, None))
            response = connection.getresponse()
            yield response.status, {k.lower(): v for k, v in response.getheaders()}
            while True:
                data = response.read(chunk)
                if not data:
                    break
                yield data
        finally:
            connection.close()

    # -- references (RI-3c) -------------------------------------------------------------------
    def create_ref(self, principal: str, space_id: str, path: bytes | str, expected_identity: dict | None = None):
        body = {"space_id": space_id, "path": fs_path(path)}
        if expected_identity is not None:
            body["expected_identity"] = expected_identity
        return self.call("POST", "/v1/refs", principal=principal, json_body=body)

    def resolve_ref(self, principal: str, ref_id: str):
        return self.call("GET", f"/v1/refs/{ref_id}", principal=principal)

    def read_ref(self, principal: str, ref_id: str, sub: bytes | str | None = None):
        return self.call("GET", f"/v1/refs/{ref_id}/content", principal=principal,
                         query={"path": encode_path(sub)} if sub else None)

    def list_ref(self, principal: str, ref_id: str, sub: bytes | str | None = None):
        return self.call("GET", f"/v1/refs/{ref_id}/entries", principal=principal,
                         query={"path": encode_path(sub)} if sub else None)

    def reconfirm_ref(self, principal: str, ref_id: str, expected_identity: dict, *, resume_shares: bool = False):
        return self.call("POST", f"/v1/refs/{ref_id}/reconfirm", principal=principal,
                         json_body={"expected_identity": expected_identity, "resume_shares": resume_shares})

    def share_ref(self, principal: str, ref_id: str, recipient: str):
        return self.call("POST", "/v1/shares", principal=principal,
                         json_body={"ref_id": ref_id, "recipient_principal_id": recipient})

