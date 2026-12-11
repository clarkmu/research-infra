"""Structured, content-free storage errors.

Every failure that leaves the engine is a ``StorageError`` with:

* ``code``: the specific outcome (``not_found``, ``already_exists`` ...), stable for programs;
* ``category``: one of the nine classes the applications must handle (``CATEGORIES``);
* ``status``: the HTTP status the API returns (``storage/research_storage/httpapi.py``, RI-3b);
* ``retryable``: whether the same request may succeed later without anyone acting;
* ``message``: a short sentence safe to show a user;
* ``reason``: an internal reason code for operators and logs (never a path, a credential,
  a host name or another principal's metadata).

The public form (``to_contract``) is the ``error`` definition of
``contracts/schemas/common.schema.json`` with the RI-3a ``category`` field.

Application integration requirement (recorded in docs/ARCHITECTURE.md §10): when a
previously visible file can no longer be reached the frontend shows a short message such
as "File not available. Access may have been revoked.", or a more specific one when the
category says more, refreshes the stale listing, and never spins or retries in a loop;
only ``retryable`` errors are retried, with a bounded backoff.
"""
from __future__ import annotations

import errno

# category -> (HTTP status, retryable, user message)
CATEGORIES: dict[str, tuple[int, bool, str]] = {
    "file_unavailable": (404, False, "File not available. Access may have been revoked."),
    "access_denied": (403, False, "You do not have access to this item, or access was revoked."),
    "read_only": (403, False, "This location is read-only."),
    "storage_unavailable": (503, True, "Research storage is temporarily unavailable. Try again shortly."),
    "invalid_configuration": (503, False, "Research storage is not available. An administrator has been notified."),
    "identity_mismatch": (409, False, "This item was replaced or changed since it was opened. Refresh and try again."),
    "conflict": (409, False, "An item with that name already exists, or the item changed. Refresh and try again."),
    "invalid_path": (400, False, "That name or location cannot be used."),
    "operation_failed": (500, False, "The operation could not be completed."),
}

# code -> (category, more specific message or None, status override or None)
CODES: dict[str, tuple[str, str | None, int | None]] = {
    "not_found": ("file_unavailable", None, None),
    "access_denied": ("access_denied", None, None),
    "access_revoked": ("access_denied", "Access to this item was revoked.", None),
    "read_only_filesystem": ("read_only", "Research storage is currently read-only.", None),
    "read_only_space": ("read_only", None, None),
    "storage_unavailable": ("storage_unavailable", None, None),
    "storage_timeout": ("storage_unavailable", "Research storage is not responding. Try again shortly.", None),
    "capacity_exhausted": ("storage_unavailable", "Research storage is busy. Try again shortly.", None),
    "invalid_configuration": ("invalid_configuration", None, None),
    "identity_mismatch": ("identity_mismatch", None, None),
    "already_exists": ("conflict", "An item with that name already exists in this folder.", None),
    "concurrent_change": ("conflict", "The item changed during the operation. Refresh and try again.", None),
    "not_empty": ("conflict", "The folder is not empty.", None),
    "invalid_path": ("invalid_path", None, None),
    "reserved_name": ("invalid_path", "That name is reserved.", None),
    "unsupported_item": ("invalid_path", "It is or contains an item that cannot be used here (a link or special file).", None),
    "not_a_directory": ("invalid_path", "The location is not a folder.", None),
    "not_a_file": ("invalid_path", "This is not a file.", None),
    "into_itself": ("invalid_path", "A folder cannot be placed inside itself.", None),
    "insufficient_storage": ("operation_failed", "There is not enough storage space.", 507),
    "operation_failed": ("operation_failed", None, None),
    # RI-3b: service authentication, delegation and authorization metadata. Same nine
    # categories; statuses 401/413 where HTTP requires them.
    "unauthenticated": ("access_denied", "The calling service is not authenticated.", 401),
    "credentials_expired": ("access_denied", "The calling service's credentials have expired.", 401),
    "client_not_permitted": ("access_denied", "The calling service may not perform this operation.", None),
    "principal_not_active": ("access_denied", "This account is not active.", None),
    "application_not_permitted": ("access_denied", "This account may not use research storage from this application.",
                                  None),
    "recipient_not_eligible": ("access_denied", "That account cannot be given access.", None),
    "principal_status_unavailable": ("storage_unavailable",
                                     "Account status cannot be verified right now. Try again shortly.", None),
    "metadata_unavailable": ("storage_unavailable", None, None),
    "last_owner": ("conflict", "A project needs at least one owner.", None),
    "invalid_request": ("invalid_path", "The request is not valid.", None),
    "payload_too_large": ("operation_failed", "The upload is larger than allowed.", 413),
    # RI-3c: stable references. Shown only to callers already authorized for the reference
    # (never to anyone who could learn from it that an object exists).
    "reference_missing": ("file_unavailable",
                          "File not available. It was moved out of its location or deleted.", None),
    "reference_suspended": ("identity_mismatch",
                            "This item was replaced after it was referenced or shared. Its owner must confirm "
                            "the new item before it can be used again.", None),
    "reference_unverifiable": ("storage_unavailable",
                               "The item's location cannot be verified right now. Try again shortly.", None),
    # RI-3d: trash and resumable uploads.
    "trash_conflict": ("conflict", "An item already exists at the original location. Restore it under another "
                       "name, or move the existing item first.", None),
    "offset_mismatch": ("conflict", "The upload offset does not match. Resume from the recorded offset.", None),
    "checksum_mismatch": ("conflict", "The uploaded data did not match its checksum. Send it again.", None),
    "upload_incomplete": ("conflict", "The upload is not complete yet.", None),
    "upload_gone": ("file_unavailable", "This upload was cancelled, expired or already finished.", 410),
}

# Errors that indicate the storage itself (not the requested object) failed. From Spark
# Chat V2 storage/root.py (originally v1 persistent_storage.py).
STORAGE_ERRNOS = frozenset(e for e in (
    getattr(errno, name, None) for name in (
        "EIO", "ESTALE", "ENOTCONN", "ETIMEDOUT", "EHOSTDOWN", "EHOSTUNREACH",
        "ENETUNREACH", "ENETDOWN", "ENODEV", "ENXIO", "EREMOTEIO", "ECONNREFUSED",
        "ECONNRESET")) if e is not None)


class StorageError(Exception):
    """A structured, user-presentable outcome of a storage operation."""

    def __init__(self, code: str, reason: str | None = None, *, retryable: bool | None = None,
                 message: str | None = None):
        if code not in CODES:
            code, reason = "operation_failed", reason or f"unknown_code:{code}"
        category, specific, status = CODES[code]
        default_status, default_retryable, default_message = CATEGORIES[category]
        self.code = code
        self.category = category
        self.reason = reason or code
        self.status = status or default_status
        self.retryable = default_retryable if retryable is None else retryable
        self.message = message or specific or default_message
        super().__init__(f"{code} ({self.reason})")

    def to_contract(self) -> dict:
        """The public error body; contains no internal reason."""
        return {"error": {"code": self.code, "message": self.message, "retryable": self.retryable,
                          "category": self.category}}

    def to_log(self) -> dict:
        return {"code": self.code, "category": self.category, "reason": self.reason,
                "status": self.status, "retryable": self.retryable}


def from_oserror(exc: OSError, reason: str = "os_error") -> StorageError:
    """Classify an operating-system error. Storage faults are retryable unavailability."""
    code = exc.errno
    if code in STORAGE_ERRNOS:
        return StorageError("storage_unavailable", f"{reason}:{errno.errorcode.get(code, code)}")
    if code == errno.EROFS:
        return StorageError("read_only_filesystem", reason)
    if code in (errno.EACCES, errno.EPERM):
        return StorageError("access_denied", reason)
    if code == errno.ENOENT:
        return StorageError("not_found", reason)
    if code in (errno.EEXIST, errno.ENOTEMPTY):
        return StorageError("already_exists", reason)
    if code in (errno.ENOSPC, getattr(errno, "EDQUOT", -1)):
        return StorageError("insufficient_storage", reason)
    if code == errno.ELOOP:
        return StorageError("unsupported_item", reason)
    if code in (errno.ENAMETOOLONG,):
        return StorageError("invalid_path", reason)
    return StorageError("operation_failed", f"{reason}:{errno.errorcode.get(code, code)}")
