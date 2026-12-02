"""Optional REST/CRUD-oriented subclass of SFOSClient."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .client import SFOSClient


class SFOSRestClient(SFOSClient):
    """Optional REST/CRUD-oriented subclass of `SFOSClient`.

    Provides resource-scoped CRUD aliases (`create`, `read`, `update`, inherited
    `delete`) alongside the field/item-scoped compare-and-modify helpers
    (`update_fields`, `delete_fields`) and all native HTTP methods (`get`, `post`,
    `patch`, `delete`, `upload`, `move`, `test_connection`) inherited from
    `SFOSClient`.
    """

    # =========================================================================
    # Resource-Scoped CRUD Aliases (`delete`, `update_fields`, `delete_fields` inherited)
    # =========================================================================

    def create(
        self,
        endpoint: str,
        data: Mapping[str, Any] | None = None,
        *,
        id_or_name: str | None = None,
        params: Mapping[str, Any] | None = None,
        files: Any = None,
        form_data: Mapping[str, Any] | None = None,
    ) -> Any:
        """Create a new resource or invoke an action (alias for `post()`)."""
        return self.post(
            endpoint,
            data,
            id_or_name=id_or_name,
            params=params,
            files=files,
            form_data=form_data,
        )

    def read(
        self,
        endpoint: str,
        id_or_name: str = "",
        params: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Read a single resource or auto-paginated collection (alias for `get()`)."""
        return self.get(endpoint, id_or_name, params=params, **kwargs)

    def update(
        self,
        endpoint: str,
        id_or_name: str | None = None,
        *,
        data: Mapping[str, Any],
    ) -> Any:
        """Apply a raw resource-scoped RFC 7396 JSON Merge Patch (alias for `patch()`).

        Replaces whole lists when list keys are provided; for field/item-scoped updates
        that preserve unlisted fields and sibling list items, use `update_fields()`.
        """
        return self.patch(endpoint, id_or_name, data=data)


__all__ = ["SFOSRestClient"]
