"""A keyring kept in a JSON file, for tests that run the broker in another process.

Chosen with PYTHON_KEYRING_BACKEND=tests.file_keyring.FileKeyring; the file is
$SECRET_BROKER_TEST_KEYRING. It keeps the tests away from the real keychain.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError


class FileKeyring(KeyringBackend):
    priority = 1  # type: ignore[assignment]

    @staticmethod
    def _path() -> Path:
        return Path(os.environ["SECRET_BROKER_TEST_KEYRING"])

    def _items(self) -> dict[str, dict[str, str]]:
        try:
            return json.loads(self._path().read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._items().get(service, {}).get(username)

    def set_password(self, service: str, username: str, password: str) -> None:
        items = self._items()
        items.setdefault(service, {})[username] = password
        self._path().write_text(json.dumps(items), encoding="utf-8")

    def delete_password(self, service: str, username: str) -> None:
        items = self._items()
        if items.get(service, {}).pop(username, None) is None:
            raise PasswordDeleteError(username)
        self._path().write_text(json.dumps(items), encoding="utf-8")
