#!/usr/bin/env python3
"""Tests de la logica de version del updater.

Se cubren solo las partes deterministas (parseo y comparacion de SemVer y la
clasificacion del estado), sin tocar la red ni git: `checkForUpdates` se prueba
monkeypatcheando `getRemoteVersion` para simular las respuestas de GitHub.
"""

import pytest

from utilitis import updater
from utilitis.updater import checkForUpdates, compareVersions, parseVersion


@pytest.mark.parametrize(
    "text,expected",
    [
        ("v1.2.3", (1, 2, 3)),
        ("1.2.3", (1, 2, 3)),
        ("1.0.0-rc1", (1, 0, 0)),
        ("v2.10.4+build7", (2, 10, 4)),
        ("  v0.0.1  ", (0, 0, 1)),
    ],
)
def test_parseVersion_valida(text, expected):
    assert parseVersion(text) == expected


@pytest.mark.parametrize("text", ["", None, "abc", "v1.2", "1", "latest"])
def test_parseVersion_invalida(text):
    assert parseVersion(text) is None


@pytest.mark.parametrize(
    "local,remote,expected",
    [
        ("1.0.0", "1.0.1", -1),
        ("1.0.0", "1.1.0", -1),
        ("1.0.0", "2.0.0", -1),
        ("1.0.0", "1.0.0", 0),
        ("v1.0.0", "1.0.0", 0),
        ("1.2.0", "1.1.9", 1),
        ("2.0.0", "1.9.9", 1),
    ],
)
def test_compareVersions(local, remote, expected):
    assert compareVersions(local, remote) == expected


@pytest.mark.parametrize("local,remote", [("x", "1.0.0"), ("1.0.0", "y")])
def test_compareVersions_invalida(local, remote):
    assert compareVersions(local, remote) is None


def test_checkForUpdates_hayActualizacion(monkeypatch):
    monkeypatch.setattr(updater, "getRemoteVersion", lambda: "v1.1.0")
    info = checkForUpdates("1.0.0")
    assert info == {"current": "1.0.0", "latest": "v1.1.0", "status": "update"}


def test_checkForUpdates_alDia(monkeypatch):
    monkeypatch.setattr(updater, "getRemoteVersion", lambda: "1.0.0")
    assert checkForUpdates("1.0.0")["status"] == "latest"


def test_checkForUpdates_localPorDelante(monkeypatch):
    monkeypatch.setattr(updater, "getRemoteVersion", lambda: "1.0.0")
    assert checkForUpdates("1.1.0")["status"] == "ahead"


def test_checkForUpdates_sinDatos(monkeypatch):
    monkeypatch.setattr(updater, "getRemoteVersion", lambda: None)
    info = checkForUpdates("1.0.0")
    assert info["status"] == "unknown"
    assert info["latest"] is None
