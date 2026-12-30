#!/usr/bin/env python3
"""Tests de la rotacion por tamaño del log."""

import importlib

import config.logEvent as le


def _reload_with(tmp_path, maxBytes, backupCount):
    """Apunta el log a un fichero temporal con limites pequeños para el test."""
    le.setLogFileName  # noqa: B018 - asegura que el modulo esta cargado
    le.currentLogFile = tmp_path / "log.txt"
    le.maxBytes = maxBytes
    le.backupCount = backupCount
    le.minLevel = "DEBUG"
    return le.currentLogFile


def testRotacionCreaBackups(tmp_path):
    logFile = _reload_with(tmp_path, maxBytes=200, backupCount=2)
    try:
        for i in range(200):
            le.logEvent(f"evento numero {i} con texto suficiente para llenar el log")
        # Debe existir el log actual y como mucho backupCount copias.
        assert logFile.exists()
        assert (tmp_path / "log.txt.1").exists()
        # No se conservan mas copias de las permitidas.
        assert not (tmp_path / "log.txt.3").exists()
    finally:
        importlib.reload(le)


def testSinRotacionSiMaxBytesCero(tmp_path):
    logFile = _reload_with(tmp_path, maxBytes=0, backupCount=2)
    try:
        for i in range(100):
            le.logEvent("x" * 100)
        assert logFile.exists()
        assert not (tmp_path / "log.txt.1").exists()
    finally:
        importlib.reload(le)
