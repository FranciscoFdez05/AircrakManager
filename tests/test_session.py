#!/usr/bin/env python3
"""Tests del resumen de sesion en JSON."""

import json

from utilitis.session import SessionReport, buildSessionDocument


def testBuildSessionDocument():
    doc = buildSessionDocument("session_x", startedAt=1000.0, events=[{"event": "a"}], now=1075.0)
    assert doc["schema"] == "aircrackmanager/session/1"
    assert doc["sessionId"] == "session_x"
    assert doc["durationSeconds"] == 75
    assert doc["eventCount"] == 1
    assert doc["events"] == [{"event": "a"}]


def testSessionRecordPersiste(tmp_path):
    path = tmp_path / "s.json"
    sess = SessionReport(path=path)
    sess.record("target-selected", essid="MiRed", bssid="AA:BB:CC:00:00:01")
    sess.record("handshake-capture", valid=True)

    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["eventCount"] == 2
    events = doc["events"]
    assert events[0]["event"] == "target-selected"
    assert events[0]["essid"] == "MiRed"
    assert events[1]["valid"] is True
    # Cada evento lleva marca de tiempo.
    assert all("at" in e for e in events)


def testSessionRecordReescribeEntero(tmp_path):
    path = tmp_path / "s.json"
    sess = SessionReport(path=path)
    sess.record("uno")
    sess.record("dos")
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert [e["event"] for e in doc["events"]] == ["uno", "dos"]
