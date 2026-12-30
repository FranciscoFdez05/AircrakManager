#!/usr/bin/env python3
"""Tests de la recoleccion de probe requests (PNL)."""

import json

from utilitis.probes import (
    aggregateProbes, clientPnl, probesToCsv, probesToJson, sortedProbeItems, splitProbes,
)


def testSplitProbes():
    assert splitProbes("Red1, Red2 , Red1") == ["Red1", "Red2"]
    assert splitProbes("") == []
    assert splitProbes(None) == []
    assert splitProbes("Unica") == ["Unica"]


def testAggregateProbes():
    stations = [
        {"mac": "AA:AA:AA:AA:AA:01", "probes": "CasaWifi, Trabajo"},
        {"mac": "AA:AA:AA:AA:AA:02", "probes": "CasaWifi"},
        {"mac": "AA:AA:AA:AA:AA:03", "probes": ""},
        {"mac": "", "probes": "Ignorada"},
    ]
    agg = aggregateProbes(stations)
    assert agg["CasaWifi"] == ["AA:AA:AA:AA:AA:01", "AA:AA:AA:AA:AA:02"]
    assert agg["Trabajo"] == ["AA:AA:AA:AA:AA:01"]
    assert "Ignorada" not in agg


def testClientPnl():
    stations = [
        {"mac": "AA:AA:AA:AA:AA:01", "probes": "A, B"},
        {"mac": "AA:AA:AA:AA:AA:02", "probes": ""},
    ]
    pnl = clientPnl(stations)
    assert pnl == {"AA:AA:AA:AA:AA:01": ["A", "B"]}


def testSortedProbeItemsPorPopularidad():
    agg = {"Pocos": ["m1"], "Muchos": ["m1", "m2", "m3"], "Medio": ["m1", "m2"]}
    order = [essid for essid, _ in sortedProbeItems(agg)]
    assert order == ["Muchos", "Medio", "Pocos"]


def testProbesToCsv():
    agg = {"Red": ["m1", "m2"]}
    csv = probesToCsv(agg)
    lines = csv.strip().splitlines()
    assert lines[0] == "essid,clientes,macs"
    assert lines[1] == "Red,2,m1 m2"


def testProbesToJson():
    doc = json.loads(probesToJson({"Red": ["m1"]}, {"m1": ["Red"]}))
    assert doc["schema"] == "aircrackmanager/probes/1"
    assert doc["byEssid"] == {"Red": ["m1"]}
    assert doc["byClient"] == {"m1": ["Red"]}
