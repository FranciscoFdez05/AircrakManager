#!/usr/bin/env python3
"""Tests de los parsers puros de validacion de handshake."""

from utilitis import validate
from utilitis.validate import (
    countEapolTshark, countHandshakesAircrack, cowpattyVerdict,
    eapolMessageNumbers, hasCrackableMessages, verifyHandshake,
)


def testCountHandshakesAircrackVariosFormatos():
    assert countHandshakesAircrack("WPA (1 handshake)") == 1
    assert countHandshakesAircrack("1  2  MiRed  WPA (2 handshakes)") == 2
    # Sin parentesis ni columnas.
    assert countHandshakesAircrack("3 handshakes capturados") == 3
    assert countHandshakesAircrack("WPA (0 handshake)") == 0
    assert countHandshakesAircrack("ninguno") == 0
    assert countHandshakesAircrack("") == 0


def testCountHandshakesAircrackTomaElMayor():
    out = "RedA WPA (1 handshake)\nRedB WPA (4 handshakes)\n"
    assert countHandshakesAircrack(out) == 4


def testCowpattyVerdict():
    assert cowpattyVerdict("Collected all necessary data to mount crack") is True
    assert cowpattyVerdict("Valid 4-way handshake found") is True
    assert cowpattyVerdict("No valid handshakes found") is False
    assert cowpattyVerdict("unable to read capture") is False
    assert cowpattyVerdict("mensaje irrelevante") is None
    assert cowpattyVerdict("") is None


def testCountEapolTshark():
    out = "line1\nline2\n\nline3\n   \n"
    assert countEapolTshark(out) == 3
    assert countEapolTshark("") == 0


def testEapolMessageNumbersIgnoraAvisos():
    out = '1\n2\n\nRunning as user "root" and group "root". This could be dangerous.\n'
    assert eapolMessageNumbers(out) == [1, 2]
    assert eapolMessageNumbers("") == []


def testHasCrackableMessages():
    assert hasCrackableMessages([1, 2]) is True
    assert hasCrackableMessages([2, 3]) is True
    assert hasCrackableMessages([1, 1, 1]) is False
    assert hasCrackableMessages([3, 4]) is False
    assert hasCrackableMessages([]) is False


def testVerifyHandshakeNoPasaBssidACowpatty(monkeypatch):
    calls = []

    def fakeRun(cmd, timeout=30):
        calls.append(cmd)
        return "Collected all necessary data to mount crack against WPA2/PSK passphrase."

    monkeypatch.setattr(validate, "toolInstalled", lambda _tool: True)
    monkeypatch.setattr(validate, "_run", fakeRun)
    report = verifyHandshake("x.cap", "AA:BB:CC:00:00:01")
    assert report.valid and report.source == "cowpatty"
    # cowpatty no tiene opcion -b: con ella muestra la ayuda y no valida nada.
    assert calls == [["cowpatty", "-c", "-r", "x.cap"]]


def testVerifyHandshakeM1RepetidoNoEsValido(monkeypatch):
    monkeypatch.setattr(validate, "toolInstalled", lambda tool: tool == "tshark")
    monkeypatch.setattr(validate, "_run", lambda cmd, timeout=30: "1\n1\n1\n")
    assert verifyHandshake("x.cap", "AA:BB:CC:00:00:01").valid is False
