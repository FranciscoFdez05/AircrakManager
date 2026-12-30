#!/usr/bin/env python3
"""Tests del constructor de comandos de hashcat y del nombre de sesion."""

from utilitis.crack import buildHashcatCommand, sessionName


def testSessionNameSanea():
    assert sessionName("/tmp/pmkid_AABBCC.22000") == "acm_pmkid_AABBCC"
    assert sessionName("raro nombre!.22000") == "acm_raro_nombre_"


def testBuildHashcatDiccionario():
    cmd = buildHashcatCommand(
        "/c/h.22000", "dict", potfilePath="/c/pot", wordlist="/c/rockyou.txt", session="s1",
    )
    assert cmd.startswith("hashcat -m 22000 --session s1 --potfile-path")
    assert "-a 0" in cmd
    assert "rockyou.txt" in cmd
    assert "--restore" not in cmd


def testBuildHashcatReglas():
    cmd = buildHashcatCommand(
        "/c/h.22000", "rules", potfilePath="/c/pot",
        wordlist="/c/rockyou.txt", rules="/c/best64.rule", session="s1",
    )
    assert "-a 0" in cmd
    assert "-r" in cmd
    assert "best64.rule" in cmd


def testBuildHashcatMascara():
    cmd = buildHashcatCommand("/c/h.22000", "mask", potfilePath="/c/pot", mask="?d?d?d?d")
    assert "-a 3" in cmd
    assert "?d?d?d?d" in cmd


def testBuildHashcatRestoreIgnoraAtaque():
    cmd = buildHashcatCommand("", "dict", potfilePath="/c/pot", session="s1", restore=True)
    assert cmd == "hashcat -m 22000 --session s1 --potfile-path /c/pot --restore"


def testBuildHashcatEscapaRutasConEspacios():
    cmd = buildHashcatCommand(
        "/c/h.22000", "dict", potfilePath="/c/pot",
        wordlist="/ruta con espacios/d.txt", session="s1",
    )
    assert "'/ruta con espacios/d.txt'" in cmd
