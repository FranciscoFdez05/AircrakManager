#!/usr/bin/env python3
"""Tests de la capa de internacionalizacion."""

from utilitis import i18n


def testEspanolDevuelveLaCadenaOriginal():
    assert i18n.t("Activar modo monitor", lang="es") == "Activar modo monitor"
    # Cadena sin traduccion tambien vuelve tal cual.
    assert i18n.t("Texto inventado sin catalogo", lang="es") == "Texto inventado sin catalogo"


def testInglesTraduceLoConocidoYCaeAEspanol():
    assert i18n.t("Activar modo monitor", lang="en") == "Enable monitor mode"
    assert i18n.t("RECONOCIMIENTO", lang="en") == "RECON"
    # Sin entrada en el catalogo: degrada a la cadena original (español).
    assert i18n.t("Cadena no traducida", lang="en") == "Cadena no traducida"


def testSetLanguageGlobal():
    original = i18n.getLanguage()
    try:
        i18n.setLanguage("en")
        assert i18n.getLanguage() == "en"
        assert i18n.t("Exit") == "Exit"
        assert i18n.t("Plugins (defensivo)") == "Plugins (defensive)"
    finally:
        i18n.setLanguage(original)


def testAvailableLanguagesIncluyeEsYEn():
    langs = i18n.availableLanguages()
    assert "es" in langs
    assert "en" in langs
