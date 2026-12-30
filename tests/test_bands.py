#!/usr/bin/env python3
"""Tests de la clasificacion de bandas WiFi y del flag de escaneo."""

import pytest

from utilitis.bands import (
    BAND_5, BAND_6, BAND_24, BAND_UNKNOWN,
    bandScanFlag, channelToBand, freqToBand, isSixGhzCapableChannel,
)


@pytest.mark.parametrize(
    "mhz,expected",
    [
        (2412, BAND_24),
        (2484, BAND_24),
        (5180, BAND_5),
        (5825, BAND_5),
        (5955, BAND_6),
        (7115, BAND_6),
        (1000, BAND_UNKNOWN),
        ("5500", BAND_5),
        (None, BAND_UNKNOWN),
        ("abc", BAND_UNKNOWN),
    ],
)
def testFreqToBand(mhz, expected):
    assert freqToBand(mhz) == expected


@pytest.mark.parametrize(
    "ch,expected",
    [
        (1, "2.4/6 GHz"),
        (14, "2.4/6 GHz"),
        (36, BAND_5),
        (165, BAND_5),
        (177, BAND_5),
        (200, BAND_6),
        (233, BAND_6),
        (0, BAND_UNKNOWN),
        (-1, BAND_UNKNOWN),
        ("abc", BAND_UNKNOWN),
    ],
)
def testChannelToBand(ch, expected):
    assert channelToBand(ch) == expected


def testIsSixGhzCapableChannel():
    assert isSixGhzCapableChannel(200) is True
    assert isSixGhzCapableChannel(6) is True   # ambiguo 2.4/6
    assert isSixGhzCapableChannel(36) is False  # 5 GHz puro


@pytest.mark.parametrize(
    "choice,expected",
    [("1", "abg"), ("2", "bg"), ("3", "a"), ("9", None), ("", None), (" 2 ", "bg")],
)
def testBandScanFlag(choice, expected):
    assert bandScanFlag(choice) == expected
