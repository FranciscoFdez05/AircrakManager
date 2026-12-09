#!/usr/bin/env python3

"""Reconocimiento visual: redes cercanas y sus clientes en un grafo interactivo.

Un unico escaneo de airodump-ng captura a la vez los puntos de acceso (APs) y
las estaciones (clientes), y la seccion de estaciones del CSV incluye la
columna BSSID que asocia cada cliente con su AP. Este modulo aprovecha ese
mismo escaneo para construir un grafo force-directed autocontenido (HTML + JS
sin dependencias externas ni CDN) donde se ve, a la vez, cada red y los
usuarios conectados a ella.

No realiza ningun ataque: solo escaneo pasivo y generacion del informe visual.
"""

from __future__ import annotations

import csv
import json
import os
import signal
import subprocess
import tempfile
import threading
import time
import webbrowser
from collections import Counter
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Optional

from utilitis.activeDisable import loadMonitorIface
from utilitis.common import (
    GRAY,
    GREEN,
    YELLOW,
    RESET,
    announce,
    capturesPath,
    macVendor,
    requireTools,
    isValidBssid,
    isValidChannel,
    isValidIface,
)
from utilitis.showNetworks import _hasGui, _idx, _waitForFile, _signalKey

# Intervalo de refresco de la tabla en vivo durante el escaneo. airodump-ng
# reescribe el CSV cada segundo (--write-interval 1); refrescar algo mas lento
# evita leerlo justo a medias en cada ciclo.
_REFRESH_SECONDS = 1.5


def _parseReconCsv(csvFile: str):
    """Parsea el CSV de airodump-ng conservando la asociacion cliente -> AP.

    A diferencia de ``showNetworks._parseAirodumpCsv``, que solo cuenta cuantos
    clientes tiene cada BSSID, aqui se devuelve cada estacion con el BSSID al
    que esta asociada, que es justo lo que necesita el grafo para enlazar cada
    usuario con su red. Ademas se conservan los campos informativos del
    dispositivo (ESSIDs sondeados, primera y ultima vez visto) para enriquecer
    el detalle de cada cliente en el mapa.

    Args:
        csvFile: Ruta del CSV generado por airodump-ng (una sola seccion de APs
            seguida de la seccion "Station MAC").

    Returns:
        Una tupla ``(networks, stations)``:
        - ``networks``: lista de dicts con ``bssid``, ``ch``, ``pwr``,
          ``essid`` y, si estan presentes, ``privacy``, ``cipher`` y ``auth``.
        - ``stations``: lista de dicts con ``mac``, ``bssid`` (AP asociado),
          ``pwr``, ``packets`` y, si estan presentes, ``probes``,
          ``firstSeen`` y ``lastSeen``. Se descartan las estaciones no
          asociadas.
        Si el CSV no se puede leer, devuelve ``([], [])``.
    """
    try:
        with open(csvFile, "r", errors="ignore") as f:
            rows = list(csv.reader(f))
    except Exception as e:
        announce(f"No se pudo leer el CSV: {e}", level="ERROR")
        return [], []

    networks = []
    stations = []

    section = "aps"
    apHeader = None
    stHeader = None

    for row in rows:
        if not row:
            continue

        first = (row[0] or "").strip().lower()
        if first == "station mac":
            section = "stations"
            stHeader = [c.strip() for c in row]
            continue

        if section == "aps":
            if first == "bssid":
                apHeader = [c.strip() for c in row]
                continue
            if not apHeader:
                continue

            bssidIdx = _idx(apHeader, "bssid")
            chIdx = _idx(apHeader, "channel")
            pwrIdx = _idx(apHeader, "power")
            essidIdx = _idx(apHeader, "essid")
            privacyIdx = _idx(apHeader, "privacy")
            cipherIdx = _idx(apHeader, "cipher")
            authIdx = _idx(apHeader, "authentication")
            if min(bssidIdx, chIdx, pwrIdx, essidIdx) < 0:
                continue
            if len(row) <= max(bssidIdx, chIdx, pwrIdx, essidIdx):
                continue

            bssid = row[bssidIdx].strip()
            if not bssid or bssid.lower() == "(not associated)":
                continue

            net = {
                "bssid": bssid,
                "ch": row[chIdx].strip(),
                "pwr": row[pwrIdx].strip(),
                "essid": row[essidIdx].strip() or "(Red Oculta)",
            }
            if privacyIdx >= 0 and len(row) > privacyIdx:
                net["privacy"] = row[privacyIdx].strip()
            if cipherIdx >= 0 and len(row) > cipherIdx:
                net["cipher"] = row[cipherIdx].strip()
            if authIdx >= 0 and len(row) > authIdx:
                net["auth"] = row[authIdx].strip()
            networks.append(net)

        else:
            if not stHeader:
                continue
            macIdx = _idx(stHeader, "station mac")
            bssidIdx = _idx(stHeader, "bssid")
            pwrIdx = _idx(stHeader, "power")
            pkIdx = _idx(stHeader, "# packets")
            firstIdx = _idx(stHeader, "first time seen")
            lastIdx = _idx(stHeader, "last time seen")
            probesIdx = _idx(stHeader, "probes")
            if min(macIdx, bssidIdx) < 0:
                continue
            if len(row) <= max(macIdx, bssidIdx):
                continue

            mac = row[macIdx].strip()
            bssid = row[bssidIdx].strip()
            if not mac:
                continue
            if not bssid or bssid.lower() == "(not associated)":
                continue

            station = {"mac": mac, "bssid": bssid}
            if pwrIdx >= 0 and len(row) > pwrIdx:
                station["pwr"] = row[pwrIdx].strip()
            if pkIdx >= 0 and len(row) > pkIdx:
                station["packets"] = row[pkIdx].strip()
            if firstIdx >= 0 and len(row) > firstIdx:
                station["firstSeen"] = row[firstIdx].strip()
            if lastIdx >= 0 and len(row) > lastIdx:
                station["lastSeen"] = row[lastIdx].strip()
            # La columna Probes es la ultima y airodump separa cada ESSID
            # sondeado con comas, por lo que csv.reader la parte en varias
            # celdas: se reconstruye uniendo todo lo que queda desde su indice.
            if probesIdx >= 0 and len(row) > probesIdx:
                probes = ", ".join(c.strip() for c in row[probesIdx:] if c.strip())
                if probes:
                    station["probes"] = probes
            stations.append(station)

    networks = [n for n in networks if n.get("bssid")]
    return networks, stations


def _securityTier(net: dict) -> str:
    """Clasifica una red en una categoria de seguridad para colorear el nodo.

    Args:
        net: Dict de red con, opcionalmente, ``privacy``, ``cipher`` y ``auth``.

    Returns:
        Una de: ``"open"``, ``"wep"``, ``"wpa"``, ``"wpa2"``, ``"wpa3"`` o
        ``"unknown"``, segun el campo Privacy de airodump-ng.
    """
    privacy = (net.get("privacy") or "").upper()
    if not privacy:
        return "unknown"
    if "WPA3" in privacy:
        return "wpa3"
    if "WPA2" in privacy:
        return "wpa2"
    if "WPA" in privacy:
        return "wpa"
    if "WEP" in privacy:
        return "wep"
    if "OPN" in privacy or privacy == "":
        return "open"
    return "unknown"


def buildReconGraph(networks: list, stations: list) -> dict:
    """Construye la estructura de nodos y aristas del grafo a partir del escaneo.

    Cada nodo se enriquece con el fabricante resuelto por OUI (:func:`macVendor`)
    y, en el caso de los clientes, con la informacion del dispositivo (ESSIDs
    sondeados, primera y ultima vez visto) y la etiqueta de la red a la que
    estan asociados.

    Args:
        networks: Redes parseadas por :func:`_parseReconCsv`.
        stations: Estaciones parseadas por :func:`_parseReconCsv`, cada una con
            el BSSID del AP al que esta asociada.

    Returns:
        Dict con ``nodes`` (cada uno con ``id``, ``kind`` ("ap"/"client"),
        ``label`` y campos informativos) y ``links`` (``source`` cliente ->
        ``target`` AP). Solo se enlazan clientes cuyo BSSID corresponde a una
        red detectada; el resto se descarta por no poder situarse en el grafo.
    """
    nodes = []
    links = []
    knownBssids = set()

    for net in networks:
        bssid = net["bssid"]
        knownBssids.add(bssid)
        tier = _securityTier(net)
        security = " ".join(
            part for part in (net.get("privacy"), net.get("cipher"), net.get("auth")) if part
        ).strip()
        nodes.append({
            "id": bssid,
            "kind": "ap",
            "label": net.get("essid") or bssid,
            "bssid": bssid,
            "vendor": macVendor(bssid),
            "ch": net.get("ch", ""),
            "pwr": net.get("pwr", ""),
            "security": security or "?",
            "tier": tier,
            "clients": 0,
        })

    apById = {n["id"]: n for n in nodes}

    for st in stations:
        bssid = st.get("bssid")
        if bssid not in knownBssids:
            # Cliente asociado a un AP que no aparece en el escaneo: no se puede
            # dibujar su enlace, asi que se omite.
            continue
        mac = st["mac"]
        nodes.append({
            "id": mac,
            "kind": "client",
            "label": mac,
            "mac": mac,
            "vendor": macVendor(mac),
            "pwr": st.get("pwr", ""),
            "packets": st.get("packets", ""),
            "probes": st.get("probes", ""),
            "firstSeen": st.get("firstSeen", ""),
            "lastSeen": st.get("lastSeen", ""),
            "ap": apById[bssid]["label"],
        })
        links.append({"source": mac, "target": bssid})
        apById[bssid]["clients"] += 1

    return {"nodes": nodes, "links": links}


# Plantilla del informe. El grafo usa una simulacion force-directed propia en
# JavaScript puro (sin librerias ni CDN) para que el HTML sea autocontenido y
# funcione sin conexion. El token __RECON_DATA__ se sustituye por los datos en
# JSON y __LIVE_ENDPOINT__ por la ruta de refresco en vivo (vacia en el informe
# estatico); se usa .replace en vez de un f-string para no tener que escapar
# las llaves del JS. Si __LIVE_ENDPOINT__ no esta vacio, la pagina hace polling
# de esa ruta y fusiona los nodos nuevos sin recolocar los ya dibujados.
_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AircrackManager - Mapa de reconocimiento</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  html, body { margin: 0; height: 100%; background: #0d1117; color: #e6edf3;
    font-family: "Segoe UI", system-ui, sans-serif; overflow: hidden; }
  #hud { position: fixed; top: 0; left: 0; right: 0; padding: 10px 16px;
    display: flex; gap: 18px; align-items: center; flex-wrap: wrap;
    background: rgba(13,17,23,.85); border-bottom: 1px solid #21262d; z-index: 10; }
  #hud h1 { font-size: 15px; margin: 0; font-weight: 600; }
  #hud .meta { font-size: 12px; color: #8b949e; }
  #hud .live { display: inline-flex; align-items: center; gap: 6px; font-size: 12px;
    color: #3fb950; }
  #hud .live.off { color: #8b949e; }
  #hud .live .pulse { width: 9px; height: 9px; border-radius: 50%; background: #3fb950; }
  #hud .live.on .pulse { animation: pulse 1.1s ease-in-out infinite; }
  #hud .live.off .pulse { background: #6e7681; }
  @keyframes pulse { 0%,100% { opacity: .35; } 50% { opacity: 1; } }
  #hud .legend { display: flex; gap: 12px; margin-left: auto; font-size: 12px; flex-wrap: wrap; }
  #hud .legend span { display: inline-flex; align-items: center; gap: 5px; }
  #hud .dot { width: 11px; height: 11px; border-radius: 50%; display: inline-block; }
  #graph { position: fixed; inset: 0; width: 100vw; height: 100vh; display: block; }
  #tip { position: fixed; pointer-events: none; z-index: 20; display: none;
    background: #161b22; border: 1px solid #30363d; border-radius: 6px;
    padding: 8px 10px; font-size: 12px; max-width: 300px; line-height: 1.5;
    box-shadow: 0 6px 20px rgba(0,0,0,.5); }
  #tip b, #panel b { color: #f0f6fc; }
  #panel { position: fixed; top: 58px; right: 14px; width: 300px; z-index: 15;
    display: none; background: #161b22; border: 1px solid #30363d; border-radius: 8px;
    padding: 12px 14px; font-size: 12px; line-height: 1.6;
    box-shadow: 0 10px 30px rgba(0,0,0,.6); max-height: 80vh; overflow: auto; }
  #panel .close { position: absolute; top: 8px; right: 10px; cursor: pointer;
    color: #8b949e; font-size: 15px; }
  #panel .row { display: flex; gap: 8px; }
  #panel .row .k { color: #8b949e; min-width: 92px; }
  #panel .row .v { color: #e6edf3; word-break: break-word; }
  #saved { position: fixed; bottom: 34px; left: 16px; right: 16px; font-size: 11px;
    color: #8b949e; display: none; }
  #hint { position: fixed; bottom: 10px; left: 16px; font-size: 11px; color: #6e7681; }
  text { font-family: inherit; }
</style>
</head>
<body>
<div id="hud">
  <h1>Mapa de reconocimiento</h1>
  <span class="live off" id="live"><i class="pulse"></i><span id="liveText">En espera</span></span>
  <span class="meta" id="meta"></span>
  <div class="legend">
    <span><i class="dot" style="background:#f85149"></i>Abierta / WEP</span>
    <span><i class="dot" style="background:#d29922"></i>WPA / WPA2</span>
    <span><i class="dot" style="background:#3fb950"></i>WPA3</span>
    <span><i class="dot" style="background:#8b949e"></i>Desconocida</span>
    <span><i class="dot" style="background:#58a6ff"></i>Cliente</span>
  </div>
</div>
<svg id="graph"></svg>
<div id="tip"></div>
<div id="panel"><span class="close" id="panelClose">x</span><div id="panelBody"></div></div>
<div id="saved"></div>
<div id="hint">Arrastra los nodos. Clic = detalle. Rueda = zoom. Arrastra el fondo = mover.</div>
<script>
const DATA = __RECON_DATA__;
const LIVE = "__LIVE_ENDPOINT__";
const POLL_MS = 1500;

const TIER_COLOR = {
  open: "#f85149", wep: "#f85149", wpa: "#d29922", wpa2: "#d29922",
  wpa3: "#3fb950", unknown: "#8b949e"
};
const CLIENT_COLOR = "#58a6ff";

const svg = document.getElementById("graph");
const tip = document.getElementById("tip");
const panel = document.getElementById("panel");
const panelBody = document.getElementById("panelBody");
const liveEl = document.getElementById("live");
const liveText = document.getElementById("liveText");
const savedEl = document.getElementById("saved");
const NS = "http://www.w3.org/2000/svg";

let width = window.innerWidth, height = window.innerHeight;

// Estado del grafo: se mantiene por id para poder fusionar los datos que
// llegan en cada refresco sin recrear ni recolocar los nodos ya dibujados.
const nodes = [];
const links = [];
const nodeById = new Map();
const linkSeen = new Set();
let pinned = null;

const viewport = document.createElementNS(NS, "g");
svg.appendChild(viewport);
const linkLayer = document.createElementNS(NS, "g");
const nodeLayer = document.createElementNS(NS, "g");
viewport.appendChild(linkLayer);
viewport.appendChild(nodeLayer);

let tx = 0, ty = 0, scale = 1;
function applyTransform() {
  viewport.setAttribute("transform", `translate(${tx},${ty}) scale(${scale})`);
}

function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function nodeRadius(n) {
  return n.kind === "ap" ? Math.min(22, 11 + (n.clients || 0) * 2) : 5;
}
function nodeColor(n) {
  return n.kind === "ap" ? (TIER_COLOR[n.tier] || "#8b949e") : CLIENT_COLOR;
}
function clientLabel(n) {
  if (n.vendor && n.vendor !== "(aleatoria)") return n.vendor;
  return (n.mac || "").slice(-8);
}

// --- Alta, actualizacion y fusion de nodos y enlaces -----------------------
function applyVisual(n) {
  const r = nodeRadius(n);
  n.r = r;
  n.__c.setAttribute("r", r);
  n.__c.setAttribute("fill", nodeColor(n));
  if (n.__t) {
    n.__t.textContent = n.kind === "ap" ? n.label : clientLabel(n);
    n.__t.setAttribute("dy", r + (n.kind === "ap" ? 13 : 11));
  }
}

function addNode(d) {
  const n = Object.assign({}, d);
  n.x = width / 2 + (Math.random() - 0.5) * 140;
  n.y = height / 2 + (Math.random() - 0.5) * 140;
  n.vx = 0; n.vy = 0;

  const g = document.createElementNS(NS, "g");
  g.style.cursor = "grab";
  const c = document.createElementNS(NS, "circle");
  c.setAttribute("stroke", "#0d1117");
  c.setAttribute("stroke-width", n.kind === "ap" ? "2" : "1");
  g.appendChild(c);
  const t = document.createElementNS(NS, "text");
  t.setAttribute("fill", n.kind === "ap" ? "#e6edf3" : "#7d8590");
  t.setAttribute("font-size", n.kind === "ap" ? "11" : "9");
  t.setAttribute("text-anchor", "middle");
  g.appendChild(t);
  n.__g = g; n.__c = c; n.__t = t;
  applyVisual(n);
  nodeLayer.appendChild(g);
  bindDrag(g, n);
  bindTip(g, n);
  bindClick(g, n);

  nodes.push(n);
  nodeById.set(n.id, n);
  alpha = Math.max(alpha, 0.6);
  return n;
}

function updateNode(n, d) {
  n.clients = d.clients; n.pwr = d.pwr; n.packets = d.packets;
  n.probes = d.probes; n.firstSeen = d.firstSeen; n.lastSeen = d.lastSeen;
  n.tier = d.tier; n.security = d.security; n.vendor = d.vendor;
  if (d.label) n.label = d.label;
  if (d.ap) n.ap = d.ap;
  applyVisual(n);
  if (pinned === n) renderPanel(n);
}

function addLink(d) {
  const key = d.source + "|" + d.target;
  if (linkSeen.has(key)) return;
  const s = nodeById.get(d.source), t = nodeById.get(d.target);
  if (!s || !t) return;
  linkSeen.add(key);
  const line = document.createElementNS(NS, "line");
  line.setAttribute("stroke", "#30363d");
  line.setAttribute("stroke-width", "1");
  linkLayer.appendChild(line);
  links.push({ source: s, target: t, __el: line });
  // Un cliente aparece junto a su AP la primera vez que se conoce el enlace,
  // asi la incorporacion en vivo se ve natural en lugar de saltar desde el
  // centro.
  if (s.kind === "client") {
    s.x = t.x + (Math.random() - 0.5) * 70;
    s.y = t.y + (Math.random() - 0.5) * 70;
  }
  alpha = Math.max(alpha, 0.6);
}

function applyData(d) {
  (d.nodes || []).forEach(nd => {
    const ex = nodeById.get(nd.id);
    if (ex) updateNode(ex, nd); else addNode(nd);
  });
  (d.links || []).forEach(addLink);
  updateHud(d);
}

function updateHud(d) {
  const apCount = nodes.filter(n => n.kind === "ap").length;
  const clientCount = nodes.filter(n => n.kind === "client").length;
  const counts = apCount + " redes . " + clientCount + " clientes";
  if (d.scanning) {
    liveEl.className = "live on";
    liveText.textContent = "Escaneando " + (d.elapsed || 0) + "s";
    document.getElementById("meta").textContent = counts;
  } else {
    liveEl.className = "live off";
    liveText.textContent = LIVE ? "Finalizado" : "Informe";
    document.getElementById("meta").textContent =
      counts + (d.generated ? " . " + d.generated : "");
    if (d.savedPath) {
      savedEl.textContent = "Informe guardado en: " + d.savedPath;
      savedEl.style.display = "block";
    }
  }
}

// --- Panel de detalle -------------------------------------------------------
function row(k, v) {
  return '<div class="row"><span class="k">' + esc(k) +
    '</span><span class="v">' + esc(v || "-") + '</span></div>';
}

function detailHtml(n) {
  if (n.kind === "ap") {
    return "<b>" + esc(n.label) + "</b>" +
      row("BSSID", n.bssid) +
      row("Fabricante", n.vendor) +
      row("Canal", n.ch) +
      row("Senal", (n.pwr || "?") + " dBm") +
      row("Seguridad", n.security) +
      row("Clientes", String(n.clients));
  }
  return "<b>Cliente</b>" +
    row("Fabricante", n.vendor) +
    row("MAC", n.mac) +
    row("Red", n.ap) +
    row("Senal", (n.pwr || "?") + " dBm") +
    row("Paquetes", n.packets) +
    row("Primera vez", n.firstSeen) +
    row("Ultima vez", n.lastSeen) +
    row("Sondea", n.probes);
}

function renderPanel(n) {
  panelBody.innerHTML = detailHtml(n);
}

function pin(n) {
  pinned = n;
  renderPanel(n);
  panel.style.display = "block";
}

function unpin() {
  pinned = null;
  panel.style.display = "none";
}

document.getElementById("panelClose").addEventListener("click", unpin);

// --- Simulacion force-directed sencilla ------------------------------------
const REPULSION = 5200;
const SPRING = 0.015;
const LINK_LEN = 70;
const GRAVITY = 0.012;
const DAMPING = 0.9;
let alpha = 1;

function tick() {
  if (alpha > 0.005) alpha *= 0.99;
  for (let i = 0; i < nodes.length; i++) {
    const a = nodes[i];
    if (a.fixed) continue;
    for (let j = i + 1; j < nodes.length; j++) {
      const b = nodes[j];
      let dx = a.x - b.x, dy = a.y - b.y;
      let d2 = dx * dx + dy * dy || 0.01;
      const f = (REPULSION / d2) * alpha;
      const d = Math.sqrt(d2);
      const fx = (dx / d) * f, fy = (dy / d) * f;
      a.vx += fx; a.vy += fy;
      if (!b.fixed) { b.vx -= fx; b.vy -= fy; }
    }
  }
  links.forEach(l => {
    const a = l.source, b = l.target;
    let dx = b.x - a.x, dy = b.y - a.y;
    const d = Math.sqrt(dx * dx + dy * dy) || 0.01;
    const f = (d - LINK_LEN) * SPRING * alpha;
    const fx = (dx / d) * f, fy = (dy / d) * f;
    if (!a.fixed) { a.vx += fx; a.vy += fy; }
    if (!b.fixed) { b.vx -= fx; b.vy -= fy; }
  });
  nodes.forEach(n => {
    if (n.fixed) return;
    n.vx += (width / 2 - n.x) * GRAVITY * alpha;
    n.vy += (height / 2 - n.y) * GRAVITY * alpha;
    n.vx *= DAMPING; n.vy *= DAMPING;
    n.x += n.vx; n.y += n.vy;
  });
  render();
  requestAnimationFrame(tick);
}

function render() {
  for (let i = 0; i < links.length; i++) {
    const l = links[i], e = l.__el;
    e.setAttribute("x1", l.source.x); e.setAttribute("y1", l.source.y);
    e.setAttribute("x2", l.target.x); e.setAttribute("y2", l.target.y);
  }
  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    n.__g.setAttribute("transform", `translate(${n.x},${n.y})`);
  }
}

// --- Interaccion: arrastrar nodos, pan y zoom ------------------------------
function screenToGraph(px, py) {
  return { x: (px - tx) / scale, y: (py - ty) / scale };
}

function bindDrag(el, n) {
  el.addEventListener("pointerdown", ev => {
    ev.stopPropagation();
    el.setPointerCapture(ev.pointerId);
    el.style.cursor = "grabbing";
    n.fixed = true;
    const move = e => {
      const p = screenToGraph(e.clientX, e.clientY);
      n.x = p.x; n.y = p.y; n.vx = 0; n.vy = 0;
      alpha = Math.max(alpha, 0.3);
    };
    const up = e => {
      n.fixed = false;
      el.style.cursor = "grab";
      el.releasePointerCapture(ev.pointerId);
      el.removeEventListener("pointermove", move);
      el.removeEventListener("pointerup", up);
    };
    el.addEventListener("pointermove", move);
    el.addEventListener("pointerup", up);
  });
}

function bindClick(el, n) {
  el.addEventListener("click", ev => {
    ev.stopPropagation();
    pin(n);
  });
}

function bindTip(el, n) {
  el.addEventListener("pointerenter", () => {
    tip.innerHTML = detailHtml(n);
    tip.style.display = "block";
  });
  el.addEventListener("pointermove", e => {
    tip.style.left = (e.clientX + 14) + "px";
    tip.style.top = (e.clientY + 14) + "px";
  });
  el.addEventListener("pointerleave", () => { tip.style.display = "none"; });
}

// Pan arrastrando el fondo.
let panning = false, panStart = null, panMoved = false;
svg.addEventListener("pointerdown", ev => {
  panning = true; panMoved = false; panStart = { x: ev.clientX - tx, y: ev.clientY - ty };
});
svg.addEventListener("pointermove", ev => {
  if (!panning) return;
  panMoved = true;
  tx = ev.clientX - panStart.x; ty = ev.clientY - panStart.y;
  applyTransform();
});
svg.addEventListener("pointerup", () => { panning = false; });
svg.addEventListener("pointerleave", () => { panning = false; });
svg.addEventListener("click", ev => {
  // Clic limpio en el fondo (sin arrastrar) cierra el panel de detalle.
  if (ev.target === svg && !panMoved) unpin();
});

// Zoom con la rueda hacia el puntero.
svg.addEventListener("wheel", ev => {
  ev.preventDefault();
  const factor = ev.deltaY < 0 ? 1.1 : 1 / 1.1;
  const mx = ev.clientX, my = ev.clientY;
  const before = screenToGraph(mx, my);
  scale = Math.max(0.2, Math.min(4, scale * factor));
  tx = mx - before.x * scale;
  ty = my - before.y * scale;
  applyTransform();
}, { passive: false });

window.addEventListener("resize", () => {
  width = window.innerWidth; height = window.innerHeight;
});

// --- Arranque: datos iniciales y, si procede, refresco en vivo -------------
async function poll() {
  try {
    const r = await fetch(LIVE, { cache: "no-store" });
    const d = await r.json();
    applyData(d);
    if (d.scanning) setTimeout(poll, POLL_MS);
  } catch (e) {
    setTimeout(poll, POLL_MS * 2);
  }
}

applyData(DATA);
applyTransform();
requestAnimationFrame(tick);
if (LIVE) poll();
</script>
</body>
</html>
"""


def buildReconHtml(graph: dict, liveEndpoint: str = "") -> str:
    """Genera el HTML autocontenido del grafo interactivo.

    Los datos (que incluyen el ESSID, no controlado por la herramienta) se
    inyectan como JSON escapando ``<``, ``>`` y ``&`` para que no puedan cerrar
    la etiqueta ``<script>`` ni inyectar HTML en el informe.

    Args:
        graph: Estructura devuelta por :func:`buildReconGraph`.
        liveEndpoint: Ruta de la que la pagina leera los datos en vivo (p. ej.
            ``"/data"``). Si esta vacio (por defecto), el informe es estatico:
            dibuja el grafo embebido una sola vez y no hace ninguna peticion,
            por lo que funciona offline desde ``file://``.

    Returns:
        El documento HTML completo como cadena.
    """
    payload = dict(graph)
    payload.setdefault("scanning", False)
    payload["generated"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    dataJson = json.dumps(payload, ensure_ascii=False)
    dataJson = dataJson.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    html = _HTML_TEMPLATE.replace("__RECON_DATA__", dataJson)
    return html.replace("__LIVE_ENDPOINT__", liveEndpoint)


class _LiveState:
    """Estado compartido del grafo entre el hilo de escaneo y el servidor HTTP.

    El bucle de escaneo publica el grafo actual con :meth:`update` y el handler
    HTTP lo sirve con :meth:`snapshotJson`. El acceso esta protegido por un
    cerrojo porque ambos corren en hilos distintos.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict = {
            "nodes": [],
            "links": [],
            "scanning": True,
            "elapsed": 0,
            "generated": "",
            "savedPath": "",
        }

    def update(
        self,
        graph: dict,
        scanning: bool,
        elapsed: float = 0,
        savedPath: str = "",
    ) -> None:
        """Publica el grafo actual para que lo sirva el servidor en vivo.

        Args:
            graph: Grafo devuelto por :func:`buildReconGraph`.
            scanning: ``True`` mientras el escaneo sigue en marcha.
            elapsed: Segundos transcurridos desde el inicio del escaneo.
            savedPath: Ruta del informe estatico guardado (solo al finalizar).
        """
        snapshot = {
            "nodes": graph.get("nodes", []),
            "links": graph.get("links", []),
            "scanning": scanning,
            "elapsed": round(elapsed),
            "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "savedPath": savedPath,
        }
        with self._lock:
            self._data = snapshot

    def snapshotJson(self) -> str:
        """Devuelve el estado actual serializado a JSON (para la ruta /data)."""
        with self._lock:
            return json.dumps(self._data, ensure_ascii=False)


def _makeHandler(liveState: _LiveState, htmlBytes: bytes):
    """Crea el handler HTTP que sirve la pagina y los datos en vivo.

    Se usa una factoria (en vez de atributos globales) para inyectar el estado
    compartido y el HTML ya renderizado en el handler sin acoplarlo a variables
    de modulo.

    Args:
        liveState: Estado compartido del grafo.
        htmlBytes: Pagina HTML (en modo vivo) ya codificada en UTF-8.

    Returns:
        La clase handler lista para :class:`ThreadingHTTPServer`.
    """

    class _ReconHandler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # noqa: D401
            # Silencia el log de acceso a stdout para no ensuciar la consola del
            # escaneo en vivo.
            pass

        def _send(self, body: bytes, ctype: str) -> None:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 (nombre impuesto por BaseHTTPRequestHandler)
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(htmlBytes, "text/html; charset=utf-8")
            elif path == "/data":
                body = liveState.snapshotJson().encode("utf-8")
                self._send(body, "application/json; charset=utf-8")
            else:
                self.send_response(404)
                self.end_headers()

    return _ReconHandler


def _startLiveServer(liveState: _LiveState, htmlBytes: bytes):
    """Arranca el servidor HTTP local del mapa en vivo en un hilo daemon.

    El servidor se ata solo a ``127.0.0.1`` (no se expone a la red) en un puerto
    efimero asignado por el sistema.

    Args:
        liveState: Estado compartido del grafo.
        htmlBytes: Pagina HTML (en modo vivo) ya codificada en UTF-8.

    Returns:
        Una tupla ``(server, port)``, o ``(None, 0)`` si no se pudo arrancar.
    """
    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _makeHandler(liveState, htmlBytes))
    except Exception as e:
        announce(f"No se pudo iniciar el servidor del mapa en vivo: {e}", level="WARN")
        return None, 0

    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def _renderLiveScan(networks: list, stations: list, elapsed: float) -> None:
    """Repinta la tabla en vivo de redes y clientes mientras se escanea.

    Limpia la pantalla con secuencias ANSI (en vez de lanzar un proceso de
    shell por cada refresco) y muestra las redes ordenadas por senal junto al
    numero de clientes asociados a cada una.

    Args:
        networks: Redes detectadas hasta el momento.
        stations: Estaciones detectadas hasta el momento.
        elapsed: Segundos transcurridos desde el inicio del escaneo.
    """
    clientsByBssid = Counter(s.get("bssid") for s in stations if s.get("bssid"))
    ordered = sorted(networks, key=lambda n: _signalKey(n.get("pwr")), reverse=True)

    # \033[2J borra la pantalla y \033[H lleva el cursor al origen.
    print("\033[2J\033[H", end="")
    print(
        f"{GREEN}Reconocimiento en vivo{RESET}  "
        f"({elapsed:.0f}s)  {len(ordered)} redes . {len(stations)} clientes"
    )
    print(f"{GRAY}Ctrl+C para detener el escaneo y abrir el mapa interactivo.{RESET}\n")
    print(f"{'BSSID':<20} {'CH':<4} {'PWR':<5} {'USERS':<6} {'SEC':<14} ESSID")
    print("-" * 78)
    for net in ordered:
        users = clientsByBssid.get(net["bssid"], 0)
        mark = "*" if users else " "
        sec = " ".join(
            part for part in (net.get("privacy"), net.get("cipher"), net.get("auth")) if part
        ).strip() or "?"
        sec = (sec[:13] + "…") if len(sec) > 14 else sec
        print(
            f"{net['bssid']:<20} {net['ch']:<4} {net['pwr']:<5} "
            f"{str(users) + mark:<6} {sec:<14} {net['essid']}"
        )


def _stopAirodump(proc: subprocess.Popen) -> None:
    """Detiene airodump-ng de forma ordenada (SIGINT, luego kill si hace falta).

    airodump-ng solo vuelca el CSV final al recibir SIGINT, por eso se prefiere
    a terminate/kill.

    Args:
        proc: Proceso de airodump-ng en ejecucion.
    """
    try:
        proc.send_signal(signal.SIGINT)
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _liveScan(iface: str, onRefresh: Optional[Callable[[list, list, float], None]] = None) -> Optional[str]:
    """Escanea en segundo plano mostrando los resultados en vivo en el menu.

    El escaneo no tiene duracion fija: airodump-ng corre hasta que el usuario
    pulsa Ctrl+C, y mientras tanto la tabla de redes y clientes se va
    refrescando en la consola. Al detenerlo se devuelve el CSV final para
    construir el grafo.

    Args:
        iface: Interfaz en modo monitor, ya validada.
        onRefresh: Callback opcional invocado en cada refresco con
            ``(networks, stations, elapsed)``; se usa para publicar el grafo en
            el servidor del mapa en vivo. Sus errores no interrumpen el escaneo.

    Returns:
        Ruta del CSV generado, o ``None`` si no se pudo generar.
    """
    tmpDir = tempfile.gettempdir()
    outputBase = os.path.join(tmpDir, "recon_scan")

    for f in Path(tmpDir).glob("recon_scan*"):
        try:
            os.remove(f)
        except Exception:
            pass

    cmd = [
        "airodump-ng",
        "--write-interval",
        "1",
        "--write",
        outputBase,
        "--output-format",
        "csv",
        iface,
    ]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        announce(f"No se pudo iniciar airodump-ng: {e}", level="ERROR")
        return None

    csvFile = f"{outputBase}-01.csv"
    start = time.time()
    try:
        while True:
            time.sleep(_REFRESH_SECONDS)
            if proc.poll() is not None:
                announce("airodump-ng termino inesperadamente.", level="ERROR")
                break
            networks, stations = [], []
            try:
                if os.path.exists(csvFile) and os.path.getsize(csvFile) > 0:
                    networks, stations = _parseReconCsv(csvFile)
            except Exception:
                # Lectura a medias mientras airodump reescribe el CSV: se ignora
                # este ciclo y se reintenta en el siguiente refresco.
                pass
            elapsed = time.time() - start
            _renderLiveScan(networks, stations, elapsed)
            if onRefresh is not None:
                try:
                    onRefresh(networks, stations, elapsed)
                except Exception:
                    # Publicar el estado en vivo nunca debe tumbar el escaneo.
                    pass
    except KeyboardInterrupt:
        # Ctrl+C es el modo normal de terminar el escaneo, no un error.
        pass
    finally:
        _stopAirodump(proc)

    if not _waitForFile(csvFile):
        announce("No se genero el CSV (airodump-ng).", level="ERROR")
        return None
    return csvFile


# Etiqueta con la que _parseReconCsv marca una red sin ESSID (oculta).
_HIDDEN_LABEL = "(Red Oculta)"


def _askReconMode() -> Optional[str]:
    """Pregunta si el reconocimiento es normal o avanzado (revela ocultas).

    Returns:
        ``"normal"``, ``"advanced"`` o ``None`` si el usuario cancela.
    """
    print(f"\n{GREEN}Modo de reconocimiento{RESET}")
    print("1. Normal (solo escaneo pasivo, no toca las redes ocultas)")
    print(f"2. Avanzado {GRAY}(revela redes ocultas: deauth + captura de reasociacion){RESET}")
    print("0. Cancelar")
    sel = input("--> ").strip()
    if sel == "1":
        return "normal"
    if sel == "2":
        return "advanced"
    return None


def _revealHiddenNetworks(networks: list, iface: str, deauthCount: str) -> None:
    """Revela el ESSID de las redes ocultas del escaneo, actualizandolas en sitio.

    Recorre las redes marcadas como ocultas con un canal fijable y, para cada
    una, delega en :func:`utilitis.hiddenSsid.revealEssid`. Si lo consigue,
    sustituye su ``essid`` por el nombre real para que aparezca en el mapa.

    Args:
        networks: Redes parseadas del escaneo (se modifican en sitio).
        iface: Interfaz en modo monitor, ya validada.
        deauthCount: Numero de deauth por rafaga a usar en cada red.
    """
    # Import diferido: hiddenSsid depende de recon, asi se evita el ciclo.
    from utilitis.hiddenSsid import revealEssid

    hidden = [
        n for n in networks
        if n.get("essid") == _HIDDEN_LABEL
        and isValidBssid(n.get("bssid", ""))
        and isValidChannel(n.get("ch", ""))
    ]
    if not hidden:
        announce("No hay redes ocultas con canal fijable para revelar.", level="INFO", say=False)
        return

    print(f"\n{YELLOW}[!] AVISO: tecnica disruptiva. Solo con autorizacion expresa.{RESET}")
    print(f"{GRAY}    Se deautenticara a los clientes de {len(hidden)} red(es) oculta(s)")
    print(f"    para forzar su reasociacion. Ctrl+C salta la red en curso.{RESET}")

    for i, net in enumerate(hidden, 1):
        bssid = net["bssid"]
        ch = net["ch"]
        print(f"\n{GRAY}[*] Revelando oculta {i}/{len(hidden)}: {bssid} (canal {ch})...{RESET}")
        essid, capFile, hasHandshake = revealEssid(iface, bssid, ch, deauthCount)
        if essid:
            net["essid"] = essid
            announce(f"Red oculta revelada: {essid} [{bssid}]", level="OK", say=False)
            if hasHandshake:
                announce(f"Handshake capturado: {capFile}", level="OK", say=False)
        else:
            announce(
                f"No se pudo revelar {bssid} (requiere clientes asociados).",
                level="WARN",
                say=False,
            )


def reconMap() -> None:
    """Escanea redes y clientes y abre un grafo interactivo que se actualiza en vivo.

    Abre el mapa en el navegador al empezar y, mientras airodump-ng escanea
    (hasta que el usuario pulsa Ctrl+C), va mostrando las redes y los clientes
    segun aparecen tanto en la consola como en el grafo del navegador, que lee
    los datos de un pequeno servidor HTTP local atado a ``127.0.0.1``. Al parar,
    guarda ademas el informe HTML estatico en ``captures/``. No requiere
    objetivo seleccionado.

    Ofrece dos modos: el normal solo escanea de forma pasiva; el avanzado, tras
    el escaneo, revela las redes ocultas deautenticando a sus clientes para
    capturar la reasociacion (tecnica disruptiva, solo con autorizacion).
    """
    iface = loadMonitorIface()
    if not iface:
        announce("No hay interfaz en modo monitor.", level="WARN")
        return
    if not isValidIface(iface):
        announce(f"Nombre de interfaz no valido: {iface}", level="ERROR")
        return
    if not requireTools("airodump-ng"):
        return

    mode = _askReconMode()
    if mode is None:
        announce("Reconocimiento cancelado.", level="INFO", say=False)
        return

    deauthCount = None
    if mode == "advanced":
        from utilitis.hiddenSsid import normalizeDeauthCount, DEAUTH_COUNT_DEFAULT

        raw = input(f"Paquetes deauth por rafaga [{DEAUTH_COUNT_DEFAULT}]: ").strip()
        deauthCount = normalizeDeauthCount(raw)

    # Mapa en vivo: solo tiene sentido con entorno grafico. Si no hay GUI o el
    # servidor no arranca, se cae al modo clasico (informe estatico al final).
    hasGui = _hasGui()
    liveState = None
    server = None
    liveUrl = ""
    if hasGui:
        liveState = _LiveState()
        htmlBytes = buildReconHtml({"nodes": [], "links": []}, liveEndpoint="/data").encode("utf-8")
        server, port = _startLiveServer(liveState, htmlBytes)
        if server:
            liveUrl = f"http://127.0.0.1:{port}/"
            try:
                webbrowser.open(liveUrl)
                announce(f"Mapa en vivo abierto: {liveUrl}", level="OK", say=False)
            except Exception as e:
                print(f"{GRAY}No se pudo abrir el navegador automaticamente: {e}{RESET}")
                print(f"{GRAY}Abre manualmente el mapa en vivo: {liveUrl}{RESET}")

    def _publish(networks: list, stations: list, elapsed: float) -> None:
        if liveState is not None:
            liveState.update(buildReconGraph(networks, stations), scanning=True, elapsed=elapsed)

    csvFile = _liveScan(iface, onRefresh=_publish)
    if not csvFile:
        if server:
            server.shutdown()
            server.server_close()
        return

    networks, stations = _parseReconCsv(csvFile)
    if not networks:
        announce("No se encontraron redes (o el CSV estaba vacio).", level="WARN")
        if server:
            server.shutdown()
            server.server_close()
        return

    if mode == "advanced":
        _revealHiddenNetworks(networks, iface, deauthCount)

    networks.sort(key=lambda n: _signalKey(n.get("pwr")), reverse=True)
    graph = buildReconGraph(networks, stations)

    apCount = sum(1 for n in graph["nodes"] if n["kind"] == "ap")
    clientCount = sum(1 for n in graph["nodes"] if n["kind"] == "client")
    announce(
        f"Detectadas {apCount} redes y {clientCount} clientes asociados.",
        level="OK",
        say=False,
    )

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    outFile = capturesPath() / f"recon_map_{ts}.html"
    try:
        outFile.write_text(buildReconHtml(graph), encoding="utf-8")
    except Exception as e:
        announce(f"No se pudo escribir el informe: {e}", level="ERROR")
        if server:
            server.shutdown()
            server.server_close()
        return

    announce(f"Mapa generado: {outFile}", level="OK", say=False)

    # Publica el estado final en el mapa en vivo (marca el escaneo como
    # terminado y anade la ruta del informe guardado) y deja el servidor activo
    # hasta que el usuario decide cerrarlo, para que pueda seguir explorando el
    # grafo en el navegador.
    if server and liveState is not None:
        liveState.update(graph, scanning=False, savedPath=str(outFile))
        print(f"\n{GRAY}Mapa en vivo: {liveUrl}{RESET}")
        print(f"{GRAY}Informe guardado: {outFile}{RESET}")
        try:
            input(f"{GRAY}Pulsa ENTER para cerrar el servidor del mapa y volver al menu...{RESET}")
        except (EOFError, KeyboardInterrupt):
            pass
        server.shutdown()
        server.server_close()
        return

    if hasGui:
        try:
            webbrowser.open(outFile.as_uri())
        except Exception as e:
            print(f"{GRAY}No se pudo abrir el navegador automaticamente: {e}{RESET}")
            print(f"{GRAY}Abre manualmente: {outFile}{RESET}")
    else:
        print(f"{GRAY}Sin entorno grafico: abre el informe en un navegador:{RESET}")
        print(f"  {outFile}")
