#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fw2sbom-service - localhost drag-and-drop web UI for fw2sbom.

Runs a small stdlib-only HTTP server (no pip dependencies, matching
fw2sbom's own "stdlib only" design). Open http://127.0.0.1:8765/ in a
browser, drop a firmware .bin file onto the page, and it is analyzed
in-process via fw2sbom's pipeline. The page shows a summary and offers
the full CycloneDX 1.6 SBOM as a JSON download.

Binds to 127.0.0.1 only - firmware being analyzed may be sensitive, and
this is meant for local, single-user use.
"""

import base64
import csv
import hashlib
import time
import threading
import collections
import json
import os
import socket
import re
import sys
import urllib.parse
import uuid
import io
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evidence_report
import fw2sbom as core
import image_input
import spdx_report
import vendor_sbom
import archive_input
import build_map

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
# Set only when someone asked for a particular port; then no other will do.
REQUESTED_PORT = os.environ.get("FW2SBOM_PORT")
PORT = int(REQUESTED_PORT or DEFAULT_PORT)
PORT_ATTEMPTS = 20              # 8765..8784, then whatever the system has free

# Generated SBOMs kept in memory (id -> {json, xlsx, filenames}) so the browser
# can fetch them for download right after analysis. Cleared on restart.
#
# A deliverable pair for a large image is a few MB, and the browser collects it
# seconds after the upload; without a bound, a service left running all week
# would hold every analysis anyone ever ran. Entries expire by age and the
# oldest are dropped once the store is full.
#
# Bounded by bytes as well as count: a batch of fifty images must not push the
# first result out before the page collects it, and a count alone cannot tell
# a 20 KB microcontroller SBOM from a 5 MB router one.
SBOM_STORE_MAX_ENTRIES = 1000
SBOM_STORE_MAX_BYTES = 512 * 1024 * 1024
SBOM_STORE_TTL_SECONDS = 3600
BUNDLE_MAX_IDS = 500
_SBOM_STORE = collections.OrderedDict()
_SBOM_STORE_LOCK = threading.Lock()


# Jobs the page is watching. Bounded and expiring like the result store: a
# long-running service must not accumulate one entry per file anyone ever
# dropped on it, which is the mistake the result store once made.
_JOBS = collections.OrderedDict()
_JOBS_LOCK = threading.Lock()
JOBS_MAX = 32
JOBS_TTL_SECONDS = 3600

# One analysis at a time. An analysis holds the image and everything expanded
# out of it; two 500 MB flash dumps side by side is how a laptop runs out of
# memory. A second upload waits its turn, and the page says so.
ANALYSIS_SLOTS = threading.BoundedSemaphore(1)


def _job_new():
    job_id = uuid.uuid4().hex
    now = time.time()
    with _JOBS_LOCK:
        for old in [k for k, v in _JOBS.items()
                    if now - v["created"] > JOBS_TTL_SECONDS]:
            del _JOBS[old]
        _JOBS[job_id] = {"created": now, "state": core.Progress().state(),
                         "done": False, "error": None, "result": None}
        while len(_JOBS) > JOBS_MAX:
            _JOBS.popitem(last=False)
    return job_id


def _job_update(job_id, **fields):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is not None:
            job.update(fields)


def _job_get(job_id):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        return dict(job) if job is not None else None


def _publish(result):
    """Store a finished analysis and describe it for the page."""
    sbom_id = uuid.uuid4().hex
    out_filename = result["sbom_filename"]
    _store_put(sbom_id, {
        "json": result["sbom_json"], "json_name": out_filename,
        "spdx": result["spdx_json"], "spdx_name": result["spdx_filename"],
        "xlsx": result["evidence_xlsx"],
        "xlsx_name": result["evidence_filename"],
        "summary": {
            "firmware": result["firmware_filename"],
            "sha256": result["sha256"],
            "size": result["file_size_bytes"],
            "architecture": result["architecture"] or "",
            "components": len(result["components"]),
            "opaque": result["opaque_count"],
        },
    })
    return {
        "components": result["components"],
        "n_strings": result["n_strings"],
        "cortex_m": result["cortex_m"],
        "architecture": result["architecture"],
        "file_size_bytes": result["file_size_bytes"],
        "detected_format": result["detected_format"],
        "container": result["container"],
        "opacity": result["opacity"],
        "vendor": result["vendor"],
        "vendor_errors": result["vendor_errors"],
        "build_maps": result["build_maps"],
        "archive": result["archive"],
        "download_url": f"/download/{sbom_id}",
        "download_filename": out_filename,
        "spdx_url": f"/spdx/{sbom_id}",
        "spdx_filename": result["spdx_filename"],
        "evidence_url": f"/evidence/{sbom_id}",
        "evidence_filename": result["evidence_filename"],
        "sbom_id": sbom_id,
        "opaque_count": result["opaque_count"],
        "unidentified_code": result["unidentified_code"],
    }


def _run_job(job_id, filename, data, vendor_uploads):
    """The worker thread. Every outcome ends in done=True - a job that dies
    without saying so leaves the page polling a bar that never moves."""
    progress = core.Progress(lambda state: _job_update(job_id, state=state))
    if not ANALYSIS_SLOTS.acquire(blocking=False):
        waiting = progress.state()
        waiting["stage"] = "queued"
        _job_update(job_id, state=waiting)
        ANALYSIS_SLOTS.acquire()
    try:
        result = analyze_bytes(filename, data, vendor_uploads, progress)
        del data                                 # the image, not the results
        _job_update(job_id, result=_publish(result), done=True,
                    state=progress.state())
    except archive_input.ArchiveError as e:
        # Not a failure of the analysis: the archive needs a decision from
        # the person who dropped it, and the message is the list to pick from.
        _job_update(job_id, error=str(e), done=True)
    except Exception as e:                      # reported, never swallowed
        _job_update(job_id, error=f"analysis failed: {e}", done=True)
    finally:
        ANALYSIS_SLOTS.release()


def _entry_bytes(entry):
    return sum(len(entry.get(key) or b"") for key in ("json", "spdx", "xlsx"))


def _store_put(sbom_id, entry):
    """Insert one result, expiring old entries and capping count and bytes."""
    now = time.time()
    entry["stored_at"] = now
    with _SBOM_STORE_LOCK:
        for old_id in [k for k, v in _SBOM_STORE.items()
                       if now - v["stored_at"] > SBOM_STORE_TTL_SECONDS]:
            del _SBOM_STORE[old_id]
        _SBOM_STORE[sbom_id] = entry
        total = sum(_entry_bytes(v) for v in _SBOM_STORE.values())
        while len(_SBOM_STORE) > 1 and (
                len(_SBOM_STORE) > SBOM_STORE_MAX_ENTRIES
                or total > SBOM_STORE_MAX_BYTES):
            _old_id, old = _SBOM_STORE.popitem(last=False)
            total -= _entry_bytes(old)


def _store_get(sbom_id):
    """One result, or None if it is unknown or has expired."""
    with _SBOM_STORE_LOCK:
        entry = _SBOM_STORE.get(sbom_id)
        if entry is None:
            return None
        if time.time() - entry["stored_at"] > SBOM_STORE_TTL_SECONDS:
            del _SBOM_STORE[sbom_id]
            return None
        return entry


def resource_path(name):
    """Resolve a bundled asset, in a checkout or in the portable package.

    Both keep the assets beside this module; the portable package ships sources
    next to an official interpreter rather than a frozen binary.
    """
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), name)


def _data_uri(filename, mime="image/png"):
    try:
        with open(resource_path(filename), "rb") as f:
            b64 = base64.b64encode(f.read()).decode("ascii")
        return f"data:{mime};base64,{b64}"
    except OSError:
        return ""


LOGO_DATA_URI = _data_uri("onecra_logo.png")
ICON_DATA_URI = _data_uri("onecra_icon.png")

PAGE_TEMPLATE = """<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>fw2sbom - Firmware SBOM Generator</title>
<link rel="icon" type="image/png" href="__ICON_DATA_URI__">
<style>
  :root {
    color-scheme: light dark;
    --bg: #f5f6f8; --fg: #1b1f24; --heading: #0d1b46; --card: #ffffff; --border: #dfe3ea;
    --accent: #e2105f; --accent-strong: #c00d51; --accent-fg: #ffffff;
    --accent-soft: rgba(226, 16, 95, 0.08); --muted: #667085;
    --high: #0b8f6f; --medium: #b45309; --low: #6b7280; --err: #b91c1c;
    --shadow: 0 1px 2px rgba(13, 27, 70, .04), 0 8px 24px rgba(13, 27, 70, .06);
    --brand-navy: #0d1b46; --brand-pink: #e2105f; --brand-teal: #0b8f89;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b0d12; --fg: #e7e9ee; --heading: #f2f4f8; --card: #14171f; --border: #262b35;
      --accent: #ff4d8a; --accent-strong: #ff6b9c; --accent-fg: #0b0d12;
      --accent-soft: rgba(255, 77, 138, 0.12); --muted: #9aa1ac;
      --high: #34d399; --medium: #fbbf24; --low: #9aa1ac; --err: #f87171;
      --shadow: 0 1px 2px rgba(0, 0, 0, .3), 0 8px 24px rgba(0, 0, 0, .35);
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 0 1rem 4rem; background: var(--bg); color: var(--fg);
    font-family: -apple-system, "Segoe UI", Roboto, "Noto Sans TC", sans-serif;
    display: flex; flex-direction: column; align-items: center;
  }
  .topbar {
    width: 100%; height: 4px;
    background: linear-gradient(90deg, var(--brand-navy), var(--brand-pink), var(--brand-teal));
  }
  header { display: flex; flex-direction: column; align-items: center; margin: 2.5rem 0 1.5rem; }
  .brand-logo { height: 40px; width: auto; display: block; }
  .tagline {
    margin: .9rem 0 .3rem; font-size: .8rem; font-weight: 600; letter-spacing: .06em;
    text-transform: uppercase; color: var(--muted);
  }
  .sub { color: var(--muted); font-size: .9rem; margin: 0; text-align: center; max-width: 34rem; }
  .wrap { width: 100%; max-width: 780px; }
  #drop {
    border: 2px dashed var(--border); border-radius: 14px; padding: 3rem 1rem;
    text-align: center; background: var(--card); cursor: pointer; box-shadow: var(--shadow);
    transition: border-color .15s, background .15s, transform .15s;
  }
  #drop:hover { transform: translateY(-1px); }
  #drop.drag { border-color: var(--accent); background: var(--accent-soft); }
  #drop p { margin: .25rem 0; }
  #drop .hint { color: var(--muted); font-size: .85rem; }
  #file-input { display: none; }
  #status { margin-top: 1rem; font-size: .9rem; color: var(--muted); text-align: center; min-height: 1.2em; }
  #status.err { color: var(--err); }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 14px;
    padding: 1.25rem; margin-top: 1.25rem; display: none; box-shadow: var(--shadow);
    opacity: 0; transform: translateY(4px); transition: opacity .2s, transform .2s;
  }
  .card.show { display: block; opacity: 1; transform: translateY(0); }
  .meta { display: flex; flex-wrap: wrap; gap: .5rem 1.5rem; font-size: .85rem; color: var(--muted); margin-bottom: 1rem; }
  .meta b { color: var(--heading); }
  table { width: 100%; border-collapse: collapse; font-size: .9rem; }
  th, td { text-align: left; padding: .5rem .6rem; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: .8rem; text-transform: uppercase; }
  tr:last-child td { border-bottom: none; }
  .lvl { padding: .1rem .5rem; border-radius: 999px; font-size: .75rem; font-weight: 600; }
  .lvl-high { color: var(--high); background: color-mix(in srgb, var(--high) 15%, transparent); }
  .lvl-medium { color: var(--medium); background: color-mix(in srgb, var(--medium) 15%, transparent); }
  .lvl-low { color: var(--low); background: color-mix(in srgb, var(--low) 15%, transparent); }
  .tag {
    padding: .1rem .4rem; border-radius: 999px; font-size: .7rem; font-weight: 600;
    color: var(--brand-teal); background: color-mix(in srgb, var(--brand-teal) 15%, transparent);
  }
  .actions { margin-top: 1rem; display: flex; gap: .75rem; align-items: center; }
  #download {
    background: var(--accent); color: var(--accent-fg); border: none; border-radius: 8px;
    padding: .6rem 1.1rem; font-size: .9rem; font-weight: 600; cursor: pointer; text-decoration: none;
    transition: background .15s;
  }
  #download:hover { background: var(--accent-strong); }
  #download-spdx, #download-evidence {
    display: inline-block; padding: .6rem 1.1rem;
    background: transparent; color: var(--accent); border: 1px solid var(--accent);
    border-radius: 8px; font-weight: 600; text-decoration: none; font-size: .9rem;
  }
  #download-spdx:hover, #download-evidence:hover { background: var(--accent-soft); }
  .actions { flex-wrap: wrap; }
  .empty { color: var(--muted); font-size: .9rem; }
  .notice {
    border: 1px solid color-mix(in srgb, var(--medium) 40%, var(--border));
    background: color-mix(in srgb, var(--medium) 10%, transparent);
    border-radius: 10px; padding: .8rem 1rem; margin-bottom: 1rem; font-size: .85rem;
    display: none;
  }
  .notice.show { display: block; }
  .notice b { color: var(--heading); }
  .notice ul { margin: .5rem 0 0; padding-left: 1.1rem; color: var(--muted); }
  .notice li { margin: .15rem 0; }
  .progress {
    margin-top: 1rem; background: var(--card); border: 1px solid var(--border);
    border-radius: 12px; padding: .9rem 1rem; box-shadow: var(--shadow);
  }
  .progress-head, .progress-foot {
    display: flex; justify-content: space-between; align-items: baseline; gap: 1rem;
  }
  .progress-head { font-size: .9rem; margin-bottom: .5rem; }
  #progress-stage { font-weight: 600; color: var(--heading); }
  #progress-percent { font-variant-numeric: tabular-nums; color: var(--muted); }
  .progress-track {
    height: 8px; border-radius: 999px; overflow: hidden;
    background: color-mix(in srgb, var(--border) 70%, transparent);
  }
  .progress-fill {
    height: 100%; width: 0%; border-radius: 999px; background: var(--accent);
    transition: width .25s ease-out;
  }
  .progress.done .progress-fill { background: var(--high); }
  .progress.failed .progress-fill { background: var(--err); }
  .progress.failed #progress-stage { color: var(--err); }
  .progress-foot {
    margin-top: .45rem; font-size: .78rem; color: var(--muted);
    font-variant-numeric: tabular-nums;
  }
  #progress-detail { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  #progress-meta { white-space: nowrap; }
  @media (prefers-reduced-motion: reduce) { .progress-fill { transition: none; } }
  #vendor-zone {
    margin-top: .75rem; border: 1px dashed var(--border); border-radius: 12px;
    padding: .9rem 1rem; background: var(--card); font-size: .85rem;
  }
  #vendor-zone.drag { border-color: var(--accent); background: var(--accent-soft); }
  #vendor-zone .row { display: flex; align-items: baseline; gap: .6rem; flex-wrap: wrap; }
  #vendor-zone b { color: var(--heading); font-size: .85rem; }
  #vendor-zone .why { color: var(--muted); margin: .35rem 0 0; line-height: 1.5; }
  #vendor-pick {
    color: var(--accent); cursor: pointer; text-decoration: underline;
    text-underline-offset: 2px; background: none; border: none; padding: 0;
    font: inherit;
  }
  #vendor-input { display: none; }
  #vendor-list { margin: .5rem 0 0; display: flex; flex-wrap: wrap; gap: .4rem; }
  .chip {
    display: inline-flex; align-items: center; gap: .4rem; padding: .2rem .5rem;
    border-radius: 999px; font-size: .78rem; background: var(--accent-soft);
    color: var(--accent);
  }
  .chip button { background: none; border: none; color: inherit; cursor: pointer; font: inherit; padding: 0; }
  .vendor-doc { border-top: 1px solid var(--border); padding-top: .8rem; margin-top: .8rem; }
  .vendor-doc:first-child { border-top: none; padding-top: 0; margin-top: 0; }
  .vendor-doc h3 { margin: 0 0 .3rem; font-size: .9rem; color: var(--heading); }
  .vendor-doc .counts { color: var(--muted); font-size: .8rem; margin: 0 0 .5rem; }
  .conflict {
    border-left: 3px solid var(--err); padding: .4rem .7rem; margin: .4rem 0;
    background: color-mix(in srgb, var(--err) 8%, transparent); border-radius: 0 6px 6px 0;
  }
  .conflict b { color: var(--heading); }
  .conflict .v { font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
  .not-observed { color: var(--muted); font-size: .82rem; margin: .4rem 0 0; line-height: 1.6; }
  #drop .pick-folder {
    background: none; border: none; color: var(--accent); cursor: pointer;
    font: inherit; font-size: .85rem; text-decoration: underline; padding: 0;
  }
  #batch { display: none; }
  #batch.show { display: block; }
  #batch .batch-head { display: flex; flex-wrap: wrap; gap: .5rem 1rem; align-items: center; justify-content: space-between; margin-bottom: .75rem; }
  #batch .batch-head b { color: var(--heading); }
  #batch-summary { font-size: .85rem; color: var(--muted); font-variant-numeric: tabular-nums; }
  #bundle {
    background: var(--accent); color: var(--accent-fg); border: none; border-radius: 8px;
    padding: .5rem .9rem; font: inherit; font-size: .85rem; cursor: pointer; text-decoration: none;
  }
  #bundle[aria-disabled="true"] { opacity: .45; pointer-events: none; }
  .batch-wrap { overflow-x: auto; }
  #batch-table td { vertical-align: top; }
  #batch-table td.num { font-variant-numeric: tabular-nums; text-align: right; }
  #batch-table .fname { word-break: break-all; }
  #batch-table .state { font-size: .85rem; white-space: nowrap; }
  #batch-table .state.err { color: var(--err); white-space: normal; }
  #batch-table .state.ok { color: var(--high); }
  #batch-table .links a, #batch-table .links button {
    font-size: .8rem; margin-right: .5rem; color: var(--accent); background: none;
    border: none; padding: 0; cursor: pointer; font-family: inherit; white-space: nowrap;
  }
  #batch-table tr.viewing td { background: var(--accent-soft); }
  .batch-note { font-size: .8rem; color: var(--muted); margin: .5rem 0 0; }
  .disclaimer { margin-top: 1.5rem; font-size: .78rem; color: var(--muted); line-height: 1.5; }
  footer { margin-top: 2rem; font-size: .78rem; color: var(--muted); }
</style>
</head>
<body>
  <div class="topbar"></div>
  <header>
    <img class="brand-logo" src="__LOGO_DATA_URI__" alt="Onecra">
    <p class="tagline">fw2sbom &middot; Firmware SBOM Generator &middot; v__TOOL_VERSION__</p>
    <p class="sub">拖曳 firmware 到下方，產生 evidence-based CycloneDX 1.6 或 SPDX 2.3 SBOM。<br>
      收 raw <code>.bin</code>、<code>.hex</code>、<code>.s19</code>、<code>.uf2</code>、<code>.elf</code>、
      Linux 裝置韌體、ESP32 映像與 flash dump、<strong>UEFI / PC BIOS</strong>，
      以及廠商封包格式（自動去框）</p>
  </header>

  <div class="wrap">
    <div id="drop">
      <p><strong>拖曳 firmware 檔案到這裡</strong></p>
      <p class="hint">任何副檔名皆可；可一次拖入多個檔案或整個資料夾（本機分析，檔案不會寫入磁碟、也不會外傳）</p>
      <p class="hint"><button type="button" class="pick-folder" id="pick-folder">或選擇整個資料夾</button></p>
      <input type="file" id="file-input" accept="*/*" multiple>
      <input type="file" id="folder-input" webkitdirectory multiple hidden>
    </div>

    <div id="vendor-zone">
      <div class="row">
        <b>廠商 SBOM／連結器 map（選用）</b>
        <button type="button" id="vendor-pick">選擇或拖曳 CycloneDX / SPDX JSON、.map、.m51</button>
      </div>
      <p class="why">
        映像加密就讀不到裡面的元件，任何靜態工具都一樣 —— 這時唯一的出路是向供應商
        索取他們自己的 SBOM（CRA 下製造商本來就有權要求）。放進來之後不是把兩份清單
        接起來，而是<strong>逐項比對</strong>：哪些獲映像佐證、哪些版本對不上、哪些
        只有廠商說有。可同時放多份（不同供應商）。
      </p>
      <p class="why">
        也可以放這次 build 的<strong>連結器 map</strong>（GNU ld 的 <code>.map</code>
        或 Keil BL51 的 <code>.m51</code>）。8051 這類幾乎沒有字串的韌體，map 是唯一
        完整的清單。放進來之後會先用映像自己的呼叫指令核對是不是同一個 build；
        不是的話會明講並且<strong>完全不採用</strong>。
      </p>
      <input type="file" id="vendor-input" accept=".json,application/json,.map,.m51" multiple>
      <div id="vendor-list"></div>
    </div>
    <div class="progress" id="progress" hidden>
      <div class="progress-head">
        <span id="progress-stage">上傳檔案</span>
        <span id="progress-percent">0%</span>
      </div>
      <div class="progress-track" id="progress-track" role="progressbar"
           aria-labelledby="progress-stage" aria-valuemin="0" aria-valuemax="100"
           aria-valuenow="0">
        <div class="progress-fill" id="progress-fill"></div>
      </div>
      <div class="progress-foot">
        <span id="progress-detail"></span>
        <span id="progress-meta"></span>
      </div>
    </div>
    <div id="status"></div>

    <div class="card" id="batch">
      <div class="batch-head">
        <div><b>批次分析</b> <span id="batch-summary"></span></div>
        <a id="bundle" href="#" aria-disabled="true">全部下載（ZIP）</a>
      </div>
      <div class="batch-wrap">
        <table id="batch-table">
          <thead><tr><th>檔案</th><th>狀態</th><th>元件</th><th>無法分析</th><th>下載</th></tr></thead>
          <tbody id="batch-body"></tbody>
        </table>
      </div>
      <p class="batch-note" id="batch-note">一次分析一個檔案，依序進行。ZIP 內含每個檔案的 CycloneDX、SPDX、證據報告，以及一份 batch-summary.csv。結果保留一小時。</p>
    </div>

    <div class="card" id="result">
      <div class="meta" id="meta"></div>
      <div class="notice" id="notice"></div>
      <table id="table">
        <thead><tr><th>Component</th><th>Version</th><th>Confidence</th><th>Level</th></tr></thead>
        <tbody id="tbody"></tbody>
      </table>
      <div class="notice" id="vendor-notice"></div>
      <div id="vendor-report"></div>
      <div class="actions">
        <a id="download" href="#">下載 SBOM (CycloneDX JSON)</a>
        <a id="download-spdx" href="#">下載 SBOM (SPDX 2.3 JSON)</a>
        <a id="download-evidence" href="#">下載證據報告 (Excel)</a>
      </div>
    </div>
    <p class="disclaimer">
      這是 <em>binary-derived</em> SBOM：元件與版本判定為啟發式（evidence-based），可能不完整或有誤；
      「沒偵測到」不代表「不存在」。confidence 上限為 0.97。
    </p>
    <footer>Powered by Onecra &middot; fw2sbom</footer>
  </div>

<script>
const drop = document.getElementById('drop');
const input = document.getElementById('file-input');
const status = document.getElementById('status');
const card = document.getElementById('result');
const meta = document.getElementById('meta');
const tbody = document.getElementById('tbody');
const download = document.getElementById('download');
const spdxLink = document.getElementById('download-spdx');
const evidenceLink = document.getElementById('download-evidence');
const vendorZone = document.getElementById('vendor-zone');
const vendorInput = document.getElementById('vendor-input');
const vendorList = document.getElementById('vendor-list');
const vendorReport = document.getElementById('vendor-report');
const vendorNotice = document.getElementById('vendor-notice');

// Vendor documents are held here, not uploaded on their own: they only mean
// something next to an image to compare them against.
let vendorFiles = [];
let lastFirmware = null;

function escapeHtml(text) {
  return String(text == null ? '' : text).replace(/[&<>"']/g, function (ch) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
  });
}

function renderVendorList() {
  vendorList.innerHTML = '';
  vendorFiles.forEach(function (file, index) {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.innerHTML = escapeHtml(file.name) + ' <button type="button" title="移除">&times;</button>';
    chip.querySelector('button').addEventListener('click', function () {
      vendorFiles.splice(index, 1);
      renderVendorList();
      // The comparison is part of the result, so changing the inputs has to
      // change the result rather than leave a stale one on screen.
      if (lastFirmware) { handleFile(lastFirmware); }
    });
    vendorList.appendChild(chip);
  });
}

function addVendorFiles(files) {
  const misplaced = [];
  for (const file of files) {
    // Firmware dropped here would be reported as an unreadable SBOM at best,
    // and in a batch not mentioned at all.
    if (!/\\.(json|map|m51)$/i.test(file.name)) { misplaced.push(file.name); continue; }
    if (!vendorFiles.some(function (f) { return f.name === file.name && f.size === file.size; })) {
      vendorFiles.push(file);
    }
  }
  renderVendorList();
  if (misplaced.length) {
    setStatus('這一格只收 .json、.map、.m51，沒有加入：' + misplaced.join('、') +
      '。韌體請拖到上面的大框。', true);
    if (misplaced.length === files.length) return;
  }
  if (lastFirmware) { handleFile(lastFirmware); }
}

function setStatus(msg, isErr) {
  status.textContent = msg || '';
  status.className = isErr ? 'err' : '';
}

function levelClass(level) {
  return level === 'high' ? 'lvl-high' : level === 'medium' ? 'lvl-medium' : 'lvl-low';
}

// --- Progress ------------------------------------------------------------
//
// The bar moves only when the server reports finished work - never on a
// timer. A bar that creeps forward by itself and then stalls at 90% is a small
// lie told to make a wait feel shorter, and a tool whose whole job is to say
// what it did and did not read has no business telling it. For the same
// reason it shows the time elapsed and no estimate of the time left: how long
// a stage takes differs several-fold between a router, a BIOS and a camera,
// so any estimate would be a guess dressed as a measurement.

const STAGES = {
  queued: '排隊等候其他分析完成',
  upload: '上傳檔案',
  reading: '辨識格式、去除封包框',
  architecture: '判定指令集',
  entropy: '量度全圖熵值',
  segments: '拆解與掃描各區段',
  sbom: '產生 SBOM',
  evidence: '產生 SPDX 與證據報告',
  done: '完成',
};
const STATISTICS = {
  entropy: '熵值', runs: '重複位元組', distribution: '位元組分佈', blocks: '重複區塊',
};
const UPLOAD_SHARE = 10;          // percent of the bar the upload occupies
const TOTAL_STEPS = 7;            // the upload plus the server's six stages

const progressBox = document.getElementById('progress');
const progressFill = document.getElementById('progress-fill');
const progressTrack = document.getElementById('progress-track');
const progressStage = document.getElementById('progress-stage');
const progressPercent = document.getElementById('progress-percent');
const progressDetail = document.getElementById('progress-detail');
const progressMeta = document.getElementById('progress-meta');

let currentRun = 0;
let startedAt = 0;
let step = 1;
let clock = null;

function describe(detail) {
  if (!detail) return '';
  const where = detail.count ? detail.index + ' / ' + detail.count : '';
  switch (detail.kind) {
    case 'walk': return '拆解容器結構…';
    case 'judge': return '判斷區段 ' + where + '：' + (detail.label || '');
    case 'statistic':
      return detail.label
        ? '判斷區段 ' + where + '（' + (STATISTICS[detail.name] || detail.name) + '）：' + detail.label
        : '已完成：' + (STATISTICS[detail.name] || detail.name);
    case 'segment': return '掃描區段 ' + where + '：' + (detail.label || '');
    case 'binaries': return '解析執行檔 ' + where;
    case 'files': return '掃描檔案 ' + where;
    case 'strides': return '嘗試封包框間距 ' + where;
    default: return '';
  }
}

function elapsed() {
  return ((performance.now() - startedAt) / 1000).toFixed(1);
}

function drawMeta() {
  progressMeta.textContent = '第 ' + step + ' 步 / 共 ' + TOTAL_STEPS + ' 步 · 已用 ' + elapsed() + ' 秒';
}

function drawBar(percent, stage, detail) {
  const shown = Math.max(0, Math.min(100, percent));
  progressFill.style.width = shown + '%';
  progressTrack.setAttribute('aria-valuenow', String(Math.round(shown)));
  progressPercent.textContent = Math.floor(shown) + '%';
  progressStage.textContent = STAGES[stage] || stage || '';
  progressDetail.textContent = describe(detail);
  progressDetail.title = progressDetail.textContent;
  drawMeta();
}

function startProgress() {
  progressBox.hidden = false;
  progressBox.classList.remove('done', 'failed');
  startedAt = performance.now();
  step = 1;
  drawBar(0, 'upload', null);
  clearInterval(clock);
  // Only the elapsed-time text ticks on its own. The bar does not.
  clock = setInterval(drawMeta, 100);
}

function stopProgress(outcome, message) {
  clearInterval(clock);
  clock = null;
  if (outcome === 'done') {
    progressBox.classList.add('done');
    step = TOTAL_STEPS;
    drawBar(100, 'done', null);
    progressDetail.textContent = '共用 ' + elapsed() + ' 秒';
    progressMeta.textContent = '';
  } else {
    progressBox.classList.add('failed');
    progressStage.textContent = message;
    progressDetail.textContent = '';
    progressMeta.textContent = '於 ' + elapsed() + ' 秒時停止';
  }
}

// Closing the black window stops the service but leaves this page open.
const SERVICE_GONE = 'fw2sbom 已經停止（黑色視窗可能已關閉）。' +
  '請重新執行 Start-fw2sbom.bat，再使用新開啟的網頁。';

// XMLHttpRequest rather than fetch, because only XHR reports how much of an
// upload has been sent - and a 64 MB camera dump is not instant even locally.
function upload(url, form, onProgress) {
  return new Promise(function (resolve, reject) {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url);
    xhr.upload.onprogress = function (event) {
      if (event.lengthComputable) onProgress(event.loaded / event.total);
    };
    xhr.onload = function () {
      let body;
      try { body = JSON.parse(xhr.responseText); }
      catch (e) { reject(new Error('伺服器回應格式錯誤')); return; }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body);
      else reject(new Error(body.error || ('HTTP ' + xhr.status)));
    };
    xhr.onerror = function () { reject(new Error(SERVICE_GONE)); };
    xhr.send(form);
  });
}

async function watch(job, run, onFraction) {
  while (run === currentRun) {
    let res;
    try { res = await fetch(job.progress_url, { cache: 'no-store' }); }
    catch (e) { throw new Error(SERVICE_GONE); }
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || ('HTTP ' + res.status));
    if (run !== currentRun) return null;
    const state = body.state || {};
    step = Math.min(TOTAL_STEPS, (state.step || 0) + 1);
    const shown = UPLOAD_SHARE + (100 - UPLOAD_SHARE) * (state.percent || 0) / 100;
    drawBar(shown, state.stage, state.detail);
    if (onFraction) onFraction(shown, state.stage);
    if (body.done) {
      if (body.error) throw new Error(body.error);
      return body.result;
    }
    await new Promise(function (r) { setTimeout(r, 250); });
  }
  return null;                    // a newer file superseded this one
}

async function analyse(file, run, withVendor, onFraction) {
  const fd = new FormData();
  fd.append('file', file, file.name);
  if (withVendor) {
    for (const vendorFile of vendorFiles) {
      fd.append('vendor', vendorFile, vendorFile.name);
    }
  }
  const job = await upload('/analyze/start', fd, function (fraction) {
    if (run === currentRun) {
      drawBar(UPLOAD_SHARE * fraction, 'upload', null);
      if (onFraction) onFraction(UPLOAD_SHARE * fraction);
    }
  });
  if (run !== currentRun) return null;
  return await watch(job, run, onFraction);
}

async function handleFile(file) {
  if (!file) return;
  // A new file - or a vendor SBOM added mid-run - supersedes whatever was
  // running, so the older loop stops drawing instead of fighting this one.
  const run = ++currentRun;
  setStatus('');
  card.classList.remove('show');
  batchCard.classList.remove('show');
  startProgress();
  lastFirmware = file;

  let data;
  try {
    data = await analyse(file, run, true, null);
    if (data === null) return;
  } catch (e) {
    if (run !== currentRun) return;
    stopProgress('failed', '錯誤：' + e.message);
    setStatus('錯誤: ' + e.message, true);
    return;
  }
  stopProgress('done');
  renderResult(data, file.name);
}

function renderResult(data, fileName) {
  setStatus(data.components.length + ' 個 component 已識別（' + fileName + '）');
  meta.innerHTML =
    '<span><b>檔案大小:</b> ' + data.file_size_bytes + ' bytes</span>' +
    '<span><b>字串數:</b> ' + data.n_strings + '</span>' +
    '<span><b>架構:</b> ' + (data.architecture || '未識別') + '</span>' +
    (data.opacity ? '<span><b>Payload:</b> ' + data.opacity.verdict +
       (data.opacity.unmeasured ? '（逐份映像判定）' : '（entropy ' +
        data.opacity.entropy.toFixed(3) + ' bits/byte）') + '</span>' : '') +
    (data.container ? '<span><b>封包容器:</b> ' + data.container.stride + ' bytes/record × ' +
       data.container.records + '，framing ' + data.container.framing_width + 'B + payload ' +
       data.container.payload_width + 'B（已去框，' + data.container.payload_bytes +
       ' bytes）</span>' : '') +
    (data.detected_format ? '<span><b>格式:</b> ' + escapeHtml(data.detected_format) + '</span>' : '') +
    (data.archive ? '<span><b>來源:</b> ' + escapeHtml(data.archive.file) +
      (data.archive.member ? ' 內的 ' + escapeHtml(data.archive.member) : '') +
      (data.archive.images ? '（更新包，安裝腳本寫入的 ' + data.archive.images +
        ' 個映像全部已分析）' : '（壓縮檔共 ' + data.archive.members +
        ' 個檔案，只分析這一個）') + '</span>' : '') +
    (data.archive && data.archive.not_analysed.length ? '<span><b>未分析:</b> ' +
      data.archive.not_analysed.map(escapeHtml).join('；') + '</span>' : '');

  const notice = document.getElementById('notice');
  notice.classList.remove('show');
  if (data.opacity && data.opacity.opaque) {
    notice.innerHTML =
      '<b>Payload 無法解析（' + data.opacity.verdict + '）</b><br>' +
      '此映像的內容為加密／混淆或未知壓縮格式，任何靜態工具都無法列舉其元件。' +
      'SBOM 僅記錄一個 opaque component，需向供應商索取明文映像或原廠 SBOM 才能補齊。' +
      '<ul>' + data.opacity.reasons.map(function (r) {
        return '<li>' + r + '</li>';
      }).join('') + '</ul>';
    notice.classList.add('show');
  } else if (data.unidentified_code) {
    const versions = data.unidentified_code.versions;
    notice.innerHTML =
      '<b>程式碼讀得到，但認不出是哪一家的產品</b><br>' +
      '這通常是晶片廠或製造商自己的程式。它已經以「unidentified-code」記錄在 SBOM 裡；' +
      '請向供應商索取 SDK 名稱與版本，或他們的 SBOM，再放進上面的「廠商 SBOM」一起分析。' +
      (versions.length ? '<br>映像裡有這些版本文字，可以拿去問供應商：<ul>' +
        versions.map(function (v) { return '<li>' + escapeHtml(v) + '</li>'; }).join('') +
        '</ul>' : '');
    notice.classList.add('show');
  }

  tbody.innerHTML = '';
  if (data.components.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty">' +
      (data.opacity && data.opacity.opaque
        ? 'Payload 為 opaque，無可識別元件（SBOM 僅含 metadata + opaque component）'
        : data.unidentified_code
          ? '未識別出任何已知元件（程式碼已記錄為「來源未識別」，見上方說明）'
          : '未識別出任何已知元件（SBOM 僅含 metadata）') + '</td></tr>';
  } else {
    for (const c of data.components) {
      const tr = document.createElement('tr');
      // A vendor's assertion and our observation are both components, but they
      // are not the same kind of claim; the table has to keep them apart.
      const tag =
        c.evidence_class === 'embedded-standard-data' ? '標準資料' :
        c.evidence_class === 'vendor-sbom' ? '廠商聲明' :
        c.evidence_class === 'esp-idf-app-descriptor' ? '映像自述' :
        c.evidence_class === 'uefi-module' ? 'UEFI 模組' :
        c.evidence_class === 'cpu-microcode' ? '處理器微碼' :
        c.evidence_class === 'os-release-file' ? '發行版' :
        c.evidence_class === 'build-map' ? '連結器 map' :
        c.evidence_class === 'package-database' ? '套件資料庫' : '';
      tr.innerHTML =
        '<td>' + escapeHtml(c.name) +
          (tag ? ' <span class="tag">' + tag + '</span>' : '') + '</td>' +
        '<td>' + escapeHtml(c.version || '?') + '</td>' +
        '<td>' + (c.confidence === null || c.confidence === undefined
                    ? '<span class="empty">未觀察到</span>'
                    : c.confidence) + '</td>' +
        '<td>' + (c.confidence_level
                    ? '<span class="lvl ' + levelClass(c.confidence_level) + '">' +
                      escapeHtml(c.confidence_level) + '</span>'
                    : '') + '</td>';
      tbody.appendChild(tr);
    }
  }

  renderVendor(data);

  download.href = data.download_url;
  download.download = data.download_filename;
  spdxLink.href = data.spdx_url;
  spdxLink.download = data.spdx_filename;
  evidenceLink.href = data.evidence_url;
  evidenceLink.download = data.evidence_filename;
  card.classList.add('show');
}

// --- Batch ---------------------------------------------------------------
//
// Files are analysed one after another, never side by side: the server runs
// one analysis at a time anyway, and a queue the page can show is better
// than several uploads racing for the same memory.

const batchCard = document.getElementById('batch');
const batchBody = document.getElementById('batch-body');
const batchSummary = document.getElementById('batch-summary');
const batchNote = document.getElementById('batch-note');
const bundleLink = document.getElementById('bundle');
let batchRows = [];

function drawBatchSummary() {
  const done = batchRows.filter(function (r) { return r.data; }).length;
  const failed = batchRows.filter(function (r) { return r.error; }).length;
  batchSummary.textContent = batchRows.length + ' 個檔案 · 完成 ' + done +
    (failed ? ' · 失敗 ' + failed : '');
  const ids = batchRows.filter(function (r) { return r.data; })
    .map(function (r) { return r.data.sbom_id; });
  if (ids.length) {
    bundleLink.href = '/bundle?ids=' + ids.join(',');
    bundleLink.setAttribute('aria-disabled', 'false');
  } else {
    bundleLink.href = '#';
    bundleLink.setAttribute('aria-disabled', 'true');
  }
}

function drawRow(row) {
  const state = row.tr.querySelector('.state');
  const links = row.tr.querySelector('.links');
  if (row.data) {
    state.className = 'state ok';
    state.textContent = '完成';
    row.tr.querySelector('.n-comp').textContent = row.data.components.length;
    row.tr.querySelector('.n-opaque').textContent = row.data.opaque_count || 0;
    links.innerHTML =
      '<a href="' + row.data.download_url + '" download="' + escapeHtml(row.data.download_filename) + '">CycloneDX</a>' +
      '<a href="' + row.data.spdx_url + '" download="' + escapeHtml(row.data.spdx_filename) + '">SPDX</a>' +
      '<a href="' + row.data.evidence_url + '" download="' + escapeHtml(row.data.evidence_filename) + '">Excel</a>' +
      '<button type="button">查看</button>';
    links.querySelector('button').addEventListener('click', function () {
      batchRows.forEach(function (r) { r.tr.classList.remove('viewing'); });
      row.tr.classList.add('viewing');
      renderResult(row.data, row.file.name);
    });
  } else if (row.error) {
    state.className = 'state err';
    state.textContent = '錯誤：' + row.error;
  } else if (row.active) {
    state.className = 'state';
    state.textContent = (row.stage === 'queued' ? '排隊中' : '分析中 ' + Math.floor(row.percent || 0) + '%');
  } else {
    state.className = 'state';
    state.textContent = '等待中';
  }
}

async function handleBatch(files) {
  const run = ++currentRun;
  setStatus('');
  card.classList.remove('show');
  batchBody.innerHTML = '';
  batchRows = files.map(function (file) {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td class="fname">' + escapeHtml(file.webkitRelativePath || file.name) + '</td>' +
      '<td class="state"></td><td class="num n-comp"></td><td class="num n-opaque"></td>' +
      '<td class="links"></td>';
    batchBody.appendChild(tr);
    return { file: file, tr: tr };
  });
  batchNote.textContent = '一次分析一個檔案，依序進行。ZIP 內含每個檔案的 CycloneDX、SPDX、證據報告，以及一份 batch-summary.csv。結果保留一小時。' +
    (vendorFiles.length ? '廠商 SBOM 只用於單一檔案分析，批次時不會套用。' : '');
  batchRows.forEach(drawRow);
  drawBatchSummary();
  batchCard.classList.add('show');

  for (let i = 0; i < batchRows.length; i++) {
    if (run !== currentRun) return;
    const row = batchRows[i];
    row.active = true;
    drawRow(row);
    startProgress();
    try {
      row.data = await analyse(row.file, run, false, function (percent, stage) {
        row.percent = percent;
        row.stage = stage;
        drawRow(row);
      });
      if (row.data === null) return;
      stopProgress('done');
    } catch (e) {
      if (run !== currentRun) return;
      row.error = e.message;
      stopProgress('failed', '錯誤：' + e.message);
    }
    row.active = false;
    drawRow(row);
    drawBatchSummary();
    progressStage.textContent = '第 ' + (i + 1) + ' / ' + batchRows.length + ' 個：' + row.file.name;
  }
  const ok = batchRows.filter(function (r) { return r.data; }).length;
  // The bar ends on the batch, not on whichever file happened to be last -
  // a failed last file must not make the whole batch read as failed.
  progressBox.classList.remove('failed', 'done');
  progressBox.classList.add(ok === batchRows.length ? 'done' : 'failed');
  drawBar(100, 'done', null);
  progressStage.textContent = '批次完成：' + ok + ' / ' + batchRows.length + ' 個檔案產生了 SBOM';
  progressDetail.textContent = batchRows.length - ok ? (batchRows.length - ok) + ' 個失敗，原因見下表' : '';
  progressMeta.textContent = '';
  setStatus('批次完成：' + ok + ' / ' + batchRows.length + ' 個檔案產生了 SBOM', ok < batchRows.length);
}

function handleFiles(files) {
  const list = Array.from(files || []).filter(function (f) { return f && f.size !== undefined; });
  if (!list.length) return;
  if (list.length === 1) handleFile(list[0]);
  else handleBatch(list);
}

// A dropped folder arrives as a directory entry; walk it for its files.
function readEntry(entry, out) {
  return new Promise(function (resolve) {
    if (entry.isFile) {
      entry.file(function (file) { out.push(file); resolve(); }, function () { resolve(); });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      const all = [];
      (function more() {
        reader.readEntries(function (batch) {
          if (!batch.length) {
            Promise.all(all.map(function (e) { return readEntry(e, out); })).then(resolve);
            return;
          }
          all.push.apply(all, batch);
          more();
        }, function () { resolve(); });
      })();
    } else {
      resolve();
    }
  });
}

async function filesFromDrop(dataTransfer) {
  const items = dataTransfer.items ? Array.from(dataTransfer.items) : [];
  const entries = items.map(function (item) {
    return item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
  }).filter(Boolean);
  if (!entries.length) return Array.from(dataTransfer.files || []);
  const out = [];
  await Promise.all(entries.map(function (e) { return readEntry(e, out); }));
  out.sort(function (a, b) { return a.name.localeCompare(b.name); });
  return out;
}

function renderVendor(data) {
  vendorNotice.classList.remove('show');
  vendorNotice.innerHTML = '';
  vendorReport.innerHTML = '';

  // A document we could not read must never look like a document that agreed
  // with us: "0 conflicts" and "we never opened it" are opposite findings.
  if (data.vendor_errors && data.vendor_errors.length) {
    vendorNotice.innerHTML = '<b>有廠商 SBOM 或連結器 map 讀不到，未列入比對</b><ul>' +
      data.vendor_errors.map(function (e) {
        return '<li>' + escapeHtml(e) + '</li>';
      }).join('') + '</ul>';
    vendorNotice.classList.add('show');
  }

  // A refused map is shown as plainly as an accepted one: "the map added
  // nothing" and "the map was from another build" are different findings.
  if (data.build_maps && data.build_maps.length) {
    vendorReport.innerHTML += data.build_maps.map(function (m) {
      const verdict =
        m.status === 'match' ? '與這份映像是同一個 build，已採用' :
        m.status === 'mismatch' ? '不是這份映像的 build，完全未採用' :
        '無法與映像核對，以較低 confidence 採用';
      return '<div class="vendor-doc">' +
        '<h3>' + escapeHtml(m.file) +
          ' <span class="tag">' + escapeHtml(m.format) + '</span></h3>' +
        '<p class="counts">' + verdict + ' · ' + escapeHtml(m.reason) + '</p>' +
        (m.status === 'mismatch'
          ? '<div class="conflict">請向供應商索取產生這個 binary 那一次 build 的 map。</div>'
          : '<p class="counts">指認元件 ' + m.components.length +
            (m.components.length ? '（' + m.components.map(escapeHtml).join('、') + '）' : '') +
            ' · 尚有 ' + m.unattributed + ' 個已連結的 object 未歸屬到已知元件，需人手判斷</p>') +
        '</div>';
    }).join('');
  }

  if (!data.vendor || !data.vendor.length) { return; }

  vendorReport.innerHTML += data.vendor.map(function (doc) {
    const conflicts = doc.conflicts.map(function (c) {
      return '<div class="conflict"><b>' + escapeHtml(c.name) + '</b>：廠商聲明 ' +
        '<span class="v">' + escapeHtml(c.vendor_version) + '</span>，映像裡是 ' +
        '<span class="v">' + escapeHtml(c.our_version) + '</span></div>';
    }).join('');
    const notObserved = doc.not_observed.length
      ? '<p class="not-observed"><b>廠商聲明但映像中未觀察到（' +
        doc.not_observed.length + '）：</b>' +
        doc.not_observed.map(function (c) {
          return escapeHtml(c.name) + (c.version ? ' ' + escapeHtml(c.version) : '');
        }).join('、') +
        '<br>這不代表它們不存在 —— 讀不到與不存在是兩件事，兩者都已寫進 SBOM。</p>'
      : '';
    return '<div class="vendor-doc">' +
      '<h3>' + escapeHtml(doc.file) +
        ' <span class="tag">' + escapeHtml(doc.format) + '</span></h3>' +
      '<p class="counts">聲明 ' + doc.declared + ' 項 · 獲映像佐證 ' + doc.corroborated +
        ' · 版本衝突 ' + doc.conflicts.length +
        ' · 未觀察到 ' + doc.not_observed.length +
        (doc.subject ? ' · 對象 ' + escapeHtml(doc.subject) : '') + '</p>' +
      conflicts + notObserved +
      '</div>';
  }).join('');
}

document.getElementById('vendor-pick').addEventListener('click', () => vendorInput.click());
vendorInput.addEventListener('change', (e) => addVendorFiles(e.target.files));

['dragenter', 'dragover'].forEach(evt =>
  vendorZone.addEventListener(evt, (e) => {
    e.preventDefault(); e.stopPropagation(); vendorZone.classList.add('drag');
  }));
['dragleave', 'drop'].forEach(evt =>
  vendorZone.addEventListener(evt, (e) => {
    e.preventDefault(); e.stopPropagation(); vendorZone.classList.remove('drag');
  }));
vendorZone.addEventListener('drop', (e) => {
  if (e.dataTransfer.files && e.dataTransfer.files.length) {
    addVendorFiles(e.dataTransfer.files);
  }
});

const folderInput = document.getElementById('folder-input');
drop.addEventListener('click', () => input.click());
document.getElementById('pick-folder').addEventListener('click', (e) => {
  e.stopPropagation();
  folderInput.click();
});
input.addEventListener('change', (e) => handleFiles(e.target.files));
folderInput.addEventListener('change', (e) => handleFiles(e.target.files));

['dragenter', 'dragover'].forEach(evt =>
  drop.addEventListener(evt, (e) => { e.preventDefault(); drop.classList.add('drag'); }));
['dragleave', 'drop'].forEach(evt =>
  drop.addEventListener(evt, (e) => { e.preventDefault(); drop.classList.remove('drag'); }));
drop.addEventListener('drop', async (e) => {
  handleFiles(await filesFromDrop(e.dataTransfer));
});
</script>
</body>
</html>
"""

PAGE = (PAGE_TEMPLATE
        .replace("__LOGO_DATA_URI__", LOGO_DATA_URI)
        .replace("__ICON_DATA_URI__", ICON_DATA_URI)
        .replace("__TOOL_VERSION__", core.TOOL_VERSION))


class MultipartError(ValueError):
    pass


STREAM_CHUNK = 1024 * 1024
MAX_PART_HEADERS = 16 * 1024


def _disposition(header_blob):
    m = re.search(r'Content-Disposition:\s*form-data;\s*(.*)', header_blob,
                  re.IGNORECASE)
    if not m:
        return None, None
    params = {}
    for kv in m.group(1).split(";"):
        kv = kv.strip()
        if "=" in kv:
            k, v = kv.split("=", 1)
            params[k.strip()] = v.strip().strip('"')
    return params.get("name"), params.get("filename")


def stream_multipart(stream, length, boundary, chunk=STREAM_CHUNK):
    """Parse a multipart/form-data body as it arrives, without holding it.

    The old path read the whole request into memory and then split and
    sliced it - four or five copies of a 500 MB flash dump before analysis
    had even begun. This reads `length` bytes from `stream` a chunk at a time
    and appends each part's content straight into its own buffer, so the
    firmware exists once. Nothing is written to disk: the page promises the
    customer that, and a temporary file is still a copy of their firmware on
    a disk they did not choose.

    Returns the same {field: [value, ...]} shape as parse_multipart.
    """
    delimiter = b"\r\n--" + boundary
    fields = {}
    remaining = length
    # Pretend a CRLF precedes the first boundary, so every boundary - the
    # first included - is found by the same search.
    buf = bytearray(b"\r\n")
    state = "preamble"
    part_name = part_file = None
    content = None

    def read_more():
        nonlocal remaining
        if remaining <= 0:
            return False
        block = stream.read(min(chunk, remaining))
        if not block:
            raise MultipartError("the upload ended before its declared length")
        remaining -= len(block)
        buf.extend(block)
        return True

    def finish_part():
        if part_name is None:
            return
        # BytesIO rather than bytearray: getvalue() hands over its buffer
        # without copying it, where bytes(bytearray) makes a second full copy
        # - 107 MiB against 207 MiB at the peak, for a 100 MiB upload.
        value = content.getvalue()
        if part_file is not None:
            fields.setdefault(part_name, []).append((part_file, value))
        else:
            fields.setdefault(part_name, []).append(
                value.decode("utf-8", errors="replace"))

    while True:
        if state == "preamble":
            at = buf.find(delimiter)
            if at == -1:
                del buf[:max(0, len(buf) - len(delimiter))]
                if not read_more():
                    raise MultipartError("no multipart boundary in the upload")
                continue
            del buf[:at + len(delimiter)]
            state = "after-boundary"
        elif state == "after-boundary":
            while len(buf) < 2 and read_more():
                pass
            if buf[:2] == b"--":
                # The closing boundary. Whatever follows is epilogue, but it
                # is still on the socket: left there, a keep-alive connection
                # would read it as the start of the next request.
                while remaining > 0:
                    block = stream.read(min(chunk, remaining))
                    if not block:
                        break
                    remaining -= len(block)
                return fields
            end = buf.find(b"\r\n\r\n")
            if end == -1:
                if len(buf) > MAX_PART_HEADERS:
                    raise MultipartError("part headers are implausibly long")
                if not read_more():
                    raise MultipartError("the upload ended inside part headers")
                continue
            header_blob = bytes(buf[:end]).decode("utf-8", errors="replace")
            del buf[:end + 4]
            part_name, part_file = _disposition(header_blob)
            content = io.BytesIO()
            state = "content"
        else:                                          # content
            at = buf.find(delimiter)
            if at == -1:
                # Keep enough of the tail to catch a boundary split across
                # two reads; everything before it is content.
                keep = len(delimiter) - 1
                if len(buf) > keep:
                    content.write(memoryview(buf)[:len(buf) - keep])
                    del buf[:len(buf) - keep]
                if not read_more():
                    raise MultipartError("the upload ended inside a part")
                continue
            content.write(memoryview(buf)[:at])
            del buf[:at + len(delimiter)]
            finish_part()
            part_name = part_file = content = None
            state = "after-boundary"


def parse_multipart(body, boundary):
    """Minimal multipart/form-data parser (stdlib only, no cgi module).

    Returns {field_name: [value, ...]} - a list because a field can legitimately
    repeat: a customer may hold SBOMs from several suppliers for one product,
    and dropping them one at a time would compare each against nothing. Text
    fields give str values, file fields (filename, bytes) tuples.
    """
    delimiter = b"--" + boundary
    fields = {}
    for raw in body.split(delimiter):
        if raw in (b"", b"--", b"--\r\n", b"\r\n"):
            continue
        if not raw.startswith(b"\r\n"):
            continue
        raw = raw[2:]
        sep = raw.find(b"\r\n\r\n")
        if sep == -1:
            continue
        header_blob = raw[:sep].decode("utf-8", errors="replace")
        content = raw[sep + 4:]
        if content.endswith(b"\r\n"):
            content = content[:-2]

        m = re.search(r'Content-Disposition:\s*form-data;\s*(.*)', header_blob, re.IGNORECASE)
        if not m:
            continue
        params = {}
        for kv in m.group(1).split(";"):
            kv = kv.strip()
            if "=" in kv:
                k, v = kv.split("=", 1)
                params[k.strip()] = v.strip().strip('"')
        name = params.get("name")
        if not name:
            continue
        if "filename" in params:
            fields.setdefault(name, []).append((params["filename"], content))
        else:
            fields.setdefault(name, []).append(
                content.decode("utf-8", errors="replace"))
    return fields


def build_bundle(entries, missing=()):
    """A zip of every deliverable in a batch, plus a summary spreadsheet.

    Names are made unique the way a person would: two images both called
    firmware.bin get firmware_SBOM.cdx.json and firmware (2)_SBOM.cdx.json,
    not one silently overwriting the other.
    """
    out = io.BytesIO()
    used = set()

    def unique(name):
        stem, ext = name, ""
        for suffix in ("_SBOM.cdx.json", "_SBOM.spdx.json", "_Evidence.xlsx"):
            if name.endswith(suffix):
                stem, ext = name[:-len(suffix)], suffix
        candidate, n = name, 2
        while candidate in used:
            candidate = f"{stem} ({n}){ext}"
            n += 1
        used.add(candidate)
        return candidate

    rows = []
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as bundle:
        for _sbom_id, entry in entries:
            names = {}
            for key in ("json", "spdx", "xlsx"):
                if entry.get(key) is None:
                    continue
                names[key] = unique(entry[key + "_name"])
                body = entry[key]
                bundle.writestr(names[key], body.encode("utf-8")
                                if isinstance(body, str) else body)
            summary = entry.get("summary") or {}
            rows.append([summary.get("firmware", ""), summary.get("sha256", ""),
                         summary.get("size", ""), summary.get("architecture", ""),
                         summary.get("components", ""), summary.get("opaque", ""),
                         names.get("json", ""), names.get("spdx", ""),
                         names.get("xlsx", "")])
        table = io.StringIO()
        writer = csv.writer(table, lineterminator="\r\n")
        writer.writerow(["firmware", "sha256", "bytes", "architecture",
                         "components", "opaque regions", "CycloneDX", "SPDX",
                         "evidence"])
        writer.writerows(rows)
        for sbom_id in missing:
            writer.writerow([f"(result {sbom_id} had expired and is not included)"])
        # A byte-order mark so Excel reads the UTF-8 - the file names in it
        # are often not ASCII.
        bundle.writestr("batch-summary.csv", "\ufeff" + table.getvalue())
    return out.getvalue()


def summarise(bom):
    """The component list the browser shows, read out of the document itself.

    It used to be assembled separately, from the signature hits, the embedded
    standards and the package database - which meant every later source of
    components (a vendor SBOM, an os-release file, an Espressif app descriptor)
    was silently missing from the screen while being present in the download.
    The list a customer reads first must not be shorter than the document they
    hand to an auditor, and the only way to guarantee that is to derive one
    from the other.

    The one deliberate difference: a document also records the regions we could
    not read or could not attribute, as placeholder components. Those belong in
    an SBOM - "we could not enumerate this" is a finding - but listing them on
    screen beside the things we did identify would read as if we had identified
    them. The page shows them as a notice instead.
    """
    rows = []
    for component in bom.get("components", []):
        properties = {p["name"]: p["value"]
                      for p in component.get("properties", [])}
        if core.is_placeholder(component):
            continue
        confidence = properties.get("fw2sbom:confidence")
        rows.append({
            "name": component["name"],
            "version": component.get("version"),
            "confidence": float(confidence) if confidence else None,
            "confidence_level": properties.get("fw2sbom:confidence_level"),
            "evidence_class": properties.get("fw2sbom:evidence_class",
                                             "signature"),
        })
    return rows


def unidentified_code(bom):
    """What the page says about code that was read but not attributed."""
    for component in bom.get("components", []):
        properties = component.get("properties", [])
        if {"name": "fw2sbom:unidentified_code", "value": "true"} in properties:
            return {"versions": [p["value"] for p in properties if p["name"]
                                 == "fw2sbom:unattributed_version_text"]}
    return None


def read_vendor_sboms(uploads):
    """Parse uploaded vendor SBOMs. Returns (documents, errors).

    An unreadable vendor file must not cost the customer the firmware analysis
    they actually came for: it is reported beside the result, not raised. What
    it must never do is pass silently, because "no conflicts found" and "we
    could not read your supplier's document" look identical on screen.
    """
    documents, errors = [], []
    for name, blob in uploads or []:
        try:
            documents.append(vendor_sbom.loads(blob, name or "vendor SBOM"))
        except vendor_sbom.VendorSBOMError as e:
            errors.append(str(e))
    return documents, errors


def vendor_findings(report):
    """Flatten the reconciliation for the browser.

    Conflicts come first in every list this produces. A vendor declaring a
    different version from the one compiled into the image is the most useful
    thing the comparison can say, and burying it under a count of agreements
    would waste it.
    """
    findings = []
    for entry in report:
        identity = entry["document"]
        findings.append({
            "file": identity["file"],
            "format": identity["format"],
            "subject": identity["subject"],
            "declared": len(entry["components"]),
            "corroborated": len(entry["agreements"]),
            "conflicts": [{
                "name": c["vendor"]["name"],
                "vendor_version": c["vendor_version"],
                "our_version": c["our_version"],
            } for c in entry["conflicts"]],
            "not_observed": [{
                "name": c["name"], "version": c.get("version"),
            } for c in entry["vendor_only"]],
        })
    return findings


def split_supporting_uploads(uploads):
    """Separate linker maps from vendor SBOMs among the supporting files.

    Both arrive through the same drop zone, because to the person holding them
    they are the same thing: what the supplier sent along with the firmware.
    Returns (vendor uploads, parsed maps, errors). A map that will not parse
    is reported, never dropped: "the map added nothing" and "the map was
    never read" must not look alike.
    """
    vendor, maps, errors = [], [], []
    for name, blob in uploads or []:
        head = blob[:4096].lstrip()
        if not (head.startswith(b"BL51")
                or b"Linker script and memory map" in blob
                or (name or "").lower().endswith((".map", ".m51"))):
            vendor.append((name, blob))
            continue
        try:
            maps.append(build_map.loads(blob, name or "build map"))
        except build_map.BuildMapError as e:
            errors.append(str(e))
    return vendor, maps, errors


def build_map_findings(reports):
    """Flatten the linker-map reports for the browser."""
    return [{"file": r["file"], "format": r["format"], "linker": r["linker"],
             "status": r["status"], "reason": r["reason"],
             "components": [c["name"] for c in r["components"]],
             "unattributed": sum(r["unclassified"].values())}
            for r in reports]


def analyze_bytes(filename, data, vendor_uploads=None, progress=None):
    """Run the fw2sbom pipeline in-process on in-memory bytes.

    `progress` is a core.Progress; the page watches it through /progress/<id>.
    """
    progress = progress or core.Progress()
    # A zip is a wrapper: the one firmware inside is analysed as if it had
    # been dropped alone. ArchiveError is a ValueError whose message lists the
    # candidates when there is more than one.
    name, data, archive = core.open_delivery(filename or "firmware.bin", data)
    delivered = data
    try:
        source = image_input.detect_and_load(data)
    except image_input.InputFormatError as e:
        raise ValueError(f"cannot read this file: {e}")
    source["archive"] = archive
    data = source["data"]

    vendor_uploads, build_maps, map_errors = split_supporting_uploads(
        vendor_uploads)
    vendor_documents, vendor_errors = read_vendor_sboms(vendor_uploads)
    vendor_errors = vendor_errors + map_errors
    stem = os.path.splitext(os.path.basename(name))[0]
    result = core.run_analysis(delivered, source, name,
                               vendor_documents=vendor_documents,
                               progress=progress, build_maps=build_maps)
    container, payload = result["container"], result["payload"]
    arm_info, opacity = result["arm_info"], result["opacity"]
    standards, strings = result["standards"], result["strings"]
    hits, vendor, bom = result["hits"], result["vendor"], result["bom"]
    rootfs_architecture = ((result["rootfs"] or {}).get("binaries") or {}).get(
        "architecture")

    progress.enter("evidence")
    spdx = spdx_report.build_spdx(bom, name, core.TOOL_NAME, core.TOOL_VERSION)
    sbom_filename = stem + "_SBOM.cdx.json"
    context = core.build_evidence_context(
        os.path.basename(name), data, payload, arm_info, container, opacity,
        hits, standards, sbom_filename)
    evidence = io.BytesIO()
    evidence_report.build_workbook(context, bom).save(evidence)
    summary = summarise(bom)
    opaque_count = sum(
        1 for c in bom.get("components", [])
        if {"name": "fw2sbom:opaque", "value": "true"} in c.get("properties", []))
    progress.finish()
    return {
        "firmware_filename": os.path.basename(name),
        "sha256": hashlib.sha256(delivered).hexdigest(),
        "opaque_count": opaque_count,
        "unidentified_code": unidentified_code(bom),
        "sbom_json": json.dumps(bom, indent=2),
        "sbom_filename": sbom_filename,
        "spdx_json": json.dumps(spdx, indent=2),
        "spdx_filename": stem + "_SBOM.spdx.json",
        "evidence_xlsx": evidence.getvalue(),
        "evidence_filename": stem + "_Evidence.xlsx",
        "components": summary,
        "n_strings": len(strings),
        "cortex_m": arm_info["looks_like_cortex_m"],
        # The header-level identification when there is one, and otherwise
        # what the ELF binaries in the root filesystem say - which is how the
        # command line has always reported a Linux image. The page used only
        # the first, so it called a MIPS router "unidentified" while the
        # document it handed over named the instruction set correctly.
        "architecture": arm_info["label"] or (
            f"{rootfs_architecture} (from the ELF binaries in the root filesystem)"
            if rootfs_architecture else None),
        "file_size_bytes": len(delivered),
        "input_format": source["format"],
        "detected_format": core.detected_format(source, result["segments"]),
        "reassembled": source["converted"],
        "container": container,
        "opacity": opacity,
        "vendor": vendor_findings(vendor),
        "vendor_errors": vendor_errors,
        "build_maps": build_map_findings(result["build"]),
        "archive": ({"file": archive["archive"], "member": archive["member"],
                     "members": archive["members"],
                     "images": len(archive["images"]),
                     "not_analysed": (archive.get("beside", [])
                                      + archive["unopened"])[:8]}
                    if archive else None),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = f"fw2sbom-service/{core.TOOL_VERSION}"
    # http.server defaults to HTTP/1.0, which tears down the TCP connection
    # after every single response. Real browsers (Chrome in particular) keep
    # reusing a pooled keep-alive connection regardless, so a later request
    # sent on that already-closed socket gets reset - this is what breaks
    # SBOM downloads intermittently after the page has made a few earlier
    # requests. HTTP/1.1 lets BaseHTTPRequestHandler negotiate persistent
    # connections correctly using Content-Length, which we always send.
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self._handle_get(write_body=True)

    def do_HEAD(self):
        self._handle_get(write_body=False)

    def _handle_get(self, write_body):
        if self.path == "/":
            self._send_html(PAGE, write_body=write_body)
        elif self.path.startswith("/progress/"):
            job = _job_get(self.path[len("/progress/"):])
            if job is None:
                self._send_json({"error": "no such analysis (it may have "
                                          "expired)"}, 404)
            else:
                self._send_json({"state": job["state"], "done": job["done"],
                                 "error": job["error"],
                                 "result": job["result"]})
        elif self.path.startswith("/bundle?"):
            self._send_bundle(self.path, write_body)
        elif self.path.startswith("/download/"):
            self._send_attachment(self.path[len("/download/"):], "json",
                                  "application/json", write_body)
        elif self.path.startswith("/spdx/"):
            self._send_attachment(self.path[len("/spdx/"):], "spdx",
                                  "application/json", write_body)
        elif self.path.startswith("/evidence/"):
            self._send_attachment(
                self.path[len("/evidence/"):], "xlsx",
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet", write_body)
        else:
            self.send_error(404, "not found")

    def _send_bundle(self, path, write_body):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
        ids = [i for i in ",".join(query.get("ids", [])).split(",")
               if re.fullmatch(r"[0-9a-f]{32}", i)][:BUNDLE_MAX_IDS]
        entries = [(i, _store_get(i)) for i in ids]
        missing = [i for i, e in entries if e is None]
        entries = [(i, e) for i, e in entries if e is not None]
        if not entries:
            self.send_error(404, "none of those results are still held; "
                                 "they expire an hour after analysis")
            return
        body = build_bundle(entries, missing)
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition",
                         'attachment; filename="fw2sbom-batch.zip"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if write_body:
            self.wfile.write(body)

    def _send_attachment(self, sbom_id, key, content_type, write_body):
        entry = _store_get(sbom_id)
        if not entry or key not in entry:
            self.send_error(404, "unknown or expired SBOM id")
            return
        body = entry[key]
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition",
                         f'attachment; filename="{entry[key + "_name"]}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if write_body:
            self.wfile.write(body)

    def do_POST(self):
        # /analyze answers when the analysis is done; /analyze/start answers at
        # once with a job the page can watch. Same upload, same checks.
        if self.path not in ("/analyze", "/analyze/start"):
            self.send_error(404, "not found")
            return

        ctype = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in ctype or "boundary=" not in ctype:
            self._send_json({"error": "expected multipart/form-data upload"}, 400)
            return
        boundary = ctype.split("boundary=", 1)[1].strip().strip('"').encode()

        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        max_upload = core.MAX_FILE_SIZE + (1 * 1024 * 1024)  # headroom for multipart overhead
        if length <= 0 or length > max_upload:
            self._send_json({"error": "missing file or upload too large"}, 400)
            return
        # Parsed as it arrives: the firmware is held once, in memory, and
        # never written to disk.
        try:
            fields = stream_multipart(self.rfile, length, boundary)
        except (MultipartError, OSError) as e:
            self.close_connection = True
            self._send_json({"error": f"malformed upload: {e}"}, 400)
            return

        uploaded = fields.get("file") or []
        if not uploaded or not isinstance(uploaded[0], tuple):
            self._send_json({"error": "no file field in upload"}, 400)
            return
        filename, data = uploaded[0]
        vendor_uploads = [item for item in fields.get("vendor") or []
                          if isinstance(item, tuple)]
        if not data:
            self._send_json({"error": "empty file"}, 400)
            return
        if len(data) > core.MAX_FILE_SIZE:
            self._send_json({"error": "input file too large"}, 400)
            return

        if self.path == "/analyze/start":
            job_id = _job_new()
            threading.Thread(target=_run_job, name=f"analysis-{job_id[:8]}",
                             args=(job_id, filename, data, vendor_uploads),
                             daemon=True).start()
            self._send_json({"job": job_id, "progress_url": f"/progress/{job_id}"},
                            202)
            return

        try:
            with ANALYSIS_SLOTS:
                result = analyze_bytes(filename, data, vendor_uploads)
        except archive_input.ArchiveError as e:
            self._send_json({"error": str(e)}, 400)
            return
        except Exception as e:
            self._send_json({"error": f"analysis failed: {e}"}, 500)
            return
        self._send_json(_publish(result))

    def log_message(self, fmt, *args):
        sys.stderr.write("[fw2sbom-service] " + (fmt % args) + "\n")

    def _send_html(self, text, write_body=True):
        body = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if write_body:
            self.wfile.write(body)

    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(ThreadingHTTPServer):
    """HTTP server that refuses to bind an already-occupied port.

    Two things have to be switched off for that. ThreadingHTTPServer sets
    allow_reuse_address (SO_REUSEADDR), and Windows additionally allows a
    second process to bind a port another server already holds unless
    SO_EXCLUSIVEADDRUSE is set. Without both, starting a second instance -
    or starting alongside some other tool on 8765 - silently "succeeds"
    while a different program answers the browser. For something a customer
    launches by double-clicking, that is the worst possible failure mode.
    """

    allow_reuse_address = False

    def server_bind(self):
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            except OSError:
                pass  # not fatal: we still get SO_REUSEADDR being off
        super().server_bind()


def listen(host, port, fixed=False, attempts=PORT_ATTEMPTS):
    """A Server on `port`, or on the next free port when that one is taken.

    Still never shares a port: each candidate is bound exclusively, and a
    taken one is skipped, not reused. The caller reads the port that was
    actually bound from server_address and sends the browser there, so an
    instance nobody can find is not started either way.

    `fixed` is for a port someone asked for by number: a bookmark or a
    firewall rule depends on it, so a busy one is an error, not a detour.
    """
    try:
        return Server((host, port), Handler)
    except OSError:
        if fixed:
            raise
    for candidate in range(port + 1, min(port + attempts, 65536)):
        try:
            return Server((host, candidate), Handler)
        except OSError:
            continue
    return Server((host, 0), Handler)       # let the system pick one


def main():
    # Load the component database before binding the port. A service that
    # starts happily and then reports "0 components" for every upload because
    # its signatures did not ship is the worst possible failure for this tool.
    try:
        signatures = core.load_signatures()
    except ValueError as e:
        print(f"[fw2sbom-service] {e}", file=sys.stderr)
        return 1
    print(f"[fw2sbom-service] {len(signatures)} signatures loaded from "
          f"pack(s) {', '.join(core.SIGNATURE_PACKS)}")

    try:
        server = listen(HOST, PORT, fixed=REQUESTED_PORT is not None)
    except OSError as e:
        print(f"[fw2sbom-service] cannot listen on {HOST}:{PORT}: {e}",
              file=sys.stderr)
        if REQUESTED_PORT is not None:
            print("[fw2sbom-service] FW2SBOM_PORT asked for that port and "
                  "another program is already using it. Close it, choose "
                  "another, or unset FW2SBOM_PORT to have a free port picked.",
                  file=sys.stderr)
        return 1
    chosen = server.server_address[1]
    url = f"http://{HOST}:{chosen}/"
    if chosen != PORT:
        print(f"[fw2sbom-service] port {PORT} is in use by another program; "
              f"using {chosen} instead")
    print(f"[fw2sbom-service] listening on {url} (Ctrl+C to stop)")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[fw2sbom-service] stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
