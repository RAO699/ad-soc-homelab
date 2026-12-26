#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
custom-vt-enrich — Wazuh custom integration: обогащение алертов через VirusTotal API v3.

Контракт Wazuh: integratord вызывает скрипт как
    custom-vt-enrich <alert_file> <api_key> <hook_url>
и обязан получить код возврата 0: ненулевой код считает сбоем интеграции.
Поддерживается и режим stdin (JSON на входе) — для ручных прогонов.

Дизайн:
  * только lookup по хешам и IP, файлы НИКОГДА не загружаются;
  * ключ — из файла /var/ossec/etc/vt_api_key (не в ossec.conf и не в репозитории);
  * кэш ответов + суточная квота: бесплатный тариф VT = 4 req/min, 500/day;
  * любая ошибка логируется и НЕ валит интеграцию (иначе отвалится integratord).
"""

import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VT_API = "https://www.virustotal.com/api/v3"
KEY_PATH = "/var/ossec/etc/vt_api_key"
LOG_PATH = "/var/ossec/logs/integrations/vt-enrich.log"
CACHE_PATH = "/var/ossec/etc/vt_cache.json"
STATE_PATH = "/var/ossec/etc/vt_ratelimit.json"

DAILY_LIMIT = 450       # бесплатный тариф: 500/сутки, держим запас
MIN_INTERVAL = 16       # бесплатный тариф: 4 запроса/мин -> >=15 с между запросами
MAX_OBSERVABLES = 3     # не больше наблюдаемых на один алерт (экономия квоты)
TTL = {"malicious": 7 * 86400, "suspicious": 3 * 86400, "clean": 12 * 3600, "unknown": 3600}


def _load_json(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _save_json(path, obj):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, ensure_ascii=False)
        os.replace(tmp, path)
    except OSError as exc:
        log("warn: cannot save %s: %s" % (path, exc))


def emit(record):
    record.setdefault("ts", int(time.time()))
    record.setdefault("source", "custom-vt-enrich")
    line = json.dumps(record, ensure_ascii=False)
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        sys.stderr.write(line + "\n")


def log(message, **extra):
    record = {"msg": message}
    record.update(extra)
    emit(record)


def read_key(argv):
    if len(argv) > 2 and argv[2] and argv[2] != "none":
        return argv[2].strip()
    try:
        with open(KEY_PATH, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def load_alert(argv):
    if len(argv) > 1 and os.path.isfile(argv[1]):
        with open(argv[1], encoding="utf-8") as fh:
            return json.load(fh)
    raw = sys.stdin.read()
    return json.loads(raw) if raw.strip() else {}


def extract_observables(alert):
    win = ((alert.get("data") or {}).get("win") or {})
    ev = (win.get("eventdata") or {})
    found = []

    for chunk in str(ev.get("hashes") or "").split(","):
        algo, _, val = chunk.partition("=")
        algo, val = algo.strip().upper(), val.strip().lower()
        if algo in ("SHA256", "SHA1", "MD5") and val and all(c in "0123456789abcdef" for c in val):
            found.append(("file", val))

    ip = str(ev.get("destinationIp") or "").strip()
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version == 4 and addr.is_global:      # приватные/loopback VT не нужны
            found.append(("ip", ip))
    except ValueError:
        pass

    seen, out = set(), []
    for item in found:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def verdict_from(stats):
    if int(stats.get("malicious", 0)) > 0:
        return "malicious"
    if int(stats.get("suspicious", 0)) > 0:
        return "suspicious"
    return "clean" if sum(int(v) for v in stats.values()) > 0 else "unknown"


def quota_ok(state):
    today = time.strftime("%Y-%m-%d", time.gmtime())
    if state.get("day") != today:
        state.clear()
        state.update({"day": today, "count": 0, "last": 0})
    if state["count"] >= DAILY_LIMIT:
        return False, "daily quota exhausted"
    if time.time() - state.get("last", 0) < MIN_INTERVAL:
        return False, "throttled (free tier 4 req/min)"   # не спим: не блокируем integratord
    return True, ""


def lookup(kind, value, key, timeout=15):
    node = "files" if kind == "file" else "ip_addresses"
    url = "%s/%s/%s" % (VT_API, node, urllib.parse.quote(value))
    req = urllib.request.Request(url, headers={"x-apikey": key, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.load(resp)
    attrs = (payload.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    result = {
        "verdict": verdict_from(stats),
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "total": sum(int(v) for v in stats.values() if isinstance(v, (int, float))),
        "name": attrs.get("meaningful_name"),
        "as_owner": attrs.get("as_owner"),
        "country": attrs.get("country"),
        "permalink": "https://www.virustotal.com/gui/%s/%s"
                     % ("file" if kind == "file" else "ip-address", value),
    }
    return {k: v for k, v in result.items() if v not in (None, "")}


def emit_result(rule_id, kind, value, res, cached=False):
    record = {"event": "vt_result", "rule_id": rule_id, "observable_type": kind,
              "observable": value, "cached": bool(cached)}
    record.update({k: v for k, v in res.items() if k != "ts"})
    emit(record)


def main(argv):
    alert = load_alert(argv)
    rule_id = str((alert.get("rule") or {}).get("id", "?"))
    observables = extract_observables(alert)
    if not observables:
        log("skip: no observables", rule_id=rule_id)
        return 0

    key = read_key(argv)
    if not key:
        log("skip: no API key", rule_id=rule_id)
        return 0

    cache = _load_json(CACHE_PATH, {})
    state = _load_json(STATE_PATH, {})
    dirty_cache = False
    now = time.time()

    for kind, value in observables[:MAX_OBSERVABLES]:
        ckey = "%s:%s" % (kind, value)
        hit = cache.get(ckey)
        if hit and now - hit.get("ts", 0) < TTL.get(hit.get("verdict", "unknown"), 3600):
            emit_result(rule_id, kind, value, hit, cached=True)
            continue

        ok, why = quota_ok(state)
        if not ok:
            log("skip: %s" % why, rule_id=rule_id, observable=value)
            break

        try:
            res = lookup(kind, value, key)
        except urllib.error.HTTPError as exc:
            log("warn: VT HTTP %s" % exc.code, rule_id=rule_id, observable=value)
            if exc.code in (401, 403):
                break                      # ключ невалиден/заблокирован — дальше нет смысла
            if exc.code == 429:
                break                      # квота VT исчерпана
            continue
        except Exception as exc:
            log("warn: VT lookup failed: %s" % exc, rule_id=rule_id, observable=value)
            continue

        res["ts"] = int(now)
        cache[ckey] = res
        dirty_cache = True
        state["count"] = int(state.get("count", 0)) + 1
        state["last"] = int(time.time())
        emit_result(rule_id, kind, value, res)

    if dirty_cache:
        _save_json(CACHE_PATH, cache)
    _save_json(STATE_PATH, state)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as exc:  # интеграция не имеет права падать
        log("error: %s: %s" % (type(exc).__name__, exc))
        sys.exit(0)
