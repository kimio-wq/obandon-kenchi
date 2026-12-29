#!/usr/bin/env python3

import argparse
import base64
import hashlib
import json
import math
import os
import smtplib
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.header import Header
from email.message import EmailMessage
from email.utils import formataddr

from crypto import CryptoError, decrypt_json, encrypt_json

JST = timezone(timedelta(hours=9))
STEP = 28800

SYMBOL = "WHSELFINVEST:JAPAN225CFD"

LEGACY_SYMBOL = "NIY=F"
ACCEPTED_SYMBOLS = frozenset({SYMBOL, LEGACY_SYMBOL})

DISPLAY_SYMBOL = "JAPAN225CFD"
PRIMARY_SYMBOL = SYMBOL

FALLBACK_SYMBOL = "NIY=F"

def is_target_symbol(symbol):

    return symbol in ACCEPTED_SYMBOLS

LP_MAX_AGE_SEC = 15 * 60

BAR_MAX_AGE_SEC = 7 * 86400

LABELS = {
    "composite_red": "👻🔨 合成シグナル（赤）",
    "composite_green": "👻🚀 合成シグナル（緑）",
    "signal_red": "👻 合成シグナル単独（赤）",
    "signal_green": "👻 合成シグナル単独（緑）",
    "marker_a": "🔨 シグナル単独",
    "marker_b": "🚀 シグナル単独",
}
COMPOSITE = {"composite_red", "composite_green"}

def env(name, default=""):
    v = os.environ.get(name)
    return v if v not in (None, "") else default

class MonitorError(Exception):

    def __init__(self, stage, detail=""):
        super().__init__(detail or stage)
        self.stage = stage
        self.detail = detail

def aggregate_8h(bars):

    out, cur = [], None
    for b in bars:
        t = (b["time"] // STEP) * STEP
        if cur is None or cur["time"] != t:
            cur = dict(b, time=t)
            out.append(cur)
        else:
            cur["high"] = max(cur["high"], b["high"])
            cur["low"] = min(cur["low"], b["low"])
            cur["close"] = b["close"]
            cur["volume"] = (cur.get("volume") or 0) + (b.get("volume") or 0)
    return out

def ema(src, length):
    k = 2 / (length + 1)
    out, prev = [], None
    for v in src:
        prev = v if prev is None else v * k + prev * (1 - k)
        out.append(prev)
    return out

def rma(src, length):

    out = [math.nan] * len(src)
    prev, seed_sum, seed_cnt = None, 0.0, 0
    for i, v in enumerate(src):
        if v is None or (isinstance(v, float) and math.isnan(v)):
            continue
        if prev is None:
            seed_sum += v
            seed_cnt += 1
            if seed_cnt < length:
                continue
            prev = seed_sum / length
        else:
            prev = v / length + prev * (1 - 1 / length)
        out[i] = prev
    return out

def rsi(src, length=14):
    gains, losses = [math.nan], [math.nan]
    for i in range(1, len(src)):
        d = src[i] - src[i - 1]
        gains.append(max(d, 0.0))
        losses.append(max(-d, 0.0))
    ag, al = rma(gains, length), rma(losses, length)
    out = []
    for a, b in zip(ag, al):
        if math.isnan(a) or math.isnan(b):
            out.append(math.nan)
        elif b == 0:
            out.append(50.0 if a == 0 else 100.0)
        else:
            out.append(100 - 100 / (1 + a / b))
    return out

def cooldown(arr, span=10):

    out = list(arr)
    last_raw = -99
    for i, v in enumerate(arr):
        if v:
            if i - last_raw < span:
                out[i] = False
            last_raw = i
    return out

def compute_signals(bars, td=9, range_len=50, hi_zone=0.70, lo_zone=0.30):
    n = len(bars)
    pos = []
    for i, b in enumerate(bars):
        if i < 9:
            pos.append(math.nan)
            continue
        window = bars[max(0, i - range_len):i]
        hi = max(x["high"] for x in window)
        lo = min(x["low"] for x in window)
        pos.append((b["close"] - lo) / (hi - lo) if hi > lo else math.nan)

    signal_red = [False] * n
    signal_green = [False] * n
    count_a = count_b = 0
    for i in range(n):
        if i >= 4:
            count_a = count_a + 1 if bars[i]["close"] > bars[i - 4]["close"] else 0
            count_b = count_b + 1 if bars[i]["close"] < bars[i - 4]["close"] else 0
        if count_a == td and pos[i] >= hi_zone:
            signal_red[i] = True
        if count_b == td and pos[i] <= lo_zone:
            signal_green[i] = True

    closes = [b["close"] for b in bars]
    ema5 = ema(closes, 5)
    rsi14 = rsi(closes, 14)
    marker_a = [False] * n
    marker_b = [False] * n
    for i, b in enumerate(bars):
        rng = b["high"] - b["low"]
        if rng > 0:
            upper = b["high"] - max(b["open"], b["close"])
            lower = min(b["open"], b["close"]) - b["low"]
            body = abs(b["close"] - b["open"])
            if (pos[i] >= hi_zone and b["close"] < b["open"]
                    and upper >= 2 * max(body, rng * 0.05)
                    and lower <= rng * 0.15):
                marker_a[i] = True
        if i > 0 and rsi14[i - 1] >= 80 and rsi14[i] < rsi14[i - 1] - 2:
            marker_a[i] = True
        if (i > 0 and pos[i] <= lo_zone and b["close"] > b["open"]
                and b["close"] > bars[i - 1]["close"]
                and bars[i - 1]["close"] <= ema5[i - 1]
                and b["close"] > ema5[i]):
            marker_b[i] = True

    signal_red, signal_green = cooldown(signal_red), cooldown(signal_green)
    marker_a, marker_b = cooldown(marker_a), cooldown(marker_b)

    def near(arr, i, w=2):
        return any(arr[j] for j in range(max(0, i - w), min(n, i + w + 1)))

    composite_red = [signal_red[i] and near(marker_a, i) for i in range(n)]
    composite_green = [signal_green[i] and near(marker_b, i) for i in range(n)]

    def solo(arr, comp):
        return [bool(arr[i]) and not near(comp, i) for i in range(n)]

    return {
        "composite_red": composite_red,
        "composite_green": composite_green,
        "signal_red": solo(signal_red, composite_red),
        "signal_green": solo(signal_green, composite_green),
        "marker_a": solo(marker_a, composite_red),
        "marker_b": solo(marker_b, composite_green),
        "_pos": pos, "_rsi14": rsi14, "_ema5": ema5,
    }

def fmt_jst(ts):
    return datetime.fromtimestamp(ts, JST).strftime("%Y-%m-%d %H:%M JST")

def fmt_price(v):
    return f"{v:,.1f}"

def signal_messages(bars8, now, notified, first_run, source,
                    notify_mode="composite", include_provisional=True,
                    provisional_min_age_minutes=60, lookback_bars=3):

    sig = compute_signals(bars8)
    messages = []
    for i in range(max(0, len(bars8) - lookback_bars), len(bars8)):
        phase = "provisional" if bars8[i]["time"] + STEP > now else "confirmed"
        if phase == "provisional":
            if not include_provisional:
                continue
            if now - bars8[i]["time"] < provisional_min_age_minutes * 60:
                continue
        for kind in LABELS:
            if not sig[kind][i]:
                continue
            if notify_mode == "composite" and kind not in COMPOSITE:
                continue
            key = f"{SYMBOL}|{kind}|{bars8[i]['time']}|{phase}"

            legacy_keys = [
                f"{sym}|{lk}|{bars8[i]['time']}|{phase}"
                for sym in (SYMBOL, LEGACY_SYMBOL)
                for lk in [kind]
            ]
            if key in notified or any(k in notified for k in legacy_keys):
                continue
            notified[key] = datetime.now(JST).isoformat()
            if first_run:
                continue
            phase_jp = "暫定（形成中・消える可能性あり）" \
                if phase == "provisional" else "確定"
            msg = (f"{LABELS[kind]} 点灯 [{phase_jp}]\n"
                   f"{DISPLAY_SYMBOL} 8時間足 {fmt_jst(bars8[i]['time'])}〜\n"
                   f"close={fmt_price(bars8[i]['close'])}")
            if source == "fallback":
                msg += "\n※代替データで判定（遅延・価格差あり）"
            messages.append(msg)
    return messages, sig

def business_ms(epoch_ms):

    day_ms = 86400000
    days = math.floor(epoch_ms / day_ms)
    rem = epoch_ms - days * day_ms
    weeks = math.floor(days / 7)
    dow = days - weeks * 7
    biz_before = [0, 1, 2, 2, 2, 3, 4][dow]
    if dow == 2 or dow == 3:
        return (weeks * 5 + 2) * day_ms
    return (weeks * 5 + biz_before + rem / day_ms) * day_ms

def line_price_at(ln, now_ms):
    if ln.get("fromMs") is not None and now_ms < ln["fromMs"]:
        return math.nan
    if ln.get("toMs") is not None and now_ms > ln["toMs"]:
        return math.nan
    b1, b2 = business_ms(ln["t1"]), business_ms(ln["t2"])
    bn = business_ms(now_ms)
    if b2 == b1:
        return (ln["p1"] + ln["p2"]) / 2
    return ln["p1"] + (ln["p2"] - ln["p1"]) * (bn - b1) / (b2 - b1)

def side_of(price, line_price, tol_pct):
    if not (math.isfinite(price) and math.isfinite(line_price)):
        return 99
    tol = abs(line_price) * max(0, tol_pct or 0) / 100
    diff = price - line_price
    return 1 if diff > tol else -1 if diff < -tol else 0

def line_should_fire(cond, prev_side, side):
    if side == 99 or prev_side == 99 or prev_side == 0:
        return False
    if cond == "touch_above":
        return prev_side == 1 and side != 1
    if cond == "touch_below":
        return prev_side == -1 and side != -1
    if cond == "cross":
        return side == 0 or side == -prev_side
    return side == 0

def evaluate_alerts(alerts, price, now_ms):

    messages = []
    changed = False
    for a in alerts:
        if not isinstance(a, dict):
            continue
        if not is_target_symbol(a.get("symbol")):
            continue
        if a.get("enabled") is False or a.get("orphan"):
            continue
        if a.get("kind") == "line":
            new_sides = {}
            fired = None
            last_sides = a.get("lastSides") or {}
            for ln in a.get("lines") or []:
                try:
                    lp = line_price_at(ln, now_ms)
                except (KeyError, TypeError, ValueError):
                    continue
                side = side_of(price, lp, a.get("tolPct"))
                prev = last_sides.get(ln.get("key"), 99)
                if fired is None and line_should_fire(a.get("cond"), prev, side):
                    fired = (ln.get("name") or "", lp)
                if side != 99:
                    new_sides[ln.get("key")] = side
                elif prev != 99:
                    new_sides[ln.get("key")] = prev
            if new_sides != last_sides:
                a["lastSides"] = new_sides
                changed = True
            if fired:
                name, lp = fired
                label = a.get("label") or "ライン"
                messages.append(
                    f"🔔 {DISPLAY_SYMBOL} が{label}（{name} {fmt_price(lp)}）"
                    f"に接触（現在 {fmt_price(price)}）")
                a["lastFiredAt"] = now_ms
                if a.get("repeat") != "repeat":
                    a["enabled"] = False
                changed = True
        else:
            target = a.get("price")
            if not isinstance(target, (int, float)):
                continue
            hit = (a.get("dir") == "above" and price >= target) or \
                  (a.get("dir") == "below" and price <= target)
            if "lastHit" not in a or a.get("lastHit") is None:
                a["lastHit"] = hit
                changed = True
                continue
            if hit == bool(a["lastHit"]):
                continue
            a["lastHit"] = hit
            changed = True
            if not hit:
                continue
            messages.append(
                f"🔔 {DISPLAY_SYMBOL} が {fmt_price(target)} に到達"
                f"（現在 {fmt_price(price)}）")
            a["lastFiredAt"] = now_ms
            if a.get("repeat") != "repeat":
                a["enabled"] = False
    return messages, changed

def extract_states(alerts):

    states = []
    for a in alerts:
        if not isinstance(a, dict) or not a.get("id"):
            continue
        states.append({
            "id": a["id"],
            "enabled": a.get("enabled") is not False,
            "lastFiredAt": a.get("lastFiredAt"),
            "lastHit": a.get("lastHit"),
            "lastSides": a.get("lastSides") or {},
        })
    return states

def merge_alert_states(alerts, states, states_updated_at_ms):

    by_id = {s["id"]: s for s in states
             if isinstance(s, dict) and s.get("id")}
    for a in alerts:
        if not isinstance(a, dict):
            continue
        s = by_id.get(a.get("id"))
        if s is None:
            continue
        alert_updated = a.get("updatedAt") or 0
        if states_updated_at_ms is not None \
                and alert_updated > states_updated_at_ms:
            continue
        if "enabled" in s:
            a["enabled"] = s["enabled"]
        if s.get("lastFiredAt") is not None:
            a["lastFiredAt"] = s["lastFiredAt"]
        if s.get("lastHit") is not None:
            a["lastHit"] = s["lastHit"]
        if s.get("lastSides"):
            a["lastSides"] = s["lastSides"]
    return alerts

def pick_newer_states(cache_states, cache_ts, enc_states, enc_ts):

    candidates = []
    if cache_states:
        candidates.append((cache_ts or 0, cache_states))
    if enc_states:
        candidates.append((enc_ts or 0, enc_states))
    if not candidates:
        return None, None
    ts, states = max(candidates, key=lambda c: c[0])
    return states, ts

def load_json_file(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)

def save_json_file(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)

def build_notification(webhook_url, ntfy_topic, message):

    if webhook_url:
        url = webhook_url
        if "ntfy.sh" in url:
            return url, message.encode("utf-8"), {
                "Content-Type": "text/plain; charset=utf-8",
                "X-Title": "Alert", "X-Priority": "high"}
        if "discord" in url:
            return url, json.dumps({"content": message}).encode(), \
                {"Content-Type": "application/json"}
        if "slack" in url:
            return url, json.dumps({"text": message}).encode(), \
                {"Content-Type": "application/json"}
        return url, json.dumps(
            {"content": message, "text": message}).encode(), \
            {"Content-Type": "application/json"}
    if ntfy_topic:
        url = "https://ntfy.sh/" + urllib.parse.quote(ntfy_topic, safe="")
        return url, message.encode("utf-8"), {
            "Content-Type": "text/plain; charset=utf-8",
            "X-Title": "Alert", "X-Priority": "high"}
    return None

def send_notification(webhook_url, ntfy_topic, message):
    built = build_notification(webhook_url, ntfy_topic, message)
    if built is None:
        return False
    url, data, headers = built
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method="POST")
    with urllib.request.urlopen(req, timeout=30) as res:
        if res.status >= 300:
            raise MonitorError("notify", f"webhook HTTP {res.status}")
    return True

def smtp_settings(env_map=None):

    e = os.environ if env_map is None else env_map

    def get(name, default=""):
        v = e.get(name)
        return v if v not in (None, "") else default

    user, password = get("SMTP_USER"), get("SMTP_PASS")
    if not user and not password:
        return None
    if not user or not password:
        raise MonitorError(
            "config", "SMTP_USER and SMTP_PASS must both be set")
    try:
        port = int(get("SMTP_PORT", "587"))
    except ValueError:
        raise MonitorError("config", "SMTP_PORT is not a number") \
            from None
    host = get("SMTP_HOST", "smtp-relay.brevo.com")
    mail_from = get("MAIL_FROM")
    if "brevo.com" in host and not mail_from:
        raise MonitorError(
            "config",
            "MAIL_FROM must be set")
    mail_from = mail_from or user
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "from": mail_from,
        "to": get("MAIL_TO", mail_from),
    }

def mail_subject(message):

    first = message.splitlines()[0].strip() if message else ""
    return first[:100] or "通知"

def build_email(settings, message):
    msg = EmailMessage()
    msg["From"] = formataddr(
        (str(Header("監視", "utf-8")),
         settings.get("from") or settings["user"]))
    msg["To"] = settings["to"]
    msg["Subject"] = mail_subject(message)
    msg.set_content(message + "\n\n--\n監視\n",
                    charset="utf-8")
    return msg

def send_email(settings, message, smtp_factory=None, ssl_factory=None):

    msg = build_email(settings, message)
    if settings["port"] == 465:
        factory = ssl_factory or smtplib.SMTP_SSL
        with factory(settings["host"], settings["port"], timeout=30,
                     context=ssl.create_default_context()) as smtp:
            smtp.login(settings["user"], settings["password"])
            smtp.send_message(msg)
        return True
    factory = smtp_factory or smtplib.SMTP
    with factory(settings["host"], settings["port"], timeout=30) as smtp:
        smtp.ehlo()
        smtp.starttls(context=ssl.create_default_context())
        smtp.ehlo()
        smtp.login(settings["user"], settings["password"])
        smtp.send_message(msg)
    return True

def dispatch_notifications(message, mail_settings, webhook_url, ntfy_topic):

    sent, errors = [], []
    if mail_settings:
        try:
            send_email(mail_settings, message)
            sent.append("mail")
        except Exception as e:
            errors.append(f"mail: {type(e).__name__}")
    if webhook_url or ntfy_topic:
        try:
            if send_notification(webhook_url, ntfy_topic, message):
                sent.append("webhook")
        except Exception as e:
            errors.append(f"webhook: {type(e).__name__}")
    return sent, errors

class WSClient:

    def __init__(self, host, path, timeout=15):
        self.sock = socket.create_connection((host, 443), timeout=timeout)
        ctx = ssl.create_default_context()
        self.sock = ctx.wrap_socket(self.sock, server_hostname=host)
        self.buf = b""
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Origin: https://www.tradingview.com\r\n"
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 "
            "Safari/537.36\r\n"
            "\r\n"
        )
        self.sock.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("handshake closed")
            resp += chunk
        head, _, rest = resp.partition(b"\r\n\r\n")
        status = head.split(b"\r\n", 1)[0].decode(errors="replace")
        if "101" not in status:
            raise ConnectionError(f"handshake failed: {status}")
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
        ).digest()).decode()
        if accept.encode() not in head:
            raise ConnectionError("bad Sec-WebSocket-Accept")
        self.buf = rest

    def send_text(self, text):
        data = text.encode()
        mask = os.urandom(4)
        n = len(data)
        if n < 126:
            header = struct.pack("!BB", 0x81, 0x80 | n)
        elif n < 65536:
            header = struct.pack("!BBH", 0x81, 0x80 | 126, n)
        else:
            header = struct.pack("!BBQ", 0x81, 0x80 | 127, n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(header + mask + masked)

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv_text(self):
        payload = b""
        while True:
            b0, b1 = self._read_exact(2)
            fin, opcode = b0 & 0x80, b0 & 0x0F
            masked, n = b1 & 0x80, b1 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._read_exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            data = self._read_exact(n) if n else b""
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x9:
                self._send_frame(0x8A, data)
                continue
            if opcode == 0x8:
                raise ConnectionError("close frame")
            payload += data
            if fin:
                return payload.decode(errors="replace")

    def _send_frame(self, first_byte, data):
        mask = os.urandom(4)
        n = len(data)
        header = struct.pack("!BB", first_byte, 0x80 | n) if n < 126 else \
            struct.pack("!BBH", first_byte, 0x80 | 126, n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(header + mask + masked)

    def close(self):
        try:
            self._send_frame(0x88, b"")
        except Exception:
            pass
        self.sock.close()

def _frame(payload):
    return f"~m~{len(payload)}~m~{payload}"

def _send(ws, method, params):
    ws.send_text(_frame(json.dumps({"m": method, "p": params})))

def fetch_primary(resolution="240", count=1000, timeout=20):

    ws = WSClient("data.tradingview.com",
                  "/socket.io/websocket?from=chart&type=chart",
                  timeout=timeout)
    cs, qs = "cs_monitor", "qs_monitor"
    _send(ws, "set_auth_token", ["unauthorized_user_token"])
    _send(ws, "chart_create_session", [cs, ""])
    _send(ws, "quote_create_session", [qs])
    _send(ws, "quote_set_fields",
             [qs, "lp", "ch", "chp", "prev_close_price", "currency_code",
              "lp_time", "exchange", "description"])
    _send(ws, "quote_add_symbols", [qs, PRIMARY_SYMBOL])
    _send(ws, "resolve_symbol",
             [cs, "sym_1", f'={{"symbol":"{PRIMARY_SYMBOL}",'
                           f'"adjustment":"splits"}}'])
    _send(ws, "create_series",
             [cs, "s1", "s1", "sym_1", resolution, count, ""])

    quote, bars = {}, {}
    deadline = time.time() + timeout
    ws.sock.settimeout(max(1.0, deadline - time.time()))
    try:
        while time.time() < deadline:
            try:
                text = ws.recv_text()
            except (socket.timeout, TimeoutError):
                break
            rest = text
            while rest:
                if not rest.startswith("~m~"):
                    break
                end = rest.find("~m~", 3)
                if end < 0:
                    break
                length = int(rest[3:end])
                payload = rest[end + 3:end + 3 + length]
                rest = rest[end + 3 + length:]
                if payload.startswith("~h~"):
                    ws.send_text(_frame(payload))
                    continue
                try:
                    msg = json.loads(payload)
                except ValueError:
                    continue
                m, p = msg.get("m"), msg.get("p") or []
                if m == "qsd" and len(p) > 1 and isinstance(p[1], dict):
                    quote.update(p[1].get("v") or {})
                elif m in ("timescale_update", "du") and len(p) > 1:
                    for obj in (p[1] or {}).values():
                        if not isinstance(obj, dict):
                            continue
                        for bar in obj.get("s") or []:
                            v = bar["v"]
                            bars[v[0]] = {
                                "time": int(v[0]), "open": v[1],
                                "high": v[2], "low": v[3], "close": v[4],
                                "volume": v[5] if len(v) > 5 else 0}
                    if m == "timescale_update" \
                            and quote.get("lp") is not None:
                        return quote, [bars[k] for k in sorted(bars)]
                elif m in ("symbol_error", "series_error",
                           "critical_error", "protocol_error"):
                    raise MonitorError("fetch_primary", f"data {m}")
            if bars and quote.get("lp") is not None:
                break
    finally:
        ws.close()
    if not bars or quote.get("lp") is None:
        raise MonitorError(
            "fetch_primary",
            f"incomplete data (bars={len(bars)})")
    return quote, [bars[k] for k in sorted(bars)]

def fetch_primary_with_retry(attempts=2):
    last_err = None
    for attempt in range(attempts):
        try:
            quote, bars240 = fetch_primary()
            bars8 = aggregate_8h(bars240)
            if len(bars8) < 80:
                raise MonitorError("fetch_primary",
                                   f"8h bars too few ({len(bars8)})")
            if time.time() - bars8[-1]["time"] > BAR_MAX_AGE_SEC:
                raise MonitorError("fetch_primary", "bars too old")
            return quote, bars240, bars8
        except Exception as e:
            last_err = e
            if attempt + 1 < attempts:
                time.sleep(3)
    raise MonitorError("fetch_primary", str(last_err))

def fetch_fallback_hourly(symbol=FALLBACK_SYMBOL, range_="1y"):
    q = urllib.parse.urlencode({
        "range": range_, "interval": "60m",
        "events": "div,split", "includePrePost": "false",
    })
    url = ("https://query1.finance.yahoo.com/v8/finance/chart/"
           + urllib.parse.quote(symbol, safe="") + "?" + q)
    last_err = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0",
                "Accept": "application/json",
            })
            with urllib.request.urlopen(req, timeout=30) as res:
                data = json.loads(res.read().decode("utf-8"))
            result = (data.get("chart") or {}).get("result")
            if not result:
                err = ((data.get("chart") or {}).get("error") or {})
                raise RuntimeError(
                    "fallback data error")
            r = result[0]
            quote = ((r.get("indicators") or {}).get("quote") or [{}])[0]
            bars = []
            for i, ts in enumerate(r.get("timestamp") or []):
                vals = []
                for k in ("open", "high", "low", "close"):
                    arr = quote.get(k) or []
                    vals.append(arr[i] if i < len(arr) else None)
                if any(v is None for v in vals):
                    continue
                vol = quote.get("volume") or []
                bars.append({
                    "time": int(ts), "open": vals[0], "high": vals[1],
                    "low": vals[2], "close": vals[3],
                    "volume": (vol[i] if i < len(vol) and vol[i] else 0),
                })
            if not bars:
                raise RuntimeError("no bars")
            return bars
        except Exception as e:
            last_err = e
            if attempt < 2:
                time.sleep(2 * (attempt + 1))
    raise MonitorError("fetch_fallback", str(last_err))

def lp_is_fresh(lp_time, now):

    if not isinstance(lp_time, (int, float)) or not math.isfinite(lp_time):
        return False
    return now - lp_time <= LP_MAX_AGE_SEC

def run(args):
    quiet = bool(os.environ.get("GITHUB_ACTIONS"))
    verbose = args.verbose and not quiet

    now_ms = int(time.time() * 1000)
    now = now_ms // 1000

    def log(msg):
        if not quiet:
            print(msg)

    mail_settings = smtp_settings()

    state = None
    if os.path.exists(args.state):
        try:
            state = load_json_file(args.state)
        except Exception:
            state = None
    first_run = state is None
    if first_run:
        state = {"v": 1, "notified": {}, "alertStates": [],
                 "alertStatesUpdatedAt": None}
    notified = state.setdefault("notified", {})

    secret = env("ALERT_ENC_KEY")
    alerts = None
    alerts_changed = False
    prev_states = None
    prev_states_ts = None

    if os.path.exists(args.alerts_enc):
        if not secret:

            raise MonitorError("config", "ALERT_ENC_KEY is not set")
        try:
            plain = decrypt_json(load_json_file(args.alerts_enc), secret)
        except CryptoError as e:

            raise MonitorError("decrypt", str(e)) from None
        except Exception as e:
            raise MonitorError("decrypt", f"cannot read alerts: {e}") \
                from None
        alerts = plain.get("alerts") or []

        enc_states, enc_ts = None, None
        if os.path.exists(args.state_enc):
            try:
                state_plain = decrypt_json(
                    load_json_file(args.state_enc), secret)
            except CryptoError as e:
                raise MonitorError("decrypt", str(e)) from None
            except Exception as e:
                raise MonitorError("decrypt",
                                   f"cannot read state: {e}") from None
            enc_states = state_plain.get("states") or []
            enc_ts = state_plain.get("updatedAt")
        prev_states, prev_states_ts = pick_newer_states(
            state.get("alertStates"), state.get("alertStatesUpdatedAt"),
            enc_states, enc_ts)
        if prev_states is not None:
            merge_alert_states(alerts, prev_states, prev_states_ts)
            if prev_states is enc_states and first_run:
                log("state restored")
        if verbose:
            active = sum(1 for a in alerts if isinstance(a, dict)
                         and is_target_symbol(a.get("symbol"))
                         and a.get("enabled") is not False
                         and not a.get("orphan"))
            log(f"alerts={len(alerts)} active={active}")
    else:
        log("no alert definitions")

    source = "primary"
    quote, bars8 = None, None
    try:
        quote, bars240, bars8 = fetch_primary_with_retry()
        lp = quote.get("lp")
        lp_time = quote.get("lp_time")

        last240 = bars240[-1]
        if isinstance(lp, (int, float)) \
                and isinstance(lp_time, (int, float)) \
                and last240["time"] <= lp_time < last240["time"] + 14400:
            last240["close"] = lp
            last240["high"] = max(last240["high"], lp)
            last240["low"] = min(last240["low"], lp)
            bars8 = aggregate_8h(bars240)
        log(f"data: lp={fmt_price(lp)} "
            f"lp_time={fmt_jst(lp_time) if lp_time else '-'} "
            f"240分足={len(bars240)}本 8時間足={len(bars8)}本")
    except MonitorError as e:
        source = "fallback"
        log("primary data failed; using fallback")
        hourly = fetch_fallback_hourly()
        bars8 = aggregate_8h(hourly)
        if len(bars8) < 80:
            raise MonitorError("fetch_fallback",
                               f"8h bars too few ({len(bars8)})")
        log(f"fallback: bars={len(hourly)} "
            f"8時間足={len(bars8)}本")

    messages = []

    signal_msgs, sig = signal_messages(
        bars8, now, notified, first_run, source,
        notify_mode=args.notify_mode,
        include_provisional=args.include_provisional == "1",
        provisional_min_age_minutes=args.provisional_min_age_minutes,
        lookback_bars=args.lookback_bars)
    messages.extend(signal_msgs)
    last = bars8[-1]
    forming = last["time"] + STEP > now
    log(f"last={fmt_jst(last['time'])} "
        f"({'形成中' if forming else '確定'}) "
        f"close={fmt_price(last['close'])} "
        f"pos={sig['_pos'][-1]:.2f} RSI14={sig['_rsi14'][-1]:.1f}")
    if verbose:
        for i in range(len(bars8) - 1, max(-1, len(bars8) - 11), -1):
            kinds = [k for k in LABELS if sig[k][i]]
            if kinds:
                phase = "暫定" if bars8[i]["time"] + STEP > now else "確定"
                log(f"  {fmt_jst(bars8[i]['time'])} [{phase}] "
                    + ", ".join(LABELS[k] for k in kinds)
                    + f" close={fmt_price(bars8[i]['close'])}")
    if first_run and not quiet:
        log("first run: record only")

    if alerts is not None:
        if source != "primary":
            log("fallback: alert check skipped")
        elif not lp_is_fresh(quote.get("lp_time"), now):
            log("stale data: alert check skipped")
        else:
            alert_msgs, alerts_changed = evaluate_alerts(
                alerts, float(quote["lp"]), now_ms)
            messages.extend(alert_msgs)
            if verbose:
                log(f"alert check: price={fmt_price(quote['lp'])} "
                    f"fired={len(alert_msgs)} "
                    f"changed={alerts_changed}")

    cutoff = now - 90 * 86400
    for key in list(notified):
        try:
            if int(key.rsplit("|", 2)[-2]) < cutoff:
                del notified[key]
        except (ValueError, IndexError):
            pass

    new_states = extract_states(alerts) if alerts is not None else None
    states_differ = new_states is not None and new_states != prev_states
    if alerts is not None:
        state["alertStates"] = new_states

        state["alertStatesUpdatedAt"] = \
            now_ms if states_differ else prev_states_ts
    state["updatedAt"] = now_ms

    if args.dry_run:
        log("[dry-run]")
    else:
        save_json_file(args.state, state)
        if alerts is not None and states_differ:
            plain = {"v": 1, "updatedAt": now_ms, "states": new_states}
            save_json_file(args.state_enc, encrypt_json(plain, secret))
            log("state updated")

    webhook = env("WEBHOOK_URL")
    ntfy_topic = env("NTFY_TOPIC")
    errors = []
    for msg in messages:
        if args.dry_run or (not mail_settings and not webhook
                            and not ntfy_topic):
            log("[dry-run] " + msg.replace("\n", " / "))
            continue
        sent, errs = dispatch_notifications(
            msg, mail_settings, webhook, ntfy_topic)
        if sent:
            log("sent")
        for err in errs:
            errors.append(err)
            log(f"send failed: {err}")
    if errors:
        raise MonitorError("notify", "; ".join(errors))
    return 0

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default=env("STATE_FILE", "state.json"))
    ap.add_argument("--alerts-enc",
                    default=env("ALERTS_ENC_FILE", "alerts.enc.json"))
    ap.add_argument("--state-enc",
                    default=env("STATE_ENC_FILE", "state.enc.json"))
    ap.add_argument("--notify-mode", default=env("NOTIFY_MODE", "composite"),
                    choices=["composite", "all"])
    ap.add_argument("--include-provisional",
                    default=env("INCLUDE_PROVISIONAL", "1"),
                    choices=["0", "1"])
    ap.add_argument("--provisional-min-age-minutes", type=int,
                    default=int(env("PROVISIONAL_MIN_AGE_MINUTES", "60")))
    ap.add_argument("--lookback-bars", type=int,
                    default=int(env("LOOKBACK_BARS", "3")))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args(argv)
    try:
        rc = run(args)
    except MonitorError as e:
        if os.environ.get("GITHUB_ACTIONS"):
            print(f"error: {e.stage}", file=sys.stderr)
        else:
            print(f"ERROR [{e.stage}] {e.detail}", file=sys.stderr)
        return 1
    except Exception as e:
        if os.environ.get("GITHUB_ACTIONS"):
            print("error: internal", file=sys.stderr)
        else:
            print(f"ERROR [internal] {type(e).__name__}: {e}",
                  file=sys.stderr)
        return 1
    if os.environ.get("GITHUB_ACTIONS"):
        print("done")
    return rc

if __name__ == "__main__":
    sys.exit(main())
