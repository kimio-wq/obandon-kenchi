#!/usr/bin/env python3

import base64
import copy
import json
import math

import crypto
import monitor as mon

SECRET = "test-secret-for-unit-tests-only-0123456789"

def bar(t, o, h, l, c):
    return {"time": t, "open": o, "high": h, "low": l, "close": c,
            "volume": 0}

def test_chacha20_rfc8439_vector():

    stream = crypto.chacha20_block(b"\x00" * 32, b"\x00" * 12, 0)
    assert stream.hex().startswith(
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa8"), stream.hex()

    data = bytes(range(200))
    ct = crypto.chacha20_xor(b"\x01" * 32, b"\x02" * 12, data)
    assert crypto.chacha20_xor(b"\x01" * 32, b"\x02" * 12, ct) == data
    print("chacha20 vector OK")

def test_crypto_roundtrip_and_padding():
    obj = {"v": 1, "updatedAt": 123, "alerts": [
        {"id": "a1", "kind": "price", "symbol": mon.SYMBOL, "price": 60,
         "label": "テスト"}]}
    env = crypto.encrypt_json(obj, SECRET)
    assert env["v"] == 1 and env["alg"] == "chacha20-hmac-sha256"
    assert set(env) == {"v", "alg", "nonce", "ct", "mac"}
    assert len(base64.b64decode(env["nonce"])) == 12

    assert len(base64.b64decode(env["ct"])) == 1024
    assert crypto.decrypt_json(env, SECRET) == obj

    big = {"v": 1, "data": "x" * 3000}
    env2 = crypto.encrypt_json(big, SECRET)
    assert len(base64.b64decode(env2["ct"])) == 3072
    assert crypto.decrypt_json(env2, SECRET) == big

    env3 = crypto.encrypt_json(obj, SECRET)
    assert env3["ct"] != env["ct"] or env3["nonce"] != env["nonce"]

    raw = json.dumps({"v": 1, "d": ""}, separators=(",", ":")).encode()
    exact = {"v": 1, "d": "x" * (1024 - len(raw))}
    env4 = crypto.encrypt_json(exact, SECRET)
    assert len(base64.b64decode(env4["ct"])) == 1024
    assert crypto.decrypt_json(env4, SECRET) == exact
    print("crypto roundtrip/padding OK")

def test_crypto_tamper_detection():
    obj = {"v": 1, "alerts": []}
    env = crypto.encrypt_json(obj, SECRET)

    def expect_error(mutated, secret=SECRET):
        try:
            crypto.decrypt_json(mutated, secret)
        except crypto.CryptoError:
            return
        raise AssertionError(f"should have raised: {mutated}")

    expect_error(env, secret="wrong-secret")

    bad = copy.deepcopy(env)
    ct = bytearray(base64.b64decode(bad["ct"]))
    ct[0] ^= 1
    bad["ct"] = base64.b64encode(bytes(ct)).decode()
    expect_error(bad)

    bad = copy.deepcopy(env)
    nonce = bytearray(base64.b64decode(bad["nonce"]))
    nonce[0] ^= 1
    bad["nonce"] = base64.b64encode(bytes(nonce)).decode()
    expect_error(bad)

    bad = copy.deepcopy(env)
    mac = bytearray(base64.b64decode(bad["mac"]))
    mac[0] ^= 1
    bad["mac"] = base64.b64encode(bytes(mac)).decode()
    expect_error(bad)

    bad = copy.deepcopy(env)
    bad["v"] = 2
    expect_error(bad)
    bad = copy.deepcopy(env)
    del bad["mac"]
    expect_error(bad)
    bad = copy.deepcopy(env)
    bad["ct"] = "!!!not-base64!!!"
    expect_error(bad)
    print("crypto tamper detection OK")

def price_alert(**kw):
    a = {"id": "p1", "kind": "price", "symbol": mon.SYMBOL, "price": 60,
         "dir": "above", "repeat": "once", "enabled": True,
         "orphan": False, "lastHit": False, "lastSides": {}}
    a.update(kw)
    return a

def test_price_alert_fire_and_once_disable():
    a = price_alert()
    msgs, changed = mon.evaluate_alerts([a], 59.999, 1000)
    assert msgs == [] and not changed
    msgs, changed = mon.evaluate_alerts([a], 60, 2000)
    assert len(msgs) == 1 and changed
    assert a["enabled"] is False and a["lastFiredAt"] == 2000
    assert a["lastHit"] is True

    msgs, _ = mon.evaluate_alerts([a], 61, 3000)
    assert msgs == []
    print("price fire/once OK")

def test_price_alert_repeat_crossing_only():
    a = price_alert(repeat="repeat")
    assert mon.evaluate_alerts([a], 60.1, 1)[0] != []
    assert mon.evaluate_alerts([a], 60.2, 2)[0] == []
    assert mon.evaluate_alerts([a], 59.9, 3)[0] == []
    assert mon.evaluate_alerts([a], 60.05, 4)[0] != []
    assert a["enabled"] is True

    b = price_alert(id="p2", dir="below", price=59, repeat="repeat")
    assert mon.evaluate_alerts([b], 59.5, 1)[0] == []
    assert mon.evaluate_alerts([b], 59, 2)[0] != []
    assert mon.evaluate_alerts([b], 58.9, 3)[0] == []
    print("price repeat crossing OK")

def test_price_alert_no_immediate_fire_when_unknown():

    a = price_alert()
    del a["lastHit"]
    msgs, changed = mon.evaluate_alerts([a], 61, 1000)
    assert msgs == [] and changed and a["lastHit"] is True
    assert a["enabled"] is True

    mon.evaluate_alerts([a], 59, 2000)
    assert mon.evaluate_alerts([a], 61, 3000)[0] != []

    for kw in ({"enabled": False}, {"orphan": True},
               {"symbol": "OTHER2"}):
        a = price_alert(**kw)
        msgs, changed = mon.evaluate_alerts([a], 61, 1000)
        assert msgs == [] and not changed, kw
    print("price no-immediate-fire OK")

DAY = 86400000

MON0 = 1767571200000

def line_alert(cond="touch", tol=0.1, repeat="once", **kw):

    a = {"id": "l1", "kind": "line", "symbol": mon.SYMBOL, "cond": cond,
         "tolPct": tol, "repeat": repeat, "enabled": True, "orphan": False,
         "label": "テストライン", "lastSides": {},
         "lines": [{"key": "k1", "name": "主線",
                    "t1": MON0, "p1": 60, "t2": MON0 + 4 * DAY,
                    "p2": 60, "fromMs": None, "toMs": None}]}
    a.update(kw)
    return a

def test_business_ms_weekend_freeze():
    fri = MON0 + 4 * DAY + 12 * 3600000
    sat = MON0 + 5 * DAY + 12 * 3600000
    sun = MON0 + 6 * DAY + 12 * 3600000
    mon_next = MON0 + 7 * DAY
    assert mon.business_ms(sat) == mon.business_ms(sun)

    assert mon.business_ms(sat) == mon.business_ms(MON0 + 5 * DAY)
    assert mon.business_ms(fri) < mon.business_ms(sat)

    assert mon.business_ms(sun) == mon.business_ms(mon_next)
    assert mon.business_ms(mon_next) < mon.business_ms(mon_next + DAY)

    assert mon.business_ms(MON0 + DAY) - mon.business_ms(MON0) == DAY
    print("business time OK")

def test_line_price_and_side():
    ln = {"t1": MON0, "p1": 60, "t2": MON0 + 4 * DAY, "p2": 60.4,
          "fromMs": None, "toMs": None}
    assert mon.line_price_at(ln, MON0) == 60
    assert mon.line_price_at(ln, MON0 + 2 * DAY) == 60.2
    assert mon.line_price_at(ln, MON0 + 4 * DAY) == 60.4

    ln2 = dict(ln, fromMs=MON0 + DAY, toMs=MON0 + 3 * DAY)
    assert math.isnan(mon.line_price_at(ln2, MON0))
    assert math.isnan(mon.line_price_at(ln2, MON0 + 4 * DAY))

    assert mon.side_of(60.1, 60, 0.1) == 1
    assert mon.side_of(60.05, 60, 0.1) == 0
    assert mon.side_of(59.9, 60, 0.1) == -1
    assert mon.side_of(60, math.nan, 0.1) == 99

    assert not mon.line_should_fire("touch", 99, 0)
    assert not mon.line_should_fire("touch", 0, 0)
    assert mon.line_should_fire("touch", 1, 0)
    assert mon.line_should_fire("touch", -1, 0)
    assert not mon.line_should_fire("touch", 1, -1)
    assert mon.line_should_fire("cross", 1, -1)
    assert mon.line_should_fire("cross", 1, 0)
    assert mon.line_should_fire("touch_above", 1, 0)
    assert mon.line_should_fire("touch_above", 1, -1)
    assert not mon.line_should_fire("touch_above", -1, 0)
    assert mon.line_should_fire("touch_below", -1, 0)
    assert not mon.line_should_fire("touch_below", 1, 0)
    print("line price/side/fire OK")

def test_line_alert_evaluate():
    now = MON0 + 2 * DAY
    a = line_alert()

    msgs, changed = mon.evaluate_alerts([a], 60.01, now)
    assert msgs == [] and a["lastSides"] == {"k1": 0}

    mon.evaluate_alerts([a], 60.5, now)
    assert a["lastSides"] == {"k1": 1}
    msgs, _ = mon.evaluate_alerts([a], 60.03, now)
    assert len(msgs) == 1 and a["enabled"] is False

    a = line_alert(repeat="repeat")
    mon.evaluate_alerts([a], 60.5, now)
    assert mon.evaluate_alerts([a], 60, now)[0] != []
    assert mon.evaluate_alerts([a], 60.01, now)[0] == []
    mon.evaluate_alerts([a], 59.5, now)
    assert mon.evaluate_alerts([a], 59.99, now)[0] != []

    a = line_alert(cond="touch_above")
    mon.evaluate_alerts([a], 59.5, now)
    assert mon.evaluate_alerts([a], 60, now)[0] == []

    a = line_alert(cond="cross")
    mon.evaluate_alerts([a], 60.5, now)
    assert mon.evaluate_alerts([a], 59.5, now)[0] != []
    print("line evaluate OK")

def test_line_alert_out_of_range_preserves_side():
    now = MON0 + 2 * DAY
    a = line_alert()
    a["lines"][0]["toMs"] = MON0 + 3 * DAY
    mon.evaluate_alerts([a], 60.5, now)
    assert a["lastSides"] == {"k1": 1}

    msgs, _ = mon.evaluate_alerts([a], 60, MON0 + 4 * DAY)
    assert msgs == [] and a["lastSides"] == {"k1": 1}
    print("line out-of-range OK")

def test_symbol_canonical_legacy_and_display():

    assert mon.is_target_symbol(mon.SYMBOL)
    assert mon.is_target_symbol(mon.LEGACY_SYMBOL)
    assert not mon.is_target_symbol("OTHER2")
    assert not mon.is_target_symbol("OTHER")
    assert not mon.is_target_symbol(None)

    a = price_alert()
    assert a["symbol"] == mon.SYMBOL
    msgs, changed = mon.evaluate_alerts([a], 60, 1000)
    assert len(msgs) == 1 and changed
    assert mon.DISPLAY_SYMBOL in msgs[0]
    assert mon.LEGACY_SYMBOL not in msgs[0]

    a = price_alert(symbol=mon.LEGACY_SYMBOL)
    msgs, _ = mon.evaluate_alerts([a], 60, 1000)
    assert len(msgs) == 1 and mon.DISPLAY_SYMBOL in msgs[0]

    now = MON0 + 2 * DAY
    for symbol in (mon.SYMBOL, mon.LEGACY_SYMBOL):
        a = line_alert(symbol=symbol)
        mon.evaluate_alerts([a], 60.5, now)
        msgs, _ = mon.evaluate_alerts([a], 60.03, now)
        assert len(msgs) == 1 and mon.DISPLAY_SYMBOL in msgs[0], symbol
        assert mon.LEGACY_SYMBOL not in msgs[0], symbol

    a = line_alert(symbol="OTHER")
    msgs, changed = mon.evaluate_alerts([a], 60, now)
    assert msgs == [] and not changed and a["lastSides"] == {}

    bars = synthetic_bars8()
    now_s = bars[-1]["time"] + mon.STEP + 600
    notified = {}
    msgs, _ = mon.signal_messages(bars, now_s, notified, first_run=False,
                                  source="primary", lookback_bars=72)
    assert msgs and all(mon.DISPLAY_SYMBOL + " 8時間足" in m for m in msgs)
    assert all(mon.LEGACY_SYMBOL not in m for m in msgs)

    legacy_notified = {
        k.replace(mon.SYMBOL, mon.LEGACY_SYMBOL, 1): v
        for k, v in notified.items()}
    msgs, _ = mon.signal_messages(bars, now_s, legacy_notified,
                                  first_run=False, source="primary",
                                  lookback_bars=72)
    assert msgs == []
    msgs, _ = mon.signal_messages(bars, now_s, {}, first_run=False,
                                  source="fallback", lookback_bars=72)
    assert msgs and all("代替データ" in m for m in msgs)
    print("symbol OK")

def test_state_merge_and_restore():
    alerts = [price_alert(enabled=True, lastHit=False, updatedAt=1000),
              line_alert(updatedAt=1000)]
    states = [
        {"id": "p1", "enabled": False, "lastFiredAt": 500,
         "lastHit": True, "lastSides": {}},
        {"id": "l1", "enabled": True, "lastFiredAt": None,
         "lastHit": None, "lastSides": {"k1": 1}},
        {"id": "deleted", "enabled": False, "lastFiredAt": 1,
         "lastHit": True, "lastSides": {}},
    ]

    mon.merge_alert_states(alerts, states, states_updated_at_ms=2000)
    assert alerts[0]["enabled"] is False and alerts[0]["lastHit"] is True
    assert alerts[1]["lastSides"] == {"k1": 1}

    extracted = mon.extract_states(alerts)
    assert [s["id"] for s in extracted] == ["p1", "l1"]

    alerts2 = [price_alert(enabled=True, lastHit=False, updatedAt=3000)]
    mon.merge_alert_states(alerts2, states, states_updated_at_ms=2000)
    assert alerts2[0]["enabled"] is True and alerts2[0]["lastHit"] is False

    plain = {"v": 1, "updatedAt": 2000, "states": extracted}
    env = crypto.encrypt_json(plain, SECRET)
    restored = crypto.decrypt_json(env, SECRET)
    assert restored == plain

    cache = [{"id": "p1", "enabled": True}]
    enc = [{"id": "p1", "enabled": False}]
    assert mon.pick_newer_states(cache, 100, enc, 200) == (enc, 200)
    assert mon.pick_newer_states(cache, 300, enc, 200) == (cache, 300)
    assert mon.pick_newer_states(None, None, enc, 200) == (enc, 200)
    assert mon.pick_newer_states([], None, None, None) == (None, None)
    print("state merge/restore OK")

def synthetic_bars8():
    bars = []
    t = 0
    for _ in range(60):
        bars.append(bar(t, 100, 101, 99, 100))
        t += 28800
    price = 100.0
    for i in range(12):
        price += 1.0
        if i == 8:
            bars.append(bar(t, price + 0.4, price + 3, price, price))
        else:
            bars.append(bar(t, price - 0.5, price + 0.2, price - 0.6, price))
        t += 28800
    return bars

def test_signal_regression():
    bars = [bar(7 * 3600, 100, 110, 90, 105),
            bar(8 * 3600, 105, 120, 100, 115),
            bar(15 * 3600, 115, 118, 95, 98)]
    out = mon.aggregate_8h(bars)
    assert [b["time"] for b in out] == [0, 28800]
    assert out[1]["open"] == 105 and out[1]["high"] == 120
    assert out[1]["low"] == 95 and out[1]["close"] == 98
    arr = [False] * 40
    for i in (0, 9, 18, 27, 36):
        arr[i] = True
    assert [i for i, v in enumerate(mon.cooldown(arr, 10)) if v] == [0]
    sig = mon.compute_signals(synthetic_bars8())
    found = [i for i in range(72)
             if sig["signal_red"][i] or sig["composite_red"][i]]
    assert found
    closes = [100.0 + i for i in range(40)]
    r = mon.rsi(closes, 14)
    assert math.isnan(r[13]) and r[14] == 100.0
    print("signal regression OK")

def test_signal_notification_rules():
    bars = synthetic_bars8()
    sig = mon.compute_signals(bars)
    fired = [i for i in range(len(bars))
             if sig["composite_red"][i] or sig["composite_green"][i]]
    assert fired, "composite should fire in synthetic data"
    last_fire = fired[-1]

    now = bars[-1]["time"] + 30 * 60
    notified = {}
    msgs, _ = mon.signal_messages(bars, now, notified, first_run=False,
                                  source="primary", lookback_bars=72)
    provisional_keys = [k for k in notified if k.endswith("|provisional")]
    assert provisional_keys == [], provisional_keys

    notified = {}
    now = bars[-1]["time"] + mon.STEP + 600
    msgs, _ = mon.signal_messages(bars, now, notified, first_run=True,
                                  source="primary", lookback_bars=72)
    assert msgs == [] and notified

    msgs, _ = mon.signal_messages(bars, now, notified, first_run=False,
                                  source="primary", lookback_bars=72)
    assert msgs == []

    notified = {}
    msgs, _ = mon.signal_messages(bars, now, notified, first_run=False,
                                  source="fallback", lookback_bars=72)
    assert msgs and all("代替データ" in m for m in msgs)

    notified = {}
    msgs, _ = mon.signal_messages(bars, now, notified, first_run=False,
                                  source="primary", lookback_bars=3)
    for key in notified:
        assert int(key.rsplit("|", 2)[-2]) >= bars[-3]["time"]

    trunc = bars[:last_fire + 1]
    notified = {}
    msgs, _ = mon.signal_messages(
        trunc, trunc[-1]["time"] + 30 * 60, notified,
        first_run=False, source="primary")
    assert msgs == [] and notified == {}
    msgs, _ = mon.signal_messages(
        trunc, trunc[-1]["time"] + 61 * 60, notified,
        first_run=False, source="primary")
    assert len(msgs) == 1 and "暫定" in msgs[0]
    msgs, _ = mon.signal_messages(
        trunc, trunc[-1]["time"] + mon.STEP + 60, notified,
        first_run=False, source="primary")
    assert len(msgs) == 1 and "確定" in msgs[0]
    print("signal notification rules OK")

def test_lp_freshness():
    now = 1_800_000_000
    assert mon.lp_is_fresh(now - 60, now)
    assert mon.lp_is_fresh(now - 15 * 60, now)
    assert not mon.lp_is_fresh(now - 15 * 60 - 1, now)
    assert not mon.lp_is_fresh(None, now)
    assert not mon.lp_is_fresh("x", now)
    assert mon.lp_is_fresh(now + 120, now)
    print("lp freshness OK")

def test_notification_formats():
    url, data, headers = mon.build_notification("", "my-topic-xyz", "hi")
    assert url == "https://ntfy.sh/my-topic-xyz"
    assert data == b"hi" and "text/plain" in headers["Content-Type"]
    url, data, _ = mon.build_notification(
        "https://discord.com/api/webhooks/1/abc", "", "hi")
    assert json.loads(data) == {"content": "hi"}
    url, data, _ = mon.build_notification(
        "https://hooks.slack.com/services/x", "", "hi")
    assert json.loads(data) == {"text": "hi"}
    url, data, _ = mon.build_notification(
        "https://ntfy.sh/some-topic", "", "hi")
    assert data == b"hi"
    url, data, _ = mon.build_notification(
        "https://example.com/hook", "", "hi")
    assert json.loads(data) == {"content": "hi", "text": "hi"}
    assert mon.build_notification("", "", "hi") is None

    url, _, _ = mon.build_notification(
        "https://discord.com/api/webhooks/1/abc", "topic", "hi")
    assert "discord" in url
    print("notification formats OK")

class FakeSMTP:

    instances = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.timeout = host, port, timeout
        self.calls = []
        self.sent = []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self):
        self.calls.append("ehlo")

    def starttls(self, context=None):
        self.calls.append("starttls")
        assert context is not None

    def login(self, user, password):
        self.calls.append(("login", user, password))

    def send_message(self, msg):
        self.calls.append("send_message")
        self.sent.append(msg)

def test_smtp_settings():

    assert mon.smtp_settings({}) is None
    assert mon.smtp_settings({"SMTP_HOST": "smtp.example.com"}) is None

    for env_map in ({"SMTP_USER": "me@example.com"},
                    {"SMTP_PASS": "dummy-pass"}):
        try:
            mon.smtp_settings(env_map)
            raise AssertionError("incomplete SMTP settings accepted")
        except mon.MonitorError as e:
            assert "me@example.com" not in e.detail
            assert "dummy-pass" not in e.detail

    try:
        mon.smtp_settings({"SMTP_USER": "login@example.com",
                           "SMTP_PASS": "dummy-key"})
        raise AssertionError("incomplete settings accepted")
    except mon.MonitorError as e:
        assert "login@example.com" not in e.detail
        assert "dummy-key" not in e.detail
    s = mon.smtp_settings({"SMTP_USER": "login@example.com",
                           "SMTP_PASS": "dummy-key",
                           "MAIL_FROM": "me@example.com"})
    assert s == {"host": "smtp-relay.brevo.com", "port": 587,
                 "user": "login@example.com",
                 "password": "dummy-key",
                 "from": "me@example.com", "to": "me@example.com"}

    s = mon.smtp_settings({"SMTP_HOST": "mail.example.org",
                           "SMTP_USER": "me@example.com",
                           "SMTP_PASS": "dummy-pass"})
    assert s == {"host": "mail.example.org", "port": 587,
                 "user": "me@example.com", "password": "dummy-pass",
                 "from": "me@example.com", "to": "me@example.com"}
    s = mon.smtp_settings({"SMTP_HOST": "mail.example.com",
                           "SMTP_PORT": "465",
                           "SMTP_USER": "login@example.com",
                           "SMTP_PASS": "dummy-pass",
                           "MAIL_FROM": "from@example.com",
                           "MAIL_TO": "to@example.com"})
    assert s["host"] == "mail.example.com" and s["port"] == 465
    assert s["from"] == "from@example.com"
    assert s["to"] == "to@example.com"
    try:
        mon.smtp_settings({"SMTP_HOST": "mail.example.org",
                           "SMTP_USER": "me@example.com",
                           "SMTP_PASS": "dummy-pass",
                           "SMTP_PORT": "abc"})
        raise AssertionError("bad SMTP_PORT accepted")
    except mon.MonitorError:
        pass
    print("smtp settings OK")

def test_send_email_mock():
    FakeSMTP.instances.clear()
    settings = mon.smtp_settings({"SMTP_USER": "login@example.com",
                                  "SMTP_PASS": "dummy-key",
                                  "MAIL_FROM": "me@example.com"})
    message = ("👻🔨 合成シグナル（赤） 点灯 [確定]\n"
               + mon.DISPLAY_SYMBOL + " 8時間足\nclose=60.0")
    assert mon.send_email(settings, message, smtp_factory=FakeSMTP)
    assert len(FakeSMTP.instances) == 1
    smtp = FakeSMTP.instances[0]
    assert (smtp.host, smtp.port) == ("smtp-relay.brevo.com", 587)

    assert smtp.calls == ["ehlo", "starttls", "ehlo",
                          ("login", "login@example.com", "dummy-key"),
                          "send_message"]
    msg = smtp.sent[0]

    assert msg["To"] == "me@example.com"
    assert "me@example.com" in msg["From"]
    assert "login@example.com" not in msg["From"]
    assert msg["Subject"] == "👻🔨 合成シグナル（赤） 点灯 [確定]"
    body = msg.get_payload(decode=True).decode("utf-8")
    assert "close=60.0" in body and "監視" in body

    FakeSMTP.instances.clear()
    settings = mon.smtp_settings({"SMTP_USER": "login@example.com",
                                  "SMTP_PASS": "dummy-key",
                                  "MAIL_FROM": "me@example.com",
                                  "MAIL_TO": "to@example.com"})
    mon.send_email(settings, "🔔 到達\n本文", smtp_factory=FakeSMTP)
    assert FakeSMTP.instances[0].sent[0]["To"] == "to@example.com"
    print("send email (mock) OK")

def test_dispatch_notifications():
    settings = mon.smtp_settings({"SMTP_USER": "login@example.com",
                                  "SMTP_PASS": "dummy-key",
                                  "MAIL_FROM": "me@example.com"})
    sent_mail, sent_hook = [], []
    orig_mail, orig_hook = mon.send_email, mon.send_notification
    try:
        mon.send_email = lambda s, m: sent_mail.append(m) or True
        mon.send_notification = \
            lambda w, t, m: sent_hook.append((w, t, m)) or True

        sent, errors = mon.dispatch_notifications(
            "msg", settings, "https://example.com/hook", "")
        assert sent == ["mail", "webhook"] and errors == []
        assert sent_mail == ["msg"] and len(sent_hook) == 1

        sent, errors = mon.dispatch_notifications("msg", settings, "", "")
        assert sent == ["mail"] and errors == []

        sent, errors = mon.dispatch_notifications("msg", None, "", "")
        assert sent == [] and errors == []

        def boom(s, m):
            raise RuntimeError("me@example.com dummy-pass msg")
        mon.send_email = boom
        sent, errors = mon.dispatch_notifications(
            "msg", settings, "https://example.com/hook", "")
        assert sent == ["webhook"]
        assert errors == ["mail: RuntimeError"]
    finally:
        mon.send_email, mon.send_notification = orig_mail, orig_hook
    print("dispatch notifications OK")

if __name__ == "__main__":
    test_chacha20_rfc8439_vector()
    test_crypto_roundtrip_and_padding()
    test_crypto_tamper_detection()
    test_price_alert_fire_and_once_disable()
    test_price_alert_repeat_crossing_only()
    test_price_alert_no_immediate_fire_when_unknown()
    test_business_ms_weekend_freeze()
    test_line_price_and_side()
    test_line_alert_evaluate()
    test_line_alert_out_of_range_preserves_side()
    test_symbol_canonical_legacy_and_display()
    test_state_merge_and_restore()
    test_signal_regression()
    test_signal_notification_rules()
    test_lp_freshness()
    test_notification_formats()
    test_smtp_settings()
    test_send_email_mock()
    test_dispatch_notifications()
    print("all tests passed")
