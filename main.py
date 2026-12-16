from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import quote, urlencode

ROOT = Path(__file__).resolve().parent
QUEUE_ENC = ROOT / "encrypted"
SUBS_PATH = ROOT / "subscriptions.txt"
STATE_PATH = ROOT / "state.json"
CONFIG_PATH = ROOT / "config.json"
SUB_PATH = ROOT / "sub.txt"

UA = "Happ/3.0 (Windows)"
GB = 1024 ** 3
DEFAULTS = {"rotate_days": 3, "traffic_limit_gb": 50}

TITLE = "Melatonin"
ANNOUNCE = "Melatonin Vpn Created By Xetaon\nLifeTime Subscribe"
UPDATE_INTERVAL = 1

def log(*parts) -> None:
    print("[main]", *parts, flush=True)

def hwid_for(url: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, url))

def _stream_xor(data: bytes, key: bytes, nonce: bytes) -> bytes:
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream.extend(hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest())
        counter += 1
    return bytes(a ^ b for a, b in zip(data, stream))

def encrypt_queue(queue: list[str], key_hex: str) -> str:
    key = bytes.fromhex(key_hex)
    nonce = os.urandom(16)
    payload = json.dumps(queue, ensure_ascii=False).encode("utf-8")
    return base64.b64encode(nonce + _stream_xor(payload, key, nonce)).decode("ascii") + "\n"

def decrypt_queue(text: str, key_hex: str) -> list[str]:
    key = bytes.fromhex(key_hex)
    raw = base64.b64decode(text.strip())
    payload = _stream_xor(raw[16:], key, raw[:16])
    data = json.loads(payload.decode("utf-8"))
    return [str(x) for x in data if str(x).strip()]

def save_subs(queue: list[str]) -> None:
    SUBS_PATH.write_text(("\n".join(queue) + "\n") if queue else "", encoding="utf-8")

def load_config(path: Path) -> dict:
    cfg = dict(DEFAULTS)
    if not path.exists():
        return cfg
    try:
        raw = path.read_text(encoding="utf-8-sig")
        try:
            data = json.loads(raw)
        except Exception:
            data = None
        if isinstance(data, dict):
            for k, v in data.items():
                key = str(k).strip().lower()
                if key in ("days", "rotate_days"):
                    cfg["rotate_days"] = int(float(v))
                elif key in ("traffic", "traffic_limit_gb"):
                    cfg["traffic_limit_gb"] = int(float(v))
                elif key in ("poll", "poll_interval_sec"):
                    cfg["poll_interval_sec"] = float(v)
            return cfg
        for line in raw.splitlines():
            parts = line.strip().split()
            if len(parts) < 2:
                continue
            key = parts[0].strip().lower()
            value = parts[1].strip()
            if key == "days":
                cfg["rotate_days"] = int(float(value))
            elif key == "traffic":
                cfg["traffic_limit_gb"] = int(float(value))
            elif key == "poll":
                cfg["poll_interval_sec"] = float(value)
    except Exception:
        pass
    return cfg

def load_json(path: Path, fallback: dict) -> dict:
    if not path.exists():
        return dict(fallback)
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return dict(fallback)
    result = dict(fallback)
    if isinstance(data, dict):
        result.update(data)
    return result

def parse_userinfo(value: str | None) -> tuple[int, int, int] | None:
    if not value:
        return None
    values = dict(re.findall(r"(\w+)\s*=\s*(\d+)", value))
    upload = int(values.get("upload", 0))
    download = int(values.get("download", 0))
    total = int(values.get("total", 0))
    expire = int(values.get("expire", 0))
    return upload + download, total, expire

def fetch_sub(url: str) -> tuple[str | None, bytes | None]:
    headers = {
        "User-Agent": UA,
        "Accept": "*/*",
        "x-hwid": hwid_for(url),
        "x-device-model": "Windows",
        "x-ver-os": "10",
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.headers.get("subscription-userinfo"), resp.read()
    except urllib.error.HTTPError as exc:
        ui = exc.headers.get("subscription-userinfo") if exc.headers else None
        return ui, None
    except Exception as exc:
        log(f"fetch error: {exc}")
        return None, None

NAME_EMOJI_RE = re.compile(r"[\u2600-\u27BF\uFE0F\u200D\u20E3]")

def clean_remark(text: str) -> str:
    return re.sub(r"\s{2,}", " ", NAME_EMOJI_RE.sub("", str(text))).strip()

def _vless_uri(item: dict, ob: dict) -> str | None:
    settings = ob.get("settings") or {}
    servers = settings.get("vnext") or []
    if not servers or not isinstance(servers[0], dict):
        return None
    srv = servers[0]
    addr = str(srv.get("address") or "").strip()
    port = srv.get("port") or 443
    users = srv.get("users") or []
    if not addr or addr in ("0.0.0.0", "127.0.0.1", "::", "::1") or not users:
        return None
    user = users[0] if isinstance(users[0], dict) else {}
    uid = str(user.get("id") or "")
    if not uid or set(uid.replace("-", "")) == {"0"}:
        return None

    stream = ob.get("streamSettings") or {}
    net = str(stream.get("network") or "tcp")
    sec = str(stream.get("security") or "none")
    params: list[tuple[str, str]] = [("encryption", str(user.get("encryption") or "none"))]
    flow = str(user.get("flow") or "")
    if flow:
        params.append(("flow", flow))
    params.append(("security", sec if sec in ("tls", "reality") else "none"))
    params.append(("type", net))

    if sec == "reality":
        rs = stream.get("realitySettings") or {}
        if rs.get("serverName"):
            params.append(("sni", str(rs["serverName"])))
        if rs.get("fingerprint"):
            params.append(("fp", str(rs["fingerprint"])))
        if rs.get("publicKey"):
            params.append(("pbk", str(rs["publicKey"])))
        if rs.get("shortId"):
            params.append(("sid", str(rs["shortId"])))
        if rs.get("spiderX"):
            params.append(("spx", str(rs["spiderX"])))
    elif sec == "tls":
        ts = stream.get("tlsSettings") or {}
        if ts.get("serverName"):
            params.append(("sni", str(ts["serverName"])))
        if ts.get("fingerprint"):
            params.append(("fp", str(ts["fingerprint"])))
        alpn = ts.get("alpn")
        if isinstance(alpn, list) and alpn:
            params.append(("alpn", ",".join(map(str, alpn))))
        elif isinstance(alpn, str) and alpn:
            params.append(("alpn", alpn))
        if ts.get("pinnedPeerCertSha256"):
            params.append(("pcs", str(ts["pinnedPeerCertSha256"])))
        if ts.get("verifyPeerCertByName"):
            params.append(("pcn", str(ts["verifyPeerCertByName"])))

    if net == "ws":
        ws = stream.get("wsSettings") or {}
        host = ws.get("host") or ((ws.get("headers") or {}).get("Host") or "")
        if host:
            params.append(("host", str(host)))
        if ws.get("path"):
            params.append(("path", str(ws["path"])))
    elif net in ("xhttp", "splithttp"):
        xs = stream.get("xhttpSettings") or {}
        if xs.get("host"):
            params.append(("host", str(xs["host"])))
        if xs.get("path"):
            params.append(("path", str(xs["path"])))
        if xs.get("mode"):
            params.append(("mode", str(xs["mode"])))
    elif net == "grpc":
        gs = stream.get("grpcSettings") or {}
        if gs.get("serviceName"):
            params.append(("serviceName", str(gs["serviceName"])))
        if gs.get("mode"):
            params.append(("mode", str(gs["mode"])))
    elif net == "tcp":
        tcp = stream.get("tcpSettings") or {}
        header = tcp.get("header") or {}
        params.append(("headerType", str(header.get("type") or "none")))

    finalmask = stream.get("finalmask") or ob.get("finalmask") or {}
    for part in finalmask.get("tcp") or []:
        if not isinstance(part, dict) or part.get("type") != "fragment":
            continue
        st = part.get("settings") or {}
        length = st.get("length")
        if length:
            delay = st.get("delay", "0")
            packets = st.get("packets", "tlshello")
            params.append(("fragment", f"{length},{delay},{packets}"))

    name = clean_remark(item.get("remarks") or ob.get("tag") or "server") or "server"
    return f"vless://{uid}@{addr}:{port}?{urlencode(params, quote_via=quote)}#{quote(name)}"

def json_configs_to_uris(data) -> list[str]:
    uris: list[str] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        for ob in item.get("outbounds") or []:
            if not isinstance(ob, dict) or ob.get("protocol") != "vless":
                continue
            uri = _vless_uri(item, ob)
            if uri:
                uris.append(uri)
                break
    return uris

def meta_lines(state: dict) -> list[str]:
    used = int(state.get("nigg1") or 0) + int(state.get("nigg4") or 0)
    announce = "base64:" + base64.b64encode(ANNOUNCE.encode("utf-8")).decode("ascii")
    return [
        f"#profile-title: {TITLE}",
        f"#announce: {announce}",
        f"#profile-update-interval: {UPDATE_INTERVAL}",
        f"#subscription-userinfo: upload=0; download={used}; total=0; expire=0",
        "#dns-from-json-enable: 0",
        "#support-url: https://t.me/MelatoninVpnFree",
    ]

def build_public_body(raw: bytes, state: dict) -> bytes:
    text = raw.decode("utf-8", "replace").lstrip()
    if text.startswith("["):
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if isinstance(data, list):
            uris = json_configs_to_uris(data)
            if uris:
                return ("\n".join(meta_lines(state) + uris) + "\n").encode("utf-8")
    return raw

def _has_real_outbound(cfg: dict) -> bool:
    if not isinstance(cfg, dict):
        return False
    for ob in cfg.get("outbounds", []) or []:
        if not isinstance(ob, dict):
            continue
        if ob.get("protocol") not in ("vless", "vmess", "trojan", "shadowsocks", "wireguard", "hysteria2"):
            continue
        settings = ob.get("settings") or {}
        servers = settings.get("vnext") or settings.get("servers") or []
        for s in servers:
            if not isinstance(s, dict):
                continue
            addr = str(s.get("address") or "")
            if addr and addr not in ("0.0.0.0", "127.0.0.1", "::", "::1"):
                users = s.get("users") or []
                for u in users:
                    uid = str(u.get("id") or u.get("password") or "")
                    if uid and set(uid.replace("-", "")) != {"0"}:
                        return True
    return False

def is_placeholder(body: bytes) -> bool:
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return True
    if text[0] in "[{":
        try:
            data = json.loads(text)
        except Exception:
            return False
        if isinstance(data, list):
            return not any(_has_real_outbound(item) for item in data)
        return not _has_real_outbound(data) if isinstance(data, dict) else True
    try:
        decoded = base64.b64decode(text).decode("utf-8", "replace").strip()
    except Exception:
        decoded = text
    lines = [line for line in decoded.splitlines() if line.strip()]
    if not lines:
        return True
    for line in lines:
        if "00000000-0000-0000-0000-000000000000" in line and "@0.0.0.0:1" in line:
            continue
        return False
    return True

def main() -> int:
    key_hex = (os.environ.get("SUB_QUEUE_KEY") or "").strip()
    if not key_hex:
        log("SUB_QUEUE_KEY is missing")
        return 1
    cfg = load_config(CONFIG_PATH)
    state = load_json(STATE_PATH, {})
    if not state.get("nigg"):
        state["nigg"] = time.time()
    state.setdefault("nigg1", 0)
    state.setdefault("nigg2", 0)
    state.setdefault("nigg3", 0)
    state.setdefault("nigg4", 0)

    if not QUEUE_ENC.exists():
        log("encrypted not found")
        return 1
    queue = decrypt_queue(QUEUE_ENC.read_text(encoding="utf-8"), key_hex)
    save_subs(queue)
    if not queue:
        log("queue is empty — пополни очередь (encrypted)")
        return 0

    now = time.time()
    active = ""
    ui = None
    body = None

    while queue:
        active = queue[0]
        ui, body = fetch_sub(active)
        if body is None:
            log("не удалось получить активную подписку; sub.txt не тронут")
            return 0
        if not is_placeholder(body):
            break
        log(f"подписка отдаёт заглушку (HWID/лимит), удаляю: {active[:45]}...")
        queue.pop(0)
        save_subs(queue)
        QUEUE_ENC.write_text(encrypt_queue(queue, key_hex), encoding="utf-8")

    if not queue:
        STATE_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        log("очередь пуста; sub.txt оставлен как был")
        return 0

    usage = parse_userinfo(ui)
    reason = ""
    if usage:
        used, total, expire = usage
        state["nigg1"], state["nigg2"], state["nigg3"] = used, total, expire
        limit = int(cfg.get("traffic_limit_gb", 50)) * GB
        if used >= limit:
            reason = f"трафик {used / GB:.2f} GB >= {cfg.get('traffic_limit_gb')} GB"
        elif total and used >= total:
            reason = f"трафик исчерпан ({used / GB:.2f} / {total / GB:.2f} GB)"
        if expire and now >= expire:
            reason = f"срок подписки истёк ({time.strftime('%d.%m.%Y %H:%M', time.localtime(expire))})"

    if reason:
        queue.pop(0)
        log(f"{reason} -> удалена {active[:45]}...; осталось в очереди {len(queue)}")
        carry = int(state.get("nigg4") or 0) + int(state.get("nigg1") or 0)
        state = {"nigg": now, "nigg1": 0, "nigg2": 0, "nigg3": 0, "nigg4": carry}
        save_subs(queue)
        QUEUE_ENC.write_text(encrypt_queue(queue, key_hex), encoding="utf-8")
        ui = None
        body = None
        while queue:
            active = queue[0]
            ui, body = fetch_sub(active)
            if body is None:
                break
            if is_placeholder(body):
                log(f"подписка отдаёт заглушку (HWID/лимит), удаляю: {active[:45]}...")
                queue.pop(0)
                save_subs(queue)
                QUEUE_ENC.write_text(encrypt_queue(queue, key_hex), encoding="utf-8")
                ui = None
                body = None
                continue
            break
        if body is None:
            STATE_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            log("следующая подписка недоступна; sub.txt оставлен как был")
            return 0
        usage = parse_userinfo(ui)
        if usage:
            state["nigg1"], state["nigg2"], state["nigg3"] = usage

    STATE_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    SUB_PATH.write_bytes(build_public_body(body, state))
    log(
        f"sub.txt <- {len(body)} байт; активная {active[:45]}...; "
        f"used={state['nigg1'] / GB:.2f} GB / {cfg.get('traffic_limit_gb')} GB"
    )
    return 0

if __name__ == "__main__":
    sys.exit(main())
