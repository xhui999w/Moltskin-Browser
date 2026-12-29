"""Subscription & multi-protocol proxy parser (DieHao / sing-box compatible).

Supports fetching and parsing:
  - Clash / Mihomo YAML subscriptions (`proxies:` list)
  - sing-box JSON configs (`outbounds:` list)
  - Base64-encoded URI lists
  - Plain URI lines: vless://, vmess://, trojan://, ss://, hysteria2://, hy2://,
    tuic://, anytls://, socks5://, socks5h://, socks://, http://, https://
  - Manual port range expansion (e.g. `http://127.0.0.1:17891-17895`)
  - Dynamic sticky-session templates (`{account}`, `{session}`, `{rand}`)
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import httpx
import yaml

SUBSCRIPTION_USER_AGENTS: tuple[str, ...] = (
    "clash.meta/1.19.15",
    "clash-verge/v2.4.7",
    "Shadowrocket/2650 CFNetwork/3826.500.131 Darwin/24.5.0",
    "sing-box 1.12.24",
)

SUPPORTED_SINGBOX_PROTOCOLS: frozenset[str] = frozenset(
    {"vmess", "vless", "shadowsocks", "trojan", "hysteria2", "tuic", "anytls", "socks", "http"}
)

_INFO_PLACEHOLDER_PATTERNS: tuple[str, ...] = (
    "剩余流量",
    "套餐到期",
    "距离下次重置",
    "过期时间",
    "官网地址",
    "最新官网",
    "更新订阅",
    "永久域名",
    "流量重置",
    "联系客服",
    "已用流量",
    "expire:",
)

_PORT_RANGE_RE = re.compile(
    r"^(?P<prefix>(?:https?|socks5h?|socks)://(?:[^/@\s]+@)?(?:\[[^\]]+\]|[^:/\s]+):)"
    r"(?P<start>\d{1,5})-(?P<end>\d{1,5})(?P<suffix>(?:/.*)?)$",
    re.IGNORECASE,
)


class SubscriptionParseError(ValueError):
    """Raised when subscription fetch or node parsing fails."""


def stable_node_id(protocol: str, server: str, port: int, name: str) -> str:
    h = hashlib.sha256()
    h.update(f"{protocol}:{server}:{port}:{name}".encode("utf-8", errors="replace"))
    return "sb_" + h.hexdigest()[:12]


def decode_base64_flexible(raw: str) -> str | None:
    cleaned = "".join(ch for ch in (raw or "").strip() if not ch.isspace())
    if not cleaned:
        return None
    norm = cleaned.replace("-", "+").replace("_", "/")
    pad = (4 - (len(norm) % 4)) % 4
    padded = norm + ("=" * pad)
    for candidate in (padded, norm):
        try:
            return base64.b64decode(candidate.encode("ascii")).decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
    return None


def _val_as_str(v: Any) -> str | None:
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, str):
        s = v.strip()
        return s or None
    if isinstance(v, (int, float)):
        return str(v)
    return None


def _val_as_port(v: Any) -> int | None:
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, int):
        return v if 1 <= v <= 65535 else None
    if isinstance(v, str):
        t = v.strip()
        if t.isdigit():
            p = int(t)
            return p if 1 <= p <= 65535 else None
        first = re.split(r"[,\-/]", t, maxsplit=1)[0].strip()
        if first.isdigit():
            p = int(first)
            return p if 1 <= p <= 65535 else None
    return None


def _val_as_bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        return v != 0
    if isinstance(v, str):
        low = v.strip().lower()
        if low in ("1", "true", "yes", "tls"):
            return True
        if low in ("0", "false", "no", "none", ""):
            return False
    return None


def _normalize_vless_flow(raw: str | None) -> str | None:
    low = str(raw or "").strip().lower()
    if low in ("xtls-rprx-vision", "xtls-rprx-vision-udp443"):
        return "xtls-rprx-vision"
    return None


def _normalize_vmess_security(raw: str | None) -> str:
    low = str(raw or "").strip().lower()
    if low in ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-cfb", "legacy"):
        return low
    return "auto"


def _normalize_tuic_cc(raw: str | None) -> str:
    low = str(raw or "").strip().lower()
    if low == "cubic":
        return "cubic"
    if low in ("new_reno", "new-reno", "newreno"):
        return "new_reno"
    return "bbr"


def _build_hy2_obfs(obfs_type: str | None, obfs_pw: str | None) -> dict[str, Any] | None:
    if str(obfs_type or "").strip().lower() != "salamander":
        return None
    pw = str(obfs_pw or "").strip()
    if not pw:
        return None
    return {"type": "salamander", "password": pw}


def _build_tls_object(
    *,
    enabled: bool,
    server_name: str | None = None,
    insecure: bool = False,
    alpn: list[str] | None = None,
    fingerprint: str | None = None,
    reality_pk: str | None = None,
    reality_sid: str | None = None,
) -> dict[str, Any] | None:
    r_pk = (reality_pk or "").strip() or None
    if not enabled and not r_pk:
        return None
    tls: dict[str, Any] = {"enabled": True}
    sni = (server_name or "").strip()
    if sni:
        tls["server_name"] = sni
    if insecure:
        tls["insecure"] = True
    clean_alpn = [str(a).strip() for a in (alpn or []) if str(a).strip()]
    if clean_alpn:
        tls["alpn"] = clean_alpn
    eff_fp = (fingerprint or "").strip() or ("chrome" if r_pk else "")
    if eff_fp:
        tls["utls"] = {"enabled": True, "fingerprint": eff_fp}
    if r_pk:
        reality: dict[str, Any] = {"enabled": True, "public_key": r_pk}
        r_sid = (reality_sid or "").strip()
        if r_sid:
            reality["short_id"] = r_sid
        tls["reality"] = reality
    return tls


def _build_transport_object(
    net: str | None,
    path: str | None = None,
    host: str | None = None,
    service_name: str | None = None,
) -> dict[str, Any] | None:
    kind = str(net or "").strip().lower()
    if kind == "ws":
        obj: dict[str, Any] = {"type": "ws"}
        if path and path.strip():
            obj["path"] = path.strip()
        if host and host.strip():
            obj["headers"] = {"Host": host.strip()}
        return obj
    if kind == "grpc":
        obj = {"type": "grpc"}
        sn = (service_name or path or "").strip()
        if sn:
            obj["service_name"] = sn
        return obj
    if kind in ("h2", "http"):
        obj = {"type": "http"}
        if path and path.strip():
            obj["path"] = path.strip()
        if host and host.strip():
            hosts = [h.strip() for h in host.split(",") if h.strip()]
            if hosts:
                obj["host"] = hosts
        return obj
    if kind == "httpupgrade":
        obj = {"type": "httpupgrade"}
        if path and path.strip():
            obj["path"] = path.strip()
        if host and host.strip():
            first_h = host.split(",", 1)[0].strip()
            if first_h:
                obj["host"] = first_h
        return obj
    return None


def _normalize_ss_plugin_name(raw: str | None) -> str | None:
    low = str(raw or "").strip().lower()
    if low in ("obfs", "simple-obfs", "obfs-local"):
        return "obfs-local"
    if low == "v2ray-plugin":
        return "v2ray-plugin"
    return None


def _format_clash_ss_plugin_opts(plugin: str, opts: Any) -> str | None:
    if isinstance(opts, str):
        return opts.strip() or None
    if not isinstance(opts, dict):
        return None
    parts: list[str] = []
    if plugin == "obfs-local":
        mode = _val_as_str(opts.get("mode") or opts.get("obfs"))
        if mode:
            parts.append(f"obfs={mode}")
        host = _val_as_str(opts.get("host") or opts.get("obfs-host"))
        if host:
            parts.append(f"obfs-host={host}")
        uri = _val_as_str(opts.get("uri") or opts.get("path") or opts.get("obfs-uri"))
        if uri:
            parts.append(f"obfs-uri={uri}")
    elif plugin == "v2ray-plugin":
        mode = _val_as_str(opts.get("mode"))
        if mode:
            parts.append(f"mode={mode}")
        if _val_as_bool(opts.get("tls")):
            parts.append("tls")
        host = _val_as_str(opts.get("host"))
        if host:
            parts.append(f"host={host}")
        path = _val_as_str(opts.get("path"))
        if path:
            parts.append(f"path={path}")
        if _val_as_bool(opts.get("mux")) is False:
            parts.append("mux=0")
        if _val_as_bool(opts.get("skip-cert-verify")):
            parts.append("skip-cert-verify")
    else:
        for k, v in opts.items():
            if isinstance(v, bool):
                if v:
                    parts.append(str(k))
            else:
                vs = _val_as_str(v)
                if vs:
                    parts.append(f"{k}={vs}")
    return ";".join(parts) if parts else None


def sanitize_singbox_outbound(ob: dict[str, Any]) -> dict[str, Any]:
    """Return a clean copy of a sing-box outbound safe for 1.12+ runtime."""
    out = copy.deepcopy(ob) if isinstance(ob, dict) else {}
    for strip_key in ("detour", "bind_interface", "protect_path", "routing_mark", "domain_strategy"):
        out.pop(strip_key, None)
    kind = str(out.get("type") or "").strip().lower()
    if kind == "vless":
        fl = _normalize_vless_flow(out.get("flow"))
        if fl:
            out["flow"] = fl
        else:
            out.pop("flow", None)
        tls = out.get("tls")
        if isinstance(tls, dict):
            reality = tls.get("reality")
            if isinstance(reality, dict) and reality.get("enabled"):
                utls = tls.get("utls")
                if not (isinstance(utls, dict) and utls.get("enabled")):
                    tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    elif kind == "hysteria2":
        obfs = out.get("obfs")
        valid = (
            _build_hy2_obfs(obfs.get("type"), obfs.get("password"))
            if isinstance(obfs, dict)
            else None
        )
        if valid:
            out["obfs"] = valid
        else:
            out.pop("obfs", None)
    elif kind == "tuic":
        if "congestion_control" in out:
            out["congestion_control"] = _normalize_tuic_cc(out.get("congestion_control"))
    elif kind == "vmess":
        if "security" in out:
            out["security"] = _normalize_vmess_security(out.get("security"))
    elif kind == "anytls":
        tls = out.get("tls")
        if not (isinstance(tls, dict) and tls.get("enabled")):
            tls_obj = dict(tls) if isinstance(tls, dict) else {}
            tls_obj["enabled"] = True
            srv = _val_as_str(out.get("server"))
            if srv and "server_name" not in tls_obj:
                tls_obj["server_name"] = srv
            out["tls"] = tls_obj
    return out


def make_node(protocol: str, name: str, server: str, port: int, outbound: dict[str, Any]) -> dict[str, Any]:
    clean_name = (name or "").strip() or f"{server}:{port}"
    return {
        "id": stable_node_id(protocol, server, port, clean_name),
        "name": clean_name,
        "protocol": protocol,
        "server": server,
        "port": int(port),
        "outbound": sanitize_singbox_outbound(outbound),
        "enabled": True,
    }


def is_placeholder_node(node: dict[str, Any]) -> bool:
    srv = str(node.get("server") or "").strip().lower()
    if srv in ("127.0.0.1", "0.0.0.0", "localhost", "::1"):
        return True
    name = str(node.get("name") or "").strip()
    low = name.lower()
    return any(p in name or p in low for p in _INFO_PLACEHOLDER_PATTERNS)


def _first_str_or_list(v: Any) -> str | None:
    s = _val_as_str(v)
    if s:
        return s
    if isinstance(v, list) and v:
        return _val_as_str(v[0])
    return None


def convert_clash_proxy_to_node(obj: Any) -> dict[str, Any] | None:
    if not isinstance(obj, dict):
        return None
    raw_type = (_val_as_str(obj.get("type")) or "").lower()
    server = (_val_as_str(obj.get("server")) or "").strip("[]")
    port = _val_as_port(obj.get("port"))
    if not raw_type or not server or not port:
        return None
    name = _val_as_str(obj.get("name")) or f"{server}:{port}"
    skip_cert = bool(_val_as_bool(obj.get("skip-cert-verify")))
    fp = _val_as_str(obj.get("client-fingerprint") or obj.get("fingerprint"))
    raw_alpn = obj.get("alpn")
    alpn = [s for a in raw_alpn if (s := _val_as_str(a))] if isinstance(raw_alpn, list) else []

    net = (_val_as_str(obj.get("network")) or "").lower()
    ws_opts = obj.get("ws-opts") if isinstance(obj.get("ws-opts"), dict) else {}
    grpc_opts = obj.get("grpc-opts") if isinstance(obj.get("grpc-opts"), dict) else {}
    h2_opts = obj.get("h2-opts") if isinstance(obj.get("h2-opts"), dict) else {}
    http_opts = obj.get("http-opts") if isinstance(obj.get("http-opts"), dict) else {}
    httpupgrade_opts = obj.get("httpupgrade-opts") if isinstance(obj.get("httpupgrade-opts"), dict) else {}

    transport: dict[str, Any] | None = None
    if net == "ws":
        headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
        host = _val_as_str(headers.get("Host") or headers.get("host"))
        transport = _build_transport_object("ws", _val_as_str(ws_opts.get("path")), host)
        if transport is not None:
            clean_hdrs = {str(k): vs for k, v in headers.items() if (vs := _val_as_str(v))}
            if clean_hdrs:
                transport["headers"] = clean_hdrs
            med = ws_opts.get("max-early-data")
            if isinstance(med, int) and med > 0:
                transport["max_early_data"] = med
            edh = _val_as_str(ws_opts.get("early-data-header-name"))
            if edh:
                transport["early_data_header_name"] = edh
    elif net == "grpc":
        transport = _build_transport_object("grpc", service_name=_val_as_str(grpc_opts.get("grpc-service-name")))
    elif net in ("h2", "http"):
        path = _first_str_or_list(h2_opts.get("path")) or _first_str_or_list(http_opts.get("path"))
        http_hdrs = http_opts.get("headers") if isinstance(http_opts.get("headers"), dict) else {}
        host = _first_str_or_list(h2_opts.get("host")) or _first_str_or_list(http_hdrs.get("Host") or http_hdrs.get("host"))
        transport = _build_transport_object("http", path, host)
    elif net == "httpupgrade":
        opts = httpupgrade_opts or ws_opts
        hdrs = opts.get("headers") if isinstance(opts.get("headers"), dict) else {}
        host = _val_as_str(opts.get("host") or hdrs.get("Host") or hdrs.get("host"))
        transport = _build_transport_object("httpupgrade", _val_as_str(opts.get("path")), host)

    if raw_type in ("ss", "shadowsocks"):
        method = _val_as_str(obj.get("cipher"))
        password = _val_as_str(obj.get("password"))
        if not method or not password:
            return None
        out: dict[str, Any] = {
            "type": "shadowsocks",
            "server": server,
            "server_port": port,
            "method": method,
            "password": password,
        }
        plugin_name = _normalize_ss_plugin_name(_val_as_str(obj.get("plugin")))
        if plugin_name:
            out["plugin"] = plugin_name
            opts_str = _format_clash_ss_plugin_opts(plugin_name, obj.get("plugin-opts") or obj.get("plugin_opts"))
            if opts_str:
                out["plugin_opts"] = opts_str
        return make_node("ss", name, server, port, out)

    if raw_type == "vmess":
        uuid = _val_as_str(obj.get("uuid"))
        if not uuid:
            return None
        security = _normalize_vmess_security(_val_as_str(obj.get("cipher")))
        alter_id = int(obj.get("alterId") or obj.get("alter_id") or 0)
        tls_enabled = bool(_val_as_bool(obj.get("tls")))
        sni = _val_as_str(obj.get("servername") or obj.get("sni"))
        out = {
            "type": "vmess",
            "server": server,
            "server_port": port,
            "uuid": uuid,
            "security": security,
            "alter_id": alter_id,
        }
        tls = _build_tls_object(enabled=tls_enabled, server_name=sni, insecure=skip_cert, alpn=alpn, fingerprint=fp)
        if tls:
            out["tls"] = tls
        if transport:
            out["transport"] = transport
        return make_node("vmess", name, server, port, out)

    if raw_type == "vless":
        uuid = _val_as_str(obj.get("uuid"))
        if not uuid:
            return None
        flow = _normalize_vless_flow(_val_as_str(obj.get("flow")))
        tls_enabled = bool(_val_as_bool(obj.get("tls")))
        sni = _val_as_str(obj.get("servername") or obj.get("sni"))
        reality = obj.get("reality-opts") if isinstance(obj.get("reality-opts"), dict) else {}
        r_pk = _val_as_str(reality.get("public-key"))
        r_sid = _val_as_str(reality.get("short-id"))
        out = {
            "type": "vless",
            "server": server,
            "server_port": port,
            "uuid": uuid,
        }
        if flow:
            out["flow"] = flow
        tls = _build_tls_object(
            enabled=tls_enabled or bool(r_pk),
            server_name=sni,
            insecure=skip_cert,
            alpn=alpn,
            fingerprint=fp,
            reality_pk=r_pk,
            reality_sid=r_sid,
        )
        if tls:
            out["tls"] = tls
        if transport:
            out["transport"] = transport
        return make_node("vless", name, server, port, out)

    if raw_type == "trojan":
        password = _val_as_str(obj.get("password"))
        if not password:
            return None
        sni = _val_as_str(obj.get("sni") or obj.get("servername")) or server
        out = {
            "type": "trojan",
            "server": server,
            "server_port": port,
            "password": password,
        }
        tls = _build_tls_object(enabled=True, server_name=sni, insecure=skip_cert, alpn=alpn, fingerprint=fp)
        if tls:
            out["tls"] = tls
        if transport:
            out["transport"] = transport
        return make_node("trojan", name, server, port, out)

    if raw_type in ("hysteria2", "hy2"):
        password = _val_as_str(obj.get("password"))
        if not password:
            return None
        sni = _val_as_str(obj.get("sni") or obj.get("servername")) or server
        out = {
            "type": "hysteria2",
            "server": server,
            "server_port": port,
            "password": password,
        }
        obfs_obj = _build_hy2_obfs(_val_as_str(obj.get("obfs")), _val_as_str(obj.get("obfs-password")))
        if obfs_obj:
            out["obfs"] = obfs_obj
        for k, sb_k in (("up", "up_mbps"), ("down", "down_mbps")):
            raw_v = obj.get(k)
            if isinstance(raw_v, int) and raw_v > 0:
                out[sb_k] = raw_v
            elif isinstance(raw_v, str):
                m = re.match(r"(\d+)", raw_v.strip())
                if m and int(m.group(1)) > 0:
                    out[sb_k] = int(m.group(1))
        ports_raw = _val_as_str(obj.get("ports"))
        if ports_raw:
            server_ports: list[str] = []
            for part in re.split(r"[,/]", ports_raw):
                part = part.strip()
                if not part:
                    continue
                if "-" in part or ":" in part:
                    sep = "-" if "-" in part else ":"
                    a, b = part.split(sep, 1)
                    if a.strip().isdigit() and b.strip().isdigit():
                        sa, sb = int(a.strip()), int(b.strip())
                        if 1 <= sa <= sb <= 65535:
                            server_ports.append(f"{sa}:{sb}")
                elif part.isdigit() and 1 <= int(part) <= 65535:
                    p_i = int(part)
                    server_ports.append(f"{p_i}:{p_i}")
            if server_ports:
                out.pop("server_port", None)
                out["server_ports"] = server_ports
        tls = _build_tls_object(enabled=True, server_name=sni, insecure=skip_cert, alpn=alpn)
        if tls:
            out["tls"] = tls
        return make_node("hysteria2", name, server, port, out)

    if raw_type == "anytls":
        password = _val_as_str(obj.get("password"))
        if not password:
            return None
        sni = _val_as_str(obj.get("sni") or obj.get("servername")) or server
        out = {
            "type": "anytls",
            "server": server,
            "server_port": port,
            "password": password,
        }
        tls = _build_tls_object(enabled=True, server_name=sni, insecure=skip_cert, alpn=alpn, fingerprint=fp)
        if tls:
            out["tls"] = tls
        return make_node("anytls", name, server, port, out)

    if raw_type == "tuic":
        uuid = _val_as_str(obj.get("uuid"))
        if not uuid:
            return None
        password = _val_as_str(obj.get("password")) or ""
        sni = _val_as_str(obj.get("sni") or obj.get("servername")) or server
        cc = _normalize_tuic_cc(_val_as_str(obj.get("congestion-controller") or obj.get("congestion_control")))
        out = {
            "type": "tuic",
            "server": server,
            "server_port": port,
            "uuid": uuid,
            "congestion_control": cc,
        }
        if password:
            out["password"] = password
        tls = _build_tls_object(enabled=True, server_name=sni, insecure=skip_cert, alpn=alpn)
        if tls:
            out["tls"] = tls
        return make_node("tuic", name, server, port, out)

    if raw_type in ("socks5", "socks"):
        out = {"type": "socks", "server": server, "server_port": port, "version": "5"}
        if u := _val_as_str(obj.get("username")):
            out["username"] = u
        if p := _val_as_str(obj.get("password")):
            out["password"] = p
        return make_node("socks5", name, server, port, out)

    if raw_type == "http":
        out = {"type": "http", "server": server, "server_port": port}
        if u := _val_as_str(obj.get("username")):
            out["username"] = u
        if p := _val_as_str(obj.get("password")):
            out["password"] = p
        if _val_as_bool(obj.get("tls")):
            tls = _build_tls_object(enabled=True, server_name=_val_as_str(obj.get("sni")), insecure=skip_cert, alpn=alpn)
            if tls:
                out["tls"] = tls
        return make_node("http", name, server, port, out)

    return None


def parse_uri_line(raw_line: str) -> dict[str, Any] | None:
    line = (raw_line or "").strip()
    if not line or line.startswith("#"):
        return None

    # 1. vmess://base64(json)
    if line.lower().startswith("vmess://"):
        decoded = decode_base64_flexible(line[8:])
        if not decoded:
            return None
        try:
            v = json.loads(decoded)
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(v, dict):
            return None
        server = (_val_as_str(v.get("add")) or "").strip("[]")
        port = _val_as_port(v.get("port"))
        uuid = _val_as_str(v.get("id"))
        if not server or not port or not uuid:
            return None
        name = _val_as_str(v.get("ps")) or f"{server}:{port}"
        alter_id = int(v.get("aid") or 0) if str(v.get("aid") or "0").isdigit() else 0
        security = _normalize_vmess_security(_val_as_str(v.get("scy")))
        net = _val_as_str(v.get("net"))
        host = _val_as_str(v.get("host"))
        path = _val_as_str(v.get("path"))
        tls_enabled = bool(_val_as_bool(v.get("tls")))
        sni = _val_as_str(v.get("sni")) or (host.split(",", 1)[0].strip() if host else None)
        fp = _val_as_str(v.get("fp"))
        alpn_raw = _val_as_str(v.get("alpn")) or ""
        alpn = [a.strip() for a in alpn_raw.split(",") if a.strip()]
        skip_cert = bool(_val_as_bool(v.get("skip-cert-verify") or v.get("allowInsecure") or v.get("insecure")))
        out: dict[str, Any] = {
            "type": "vmess",
            "server": server,
            "server_port": port,
            "uuid": uuid,
            "security": security,
            "alter_id": alter_id,
        }
        tls = _build_tls_object(enabled=tls_enabled, server_name=sni, insecure=skip_cert, alpn=alpn, fingerprint=fp)
        if tls:
            out["tls"] = tls
        tr = _build_transport_object(net, path, host)
        if tr:
            out["transport"] = tr
        return make_node("vmess", name, server, port, out)

    # 2. ss://
    if line.lower().startswith("ss://"):
        rest = line[5:]
        main_part, frag = (rest.split("#", 1)[0], unquote(rest.split("#", 1)[1])) if "#" in rest else (rest, None)
        without_q, query_str = main_part.split("?", 1) if "?" in main_part else (main_part, "")
        if "@" in without_q:
            left, right = without_q.split("@", 1)
            creds = decode_base64_flexible(left) or unquote(left)
            host_port = right
        else:
            decoded = decode_base64_flexible(without_q)
            if not decoded or "@" not in decoded:
                return None
            creds, host_port = decoded.rsplit("@", 1)
        if ":" not in creds or ":" not in host_port:
            return None
        method, password = creds.split(":", 1)
        srv_raw, port_raw = host_port.rstrip("/").rsplit(":", 1)
        server = srv_raw.strip("[]")
        port = _val_as_port(port_raw)
        if not server or not port or not method:
            return None
        name = (frag or "").strip() or f"{server}:{port}"
        out = {
            "type": "shadowsocks",
            "server": server,
            "server_port": port,
            "method": method,
            "password": password,
        }
        if query_str:
            for k, val in parse_qsl(query_str, keep_blank_values=True):
                if k.lower() == "plugin":
                    raw_name, raw_opts = val.split(";", 1) if ";" in val else (val, "")
                    plugin_name = _normalize_ss_plugin_name(raw_name)
                    if plugin_name:
                        out["plugin"] = plugin_name
                        if raw_opts.strip():
                            out["plugin_opts"] = raw_opts.strip()
                    break
        return make_node("ss", name, server, port, out)

    # 3. Standard URL schemes
    try:
        parsed = urlsplit(line)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if not scheme or not parsed.hostname:
        return None
    server = parsed.hostname.strip("[]")
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = {
            "http": 80,
            "https": 443,
            "trojan": 443,
            "hysteria2": 443,
            "hy2": 443,
            "tuic": 443,
            "anytls": 443,
            "vless": 443,
            "socks": 1080,
            "socks5": 1080,
            "socks5h": 1080,
        }.get(scheme)
    if not port or not 1 <= port <= 65535:
        return None
    name = unquote(parsed.fragment or "").strip() or f"{server}:{port}"
    q = {k.lower(): v for k, v in parse_qsl(parsed.query, keep_blank_values=True)}
    insecure = str(q.get("insecure") or q.get("allowinsecure") or q.get("skip-cert-verify") or "").lower() in ("1", "true")
    sni = (q.get("sni") or q.get("peer") or q.get("servername") or "").strip() or None
    fp = (q.get("fp") or q.get("fingerprint") or q.get("client-fingerprint") or "").strip() or None
    alpn = [a.strip() for a in (q.get("alpn") or "").split(",") if a.strip()]

    def _uri_password() -> str:
        u = unquote(parsed.username or "")
        if parsed.password is not None:
            p = unquote(parsed.password)
            return f"{u}:{p}" if u else p
        return u

    if scheme == "vless":
        uuid = unquote(parsed.username or "")
        if not uuid:
            return None
        flow = _normalize_vless_flow(q.get("flow"))
        sec = (q.get("security") or "").lower()
        r_pk = (q.get("pbk") or "").strip() or None
        r_sid = (q.get("sid") or "").strip() or None
        tls_enabled = sec in ("tls", "reality") or bool(r_pk)
        tr = _build_transport_object(q.get("type"), q.get("path"), q.get("host"), q.get("servicename"))
        out = {"type": "vless", "server": server, "server_port": port, "uuid": uuid}
        if flow:
            out["flow"] = flow
        tls = _build_tls_object(
            enabled=tls_enabled,
            server_name=sni,
            insecure=insecure,
            alpn=alpn,
            fingerprint=fp,
            reality_pk=r_pk,
            reality_sid=r_sid,
        )
        if tls:
            out["tls"] = tls
        if tr:
            out["transport"] = tr
        return make_node("vless", name, server, port, out)

    if scheme == "trojan":
        pw = _uri_password()
        if not pw:
            return None
        tr = _build_transport_object(q.get("type"), q.get("path"), q.get("host"), q.get("servicename"))
        out = {"type": "trojan", "server": server, "server_port": port, "password": pw}
        tls = _build_tls_object(enabled=True, server_name=sni or server, insecure=insecure, alpn=alpn, fingerprint=fp)
        if tls:
            out["tls"] = tls
        if tr:
            out["transport"] = tr
        return make_node("trojan", name, server, port, out)

    if scheme in ("hysteria2", "hy2"):
        pw = _uri_password()
        if not pw:
            return None
        out = {"type": "hysteria2", "server": server, "server_port": port, "password": pw}
        obfs_obj = _build_hy2_obfs(q.get("obfs"), q.get("obfs-password"))
        if obfs_obj:
            out["obfs"] = obfs_obj
        tls = _build_tls_object(enabled=True, server_name=sni or server, insecure=insecure, alpn=alpn)
        if tls:
            out["tls"] = tls
        return make_node("hysteria2", name, server, port, out)

    if scheme == "tuic":
        uuid = unquote(parsed.username or "")
        if not uuid:
            return None
        pw = unquote(parsed.password or "") if parsed.password is not None else ""
        cc = _normalize_tuic_cc(q.get("congestion_control") or q.get("congestion-controller"))
        out = {"type": "tuic", "server": server, "server_port": port, "uuid": uuid, "congestion_control": cc}
        if pw:
            out["password"] = pw
        tls = _build_tls_object(enabled=True, server_name=sni or server, insecure=insecure, alpn=alpn)
        if tls:
            out["tls"] = tls
        return make_node("tuic", name, server, port, out)

    if scheme == "anytls":
        pw = _uri_password()
        if not pw:
            return None
        out = {"type": "anytls", "server": server, "server_port": port, "password": pw}
        tls = _build_tls_object(enabled=True, server_name=sni or server, insecure=insecure, alpn=alpn, fingerprint=fp)
        if tls:
            out["tls"] = tls
        return make_node("anytls", name, server, port, out)

    if scheme in ("socks5", "socks5h", "socks"):
        out = {"type": "socks", "server": server, "server_port": port, "version": "5"}
        u = unquote(parsed.username or "")
        if u:
            out["username"] = u
        if parsed.password is not None:
            p = unquote(parsed.password)
            if p:
                out["password"] = p
        return make_node("socks5", name, server, port, out)

    if scheme in ("http", "https"):
        out = {"type": "http", "server": server, "server_port": port}
        u = unquote(parsed.username or "")
        if u:
            out["username"] = u
        if parsed.password is not None:
            p = unquote(parsed.password)
            if p:
                out["password"] = p
        if scheme == "https":
            tls = _build_tls_object(enabled=True, server_name=sni or server, insecure=insecure)
            if tls:
                out["tls"] = tls
        return make_node("http", name, server, port, out)

    return None


def is_singbox_protocol_uri(raw_line: str) -> bool:
    low = (raw_line or "").strip().lower()
    return low.startswith(
        ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://", "anytls://")
    )


def parse_manual_node_line(raw_line: str) -> dict[str, Any] | None:
    """Parse any manual line (http/https/socks5 OR vless/vmess/ss/trojan/hy2/tuic/anytls) into a node dict."""
    trimmed = (raw_line or "").strip()
    if not trimmed or trimmed.startswith("#"):
        return None
    node = parse_uri_line(trimmed)
    if node is None:
        # Also allow compact `host:port:user:pass` or `host:port`
        from . import proxy_parser

        try:
            parsed = proxy_parser.parse_proxy_text(trimmed)
            proto = parsed["protocol"]
            host = parsed["host"].strip("[]")
            port = int(parsed["port"])
            u = parsed.get("username")
            p = parsed.get("password")
            auth = ""
            if u:
                auth = f"{quote(u, safe='')}:{quote(p or '', safe='')}@" if p is not None else f"{quote(u, safe='')}@"
            rebuilt = f"{proto}://{auth}{parsed['host']}:{port}"
            node = parse_uri_line(rebuilt)
            if node is not None and parsed.get("name"):
                node["name"] = parsed["name"]
        except Exception:  # noqa: BLE001
            return None
    if node is None:
        return None
    node["id"] = f"manual:{trimmed}"
    node["raw"] = trimmed
    node["enabled"] = True
    return node


def expand_manual_proxy_lines(raw_lines: list[str]) -> list[str]:
    """Normalize manual proxy list and expand `host:start-end` port ranges (up to 256 ports per line)."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_lines or []:
        line = str(raw or "").strip()
        if not line or line.startswith("#"):
            continue
        m = _PORT_RANGE_RE.match(line)
        if m:
            start, end = int(m.group("start")), int(m.group("end"))
            if 1 <= start <= end <= 65535 and (end - start) <= 256:
                for port in range(start, end + 1):
                    cand = f"{m.group('prefix')}{port}{m.group('suffix')}"
                    if cand not in seen:
                        seen.add(cand)
                        out.append(cand)
                continue
        if line not in seen:
            seen.add(line)
            out.append(line)
    return out


def has_session_template(raw_url: str | None) -> bool:
    s = str(raw_url or "")
    return bool(re.search(r"\{(?:session|account|rand)\}|%7b(?:session|account|rand)%7d", s, re.IGNORECASE))


def expand_template_url(raw_url: str, *, account_id: str, session_nonce: str | None = None) -> str:
    """Expand `{account}`, `{session}`, and `{rand}` placeholders in sticky/dynamic proxy URLs."""
    clean_acc = re.sub(r"[^a-zA-Z0-9_-]", "", str(account_id or "default"))[:24] or "default"
    sess = re.sub(r"[^a-zA-Z0-9_-]", "", str(session_nonce or ""))[:24] or clean_acc
    rand_tok = secrets.token_hex(4)
    out = raw_url
    for pat, repl in (
        (r"\{account\}|%7baccount%7d", clean_acc),
        (r"\{session\}|%7bsession%7d", sess),
        (r"\{rand\}|%7brand%7d", rand_tok),
    ):
        out = re.sub(pat, repl, out, flags=re.IGNORECASE)
    return out


def parse_manual_relay_outbound(raw: str, tag: str = "out_relay") -> tuple[dict[str, Any], str]:
    """Parse a manual relay URL (HTTP/HTTPS/SOCKS5 or any sing-box URI) into `(outbound, label)`."""
    text = (raw or "").strip()
    if not text:
        raise SubscriptionParseError("前置线路地址不能为空")
    if "://" not in text:
        text = f"http://{text}"
    node = parse_uri_line(text)
    if node is None:
        raise SubscriptionParseError("无法识别前置线路地址，请填写 http/https/socks5 或 vless/vmess/ss/trojan/hy2/tuic/anytls 节点")
    ob = sanitize_singbox_outbound(node["outbound"])
    ob["tag"] = tag
    label = f"[{node['protocol'].upper()}] {node['name']}"
    return ob, label


def build_landing_proxy_outbound(
    *,
    protocol: str,
    host: str,
    port: int,
    username: str | None = None,
    password: str | None = None,
    tag: str = "out_chain",
    detour: str | None = None,
) -> dict[str, Any]:
    proto = (protocol or "http").strip().lower()
    if proto in ("socks", "socks5", "socks5h"):
        ob: dict[str, Any] = {
            "type": "socks",
            "tag": tag,
            "server": host.strip("[]"),
            "server_port": int(port),
            "version": "5",
        }
    elif proto in ("http", "https"):
        ob = {
            "type": "http",
            "tag": tag,
            "server": host.strip("[]"),
            "server_port": int(port),
        }
        if proto == "https":
            ob["tls"] = {"enabled": True, "server_name": host.strip("[]")}
    else:
        raise SubscriptionParseError(f"不支持的落地代理协议：{protocol}")
    if username:
        ob["username"] = username
    if password:
        ob["password"] = password
    if detour:
        ob["detour"] = detour
    return ob


def _push_unique(nodes: list[dict[str, Any]], seen: set[str], node: dict[str, Any]) -> None:
    if is_placeholder_node(node):
        return
    if node["id"] not in seen:
        seen.add(node["id"])
        nodes.append(node)


def parse_subscription_content(raw: str) -> list[dict[str, Any]]:
    trimmed = (raw or "").lstrip("\ufeff").strip()
    if not trimmed:
        raise SubscriptionParseError("订阅内容为空")

    nodes: list[dict[str, Any]] = []
    seen: set[str] = set()

    # 1. sing-box JSON
    if trimmed.startswith("{"):
        try:
            data = json.loads(trimmed)
        except Exception:  # noqa: BLE001
            data = None
        if isinstance(data, dict) and isinstance(data.get("outbounds"), list):
            for ob in data["outbounds"]:
                if not isinstance(ob, dict):
                    continue
                lower = str(ob.get("type") or "").strip().lower()
                if lower not in SUPPORTED_SINGBOX_PROTOCOLS:
                    continue
                srv = _val_as_str(ob.get("server"))
                port = _val_as_port(ob.get("server_port"))
                if not srv or not port:
                    continue
                name = _val_as_str(ob.get("tag")) or f"{srv}:{port}"
                proto_label = "ss" if lower == "shadowsocks" else lower
                _push_unique(nodes, seen, make_node(proto_label, name, srv, port, ob))
            if nodes:
                return nodes

    # 2. Clash / Mihomo YAML
    if "proxies:" in trimmed:
        yaml_val: Any = None
        try:
            yaml_val = yaml.safe_load(trimmed)
        except Exception:  # noqa: BLE001
            # Fallback: extract only the top-level `proxies:` block
            section_lines: list[str] = []
            in_proxies = False
            for ln in trimmed.splitlines():
                stripped = ln.lstrip()
                if not in_proxies:
                    if stripped.startswith("proxies:") and not ln.startswith((" ", "\t")):
                        in_proxies = True
                        section_lines.append(ln)
                elif ln and not ln.startswith((" ", "\t", "#")):
                    break
                else:
                    section_lines.append(ln)
            if section_lines:
                try:
                    yaml_val = yaml.safe_load("\n".join(section_lines))
                except Exception:  # noqa: BLE001
                    yaml_val = None
        if isinstance(yaml_val, dict) and isinstance(yaml_val.get("proxies"), list):
            for item in yaml_val["proxies"]:
                node = convert_clash_proxy_to_node(item)
                if node:
                    _push_unique(nodes, seen, node)
            if nodes:
                return nodes

    # 3. Base64-encoded URI list or plain URI lines
    candidate_text = trimmed if "://" in trimmed else (decode_base64_flexible(trimmed) or trimmed)
    for ln in candidate_text.splitlines():
        node = parse_uri_line(ln)
        if node:
            _push_unique(nodes, seen, node)

    if not nodes:
        raise SubscriptionParseError("未能从订阅内容中解析出支持的节点（支持 Clash YAML / Base64 URI / sing-box JSON）")
    return nodes


def _fetch_sub_httpx(url: str, *, user_agent: str, trust_env: bool, verify: bool) -> list[dict[str, Any]]:
    with httpx.Client(
        timeout=httpx.Timeout(12.0, connect=6.0),
        follow_redirects=True,
        trust_env=trust_env,
        verify=verify,
        headers={"User-Agent": user_agent, "Accept": "*/*"},
    ) as client:
        resp = client.get(url)
        if resp.status_code >= 400:
            hint = resp.text.strip()[:80]
            if hint and "<" not in hint:
                raise SubscriptionParseError(f"订阅服务器返回 HTTP {resp.status_code} ({hint})")
            raise SubscriptionParseError(f"订阅服务器返回 HTTP {resp.status_code}")
        if len(resp.content) > 10 * 1024 * 1024:
            raise SubscriptionParseError("订阅内容过大（超过 10MB）")
        text = resp.content.decode("utf-8", errors="replace")
        return parse_subscription_content(text)


def _fetch_sub_curl(url: str, *, user_agent: str) -> list[dict[str, Any]]:
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    proc = subprocess.run(
        ["curl", "-sSLk", "--compressed", "--max-time", "20", "-A", user_agent, "--", url],
        capture_output=True,
        timeout=25,
        check=False,
        **kwargs,
    )
    if proc.returncode != 0 and not proc.stdout:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise SubscriptionParseError(f"curl 拉取失败：{err or proc.returncode}")
    text = proc.stdout.decode("utf-8", errors="replace")
    return parse_subscription_content(text)


def fetch_subscription_nodes(source: str) -> list[dict[str, Any]]:
    """Fetch nodes from an HTTP(S) subscription URL or parse pasted subscription/URI content directly."""
    trimmed = (source or "").strip()
    if not trimmed:
        raise SubscriptionParseError("请输入订阅链接或节点分享内容")
    if not (trimmed.startswith("http://") or trimmed.startswith("https://")):
        return parse_subscription_content(trimmed)

    last_err: Exception | None = None
    # Try system-proxy and direct with Clash/Shadowrocket/sing-box User-Agents
    for ua in SUBSCRIPTION_USER_AGENTS:
        for trust_env in (True, False):
            try:
                return _fetch_sub_httpx(trimmed, user_agent=ua, trust_env=trust_env, verify=True)
            except SubscriptionParseError as exc:
                last_err = exc
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        try:
            return _fetch_sub_httpx(trimmed, user_agent=ua, trust_env=True, verify=False)
        except Exception as exc:  # noqa: BLE001
            last_err = exc

    # Last fallback: system curl (handles some CDN TLS quirks)
    for ua in SUBSCRIPTION_USER_AGENTS[:2]:
        try:
            return _fetch_sub_curl(trimmed, user_agent=ua)
        except Exception as exc:  # noqa: BLE001
            last_err = exc

    raise SubscriptionParseError(f"拉取订阅失败：{last_err}")
