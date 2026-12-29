"""Managed sing-box sidecar runtime for multi-pool & multi-protocol routing.

Responsibilities:
  - Locate `sing-box.exe` (`MOLTSKIN_SINGBOX_BIN`, `data/bin/sing-box.exe`, or PATH)
  - Maintain one persistent sing-box process exposing local loopback `mixed`
    (HTTP + SOCKS5) inbounds for:
      * Active proxy-pool nodes (VLESS/VMess/Trojan/SS/Hysteria2/TUIC/AnyTLS/HTTP/SOCKS5)
      * Optional global front-line relay (`in_relay` -> `out_relay`)
      * Optional per-profile two-hop `detour` chains (`in_chain_<i>` -> landing -> relay)
  - Detect physical NIC interface on Windows for `bypass_tun` (avoiding double-proxy
    loops when Clash/v2rayN/WinTUN is active)
  - Run fast parallel batch speed tests using a temporary sing-box instance with
    Clash API (`/proxies/out_<i>/delay?url=...&timeout=...`)
  - Probe real exit IP / geo / purity through a temporary mixed inbound
"""

from __future__ import annotations

import atexit
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Lock
import time
from typing import Any
from urllib.parse import quote

import httpx

from . import config, sub_parser

_RUNTIME_LOCK = Lock()
_RUNTIME_PROC: subprocess.Popen | None = None
_RUNTIME_HASH: str = ""
_RUNTIME_CONFIG_PATH: Path | None = None
_RUNTIME_NODE_PORTS: dict[str, int] = {}  # key -> loopback mixed port
_RUNTIME_RELAY_PORT: int | None = None
_RUNTIME_CHAIN_PORTS: dict[str, int] = {}  # profile_id -> loopback mixed port
_RUNTIME_LAST_ERROR: str = ""

_BYPASS_CACHE_LOCK = Lock()
_BYPASS_CACHE: tuple[float, str | None] = (0.0, None)
_BYPASS_CACHE_TTL = 60.0

_VIRTUAL_TUN_TOKENS: tuple[str, ...] = (
    "wintun",
    "tun",
    "tap",
    "clash",
    "mihomo",
    "meta",
    "sing-box",
    "singbox",
    "shadowrocket",
    "tailscale",
    "wireguard",
    "zerotier",
    "openvpn",
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "loopback",
    "flclash",
    "v2ray",
    "nekoray",
)

TEST_TARGET_URLS: dict[str, tuple[str, str]] = {
    "generic": ("通用 (204)", "https://www.gstatic.com/generate_204"),
    "xiaohongshu": ("小红书", "https://www.xiaohongshu.com/"),
    "google": ("Google", "https://www.google.com/generate_204"),
    "openai": ("ChatGPT", "https://chatgpt.com/"),
    "claude": ("Claude", "https://claude.ai/"),
    "x": ("X / Twitter", "https://x.com/"),
    "tiktok": ("TikTok", "https://www.tiktok.com/"),
    "github": ("GitHub", "https://github.com/"),
}


class SingboxRuntimeError(RuntimeError):
    """Raised when sing-box binary is missing or fails to start."""


def find_singbox_binary() -> Path | None:
    env_bin = os.environ.get("MOLTSKIN_SINGBOX_BIN", "").strip()
    if env_bin:
        p = Path(env_bin).expanduser()
        if p.is_file():
            return p
    exe_name = "sing-box.exe" if sys.platform == "win32" else "sing-box"
    candidates = [
        config.DATA_DIR / "bin" / exe_name,
        config.ROOT / "data" / "bin" / exe_name,
        config.ROOT / "bin" / exe_name,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    found = shutil.which(exe_name) or shutil.which("sing-box")
    if found:
        return Path(found)
    return None


def _pick_free_port(exclude: set[int] | None = None) -> int:
    used = exclude or set()
    for _ in range(64):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
            if port not in used:
                return port
    raise SingboxRuntimeError("无法分配本机空闲端口")


def _wait_tcp_ready(port: int, proc: subprocess.Popen | None = None, timeout_sec: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.08)
    return False


def _has_ipv4_route() -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("223.5.5.5", 53))
            return True
    except OSError:
        return False


def _is_virtual_iface(text: str) -> bool:
    low = (text or "").strip().lower()
    return any(tok in low for tok in _VIRTUAL_TUN_TOKENS)


def detect_windows_bypass_interface(*, force: bool = False) -> str | None:
    """Detect the primary physical NIC when a WinTUN/Clash virtual adapter hijacks default routes."""
    if sys.platform != "win32":
        return None
    now = time.monotonic()
    with _BYPASS_CACHE_LOCK:
        ts, cached = _BYPASS_CACHE
        if not force and (now - ts) < _BYPASS_CACHE_TTL:
            return cached

    ps = (
        "$routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1') } | "
        "Sort-Object RouteMetric, InterfaceMetric; "
        "$out = @(); "
        "foreach ($r in $routes) { "
        "$a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue; "
        "if ($a) { $out += [PSCustomObject]@{ Name=$a.Name; Desc=$a.InterfaceDescription; Virtual=[bool]$a.Virtual; Gw=$r.NextHop; Prefix=$r.DestinationPrefix } } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    result: str | None = None
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            timeout=4,
            check=False,
            creationflags=0x08000000,
        )
        raw = proc.stdout.decode("utf-8", errors="replace").strip()
        if raw:
            parsed = json.loads(raw)
            items = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
            has_tun = any(
                (bool(it.get("Virtual")) or _is_virtual_iface(it.get("Name", "")) or _is_virtual_iface(it.get("Desc", "")))
                for it in items
            )
            if has_tun:
                for it in items:
                    is_virt = (
                        bool(it.get("Virtual"))
                        or _is_virtual_iface(it.get("Name", ""))
                        or _is_virtual_iface(it.get("Desc", ""))
                    )
                    if not is_virt and it.get("Name"):
                        result = str(it["Name"])
                        break
    except Exception:  # noqa: BLE001
        result = None

    with _BYPASS_CACHE_LOCK:
        _BYPASS_CACHE = (now, result)
    return result


def _resolve_domain_strategy(enable_ipv6: bool, ipv4_route: bool) -> str:
    if not ipv4_route:
        return "ipv6_only"
    return "prefer_ipv4" if enable_ipv6 else "ipv4_only"


def _build_dns_block(detour: str, enable_ipv6: bool, ipv4_route: bool) -> dict[str, Any]:
    strategy = _resolve_domain_strategy(enable_ipv6, ipv4_route)
    if ipv4_route:
        if detour == "direct":
            return {
                "servers": [{"type": "local", "tag": "direct_dns", "detour": "direct"}],
                "final": "direct_dns",
                "strategy": strategy,
            }
        return {
            "servers": [{"type": "https", "tag": "direct_dns", "server": "223.5.5.5", "detour": detour}],
            "final": "direct_dns",
            "strategy": strategy,
        }
    if detour == "direct":
        return {
            "servers": [{"type": "local", "tag": "direct_dns_v6", "detour": "direct"}],
            "final": "direct_dns_v6",
            "strategy": strategy,
        }
    return {
        "servers": [{"type": "udp", "tag": "direct_dns_v6", "server": "2400:3200::1", "detour": detour}],
        "final": "direct_dns_v6",
        "strategy": strategy,
    }


def _apply_domain_resolver(ob: dict[str, Any], dns_tag: str, strategy: str) -> None:
    ob.pop("domain_strategy", None)
    ob.setdefault("domain_resolver", {"server": dns_tag, "strategy": strategy})


def build_singbox_config(
    *,
    entries: list[tuple[int, dict[str, Any], bool]],
    relay: dict[str, Any] | None = None,
    relay_port: int | None = None,
    chained: list[tuple[int, dict[str, Any]]] | None = None,
    bypass_iface: str | None = None,
    enable_ipv6: bool = False,
) -> dict[str, Any]:
    """Build a sing-box 1.12+ JSON config.

    - `entries`: list of `(listen_port, outbound_dict, bypass_tun)`
    - `relay`: optional `{"outbound": dict, "bypass_tun": bool}`
    - `chained`: optional list of `(listen_port, {"landing_outbound": dict, "relay_override": dict|None})`
    """
    ipv4_route = _has_ipv4_route()
    strategy = _resolve_domain_strategy(enable_ipv6, ipv4_route)
    dns_tag = "direct_dns" if ipv4_route else "direct_dns_v6"
    default_resolver = {"server": dns_tag, "strategy": strategy}

    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    any_bypass = False

    for idx, (port, raw_ob, bypass_tun) in enumerate(entries):
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        inbounds.append({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": int(port),
        })
        ob = sub_parser.sanitize_singbox_outbound(raw_ob)
        ob["tag"] = out_tag
        _apply_domain_resolver(ob, dns_tag, strategy)
        if bypass_tun and bypass_iface:
            ob["bind_interface"] = bypass_iface
            any_bypass = True
        outbounds.append(ob)
        rules.append({"inbound": [in_tag], "outbound": out_tag})

    if relay and isinstance(relay.get("outbound"), dict):
        r_ob = sub_parser.sanitize_singbox_outbound(relay["outbound"])
        r_ob["tag"] = "out_relay"
        _apply_domain_resolver(r_ob, dns_tag, strategy)
        if relay.get("bypass_tun") and bypass_iface:
            r_ob["bind_interface"] = bypass_iface
            any_bypass = True
        outbounds.append(r_ob)
        if relay_port:
            inbounds.append({
                "type": "mixed",
                "tag": "in_relay",
                "listen": "127.0.0.1",
                "listen_port": int(relay_port),
            })
            rules.append({"inbound": ["in_relay"], "outbound": "out_relay"})

    for idx, (port, spec) in enumerate(chained or []):
        override = spec.get("relay_override")
        if isinstance(override, dict) and isinstance(override.get("outbound"), dict):
            detour_tag = f"out_relay_chain_{idx}"
            ov_ob = sub_parser.sanitize_singbox_outbound(override["outbound"])
            ov_ob["tag"] = detour_tag
            _apply_domain_resolver(ov_ob, dns_tag, strategy)
            if override.get("bypass_tun") and bypass_iface:
                ov_ob["bind_interface"] = bypass_iface
                any_bypass = True
            outbounds.append(ov_ob)
        elif relay and isinstance(relay.get("outbound"), dict):
            detour_tag = "out_relay"
        else:
            continue

        in_tag = f"in_chain_{idx}"
        out_tag = f"out_chain_{idx}"
        land_ob = sub_parser.sanitize_singbox_outbound(spec["landing_outbound"])
        land_ob["tag"] = out_tag
        land_ob["detour"] = detour_tag
        _apply_domain_resolver(land_ob, dns_tag, strategy)
        inbounds.append({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": int(port),
        })
        outbounds.append(land_ob)
        rules.append({"inbound": [in_tag], "outbound": out_tag})

    outbounds.append({
        "type": "direct",
        "tag": "direct",
        "domain_resolver": default_resolver,
    })
    if any_bypass and bypass_iface:
        outbounds.append({
            "type": "direct",
            "tag": "direct_bypass",
            "bind_interface": bypass_iface,
            "domain_resolver": default_resolver,
        })

    dns_block = _build_dns_block("direct_bypass" if (any_bypass and bypass_iface) else "direct", enable_ipv6, ipv4_route)
    return {
        "log": {"level": "error"},
        "dns": dns_block,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "default_domain_resolver": default_resolver,
            "rules": rules,
            "final": "direct",
        },
    }


def _terminate_proc(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
    except Exception:  # noqa: BLE001
        pass


def stop_runtime() -> None:
    global _RUNTIME_PROC, _RUNTIME_HASH, _RUNTIME_NODE_PORTS, _RUNTIME_RELAY_PORT, _RUNTIME_CHAIN_PORTS
    with _RUNTIME_LOCK:
        _terminate_proc(_RUNTIME_PROC)
        _RUNTIME_PROC = None
        _RUNTIME_HASH = ""
        _RUNTIME_NODE_PORTS = {}
        _RUNTIME_RELAY_PORT = None
        _RUNTIME_CHAIN_PORTS = {}


atexit.register(stop_runtime)


def runtime_status() -> dict[str, Any]:
    binary = find_singbox_binary()
    with _RUNTIME_LOCK:
        alive = bool(_RUNTIME_PROC is not None and _RUNTIME_PROC.poll() is None)
        return {
            "binary_found": binary is not None,
            "binary_path": str(binary) if binary else "",
            "running": alive,
            "active_node_ports": len(_RUNTIME_NODE_PORTS),
            "active_chain_ports": len(_RUNTIME_CHAIN_PORTS),
            "relay_port": _RUNTIME_RELAY_PORT,
            "last_error": _RUNTIME_LAST_ERROR,
        }


def sync_runtime(
    *,
    node_specs: dict[str, tuple[dict[str, Any], bool]],
    relay: dict[str, Any] | None = None,
    chained_specs: dict[str, dict[str, Any]] | None = None,
    enable_ipv6: bool = False,
) -> dict[str, Any]:
    """Ensure the persistent sing-box process matches the desired active nodes, relay, and chains."""
    global _RUNTIME_PROC, _RUNTIME_HASH, _RUNTIME_CONFIG_PATH
    global _RUNTIME_NODE_PORTS, _RUNTIME_RELAY_PORT, _RUNTIME_CHAIN_PORTS, _RUNTIME_LAST_ERROR

    chained_specs = chained_specs or {}
    if not node_specs and not relay and not chained_specs:
        stop_runtime()
        return {"node_ports": {}, "relay_port": None, "chain_ports": {}}

    binary = find_singbox_binary()
    if binary is None:
        msg = "未找到 sing-box 可执行文件（请将 sing-box.exe 放入 data/bin/sing-box.exe）"
        with _RUNTIME_LOCK:
            _RUNTIME_LAST_ERROR = msg
        raise SingboxRuntimeError(msg)

    any_wants_bypass = any(bp for _, bp in node_specs.values()) or bool(relay and relay.get("bypass_tun")) or any(
        bool((spec.get("relay_override") or {}).get("bypass_tun")) for spec in chained_specs.values()
    )
    bypass_iface = detect_windows_bypass_interface() if any_wants_bypass else None

    with _RUNTIME_LOCK:
        # Preserve already-allocated ports when possible so running Chromium tabs don't drop
        used_ports: set[int] = set()
        new_node_ports: dict[str, int] = {}
        for key in sorted(node_specs.keys()):
            prev_p = _RUNTIME_NODE_PORTS.get(key)
            if prev_p and prev_p not in used_ports:
                new_node_ports[key] = prev_p
            else:
                new_node_ports[key] = _pick_free_port(used_ports)
            used_ports.add(new_node_ports[key])

        new_relay_port: int | None = None
        if relay:
            if _RUNTIME_RELAY_PORT and _RUNTIME_RELAY_PORT not in used_ports:
                new_relay_port = _RUNTIME_RELAY_PORT
            else:
                new_relay_port = _pick_free_port(used_ports)
            used_ports.add(new_relay_port)

        new_chain_ports: dict[str, int] = {}
        for pid in sorted(chained_specs.keys()):
            prev_p = _RUNTIME_CHAIN_PORTS.get(pid)
            if prev_p and prev_p not in used_ports:
                new_chain_ports[pid] = prev_p
            else:
                new_chain_ports[pid] = _pick_free_port(used_ports)
            used_ports.add(new_chain_ports[pid])

        entries = [(new_node_ports[k], node_specs[k][0], node_specs[k][1]) for k in sorted(node_specs.keys())]
        chained = [(new_chain_ports[pid], chained_specs[pid]) for pid in sorted(chained_specs.keys())]

        cfg = build_singbox_config(
            entries=entries,
            relay=relay,
            relay_port=new_relay_port,
            chained=chained,
            bypass_iface=bypass_iface,
            enable_ipv6=enable_ipv6,
        )
        cfg_json = json.dumps(cfg, ensure_ascii=False, sort_keys=True, indent=2)
        cfg_hash = hashlib.sha256(cfg_json.encode("utf-8")).hexdigest()

        if _RUNTIME_PROC is not None and _RUNTIME_PROC.poll() is None and cfg_hash == _RUNTIME_HASH:
            return {
                "node_ports": dict(_RUNTIME_NODE_PORTS),
                "relay_port": _RUNTIME_RELAY_PORT,
                "chain_ports": dict(_RUNTIME_CHAIN_PORTS),
            }

        # Restart sing-box with new config
        _terminate_proc(_RUNTIME_PROC)
        _RUNTIME_PROC = None

        config.RUN_DIR.mkdir(parents=True, exist_ok=True)
        cfg_path = config.RUN_DIR / "singbox-runtime.json"
        log_path = config.RUN_DIR / "singbox-runtime.log"
        cfg_path.write_text(cfg_json, encoding="utf-8")

        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW

        log_fh = open(log_path, "wb")
        try:
            proc = subprocess.Popen(
                [str(binary), "run", "-c", str(cfg_path)],
                stderr=log_fh,
                **popen_kwargs,
            )
        finally:
            log_fh.close()

        probe_port = (
            next(iter(new_node_ports.values()), None)
            or new_relay_port
            or next(iter(new_chain_ports.values()), None)
        )
        ready = True if probe_port is None else _wait_tcp_ready(probe_port, proc=proc, timeout_sec=6.0)
        if not ready:
            _terminate_proc(proc)
            stderr_tail = ""
            try:
                stderr_tail = log_path.read_text(encoding="utf-8", errors="replace").strip()[-400:]
            except OSError:
                pass
            _RUNTIME_LAST_ERROR = stderr_tail or "sing-box 启动失败"
            raise SingboxRuntimeError(f"sing-box 启动失败：{stderr_tail or '端口未就绪'}")

        _RUNTIME_PROC = proc
        _RUNTIME_HASH = cfg_hash
        _RUNTIME_CONFIG_PATH = cfg_path
        _RUNTIME_NODE_PORTS = new_node_ports
        _RUNTIME_RELAY_PORT = new_relay_port
        _RUNTIME_CHAIN_PORTS = new_chain_ports
        _RUNTIME_LAST_ERROR = ""
        return {
            "node_ports": dict(_RUNTIME_NODE_PORTS),
            "relay_port": _RUNTIME_RELAY_PORT,
            "chain_ports": dict(_RUNTIME_CHAIN_PORTS),
        }


def get_node_port(key: str) -> int | None:
    with _RUNTIME_LOCK:
        if _RUNTIME_PROC is None or _RUNTIME_PROC.poll() is not None:
            return None
        return _RUNTIME_NODE_PORTS.get(key)


def get_chain_port(profile_id: str) -> int | None:
    with _RUNTIME_LOCK:
        if _RUNTIME_PROC is None or _RUNTIME_PROC.poll() is not None:
            return None
        return _RUNTIME_CHAIN_PORTS.get(profile_id)


def get_relay_port() -> int | None:
    with _RUNTIME_LOCK:
        if _RUNTIME_PROC is None or _RUNTIME_PROC.poll() is not None:
            return None
        return _RUNTIME_RELAY_PORT


def test_nodes_batch(
    nodes: list[dict[str, Any]],
    *,
    target_key: str = "generic",
    bypass_tun: bool = True,
    enable_ipv6: bool = False,
    timeout_ms: int = 7000,
) -> list[dict[str, Any]]:
    """Fast parallel latency test for a list of nodes via a temporary sing-box Clash API instance."""
    if not nodes:
        return []
    binary = find_singbox_binary()
    if binary is None:
        raise SingboxRuntimeError("未找到 sing-box 可执行文件（data/bin/sing-box.exe）")

    _, target_url = TEST_TARGET_URLS.get(target_key, TEST_TARGET_URLS["generic"])
    bypass_iface = detect_windows_bypass_interface() if bypass_tun else None
    clash_port = _pick_free_port()

    ipv4_route = _has_ipv4_route()
    strategy = _resolve_domain_strategy(enable_ipv6, ipv4_route)
    dns_tag = "direct_dns" if ipv4_route else "direct_dns_v6"
    default_resolver = {"server": dns_tag, "strategy": strategy}

    outbounds: list[dict[str, Any]] = []
    for idx, node in enumerate(nodes):
        ob = sub_parser.sanitize_singbox_outbound(node["outbound"])
        ob["tag"] = f"out_{idx}"
        _apply_domain_resolver(ob, dns_tag, strategy)
        if bypass_iface:
            ob["bind_interface"] = bypass_iface
        outbounds.append(ob)

    outbounds.append({"type": "direct", "tag": "direct", "domain_resolver": default_resolver})
    if bypass_iface:
        outbounds.append({
            "type": "direct",
            "tag": "direct_bypass",
            "bind_interface": bypass_iface,
            "domain_resolver": default_resolver,
        })

    route_block: dict[str, Any] = {
        "default_domain_resolver": default_resolver,
        "final": "direct",
    }
    if bypass_iface:
        route_block["default_interface"] = bypass_iface

    cfg = {
        "log": {"level": "error"},
        "dns": _build_dns_block("direct_bypass" if bypass_iface else "direct", enable_ipv6, ipv4_route),
        "inbounds": [],
        "outbounds": outbounds,
        "route": route_block,
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{clash_port}",
            }
        },
    }

    with tempfile.TemporaryDirectory(prefix="moltskin_sb_test_") as tmp_dir:
        cfg_path = Path(tmp_dir) / "test.json"
        err_path = Path(tmp_dir) / "err.log"
        cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

        popen_kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL}
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = 0x08000000

        with open(err_path, "wb") as err_fh:
            proc = subprocess.Popen([str(binary), "run", "-c", str(cfg_path)], stderr=err_fh, **popen_kwargs)
        try:
            if not _wait_tcp_ready(clash_port, proc=proc, timeout_sec=6.0):
                stderr_hint = err_path.read_text(encoding="utf-8", errors="replace").strip()[-300:]
                raise SingboxRuntimeError(f"测速引擎启动失败：{stderr_hint or '端口未就绪'}")

            def _probe_one(idx: int, node: dict[str, Any]) -> dict[str, Any]:
                tag = f"out_{idx}"
                q_url = quote(target_url, safe="")
                api_url = f"http://127.0.0.1:{clash_port}/proxies/{tag}/delay?url={q_url}&timeout={int(timeout_ms)}"
                try:
                    with httpx.Client(timeout=httpx.Timeout((timeout_ms / 1000.0) + 2.5), trust_env=False) as client:
                        resp = client.get(api_url)
                    if resp.status_code == 200:
                        data = resp.json()
                        delay = int(data.get("delay") or 0)
                        if delay > 0:
                            return {
                                "id": node["id"],
                                "name": node.get("name", ""),
                                "protocol": node.get("protocol", ""),
                                "ok": True,
                                "latency_ms": delay,
                                "message": f"{delay}ms",
                            }
                    try:
                        msg = str(resp.json().get("message") or resp.text).strip()
                    except Exception:  # noqa: BLE001
                        msg = f"HTTP {resp.status_code}"
                    return {
                        "id": node["id"],
                        "name": node.get("name", ""),
                        "protocol": node.get("protocol", ""),
                        "ok": False,
                        "latency_ms": 0,
                        "message": msg[:120] or "连接超时",
                    }
                except Exception as exc:  # noqa: BLE001
                    return {
                        "id": node["id"],
                        "name": node.get("name", ""),
                        "protocol": node.get("protocol", ""),
                        "ok": False,
                        "latency_ms": 0,
                        "message": str(exc)[:120] or "超时",
                    }

            results_by_idx: dict[int, dict[str, Any]] = {}
            max_workers = min(12, max(1, len(nodes)))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futs = {pool.submit(_probe_one, idx, n): idx for idx, n in enumerate(nodes)}
                for fut in as_completed(futs):
                    idx = futs[fut]
                    results_by_idx[idx] = fut.result()
            return [results_by_idx[i] for i in range(len(nodes))]
        finally:
            _terminate_proc(proc)


def probe_outbound_exit_ip(
    outbound: dict[str, Any],
    *,
    relay_spec: dict[str, Any] | None = None,
    bypass_tun: bool = True,
    enable_ipv6: bool = False,
    channel: str = "ipinfo",
    exclude_profile_id: str | None = None,
) -> dict[str, Any]:
    """Spin up a temporary sing-box mixed inbound for a single outbound (or 2-hop chain) and probe real exit IP."""
    from . import proxy_checker

    binary = find_singbox_binary()
    if binary is None:
        raise SingboxRuntimeError("未找到 sing-box 可执行文件（data/bin/sing-box.exe）")

    bypass_iface = detect_windows_bypass_interface() if bypass_tun else None
    port = _pick_free_port()
    if relay_spec:
        cfg = build_singbox_config(
            entries=[],
            relay=relay_spec,
            relay_port=None,
            chained=[(port, {"landing_outbound": outbound, "relay_override": None})],
            bypass_iface=bypass_iface,
            enable_ipv6=enable_ipv6,
        )
    else:
        cfg = build_singbox_config(
            entries=[(port, outbound, bypass_tun)],
            bypass_iface=bypass_iface,
            enable_ipv6=enable_ipv6,
        )

    with tempfile.TemporaryDirectory(prefix="moltskin_sb_probe_") as tmp_dir:
        cfg_path = Path(tmp_dir) / "probe.json"
        err_path = Path(tmp_dir) / "err.log"
        cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

        popen_kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL}
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = 0x08000000

        with open(err_path, "wb") as err_fh:
            proc = subprocess.Popen([str(binary), "run", "-c", str(cfg_path)], stderr=err_fh, **popen_kwargs)
        try:
            if not _wait_tcp_ready(port, proc=proc, timeout_sec=5.0):
                stderr_hint = err_path.read_text(encoding="utf-8", errors="replace").strip()[-300:]
                return {
                    "status": "failed",
                    "error": f"sing-box 探针启动失败：{stderr_hint or '端口未就绪'}",
                }
            res = proxy_checker.probe_proxy(
                protocol="http",
                host="127.0.0.1",
                port=port,
                username=None,
                password=None,
                channel=channel,
                relay_mode="off",
                exclude_profile_id=exclude_profile_id,
            )
            return res
        finally:
            _terminate_proc(proc)
