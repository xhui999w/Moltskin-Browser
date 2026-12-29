"""DieHao-style Router Proxy Pools (many-to-many binding) & global front-line relay store.

Self-contained tables (`proxy_pools`, `profile_proxy_pool_bindings`) auto-migrated
inside `moltskin.db`, keeping upstream tables untouched for clean fork syncing.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from threading import Lock
from typing import Any

from . import config, db, singbox_runtime, sub_parser
from .secret_store import decrypt, encrypt

_INIT_LOCK = Lock()
_INITIALIZED_DBS: set[str] = set()

_RELAY_SETTING_KEY = "diehao_relay_config"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS proxy_pools (
  id                      TEXT PRIMARY KEY,
  name                    TEXT NOT NULL,
  subscription_url        TEXT NOT NULL DEFAULT '',
  node_filter             TEXT NOT NULL DEFAULT '',
  subscription_nodes_json TEXT NOT NULL DEFAULT '[]',
  manual_proxies_json     TEXT NOT NULL DEFAULT '[]',
  timezone                TEXT NOT NULL DEFAULT '',
  bypass_tun              INTEGER NOT NULL DEFAULT 1,
  dynamic_rotating        INTEGER NOT NULL DEFAULT 0,
  node_cache_json         TEXT NOT NULL DEFAULT '{}',
  subscription_updated_at TEXT,
  created_at              TEXT NOT NULL,
  updated_at              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profile_proxy_pool_bindings (
  profile_id        TEXT PRIMARY KEY,
  pool_id           TEXT,
  node_id           TEXT,
  session_nonce     TEXT,
  via_relay         INTEGER NOT NULL DEFAULT 0,
  relay_url         TEXT NOT NULL DEFAULT '',
  skip_system_proxy INTEGER NOT NULL DEFAULT 0,
  updated_at        TEXT NOT NULL
);
"""


def ensure_tables(conn: sqlite3.Connection | None = None) -> None:
    if conn is not None:
        conn.executescript(_SCHEMA_SQL)
        return
    db_key = str(getattr(config, "DB_PATH", config.DATA_DIR / "moltskin.db"))
    with _INIT_LOCK:
        if db_key in _INITIALIZED_DBS:
            return
        with db.session() as c:
            c.executescript(_SCHEMA_SQL)
        _INITIALIZED_DBS.add(db_key)


def _new_pool_id() -> str:
    return f"pp_{secrets.token_hex(6)}"


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if not raw or not isinstance(raw, str):
        return default
    try:
        val = json.loads(raw)
        return val if type(val) is type(default) else default
    except Exception:  # noqa: BLE001
        return default


def _decrypt_optional(raw: str | None) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if "://" in text:
        return text
    try:
        return (decrypt(text) or "").strip()
    except Exception:  # noqa: BLE001
        return ""


def _encrypt_optional(raw: str | None) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    return encrypt(text) or ""


def serialize_pool(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    sub_nodes = _safe_json_loads(row["subscription_nodes_json"], [])
    manual_proxies = _safe_json_loads(row["manual_proxies_json"], [])
    node_cache = _safe_json_loads(row["node_cache_json"], {})
    return {
        "id": row["id"],
        "name": row["name"],
        "subscription_url": row["subscription_url"] or "",
        "node_filter": row["node_filter"] or "",
        "subscription_nodes": sub_nodes,
        "proxies": manual_proxies,
        "timezone": row["timezone"] or "",
        "bypass_tun": bool(row["bypass_tun"]),
        "dynamic_rotating": bool(row["dynamic_rotating"]),
        "node_cache": node_cache,
        "subscription_updated_at": row["subscription_updated_at"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def list_pools() -> list[dict[str, Any]]:
    ensure_tables()
    with db.session() as conn:
        rows = conn.execute("SELECT * FROM proxy_pools ORDER BY created_at ASC").fetchall()
    return [serialize_pool(r) for r in rows]


def get_pool(pool_id: str) -> dict[str, Any] | None:
    if not pool_id:
        return None
    ensure_tables()
    with db.session() as conn:
        row = conn.execute("SELECT * FROM proxy_pools WHERE id=?", (pool_id,)).fetchone()
    return serialize_pool(row) if row else None


def get_relay_config(*, include_secret: bool = True) -> dict[str, Any]:
    ensure_tables()
    raw = db.get_setting(_RELAY_SETTING_KEY, None)
    cfg = raw if isinstance(raw, dict) else _safe_json_loads(raw, {})
    manual_url = _decrypt_optional(cfg.get("manual_url_enc") or cfg.get("manual_url"))
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "pool_id": str(cfg.get("pool_id") or "").strip(),
        "node_id": str(cfg.get("node_id") or "").strip(),
        "manual_url": manual_url if include_secret else ("••••••" if manual_url else ""),
        "has_manual_url": bool(manual_url),
        "bypass_tun": bool(cfg.get("bypass_tun", True)),
        "enable_ipv6": bool(cfg.get("enable_ipv6", False)),
    }


def save_relay_config(payload: dict[str, Any]) -> dict[str, Any]:
    ensure_tables()
    enabled = bool(payload.get("enabled", False))
    pool_id = str(payload.get("pool_id") or "").strip()
    node_id = str(payload.get("node_id") or "").strip()
    manual_url = str(payload.get("manual_url") or "").strip()
    bypass_tun = bool(payload.get("bypass_tun", True))
    enable_ipv6 = bool(payload.get("enable_ipv6", False))

    if enabled:
        if pool_id:
            pool = get_pool(pool_id)
            if pool is None:
                raise ValueError("所选前置中转代理池不存在")
            if not build_pool_nodes(pool):
                raise ValueError("所选前置中转代理池中没有可用节点")
        elif manual_url:
            # Validate manual relay syntax immediately
            sub_parser.parse_manual_relay_outbound(manual_url, tag="out_relay")
        else:
            raise ValueError("启用全局前置线路代理时，请选择中转代理池或填写前置节点地址")
    elif manual_url:
        sub_parser.parse_manual_relay_outbound(manual_url, tag="out_relay")

    stored = {
        "enabled": enabled,
        "pool_id": pool_id,
        "node_id": node_id if pool_id else "",
        "manual_url_enc": _encrypt_optional(manual_url) if not pool_id else "",
        "bypass_tun": bypass_tun,
        "enable_ipv6": enable_ipv6,
    }
    db.set_setting(_RELAY_SETTING_KEY, stored)
    sync_runtime_from_db(best_effort=True)
    return get_relay_config(include_secret=True)


def build_pool_nodes(pool: dict[str, Any]) -> list[dict[str, Any]]:
    """Return all enabled selectable nodes (subscription + manual) for a pool."""
    nodes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for n in pool.get("subscription_nodes") or []:
        if not isinstance(n, dict) or not n.get("enabled", True):
            continue
        nid = str(n.get("id") or "").strip()
        if not nid or nid in seen or not isinstance(n.get("outbound"), dict):
            continue
        seen.add(nid)
        nodes.append({
            "id": nid,
            "name": str(n.get("name") or f"{n.get('server')}:{n.get('port')}"),
            "protocol": str(n.get("protocol") or "proxy").lower(),
            "server": str(n.get("server") or ""),
            "port": int(n.get("port") or 0),
            "outbound": n["outbound"],
            "source": "sub",
            "raw": "",
        })

    for raw_line in sub_parser.expand_manual_proxy_lines(pool.get("proxies") or []):
        parsed = sub_parser.parse_manual_node_line(raw_line)
        if not parsed:
            continue
        nid = parsed["id"]
        if nid in seen:
            continue
        seen.add(nid)
        parsed["source"] = "manual"
        nodes.append(parsed)
    return nodes


def _pick_auto_node(profile_id: str, nodes: list[dict[str, Any]]) -> dict[str, Any]:
    digest = hashlib.sha256(profile_id.encode("utf-8")).digest()
    idx = int.from_bytes(digest[:4], "big") % len(nodes)
    return nodes[idx]


def list_bindings_raw() -> dict[str, dict[str, Any]]:
    ensure_tables()
    with db.session() as conn:
        rows = conn.execute("SELECT * FROM profile_proxy_pool_bindings").fetchall()
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        out[r["profile_id"]] = {
            "profile_id": r["profile_id"],
            "pool_id": r["pool_id"] or "",
            "node_id": r["node_id"] or "",
            "session_nonce": r["session_nonce"] or "",
            "via_relay": bool(r["via_relay"]),
            "relay_url": _decrypt_optional(r["relay_url"]),
            "skip_system_proxy": bool(r["skip_system_proxy"]),
            "updated_at": r["updated_at"],
        }
    return out


def get_binding(profile_id: str) -> dict[str, Any] | None:
    if not profile_id:
        return None
    ensure_tables()
    with db.session() as conn:
        r = conn.execute(
            "SELECT * FROM profile_proxy_pool_bindings WHERE profile_id=?",
            (profile_id,),
        ).fetchone()
    if r is None:
        return None
    return {
        "profile_id": r["profile_id"],
        "pool_id": r["pool_id"] or "",
        "node_id": r["node_id"] or "",
        "session_nonce": r["session_nonce"] or "",
        "via_relay": bool(r["via_relay"]),
        "relay_url": _decrypt_optional(r["relay_url"]),
        "skip_system_proxy": bool(r["skip_system_proxy"]),
        "updated_at": r["updated_at"],
    }


def get_profile_binding_summary(profile_id: str) -> dict[str, Any] | None:
    binding = get_binding(profile_id)
    if not binding:
        return None
    pool_id = binding["pool_id"]
    if not pool_id and not binding["via_relay"] and not binding["skip_system_proxy"]:
        return None

    summary: dict[str, Any] = {
        "pool_id": pool_id,
        "pool_name": "",
        "node_id": binding["node_id"],
        "node_name": "",
        "node_protocol": "",
        "auto_assigned": False,
        "dynamic_rotating": False,
        "has_session_template": False,
        "exit_ip": "",
        "country": "",
        "timezone": "",
        "latency_ms": None,
        "via_relay": binding["via_relay"],
        "relay_url": binding["relay_url"],
        "skip_system_proxy": binding["skip_system_proxy"],
    }
    if pool_id:
        pool = get_pool(pool_id)
        if pool:
            summary["pool_name"] = pool["name"]
            summary["dynamic_rotating"] = pool["dynamic_rotating"]
            nodes = build_pool_nodes(pool)
            node = None
            if binding["node_id"]:
                node = next((n for n in nodes if n["id"] == binding["node_id"]), None)
            elif nodes:
                node = _pick_auto_node(profile_id, nodes)
                summary["auto_assigned"] = True
            if node:
                summary["node_name"] = node["name"]
                summary["node_protocol"] = node["protocol"]
                summary["has_session_template"] = sub_parser.has_session_template(node.get("raw") or "")
                cached = (pool.get("node_cache") or {}).get(node["id"]) or {}
                summary["exit_ip"] = str(cached.get("exit_ip") or "")
                summary["country"] = str(cached.get("country") or "")
                summary["timezone"] = str(cached.get("timezone") or pool.get("timezone") or "")
                if cached.get("latency_ms") is not None:
                    summary["latency_ms"] = cached.get("latency_ms")
            else:
                summary["node_name"] = "节点不可用"
    return summary


def save_pool(
    *,
    pool_id: str | None,
    name: str,
    subscription_url: str = "",
    node_filter: str = "",
    subscription_nodes: list[dict[str, Any]] | None = None,
    proxies: list[str] | None = None,
    timezone: str = "",
    bypass_tun: bool = True,
    dynamic_rotating: bool = False,
    subscription_updated_at: str | None = None,
    profile_bindings: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    ensure_tables()
    clean_name = (name or "").strip()[:48]
    if not clean_name:
        raise ValueError("代理池名称不能为空")

    clean_manual = sub_parser.expand_manual_proxy_lines(proxies or [])
    for line in clean_manual:
        if sub_parser.parse_manual_node_line(line) is None:
            raise ValueError(f"无法识别手动节点：{line[:80]}")

    clean_sub_nodes: list[dict[str, Any]] = []
    seen_sub: set[str] = set()
    for n in subscription_nodes or []:
        if not isinstance(n, dict) or not isinstance(n.get("outbound"), dict):
            continue
        nid = str(n.get("id") or "").strip()
        if not nid or nid in seen_sub:
            continue
        seen_sub.add(nid)
        clean_sub_nodes.append({
            "id": nid,
            "name": str(n.get("name") or f"{n.get('server')}:{n.get('port')}")[:120],
            "protocol": str(n.get("protocol") or "proxy").lower(),
            "server": str(n.get("server") or ""),
            "port": int(n.get("port") or 0),
            "outbound": sub_parser.sanitize_singbox_outbound(n["outbound"]),
            "enabled": bool(n.get("enabled", True)),
        })

    ts = db.now()
    with db.session() as conn:
        existing = conn.execute("SELECT * FROM proxy_pools WHERE id=?", (pool_id,)).fetchone() if pool_id else None
        if existing:
            pid = existing["id"]
            sub_ts = subscription_updated_at if subscription_updated_at is not None else existing["subscription_updated_at"]
            conn.execute(
                """
                UPDATE proxy_pools
                SET name=?, subscription_url=?, node_filter=?, subscription_nodes_json=?,
                    manual_proxies_json=?, timezone=?, bypass_tun=?, dynamic_rotating=?,
                    subscription_updated_at=?, updated_at=?
                WHERE id=?
                """,
                (
                    clean_name,
                    (subscription_url or "").strip()[:2048],
                    (node_filter or "").strip()[:120],
                    json.dumps(clean_sub_nodes, ensure_ascii=False),
                    json.dumps(clean_manual, ensure_ascii=False),
                    (timezone or "").strip()[:64],
                    int(bool(bypass_tun)),
                    int(bool(dynamic_rotating)),
                    sub_ts,
                    ts,
                    pid,
                ),
            )
        else:
            pid = _new_pool_id()
            sub_ts = subscription_updated_at or (ts if clean_sub_nodes else None)
            conn.execute(
                """
                INSERT INTO proxy_pools(
                  id, name, subscription_url, node_filter, subscription_nodes_json,
                  manual_proxies_json, timezone, bypass_tun, dynamic_rotating,
                  node_cache_json, subscription_updated_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, ?)
                """,
                (
                    pid,
                    clean_name,
                    (subscription_url or "").strip()[:2048],
                    (node_filter or "").strip()[:120],
                    json.dumps(clean_sub_nodes, ensure_ascii=False),
                    json.dumps(clean_manual, ensure_ascii=False),
                    (timezone or "").strip()[:64],
                    int(bool(bypass_tun)),
                    int(bool(dynamic_rotating)),
                    sub_ts,
                    ts,
                    ts,
                ),
            )

        # Apply many-to-many profile bindings from DieHao right column if provided
        if profile_bindings is not None:
            desired_map: dict[str, str] = {}
            for item in profile_bindings:
                if not isinstance(item, dict):
                    continue
                prof_id = str(item.get("profile_id") or "").strip()
                if not prof_id:
                    continue
                desired_map[prof_id] = str(item.get("node_id") or "").strip()

            # Unbind profiles previously bound to THIS pool that were unchecked
            prev_rows = conn.execute(
                "SELECT profile_id FROM profile_proxy_pool_bindings WHERE pool_id=?",
                (pid,),
            ).fetchall()
            for pr in prev_rows:
                if pr["profile_id"] not in desired_map:
                    conn.execute(
                        "DELETE FROM profile_proxy_pool_bindings WHERE profile_id=? AND pool_id=?",
                        (pr["profile_id"], pid),
                    )

            # Upsert selected profiles to this pool (and clear legacy proxy_id so UI & launch stay unambiguous)
            for prof_id, node_id in desired_map.items():
                conn.execute(
                    """
                    INSERT INTO profile_proxy_pool_bindings(
                      profile_id, pool_id, node_id, session_nonce, via_relay, relay_url, skip_system_proxy, updated_at
                    ) VALUES (?, ?, ?, NULL, 0, '', 0, ?)
                    ON CONFLICT(profile_id) DO UPDATE SET
                      pool_id=excluded.pool_id,
                      node_id=excluded.node_id,
                      via_relay=0,
                      relay_url='',
                      skip_system_proxy=0,
                      updated_at=excluded.updated_at
                    """,
                    (prof_id, pid, node_id, ts),
                )
                conn.execute("UPDATE profiles SET proxy_id=NULL, updated_at=? WHERE id=?", (ts, prof_id))
                if (timezone or "").strip():
                    conn.execute(
                        "UPDATE profiles SET browser_timezone=?, updated_at=? WHERE id=? AND COALESCE(browser_timezone, '')=''",
                        (timezone.strip()[:64], ts, prof_id),
                    )

    sync_runtime_from_db(best_effort=True)
    return get_pool(pid)  # type: ignore[return-value]


def delete_pool(pool_id: str) -> None:
    ensure_tables()
    with db.session() as conn:
        row = conn.execute("SELECT id FROM proxy_pools WHERE id=?", (pool_id,)).fetchone()
        if row is None:
            raise KeyError("代理池不存在")
        conn.execute("DELETE FROM profile_proxy_pool_bindings WHERE pool_id=?", (pool_id,))
        conn.execute("DELETE FROM proxy_pools WHERE id=?", (pool_id,))
    relay = get_relay_config(include_secret=True)
    if relay.get("pool_id") == pool_id:
        relay["enabled"] = False
        relay["pool_id"] = ""
        relay["node_id"] = ""
        save_relay_config(relay)
    else:
        sync_runtime_from_db(best_effort=True)


def update_node_cache(pool_id: str, updates: dict[str, dict[str, Any]]) -> None:
    if not pool_id or not updates:
        return
    ensure_tables()
    with db.session() as conn:
        row = conn.execute("SELECT node_cache_json FROM proxy_pools WHERE id=?", (pool_id,)).fetchone()
        if row is None:
            return
        cache = _safe_json_loads(row["node_cache_json"], {})
        for nid, data in updates.items():
            prev = cache.get(nid) if isinstance(cache.get(nid), dict) else {}
            prev.update(data)
            cache[nid] = prev
        conn.execute(
            "UPDATE proxy_pools SET node_cache_json=?, updated_at=? WHERE id=?",
            (json.dumps(cache, ensure_ascii=False), db.now(), pool_id),
        )


def set_profile_binding(
    profile_id: str,
    *,
    pool_id: str | None = None,
    node_id: str | None = None,
    via_relay: bool = False,
    relay_url: str | None = None,
    skip_system_proxy: bool = False,
) -> dict[str, Any] | None:
    ensure_tables()
    clean_pool = (pool_id or "").strip()
    clean_node = (node_id or "").strip() if clean_pool else ""
    clean_relay = (relay_url or "").strip() if (via_relay and not clean_pool) else ""
    if clean_relay:
        sub_parser.parse_manual_relay_outbound(clean_relay, tag="out_relay_check")

    pool_tz = ""
    if clean_pool:
        pool = get_pool(clean_pool)
        if pool is None:
            raise ValueError("所选代理池不存在")
        pool_tz = pool.get("timezone") or ""

    ts = db.now()
    with db.session() as conn:
        if not clean_pool and not via_relay and not skip_system_proxy:
            conn.execute("DELETE FROM profile_proxy_pool_bindings WHERE profile_id=?", (profile_id,))
        else:
            conn.execute(
                """
                INSERT INTO profile_proxy_pool_bindings(
                  profile_id, pool_id, node_id, session_nonce, via_relay, relay_url, skip_system_proxy, updated_at
                ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?)
                ON CONFLICT(profile_id) DO UPDATE SET
                  pool_id=excluded.pool_id,
                  node_id=excluded.node_id,
                  via_relay=excluded.via_relay,
                  relay_url=excluded.relay_url,
                  skip_system_proxy=excluded.skip_system_proxy,
                  updated_at=excluded.updated_at
                """,
                (
                    profile_id,
                    clean_pool or None,
                    clean_node or None,
                    int(bool(via_relay and not clean_pool)),
                    _encrypt_optional(clean_relay),
                    int(bool(skip_system_proxy and not clean_pool and not via_relay)),
                    ts,
                ),
            )
            if clean_pool:
                conn.execute("UPDATE profiles SET proxy_id=NULL, updated_at=? WHERE id=?", (ts, profile_id))
                if pool_tz:
                    conn.execute(
                        "UPDATE profiles SET browser_timezone=?, updated_at=? WHERE id=? AND COALESCE(browser_timezone, '')=''",
                        (pool_tz, ts, profile_id),
                    )
    sync_runtime_from_db(best_effort=True)
    return get_profile_binding_summary(profile_id)


def clear_profile_pool_binding(profile_id: str) -> None:
    """Clear only pool assignment (called when user switches profile to direct or legacy single proxy)."""
    ensure_tables()
    with db.session() as conn:
        conn.execute("DELETE FROM profile_proxy_pool_bindings WHERE profile_id=?", (profile_id,))


def rotate_profile_session(profile_id: str) -> str:
    ensure_tables()
    nonce = secrets.token_hex(4)
    ts = db.now()
    with db.session() as conn:
        cur = conn.execute(
            "UPDATE profile_proxy_pool_bindings SET session_nonce=?, updated_at=? WHERE profile_id=?",
            (nonce, ts, profile_id),
        )
        if cur.rowcount == 0:
            raise ValueError("当前环境未绑定代理池")
    sync_runtime_from_db(best_effort=True)
    return nonce


def _resolve_relay_spec(relay_cfg: dict[str, Any], pools_by_id: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    if not relay_cfg.get("enabled"):
        return None
    r_pool_id = relay_cfg.get("pool_id") or ""
    if r_pool_id:
        r_pool = pools_by_id.get(r_pool_id)
        if not r_pool:
            return None
        nodes = build_pool_nodes(r_pool)
        if not nodes:
            return None
        r_node_id = relay_cfg.get("node_id") or ""
        node = next((n for n in nodes if n["id"] == r_node_id), None) or nodes[0]
        return {
            "outbound": node["outbound"],
            "bypass_tun": bool(relay_cfg.get("bypass_tun", True) or r_pool.get("bypass_tun", True)),
            "label": f"{r_pool['name']} · {node['name']}",
        }
    manual_url = relay_cfg.get("manual_url") or ""
    if manual_url:
        try:
            ob, label = sub_parser.parse_manual_relay_outbound(manual_url, tag="out_relay")
            return {
                "outbound": ob,
                "bypass_tun": bool(relay_cfg.get("bypass_tun", True)),
                "label": label,
            }
        except Exception:  # noqa: BLE001
            return None
    return None


def _node_runtime_key(pool_id: str, node_id: str, profile_id: str | None = None, expanded_raw: str | None = None) -> str:
    if expanded_raw:
        h = hashlib.sha256(expanded_raw.encode("utf-8")).hexdigest()[:10]
        return f"{pool_id}:{node_id}:{profile_id or ''}:{h}"
    return f"{pool_id}:{node_id}"


def sync_runtime_from_db(*, best_effort: bool = False) -> dict[str, Any]:
    """Build and apply sing-box runtime config for all active pool bindings, relay, and chains."""
    ensure_tables()
    pools = list_pools()
    pools_by_id = {p["id"]: p for p in pools}
    bindings = list_bindings_raw()
    relay_cfg = get_relay_config(include_secret=True)
    relay_spec = _resolve_relay_spec(relay_cfg, pools_by_id)

    node_specs: dict[str, tuple[dict[str, Any], bool]] = {}
    chained_specs: dict[str, dict[str, Any]] = {}

    with db.session() as conn:
        proxy_rows = {
            r["id"]: dict(r)
            for r in conn.execute("SELECT * FROM proxies").fetchall()
        }
        profile_proxy_ids = {
            r["id"]: r["proxy_id"]
            for r in conn.execute("SELECT id, proxy_id FROM profiles WHERE proxy_id IS NOT NULL").fetchall()
        }

    for prof_id, b in bindings.items():
        pid = b.get("pool_id") or ""
        if pid:
            pool = pools_by_id.get(pid)
            if not pool:
                continue
            nodes = build_pool_nodes(pool)
            if not nodes:
                continue
            nid = b.get("node_id") or ""
            node = next((n for n in nodes if n["id"] == nid), None) if nid else _pick_auto_node(prof_id, nodes)
            if not node:
                continue
            raw_line = node.get("raw") or ""
            if raw_line and sub_parser.has_session_template(raw_line):
                expanded = sub_parser.expand_template_url(
                    raw_line,
                    account_id=prof_id,
                    session_nonce=b.get("session_nonce") or None,
                )
                exp_node = sub_parser.parse_manual_node_line(expanded)
                if exp_node:
                    key = _node_runtime_key(pid, node["id"], prof_id, expanded)
                    node_specs[key] = (exp_node["outbound"], bool(pool.get("bypass_tun", True)))
            else:
                key = _node_runtime_key(pid, node["id"])
                node_specs[key] = (node["outbound"], bool(pool.get("bypass_tun", True)))
        elif b.get("via_relay"):
            px_id = profile_proxy_ids.get(prof_id)
            px = proxy_rows.get(px_id) if px_id else None
            if not px:
                continue
            try:
                pw = decrypt(px.get("password")) if px.get("password") else None
            except Exception:  # noqa: BLE001
                pw = None
            landing_ob = sub_parser.build_landing_proxy_outbound(
                protocol=px["protocol"],
                host=px["host"],
                port=int(px["port"]),
                username=px.get("username"),
                password=pw,
            )
            relay_override = None
            if b.get("relay_url"):
                try:
                    ov_ob, ov_lbl = sub_parser.parse_manual_relay_outbound(b["relay_url"], tag="out_relay_ov")
                    relay_override = {
                        "outbound": ov_ob,
                        "bypass_tun": bool(relay_cfg.get("bypass_tun", True)),
                        "label": ov_lbl,
                    }
                except Exception:  # noqa: BLE001
                    relay_override = None
            if relay_override or relay_spec:
                chained_specs[prof_id] = {
                    "landing_outbound": landing_ob,
                    "relay_override": relay_override,
                }

    try:
        return singbox_runtime.sync_runtime(
            node_specs=node_specs,
            relay=relay_spec,
            chained_specs=chained_specs,
            enable_ipv6=bool(relay_cfg.get("enable_ipv6", False)),
        )
    except singbox_runtime.SingboxRuntimeError:
        if best_effort:
            return {"node_ports": {}, "relay_port": None, "chain_ports": {}}
        raise


def resolve_profile_effective_proxy(
    profile_id: str,
    base_proxy: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Resolve effective proxy for `launcher.py` when launching a profile.

    Returns `(effective_proxy, meta)` where `meta` may contain:
      - `pool_timezone`: default timezone from pool
      - `force_relay_off`: True when profile explicitly skips system proxy
    """
    ensure_tables()
    binding = get_binding(profile_id)
    if not binding:
        return base_proxy, {}

    # Case 1: Bound to a DieHao Router Proxy Pool
    pool_id = binding.get("pool_id") or ""
    if pool_id:
        pool = get_pool(pool_id)
        if pool is None:
            raise ValueError("该环境绑定的代理池已不存在，已拦截直连以防泄露真实 IP，请重新绑定代理")
        nodes = build_pool_nodes(pool)
        if not nodes:
            raise ValueError(f"代理池「{pool['name']}」中没有可用节点，已拦截直连，请先拉取/勾选节点")
        nid = binding.get("node_id") or ""
        if nid:
            node = next((n for n in nodes if n["id"] == nid), None)
            if node is None:
                raise ValueError(
                    f"该环境固定的节点在代理池「{pool['name']}」中已禁用或移除，已拦截直连以防 IP 漂移，请重新选择节点"
                )
        else:
            node = _pick_auto_node(profile_id, nodes)

        raw_line = node.get("raw") or ""
        if raw_line and sub_parser.has_session_template(raw_line):
            nonce = binding.get("session_nonce") or (secrets.token_hex(4) if pool.get("dynamic_rotating") else None)
            expanded = sub_parser.expand_template_url(raw_line, account_id=profile_id, session_nonce=nonce)
            key = _node_runtime_key(pool_id, node["id"], profile_id, expanded)
        else:
            key = _node_runtime_key(pool_id, node["id"])

        sync_res = sync_runtime_from_db(best_effort=False)
        port = sync_res["node_ports"].get(key) or singbox_runtime.get_node_port(key)
        if not port:
            raise ValueError(f"无法为代理池节点「{node['name']}」分配本地端口，已拦截直连")

        cached = (pool.get("node_cache") or {}).get(node["id"]) or {}
        eff_proxy: dict[str, Any] = {
            "id": f"pool:{pool_id}:{node['id']}",
            "name": f"{pool['name']} · {node['name']}",
            "protocol": "http",
            "host": "127.0.0.1",
            "port": int(port),
            "username": None,
            "password": None,
            "exit_ip": cached.get("exit_ip") or "",
            "country": cached.get("country") or "",
            "timezone": cached.get("timezone") or pool.get("timezone") or "",
            "latitude": cached.get("latitude"),
            "longitude": cached.get("longitude"),
            "latency_ms": cached.get("latency_ms"),
            "_managed_by_singbox": True,
        }
        return eff_proxy, {"pool_timezone": pool.get("timezone") or "", "force_relay_off": True}

    # Case 2: Standalone proxy chained through DieHao front-line relay (sing-box detour)
    if base_proxy and binding.get("via_relay"):
        relay_cfg = get_relay_config(include_secret=True)
        has_custom_relay = bool(binding.get("relay_url"))
        if not has_custom_relay and not relay_cfg.get("enabled"):
            raise ValueError("该环境已设为「经前置线路中转」，但尚未启用全局前置线路，请在代理池开启全局前置或填写窗口专属前置")
        sync_res = sync_runtime_from_db(best_effort=False)
        chain_port = sync_res["chain_ports"].get(profile_id) or singbox_runtime.get_chain_port(profile_id)
        if not chain_port:
            raise ValueError("无法建立 sing-box 二级前置中转链路，请检查前置线路配置")
        eff_proxy = dict(base_proxy)
        eff_proxy["protocol"] = "http"
        eff_proxy["host"] = "127.0.0.1"
        eff_proxy["port"] = int(chain_port)
        eff_proxy["username"] = None
        eff_proxy["password"] = None
        eff_proxy["_managed_by_singbox"] = True
        return eff_proxy, {"force_relay_off": True}

    # Case 3: Standalone proxy with explicit skip_system_proxy
    if base_proxy and binding.get("skip_system_proxy"):
        return base_proxy, {"force_relay_off": True}

    return base_proxy, {}


def resolve_relay_spec_for_probe(
    *,
    via_relay: bool = False,
    relay_url: str | None = None,
) -> dict[str, Any] | None:
    if not via_relay:
        return None
    relay_cfg = get_relay_config(include_secret=True)
    clean_ov = (relay_url or "").strip()
    if clean_ov:
        ob, lbl = sub_parser.parse_manual_relay_outbound(clean_ov, tag="out_relay")
        return {"outbound": ob, "bypass_tun": bool(relay_cfg.get("bypass_tun", True)), "label": lbl}
    pools_by_id = {p["id"]: p for p in list_pools()}
    spec = _resolve_relay_spec(relay_cfg, pools_by_id)
    if spec is None:
        raise ValueError("尚未启用全局前置线路，请先在代理池配置或填写专属前置线路")
    return spec
