"""DieHao-style Router Proxy Pools & sing-box multi-protocol API routes."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..core import db, proxy_pools, singbox_runtime, sub_parser

router = APIRouter(tags=["proxy-pools"])


class PoolProfileBindItem(BaseModel):
    model_config = {"extra": "forbid"}
    profile_id: str = Field(min_length=1, max_length=80)
    node_id: str = Field(default="", max_length=512)


class ProxyPoolSaveRequest(BaseModel):
    model_config = {"extra": "forbid"}
    id: str | None = Field(default=None, max_length=80)
    name: str = Field(min_length=1, max_length=48)
    subscription_url: str = Field(default="", max_length=2048)
    node_filter: str = Field(default="", max_length=120)
    subscription_nodes: list[dict[str, Any]] = Field(default_factory=list)
    proxies: list[str] = Field(default_factory=list)
    timezone: str = Field(default="", max_length=64)
    bypass_tun: bool = True
    dynamic_rotating: bool = False
    subscription_updated_at: str | None = None
    profile_bindings: list[PoolProfileBindItem] | None = None


class FetchSubscriptionRequest(BaseModel):
    model_config = {"extra": "forbid"}
    source: str = Field(min_length=1, max_length=524288)


class PoolTestRequest(BaseModel):
    model_config = {"extra": "forbid"}
    pool_id: str | None = Field(default=None, max_length=80)
    mode: Literal["sub", "manual"] = "sub"
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    manual_lines: list[str] = Field(default_factory=list)
    target_key: str = Field(default="generic", max_length=40)
    bypass_tun: bool = True
    enable_ipv6: bool = False


class ProbePoolNodeRequest(BaseModel):
    model_config = {"extra": "forbid"}
    pool_id: str | None = Field(default=None, max_length=80)
    node_id: str | None = Field(default=None, max_length=512)
    node: dict[str, Any] | None = None
    raw_url: str | None = Field(default=None, max_length=2048)
    via_relay: bool = False
    relay_url: str | None = Field(default=None, max_length=2048)
    bypass_tun: bool = True
    channel: Literal["ipinfo", "decodo", "ipapi", "ipify"] = "ipinfo"
    exclude_profile_id: str | None = Field(default=None, max_length=80)


class RelayConfigRequest(BaseModel):
    model_config = {"extra": "forbid"}
    enabled: bool = False
    pool_id: str = Field(default="", max_length=80)
    node_id: str = Field(default="", max_length=512)
    manual_url: str = Field(default="", max_length=2048)
    bypass_tun: bool = True
    enable_ipv6: bool = False


class ProfilePoolBindingRequest(BaseModel):
    model_config = {"extra": "forbid"}
    pool_id: str | None = Field(default=None, max_length=80)
    node_id: str | None = Field(default=None, max_length=512)
    via_relay: bool = False
    relay_url: str | None = Field(default=None, max_length=2048)
    skip_system_proxy: bool = False


@router.get("/api/v1/proxy-pools")
def list_proxy_pools():
    pools = proxy_pools.list_pools()
    relay = proxy_pools.get_relay_config(include_secret=True)
    bindings = proxy_pools.list_bindings_raw()
    rt = singbox_runtime.runtime_status()
    targets = [{"key": k, "label": v[0]} for k, v in singbox_runtime.TEST_TARGET_URLS.items()]
    return {
        "data": {
            "pools": pools,
            "relay": relay,
            "bindings": bindings,
            "runtime": rt,
            "test_targets": targets,
        }
    }


@router.post("/api/v1/proxy-pools")
def save_proxy_pool(payload: ProxyPoolSaveRequest):
    try:
        saved = proxy_pools.save_pool(
            pool_id=payload.id,
            name=payload.name,
            subscription_url=payload.subscription_url,
            node_filter=payload.node_filter,
            subscription_nodes=payload.subscription_nodes,
            proxies=payload.proxies,
            timezone=payload.timezone,
            bypass_tun=payload.bypass_tun,
            dynamic_rotating=payload.dynamic_rotating,
            subscription_updated_at=payload.subscription_updated_at,
            profile_bindings=[b.model_dump() for b in payload.profile_bindings]
            if payload.profile_bindings is not None
            else None,
        )
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_PROXY_POOL", "message": str(exc)}) from exc
    db.log("proxy_pool.save", saved["id"], {"name": saved["name"]})
    return {"data": saved}


@router.delete("/api/v1/proxy-pools/{pool_id}")
def delete_proxy_pool(pool_id: str):
    try:
        proxy_pools.delete_pool(pool_id)
    except KeyError as exc:
        raise HTTPException(404, detail={"code": "POOL_NOT_FOUND", "message": str(exc)}) from exc
    db.log("proxy_pool.delete", pool_id, {})
    return {"data": {"deleted": pool_id}}


@router.post("/api/v1/proxy-pools/fetch-subscription")
def fetch_subscription(payload: FetchSubscriptionRequest):
    try:
        nodes = sub_parser.fetch_subscription_nodes(payload.source)
    except sub_parser.SubscriptionParseError as exc:
        raise HTTPException(422, detail={"code": "SUBSCRIPTION_FETCH_FAILED", "message": str(exc)}) from exc
    return {"data": {"nodes": nodes, "count": len(nodes), "fetched_at": db.now()}}


@router.post("/api/v1/proxy-pools/test")
def test_proxy_pool(payload: PoolTestRequest):
    test_nodes: list[dict[str, Any]] = []
    if payload.mode == "sub":
        for n in payload.nodes:
            if isinstance(n, dict) and n.get("enabled", True) and isinstance(n.get("outbound"), dict):
                test_nodes.append(n)
    else:
        for line in sub_parser.expand_manual_proxy_lines(payload.manual_lines):
            expanded = (
                sub_parser.expand_template_url(line, account_id="probe")
                if sub_parser.has_session_template(line)
                else line
            )
            parsed = sub_parser.parse_manual_node_line(expanded)
            if parsed:
                parsed["id"] = f"manual:{line}"
                parsed["name"] = line
                test_nodes.append(parsed)

    if not test_nodes:
        raise HTTPException(422, detail={"code": "NO_TESTABLE_NODES", "message": "没有可测速的已勾选/有效节点"})

    relay_cfg = proxy_pools.get_relay_config(include_secret=False)
    try:
        results = singbox_runtime.test_nodes_batch(
            test_nodes,
            target_key=payload.target_key,
            bypass_tun=payload.bypass_tun,
            enable_ipv6=payload.enable_ipv6 or bool(relay_cfg.get("enable_ipv6", False)),
        )
    except singbox_runtime.SingboxRuntimeError as exc:
        raise HTTPException(500, detail={"code": "SINGBOX_ERROR", "message": str(exc)}) from exc

    if payload.pool_id:
        ts = db.now()
        cache_updates = {
            r["id"]: {
                "ok": bool(r["ok"]),
                "latency_ms": r["latency_ms"] if r["ok"] else None,
                "message": r["message"],
                "checked_at": ts,
            }
            for r in results
        }
        proxy_pools.update_node_cache(payload.pool_id, cache_updates)

    ok_count = sum(1 for r in results if r["ok"])
    return {"data": {"results": results, "total": len(results), "ok_count": ok_count}}


@router.post("/api/v1/proxy-pools/probe-node")
def probe_pool_node(payload: ProbePoolNodeRequest):
    outbound: dict[str, Any] | None = None
    target_pool_id = (payload.pool_id or "").strip()
    target_node_id = (payload.node_id or "").strip()
    bypass_tun = payload.bypass_tun

    if target_pool_id and not payload.node and not payload.raw_url:
        pool = proxy_pools.get_pool(target_pool_id)
        if pool is None:
            raise HTTPException(404, detail={"code": "POOL_NOT_FOUND", "message": "代理池不存在"})
        bypass_tun = bool(pool.get("bypass_tun", True))
        nodes = proxy_pools.build_pool_nodes(pool)
        if not nodes:
            raise HTTPException(422, detail={"code": "NO_NODES", "message": "代理池中没有可用节点"})
        picked = next((n for n in nodes if n["id"] == target_node_id), None) if target_node_id else nodes[0]
        if picked is None:
            raise HTTPException(404, detail={"code": "NODE_NOT_FOUND", "message": "池中未找到所选节点"})
        target_node_id = picked["id"]
        raw_line = picked.get("raw") or ""
        if raw_line and sub_parser.has_session_template(raw_line):
            exp = sub_parser.expand_template_url(raw_line, account_id=payload.exclude_profile_id or "probe")
            exp_node = sub_parser.parse_manual_node_line(exp)
            outbound = exp_node["outbound"] if exp_node else picked["outbound"]
        else:
            outbound = picked["outbound"]
    elif isinstance(payload.node, dict) and isinstance(payload.node.get("outbound"), dict):
        outbound = payload.node["outbound"]
        target_node_id = target_node_id or str(payload.node.get("id") or "")
    elif payload.raw_url:
        expanded = (
            sub_parser.expand_template_url(payload.raw_url, account_id=payload.exclude_profile_id or "probe")
            if sub_parser.has_session_template(payload.raw_url)
            else payload.raw_url
        )
        parsed = sub_parser.parse_manual_node_line(expanded)
        if parsed is None:
            raise HTTPException(422, detail={"code": "INVALID_PROXY", "message": "无法解析所填代理节点"})
        outbound = parsed["outbound"]
    else:
        raise HTTPException(422, detail={"code": "MISSING_NODE", "message": "请指定要探测的池节点或代理地址"})

    relay_spec = None
    if payload.via_relay:
        try:
            relay_spec = proxy_pools.resolve_relay_spec_for_probe(via_relay=True, relay_url=payload.relay_url)
        except ValueError as exc:
            raise HTTPException(422, detail={"code": "INVALID_RELAY", "message": str(exc)}) from exc

    relay_cfg = proxy_pools.get_relay_config(include_secret=False)
    try:
        res = singbox_runtime.probe_outbound_exit_ip(
            outbound,
            relay_spec=relay_spec,
            bypass_tun=bypass_tun,
            enable_ipv6=bool(relay_cfg.get("enable_ipv6", False)),
            channel=payload.channel,
            exclude_profile_id=payload.exclude_profile_id,
        )
    except singbox_runtime.SingboxRuntimeError as exc:
        raise HTTPException(500, detail={"code": "SINGBOX_ERROR", "message": str(exc)}) from exc

    if target_pool_id and target_node_id and res.get("status") in ("ok", "slow"):
        proxy_pools.update_node_cache(
            target_pool_id,
            {
                target_node_id: {
                    "ok": True,
                    "latency_ms": res.get("latency_ms"),
                    "exit_ip": res.get("exit_ip") or "",
                    "country": res.get("country") or "",
                    "timezone": res.get("timezone") or "",
                    "latitude": res.get("latitude"),
                    "longitude": res.get("longitude"),
                    "ip_type": res.get("ip_type") or "",
                    "ip_type_label": res.get("ip_type_label") or "",
                    "purity_score": res.get("purity_score"),
                    "isp_org": res.get("isp_org") or "",
                    "checked_at": db.now(),
                }
            },
        )
    return {"data": res}


@router.put("/api/v1/proxy-pools/relay")
def update_relay_config(payload: RelayConfigRequest):
    try:
        saved = proxy_pools.save_relay_config(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_RELAY", "message": str(exc)}) from exc
    db.log("proxy_pool.relay_update", None, {"enabled": saved["enabled"], "pool_id": saved["pool_id"]})
    return {"data": {"relay": saved, "runtime": singbox_runtime.runtime_status()}}


@router.put("/api/v1/profiles/{profile_id}/pool-binding")
def update_profile_pool_binding(profile_id: str, payload: ProfilePoolBindingRequest):
    with db.session() as conn:
        prof = conn.execute("SELECT id, status FROM profiles WHERE id=?", (profile_id,)).fetchone()
    if prof is None:
        raise HTTPException(404, detail={"code": "PROFILE_NOT_FOUND", "message": "环境不存在"})
    if prof["status"] in ("running", "starting"):
        raise HTTPException(409, detail={"code": "PROFILE_RUNNING", "message": "请先关闭运行中的窗口再修改代理"})
    try:
        summary = proxy_pools.set_profile_binding(
            profile_id,
            pool_id=payload.pool_id,
            node_id=payload.node_id,
            via_relay=payload.via_relay,
            relay_url=payload.relay_url,
            skip_system_proxy=payload.skip_system_proxy,
        )
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_BINDING", "message": str(exc)}) from exc
    return {"data": {"profile_id": profile_id, "binding": summary}}


@router.post("/api/v1/profiles/{profile_id}/rotate-session")
def rotate_profile_proxy_session(profile_id: str):
    try:
        nonce = proxy_pools.rotate_profile_session(profile_id)
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "ROTATE_FAILED", "message": str(exc)}) from exc
    return {"data": {"profile_id": profile_id, "session_nonce": nonce}}
