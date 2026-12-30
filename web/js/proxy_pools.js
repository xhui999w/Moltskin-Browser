/* DieHao-style Router Proxy Pool — clean 1:1 UX */
(function () {
  "use strict";

  const TZ_PRESETS = [
    ["上海", "Asia/Shanghai"],
    ["香港", "Asia/Hong_Kong"],
    ["东京", "Asia/Tokyo"],
    ["新加坡", "Asia/Singapore"],
    ["美西", "America/Los_Angeles"],
    ["美东", "America/New_York"],
    ["伦敦", "Europe/London"],
    ["法兰克福", "Europe/Berlin"],
  ];

  const poolState = {
    loaded: false,
    pools: [],
    relay: { enabled: false, pool_id: "", node_id: "", manual_url: "", bypass_tun: true, enable_ipv6: false },
    bindings: {},

    activePoolId: null,
    nameDraft: "默认代理池",
    sourceTab: "sub",
    subUrlDraft: "",
    subFilterDraft: "",
    subNodes: [],
    manualDraft: "",
    timezoneDraft: "",
    bypassTunDraft: true,
    dynamicRotatingDraft: false,
    subLatencies: {},
    manualTestResults: [],
    selectedProfiles: {},
    batchNodeId: "",

    relayEnabled: false,
    relayPoolId: "",
    relayNodeId: "",
    relayManualUrl: "",
    relayBypassTun: true,
    relaySaving: false,
    relayMsg: "",
    relayErr: "",

    subFetching: false,
    testing: false,
    saving: false,
    poolErr: "",
  };

  function safeEsc(s) {
    if (typeof esc === "function") return esc(s);
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function selectableProfilesList() {
    return (state.profiles || []).filter((p) => p && p.id !== "pf_default_personal");
  }

  function manualLinesFromText(text) {
    return String(text || "")
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith("#"));
  }

  function formatManualShort(line) {
    const hashIdx = line.indexOf("#");
    if (hashIdx >= 0 && hashIdx < line.length - 1) {
      const proto = (line.split("://")[0] || "PROXY").toUpperCase();
      try {
        return `[${proto}] ${decodeURIComponent(line.slice(hashIdx + 1))}`;
      } catch {
        return `[${proto}] ${line.slice(hashIdx + 1)}`;
      }
    }
    if (line.length > 48) return `[手动] ${line.slice(0, 45)}…`;
    return `[手动] ${line}`;
  }

  function buildPoolNodeOptions(pool) {
    if (!pool) return [];
    const opts = [];
    for (const n of pool.subscription_nodes || []) {
      if (!n || n.enabled === false) continue;
      const cache = (pool.node_cache || {})[n.id];
      const lat = cache && cache.ok && cache.latency_ms ? ` · ${cache.latency_ms}ms` : "";
      opts.push({
        id: n.id,
        label: `[${String(n.protocol || "PROXY").toUpperCase()}] ${n.name}${lat}`,
        rawName: n.name,
        protocol: n.protocol,
        hasSession: false,
      });
    }
    for (const line of pool.proxies || []) {
      const id = `manual:${line}`;
      const cache = (pool.node_cache || {})[id];
      const lat = cache && cache.ok && cache.latency_ms ? ` · ${cache.latency_ms}ms` : "";
      opts.push({
        id,
        label: `${formatManualShort(line)}${lat}`,
        rawName: line,
        protocol: (line.split("://")[0] || "manual").toLowerCase(),
        hasSession: /\{(?:session|account|rand)\}|%7b(?:session|account|rand)%7d/i.test(line),
      });
    }
    return opts;
  }

  function buildDraftNodeOptions() {
    const opts = [];
    for (const n of poolState.subNodes || []) {
      if (!n || !n.enabled) continue;
      const lat = poolState.subLatencies[n.id];
      const latTxt = lat && lat.ok && lat.latency_ms ? ` · ${lat.latency_ms}ms` : "";
      opts.push({
        id: n.id,
        label: `[${String(n.protocol || "PROXY").toUpperCase()}] ${n.name}${latTxt}`,
      });
    }
    for (const line of manualLinesFromText(poolState.manualDraft)) {
      opts.push({ id: `manual:${line}`, label: formatManualShort(line) });
    }
    return opts;
  }

  function countNodeUsageAcrossProfiles(poolId) {
    const counts = new Map();
    for (const b of Object.values(poolState.bindings || {})) {
      if (b && b.pool_id === poolId && b.node_id) {
        counts.set(b.node_id, (counts.get(b.node_id) || 0) + 1);
      }
    }
    return counts;
  }

  function inferGeoFlag(name) {
    const s = String(name || "");
    if (/[\u{1F1E6}-\u{1F1FF}]{2}/u.test(s)) return "";
    const low = s.toLowerCase();
    const rules = [
      [/香港|hong\s*kong|\bhk\b/, "🇭🇰"],
      [/台湾|台灣|taiwan|\btw\b/, "🇹🇼"],
      [/日本|东京|大阪|japan|tokyo|osaka|\bjp\b/, "🇯🇵"],
      [/新加坡|狮城|singapore|\bsg\b/, "🇸🇬"],
      [/美国|美西|美东|洛杉矶|硅谷|西雅图|纽约|达拉斯|usa|united states|\bus\b/, "🇺🇸"],
      [/韩国|首尔|korea|seoul|\bkr\b/, "🇰🇷"],
      [/英国|伦敦|uk|london|\bgb\b/, "🇬🇧"],
      [/德国|法兰克福|germany|frankfurt|\bde\b/, "🇩🇪"],
      [/法国|巴黎|france|\bfr\b/, "🇫🇷"],
      [/加拿大|多伦多|温哥华|canada|\bca\b/, "🇨🇦"],
      [/澳洲|澳大利亚|悉尼|australia|\bau\b/, "🇦🇺"],
      [/荷兰|阿姆斯特丹|netherlands|\bnl\b/, "🇳🇱"],
      [/中国|上海|北京|广州|深圳|杭州|china|\bcn\b/, "🇨🇳"],
    ];
    for (const [re, flag] of rules) {
      if (re.test(low)) return flag;
    }
    return "";
  }

  function loadPoolIntoDraft(pool) {
    poolState.poolErr = "";
    poolState.manualTestResults = [];
    if (!pool) {
      poolState.activePoolId = null;
      poolState.nameDraft = poolState.pools.length === 0 ? "默认代理池" : `代理池 ${poolState.pools.length + 1}`;
      poolState.sourceTab = "sub";
      poolState.subUrlDraft = "";
      poolState.subFilterDraft = "";
      poolState.subNodes = [];
      poolState.manualDraft = "";
      poolState.timezoneDraft = "";
      poolState.bypassTunDraft = true;
      poolState.dynamicRotatingDraft = false;
      poolState.subLatencies = {};
      poolState.selectedProfiles = {};
      poolState.batchNodeId = "";
      return;
    }
    poolState.activePoolId = pool.id;
    poolState.nameDraft = pool.name || "默认代理池";
    poolState.subUrlDraft = pool.subscription_url || "";
    poolState.subFilterDraft = pool.node_filter || "";
    poolState.subNodes = (pool.subscription_nodes || []).map((n) => ({ ...n, enabled: n.enabled !== false }));
    poolState.manualDraft = (pool.proxies || []).join("\n");
    poolState.sourceTab = poolState.subNodes.length > 0 || !poolState.manualDraft ? "sub" : "manual";
    poolState.timezoneDraft = pool.timezone || "";
    poolState.bypassTunDraft = pool.bypass_tun !== false;
    poolState.dynamicRotatingDraft = Boolean(pool.dynamic_rotating);
    poolState.subLatencies = { ...(pool.node_cache || {}) };

    const sel = {};
    for (const [profId, b] of Object.entries(poolState.bindings || {})) {
      if (b && b.pool_id === pool.id) sel[profId] = b.node_id || "";
    }
    poolState.selectedProfiles = sel;
    poolState.batchNodeId = buildDraftNodeOptions()[0]?.id || "";
  }

  function syncRelayDraftFromState() {
    const r = poolState.relay || {};
    poolState.relayEnabled = Boolean(r.enabled);
    poolState.relayPoolId = r.pool_id || "";
    poolState.relayNodeId = r.node_id || "";
    poolState.relayManualUrl = r.manual_url || "";
    poolState.relayBypassTun = r.bypass_tun !== false;
  }

  async function refreshProxyPools({ preserveDraft = false } = {}) {
    try {
      const data = await api("/proxy-pools");
      poolState.pools = data.pools || [];
      poolState.relay = data.relay || poolState.relay;
      poolState.bindings = data.bindings || {};
      if (!poolState.loaded) {
        poolState.loaded = true;
        syncRelayDraftFromState();
        loadPoolIntoDraft(poolState.pools[0] || null);
      } else if (!preserveDraft) {
        syncRelayDraftFromState();
        const cur = poolState.activePoolId
          ? poolState.pools.find((p) => p.id === poolState.activePoolId) || poolState.pools[0] || null
          : poolState.pools[0] || null;
        loadPoolIntoDraft(cur);
      }
      renderProxyPoolWorkspace();
      if (typeof renderList === "function") renderList();
    } catch (err) {
      console.warn("load proxy-pools failed:", err);
    }
  }

  /* ---------------- 1. 代理页：1:1 叠号路由器代理池 ---------------- */
  function ensureMountPoint() {
    const page = document.querySelector("#page-proxies .proxy-workspace");
    if (!page) return null;
    let root = document.getElementById("dhProxyPoolRoot");
    if (!root) {
      root = document.createElement("div");
      root.id = "dhProxyPoolRoot";
      root.className = "dh-pool-root";
      page.prepend(root);
    }
    return root;
  }

  function latencyBarPct(ms) {
    if (!Number.isFinite(ms) || ms <= 0) return 18;
    if (ms <= 80) return 100;
    if (ms >= 1500) return 18;
    return Math.round(100 - ((ms - 80) / (1500 - 80)) * 82);
  }

  function renderProxyPoolWorkspace() {
    const root = ensureMountPoint();
    if (!root) return;

    const busy = poolState.saving || poolState.testing || poolState.subFetching;
    const relayPool = poolState.relayPoolId
      ? poolState.pools.find((p) => p.id === poolState.relayPoolId) || null
      : null;
    const relayPoolOpts = relayPool ? buildPoolNodeOptions(relayPool) : [];
    const showRelaySave =
      poolState.relayEnabled || Boolean(poolState.relay.enabled) || Boolean(poolState.relayErr || poolState.relayMsg);

    const relayHtml = `
      <div class="dh-card dh-relay-card">
        <div class="dh-relay-head">
          <label class="dh-check-title">
            <input type="checkbox" id="dhRelayEnabled" ${poolState.relayEnabled ? "checked" : ""} ${poolState.relaySaving ? "disabled" : ""}>
            <span>全局前置线路代理（二级中转，免开本机系统代理）</span>
          </label>
          ${showRelaySave ? `<button type="button" class="btn small" id="dhRelaySaveBtn" ${poolState.relaySaving ? "disabled" : ""}>${poolState.relaySaving ? "保存中…" : "保存前置线路"}</button>` : ""}
        </div>
        ${poolState.relayEnabled ? `
          <div class="dh-relay-grid">
            <div>
              <label class="dh-field-label" for="dhRelayPoolSelect">选择中转代理池或手填节点</label>
              <select class="select" id="dhRelayPoolSelect" ${poolState.relaySaving ? "disabled" : ""}>
                <option value="" ${!relayPool ? "selected" : ""}>手填节点地址</option>
                ${poolState.pools.map((p) => `<option value="${safeEsc(p.id)}" ${poolState.relayPoolId === p.id ? "selected" : ""}>代理池 · ${safeEsc(p.name)}</option>`).join("")}
              </select>
            </div>
            ${relayPool ? `
              <div>
                <label class="dh-field-label" for="dhRelayNodeSelect">前置池内节点（可选）</label>
                <select class="select" id="dhRelayNodeSelect" ${poolState.relaySaving ? "disabled" : ""}>
                  <option value="" ${!poolState.relayNodeId ? "selected" : ""}>自动选择池内首个可用节点</option>
                  ${relayPoolOpts.map((o) => `<option value="${safeEsc(o.id)}" ${poolState.relayNodeId === o.id ? "selected" : ""}>${safeEsc(o.label)}</option>`).join("")}
                </select>
              </div>
            ` : `
              <div>
                <label class="dh-field-label" for="dhRelayManualInput">手填节点地址</label>
                <input class="input mono" id="dhRelayManualInput" dir="ltr" spellcheck="false"
                  placeholder="http://127.0.0.1:7890 / socks5://... / vless:// / trojan:// / ss://..."
                  value="${safeEsc(poolState.relayManualUrl)}" ${poolState.relaySaving ? "disabled" : ""}>
              </div>
            `}
          </div>
          <label class="dh-check-row">
            <input type="checkbox" id="dhRelayBypassTun" ${poolState.relayBypassTun ? "checked" : ""} ${poolState.relaySaving ? "disabled" : ""}>
            <span>绕过系统 TUN 直连节点（避免与小火箭/Clash 双层代理）</span>
          </label>
        ` : ""}
        ${poolState.relayErr ? `<div class="proxy-check-pill err">${safeEsc(poolState.relayErr)}</div>` : ""}
        ${poolState.relayMsg ? `<div class="proxy-check-pill ok">${safeEsc(poolState.relayMsg)}</div>` : ""}
      </div>
    `;

    const poolTabsHtml = `
      <div class="dh-pool-tabs">
        ${poolState.pools.map((p) => {
          const cnt = (p.proxies || []).length + (p.subscription_nodes || []).filter((n) => n.enabled !== false).length;
          return `<button type="button" class="dh-pool-tab ${poolState.activePoolId === p.id ? "active" : ""}" data-dh-pool="${safeEsc(p.id)}" ${busy ? "disabled" : ""}>${safeEsc(p.name)} <span>(${cnt})</span></button>`;
        }).join("")}
        <button type="button" class="dh-pool-tab ${!poolState.activePoolId ? "active" : ""}" id="dhNewPoolBtn" ${busy ? "disabled" : ""}>+ 新建池</button>
      </div>
    `;

    const filterTerms = poolState.subFilterDraft
      .split(/[|,，\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const matchesFilter = (name) =>
      filterTerms.length === 0 || filterTerms.some((t) => String(name || "").toLowerCase().includes(t));
    const visibleSubNodes = poolState.subNodes.filter((n) => matchesFilter(n.name));
    const enabledSubCnt = poolState.subNodes.filter((n) => n.enabled).length;
    const manualLines = manualLinesFromText(poolState.manualDraft);
    const hasLatencies = Object.keys(poolState.subLatencies || {}).some(
      (k) => poolState.subLatencies[k]?.latency_ms || poolState.subLatencies[k]?.ok === false
    );

    let fastestId = "";
    let fastestMs = Infinity;
    for (const n of poolState.subNodes) {
      const r = poolState.subLatencies[n.id];
      if (r && r.ok && r.latency_ms > 0 && r.latency_ms < fastestMs) {
        fastestMs = r.latency_ms;
        fastestId = n.id;
      }
    }

    const renderSubLatency = (n) => {
      const r = poolState.subLatencies[n.id];
      if (poolState.testing && n.enabled && !r) return '<span class="dh-lat">测速中</span>';
      if (!r || (r.ok === undefined && !r.latency_ms)) return "";
      if (r.ok && r.latency_ms > 0) {
        const cls = r.latency_ms < 300 ? "fast" : r.latency_ms <= 1000 ? "medium" : "slow";
        return `<span class="dh-lat ${cls}"><span class="dh-lat-bar"><i class="${cls}" style="width:${latencyBarPct(r.latency_ms)}%"></i></span>${r.latency_ms}ms</span>`;
      }
      if (r.ok === false) {
        return `<span class="dh-lat err" title="${safeEsc(r.message || "超时")}">超时</span>`;
      }
      return "";
    };

    const sourceBodyHtml = poolState.sourceTab === "sub"
      ? `
        <div class="dh-inline-row">
          <input class="input mono" id="dhSubUrlInput" dir="ltr" spellcheck="false"
            placeholder="粘贴机场订阅链接（Clash / Base64）或 vless:// / ss:// 节点链接"
            value="${safeEsc(poolState.subUrlDraft)}" ${busy ? "disabled" : ""}>
          <button type="button" class="btn small" id="dhSubFetchBtn" ${busy ? "disabled" : ""}>${poolState.subFetching ? "解析中…" : "拉取解析"}</button>
        </div>
        ${poolState.subNodes.length > 0 ? `
          <div class="dh-inline-row" style="flex-wrap:wrap">
            <input class="input" id="dhSubFilterInput" placeholder="按地区/关键词过滤，如：美国|日本|新加坡" value="${safeEsc(poolState.subFilterDraft)}" ${busy ? "disabled" : ""}>
            <button type="button" class="dh-mini-btn" id="dhSubMatchBtn" ${busy ? "disabled" : ""}>仅选匹配</button>
            <button type="button" class="dh-mini-btn" id="dhSubAllBtn" ${busy ? "disabled" : ""}>全选</button>
            <button type="button" class="dh-mini-btn" id="dhSubClearBtn" ${busy ? "disabled" : ""}>清空</button>
            ${hasLatencies ? `
              <button type="button" class="dh-mini-btn" id="dhSubKeepOkBtn" ${busy ? "disabled" : ""}>仅留可用</button>
              <button type="button" class="dh-mini-btn" id="dhSubSortBtn" ${busy ? "disabled" : ""}>按延迟</button>
            ` : ""}
          </div>
          <div class="dh-node-list">
            ${visibleSubNodes.length === 0
              ? `<div class="dh-hint" style="padding:10px">无匹配「${safeEsc(poolState.subFilterDraft)}」的节点</div>`
              : visibleSubNodes.map((n) => {
                  const flag = inferGeoFlag(n.name);
                  return `
                    <label class="dh-node-row ${n.enabled ? "checked" : ""} ${fastestId === n.id ? "is-champion" : ""}">
                      <input type="checkbox" data-dh-sub-toggle="${safeEsc(n.id)}" ${n.enabled ? "checked" : ""} ${busy ? "disabled" : ""}>
                      ${flag ? `<span>${flag}</span>` : ""}
                      <span class="dh-proto-tag">${safeEsc(String(n.protocol || "PROXY").toUpperCase())}</span>
                      <span class="dh-node-name" title="${safeEsc(`${n.name} (${n.server}:${n.port})`)}">${safeEsc(n.name)}</span>
                      ${renderSubLatency(n)}
                    </label>
                  `;
                }).join("")}
          </div>
        ` : `<div class="dh-hint">支持 vmess / vless / ss / trojan / hysteria2 / tuic / anytls。仅监听本机随机端口供绑定环境使用，不改系统代理。</div>`}
      `
      : `
        <textarea class="input mono" id="dhManualInput" rows="7" dir="ltr" spellcheck="false"
          placeholder="socks5://user:pass@1.2.3.4:1080&#10;http://{session}:pass@host:10001&#10;vless://uuid@host:443?security=tls#US-01&#10;http://127.0.0.1:17891-17895"
          ${busy ? "disabled" : ""}>${safeEsc(poolState.manualDraft)}</textarea>
        <div class="dh-hint">支持 http / https / socks5 及 vless / vmess / ss / trojan / hy2 / tuic / anytls 混填，支持 <code>{session}</code>、<code>{rand}</code> 模板与端口段。</div>
        ${poolState.manualTestResults.length > 0 ? `
          <div class="dh-node-list" style="max-height:160px">
            ${poolState.manualTestResults.map((r) => {
              const cls = r.ok ? (r.latency_ms < 300 ? "fast" : r.latency_ms <= 1000 ? "medium" : "slow") : "err";
              return `<div class="dh-node-row">
                <span class="dh-node-name mono" title="${safeEsc(r.name)}">${safeEsc(r.name)}</span>
                <span class="dh-lat ${cls}">${r.ok ? `${r.latency_ms}ms` : safeEsc(r.message || "失败")}</span>
              </div>`;
            }).join("")}
          </div>
        ` : ""}
      `;

    const allProfs = selectableProfilesList();
    const draftOpts = buildDraftNodeOptions();
    if (!poolState.batchNodeId && draftOpts.length) poolState.batchNodeId = draftOpts[0].id;

    const selectedIds = Object.keys(poolState.selectedProfiles);
    const assignCounts = new Map();
    let anyAuto = false;
    for (const pid of selectedIds) {
      const nid = (poolState.selectedProfiles[pid] || "").trim();
      if (nid) assignCounts.set(nid, (assignCounts.get(nid) || 0) + 1);
      else anyAuto = true;
    }

    const profListHtml = allProfs.length === 0
      ? '<div class="dh-hint" style="padding:12px">暂无可绑定环境</div>'
      : allProfs.map((prof) => {
          const checked = Object.prototype.hasOwnProperty.call(poolState.selectedProfiles, prof.id);
          const chosenNode = checked ? (poolState.selectedProfiles[prof.id] || "") : "";
          const curBinding = poolState.bindings[prof.id];
          const otherPoolName = curBinding?.pool_id && curBinding.pool_id !== poolState.activePoolId
            ? (poolState.pools.find((pl) => pl.id === curBinding.pool_id)?.name || "其他池")
            : "";
          const badge = !checked
            ? (otherPoolName
                ? `<span class="dh-prof-tag">池:${safeEsc(otherPoolName)}</span>`
                : prof.proxy?.id
                  ? `<span class="dh-prof-tag">独立代理</span>`
                  : "")
            : "";
          const cnt = chosenNode ? (assignCounts.get(chosenNode) || 0) : 0;
          const isWarn = checked && chosenNode && !poolState.dynamicRotatingDraft && cnt >= 3;
          return `
            <div class="dh-prof-item ${checked ? "checked" : ""}">
              <label class="dh-prof-label">
                <input type="checkbox" data-dh-prof-check="${safeEsc(prof.id)}" ${checked ? "checked" : ""} ${busy ? "disabled" : ""}>
                <span class="dh-prof-name" title="${safeEsc(prof.name)}">${safeEsc(prof.name)}</span>
                ${badge}
              </label>
              ${checked && draftOpts.length > 0 ? `
                <select class="select dh-prof-node-select ${isWarn ? "is-warn" : ""}" data-dh-prof-node="${safeEsc(prof.id)}" ${busy ? "disabled" : ""}>
                  ${draftOpts.map((o) => {
                    const c = assignCounts.get(o.id) || 0;
                    const suffix = c > 0 ? ` (${c})` : "";
                    return `<option value="${safeEsc(o.id)}" ${chosenNode === o.id ? "selected" : ""}>${safeEsc(o.label + suffix)}</option>`;
                  }).join("")}
                  <option value="" ${!chosenNode ? "selected" : ""}>自动分配（不建议）</option>
                </select>
              ` : ""}
            </div>
          `;
        }).join("");

    root.innerHTML = `
      <h1 class="dh-page-title">路由器代理池（多对多绑定）</h1>
      ${relayHtml}
      ${poolTabsHtml}
      <div class="dh-card" style="display:flex;flex-direction:column;gap:12px">
        <div class="dh-pool-grid">
          <div class="dh-col">
            <div>
              <label class="dh-field-label" for="dhPoolNameInput">代理池名称</label>
              <input class="input" id="dhPoolNameInput" maxlength="48" placeholder="例如：默认代理池" value="${safeEsc(poolState.nameDraft)}" ${busy ? "disabled" : ""}>
            </div>

            <div class="dh-source-box">
              <div class="dh-source-header">
                <div class="dh-seg" role="tablist">
                  <button type="button" class="dh-seg-btn ${poolState.sourceTab === "sub" ? "active" : ""}" data-dh-tab="sub" ${busy ? "disabled" : ""}>
                    订阅节点 (${poolState.subNodes.length > 0 && enabledSubCnt !== poolState.subNodes.length ? `${enabledSubCnt}/${poolState.subNodes.length}` : enabledSubCnt})
                  </button>
                  <button type="button" class="dh-seg-btn ${poolState.sourceTab === "manual" ? "active" : ""}" data-dh-tab="manual" ${busy ? "disabled" : ""}>
                    手动节点 (${manualLines.length})
                  </button>
                </div>
                <button type="button" class="btn small" id="dhPoolTestBtn" ${busy ? "disabled" : ""}>${poolState.testing ? "测速中…" : "测速"}</button>
              </div>
              ${sourceBodyHtml}
            </div>

            <div style="display:flex;flex-direction:column;gap:6px">
              <label class="dh-check-row">
                <input type="checkbox" id="dhBypassTun" ${poolState.bypassTunDraft ? "checked" : ""} ${busy ? "disabled" : ""}>
                <span>绕过系统 TUN 直连节点（避免与小火箭/Clash 双层代理）</span>
              </label>
              <label class="dh-check-row">
                <input type="checkbox" id="dhDynamicRotating" ${poolState.dynamicRotatingDraft ? "checked" : ""} ${busy ? "disabled" : ""}>
                <span>动态轮换模式（按连接自动换 IP，适配住宅动态代理）</span>
              </label>
            </div>

            <div>
              <label class="dh-field-label" for="dhPoolTzInput">联动默认时区（可选）</label>
              <input class="input" id="dhPoolTzInput" maxlength="64" placeholder="如 America/Los_Angeles（新绑定环境自动应用）" value="${safeEsc(poolState.timezoneDraft)}" ${busy ? "disabled" : ""}>
              <div class="dh-tz-chips" style="margin-top:6px">
                ${TZ_PRESETS.map(([lbl, val]) => `<button type="button" class="dh-tz-chip" data-dh-tz="${safeEsc(val)}" ${busy ? "disabled" : ""}>${safeEsc(lbl)}</button>`).join("")}
              </div>
            </div>
          </div>

          <div class="dh-col">
            <div class="dh-prof-head">
              <span class="dh-field-label" style="margin:0">手动分配环境节点（已选 ${selectedIds.length} / ${allProfs.length}）</span>
              <div style="display:flex;gap:4px">
                <button type="button" class="dh-mini-btn" id="dhProfAllBtn" ${busy ? "disabled" : ""}>全选</button>
                <button type="button" class="dh-mini-btn" id="dhProfUnassignedBtn" ${busy ? "disabled" : ""}>仅未配代理</button>
                <button type="button" class="dh-mini-btn" id="dhProfClearBtn" ${busy ? "disabled" : ""}>清空</button>
              </div>
            </div>

            ${draftOpts.length > 0 ? `
              <div class="dh-inline-row">
                <select class="select" id="dhBatchNodeSelect" style="flex:1;height:30px;font-size:12px" ${busy ? "disabled" : ""}>
                  ${draftOpts.map((o) => `<option value="${safeEsc(o.id)}" ${poolState.batchNodeId === o.id ? "selected" : ""}>${safeEsc(o.label)}</option>`).join("")}
                </select>
                <button type="button" class="dh-mini-btn" id="dhBatchApplyBtn" ${busy || selectedIds.length === 0 ? "disabled" : ""}>批量指定</button>
                <button type="button" class="dh-mini-btn warn" id="dhBatchBalanceBtn" ${busy || selectedIds.length === 0 ? "disabled" : ""}>智能均分</button>
              </div>
            ` : ""}

            ${anyAuto && !poolState.dynamicRotatingDraft && selectedIds.length > 0
              ? '<div class="dh-warn-box">不建议自动分配：节点增减可能导致 IP 漂移，推荐手动固定节点或点击「智能均分」。</div>'
              : ""}

            <div class="dh-prof-list">${profListHtml}</div>
            <div class="dh-hint">环境固定走所选节点，节点不通或被禁用时报错拦截，不切 IP、不走直连。</div>
          </div>
        </div>

        ${poolState.poolErr ? `<div class="proxy-check-pill err">${safeEsc(poolState.poolErr)}</div>` : ""}

        <div class="dh-footer-bar">
          <div>
            ${poolState.activePoolId ? `<button type="button" class="btn small danger" id="dhDeletePoolBtn" ${busy ? "disabled" : ""}>删除代理池</button>` : ""}
          </div>
          <button type="button" class="btn primary" id="dhSavePoolBtn" ${busy ? "disabled" : ""}>${poolState.saving ? "保存中…" : "保存代理池"}</button>
        </div>
      </div>
    `;

    bindWorkspaceEvents(root);
  }

  function bindWorkspaceEvents(root) {
    const rChk = root.querySelector("#dhRelayEnabled");
    if (rChk) rChk.onchange = () => { poolState.relayEnabled = rChk.checked; poolState.relayMsg = ""; poolState.relayErr = ""; renderProxyPoolWorkspace(); };
    const rPool = root.querySelector("#dhRelayPoolSelect");
    if (rPool) rPool.onchange = () => { poolState.relayPoolId = rPool.value; poolState.relayNodeId = ""; renderProxyPoolWorkspace(); };
    const rNode = root.querySelector("#dhRelayNodeSelect");
    if (rNode) rNode.onchange = () => { poolState.relayNodeId = rNode.value; };
    const rManual = root.querySelector("#dhRelayManualInput");
    if (rManual) rManual.oninput = () => { poolState.relayManualUrl = rManual.value; };
    const rBypass = root.querySelector("#dhRelayBypassTun");
    if (rBypass) rBypass.onchange = () => { poolState.relayBypassTun = rBypass.checked; };
    const rSave = root.querySelector("#dhRelaySaveBtn");
    if (rSave) {
      rSave.onclick = async () => {
        poolState.relaySaving = true;
        poolState.relayErr = "";
        poolState.relayMsg = "";
        renderProxyPoolWorkspace();
        try {
          const res = await api("/proxy-pools/relay", {
            method: "PUT",
            body: JSON.stringify({
              enabled: poolState.relayEnabled,
              pool_id: poolState.relayPoolId,
              node_id: poolState.relayNodeId,
              manual_url: poolState.relayManualUrl.trim(),
              bypass_tun: poolState.relayBypassTun,
              enable_ipv6: false,
            }),
          });
          poolState.relay = res.relay || poolState.relay;
          syncRelayDraftFromState();
          poolState.relayMsg = poolState.relayEnabled ? "全局前置线路已保存" : "已关闭全局前置线路";
          toast(poolState.relayMsg);
        } catch (err) {
          poolState.relayErr = err.message || "保存前置线路失败";
        } finally {
          poolState.relaySaving = false;
          renderProxyPoolWorkspace();
        }
      };
    }

    root.querySelectorAll("[data-dh-pool]").forEach((btn) => {
      btn.onclick = () => {
        const target = poolState.pools.find((p) => p.id === btn.dataset.dhPool);
        loadPoolIntoDraft(target || null);
        renderProxyPoolWorkspace();
      };
    });
    const newBtn = root.querySelector("#dhNewPoolBtn");
    if (newBtn) newBtn.onclick = () => { loadPoolIntoDraft(null); renderProxyPoolWorkspace(); };

    const delBtn = root.querySelector("#dhDeletePoolBtn");
    if (delBtn) {
      delBtn.onclick = async () => {
        if (!poolState.activePoolId) return;
        const ok = await askConfirm({
          title: "删除代理池",
          text: `确定删除代理池「<b>${safeEsc(poolState.nameDraft)}</b>」？绑定到此池的环境将恢复为直连。`,
          okText: "删除",
          danger: true,
        });
        if (!ok) return;
        try {
          await api(`/proxy-pools/${encodeURIComponent(poolState.activePoolId)}`, { method: "DELETE" });
          toast("已删除代理池");
          await refreshProxyPools({ preserveDraft: false });
          if (typeof refresh === "function") await refresh({ silent: true });
        } catch (err) {
          toast(err.message, true);
        }
      };
    }

    const nameIn = root.querySelector("#dhPoolNameInput");
    if (nameIn) nameIn.oninput = () => { poolState.nameDraft = nameIn.value; };
    const subUrlIn = root.querySelector("#dhSubUrlInput");
    if (subUrlIn) subUrlIn.oninput = () => { poolState.subUrlDraft = subUrlIn.value; };
    const subFilterIn = root.querySelector("#dhSubFilterInput");
    if (subFilterIn) subFilterIn.oninput = () => {
      const pos = subFilterIn.selectionStart;
      poolState.subFilterDraft = subFilterIn.value;
      renderProxyPoolWorkspace();
      const again = document.getElementById("dhSubFilterInput");
      if (again) { again.focus(); try { again.setSelectionRange(pos, pos); } catch {} }
    };
    const manIn = root.querySelector("#dhManualInput");
    if (manIn) manIn.oninput = () => { poolState.manualDraft = manIn.value; };
    const tzIn = root.querySelector("#dhPoolTzInput");
    if (tzIn) tzIn.oninput = () => { poolState.timezoneDraft = tzIn.value; };
    const bpChk = root.querySelector("#dhBypassTun");
    if (bpChk) bpChk.onchange = () => { poolState.bypassTunDraft = bpChk.checked; };
    const dynChk = root.querySelector("#dhDynamicRotating");
    if (dynChk) dynChk.onchange = () => { poolState.dynamicRotatingDraft = dynChk.checked; renderProxyPoolWorkspace(); };

    root.querySelectorAll("[data-dh-tab]").forEach((btn) => {
      btn.onclick = () => { poolState.sourceTab = btn.dataset.dhTab; renderProxyPoolWorkspace(); };
    });
    root.querySelectorAll("[data-dh-tz]").forEach((btn) => {
      btn.onclick = () => { poolState.timezoneDraft = btn.dataset.dhTz; renderProxyPoolWorkspace(); };
    });

    const fetchBtn = root.querySelector("#dhSubFetchBtn");
    if (fetchBtn) {
      fetchBtn.onclick = async () => {
        const src = poolState.subUrlDraft.trim();
        if (!src) return toast("请先粘贴机场订阅链接或节点内容", true);
        poolState.subFetching = true;
        poolState.poolErr = "";
        renderProxyPoolWorkspace();
        try {
          const prevEnabled = new Map(poolState.subNodes.map((n) => [n.id, Boolean(n.enabled)]));
          const res = await api("/proxy-pools/fetch-subscription", {
            method: "POST",
            body: JSON.stringify({ source: src }),
          });
          poolState.subNodes = (res.nodes || []).map((n) => ({
            ...n,
            enabled: prevEnabled.has(n.id) ? prevEnabled.get(n.id) : true,
          }));
          toast(`成功解析 ${poolState.subNodes.length} 个节点`);
        } catch (err) {
          poolState.poolErr = err.message || "拉取解析失败";
          toast(poolState.poolErr, true);
        } finally {
          poolState.subFetching = false;
          renderProxyPoolWorkspace();
        }
      };
    }

    const filterTerms = () =>
      poolState.subFilterDraft.split(/[|,，\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
    const matchBtn = root.querySelector("#dhSubMatchBtn");
    if (matchBtn) matchBtn.onclick = () => {
      const terms = filterTerms();
      poolState.subNodes.forEach((n) => {
        n.enabled = terms.length === 0 || terms.some((t) => n.name.toLowerCase().includes(t));
      });
      renderProxyPoolWorkspace();
    };
    const allBtn = root.querySelector("#dhSubAllBtn");
    if (allBtn) allBtn.onclick = () => { poolState.subNodes.forEach((n) => { n.enabled = true; }); renderProxyPoolWorkspace(); };
    const clrBtn = root.querySelector("#dhSubClearBtn");
    if (clrBtn) clrBtn.onclick = () => { poolState.subNodes.forEach((n) => { n.enabled = false; }); renderProxyPoolWorkspace(); };
    const keepOkBtn = root.querySelector("#dhSubKeepOkBtn");
    if (keepOkBtn) keepOkBtn.onclick = () => {
      poolState.subNodes.forEach((n) => {
        const r = poolState.subLatencies[n.id];
        n.enabled = Boolean(r && r.ok);
      });
      renderProxyPoolWorkspace();
    };
    const sortBtn = root.querySelector("#dhSubSortBtn");
    if (sortBtn) sortBtn.onclick = () => {
      poolState.subNodes.sort((a, b) => {
        const ra = poolState.subLatencies[a.id];
        const rb = poolState.subLatencies[b.id];
        const va = ra && ra.ok && ra.latency_ms > 0 ? ra.latency_ms : 999999;
        const vb = rb && rb.ok && rb.latency_ms > 0 ? rb.latency_ms : 999999;
        return va - vb;
      });
      renderProxyPoolWorkspace();
    };

    root.querySelectorAll("[data-dh-sub-toggle]").forEach((chk) => {
      chk.onchange = () => {
        const n = poolState.subNodes.find((x) => x.id === chk.dataset.dhSubToggle);
        if (n) n.enabled = chk.checked;
        renderProxyPoolWorkspace();
      };
    });

    const testBtn = root.querySelector("#dhPoolTestBtn");
    if (testBtn) {
      testBtn.onclick = async () => {
        const mode = poolState.sourceTab;
        const enabledNodes = poolState.subNodes.filter((n) => n.enabled);
        const manLines = manualLinesFromText(poolState.manualDraft);
        if (mode === "sub" && enabledNodes.length === 0) return toast("请先勾选至少一个订阅节点", true);
        if (mode === "manual" && manLines.length === 0) return toast("请先输入至少一条手动节点", true);

        poolState.testing = true;
        poolState.poolErr = "";
        renderProxyPoolWorkspace();
        try {
          const res = await api("/proxy-pools/test", {
            method: "POST",
            body: JSON.stringify({
              pool_id: poolState.activePoolId,
              mode,
              nodes: mode === "sub" ? enabledNodes : [],
              manual_lines: mode === "manual" ? manLines : [],
              target_key: "generic",
              bypass_tun: poolState.bypassTunDraft,
              enable_ipv6: false,
            }),
          });
          if (mode === "sub") {
            for (const r of res.results || []) {
              poolState.subLatencies[r.id] = {
                ...(poolState.subLatencies[r.id] || {}),
                ok: r.ok,
                latency_ms: r.latency_ms,
                message: r.message,
              };
            }
          } else {
            poolState.manualTestResults = res.results || [];
          }
          toast(`测速完成：可用 ${res.ok_count} / ${res.total}`);
        } catch (err) {
          poolState.poolErr = err.message || "测速失败";
          toast(poolState.poolErr, true);
        } finally {
          poolState.testing = false;
          renderProxyPoolWorkspace();
        }
      };
    }

    const pAll = root.querySelector("#dhProfAllBtn");
    if (pAll) pAll.onclick = () => {
      const defNode = buildDraftNodeOptions()[0]?.id || "";
      selectableProfilesList().forEach((p) => {
        if (!Object.prototype.hasOwnProperty.call(poolState.selectedProfiles, p.id)) {
          poolState.selectedProfiles[p.id] = defNode;
        }
      });
      renderProxyPoolWorkspace();
    };
    const pUnassigned = root.querySelector("#dhProfUnassignedBtn");
    if (pUnassigned) pUnassigned.onclick = () => {
      const opts = buildDraftNodeOptions();
      const next = {};
      let idx = 0;
      selectableProfilesList().forEach((p) => {
        const b = poolState.bindings[p.id];
        if (!p.proxy?.id && !(b && b.pool_id)) {
          next[p.id] = opts.length ? opts[idx++ % opts.length].id : "";
        }
      });
      poolState.selectedProfiles = next;
      renderProxyPoolWorkspace();
    };
    const pClear = root.querySelector("#dhProfClearBtn");
    if (pClear) pClear.onclick = () => { poolState.selectedProfiles = {}; renderProxyPoolWorkspace(); };

    const bSel = root.querySelector("#dhBatchNodeSelect");
    if (bSel) bSel.onchange = () => { poolState.batchNodeId = bSel.value; };
    const bApply = root.querySelector("#dhBatchApplyBtn");
    if (bApply) bApply.onclick = () => {
      const nid = poolState.batchNodeId || "";
      for (const pid of Object.keys(poolState.selectedProfiles)) {
        poolState.selectedProfiles[pid] = nid;
      }
      renderProxyPoolWorkspace();
    };
    const bBal = root.querySelector("#dhBatchBalanceBtn");
    if (bBal) bBal.onclick = () => {
      const opts = buildDraftNodeOptions();
      if (!opts.length) return;
      const pids = Object.keys(poolState.selectedProfiles);
      pids.forEach((pid, i) => {
        poolState.selectedProfiles[pid] = opts[i % opts.length].id;
      });
      toast(`已将 ${pids.length} 个环境均匀固定分配到 ${opts.length} 个节点`);
      renderProxyPoolWorkspace();
    };

    root.querySelectorAll("[data-dh-prof-check]").forEach((chk) => {
      chk.onchange = () => {
        const pid = chk.dataset.dhProfCheck;
        if (chk.checked) {
          const opts = buildDraftNodeOptions();
          const counts = new Map(opts.map((o) => [o.id, 0]));
          Object.values(poolState.selectedProfiles).forEach((nid) => {
            if (counts.has(nid)) counts.set(nid, counts.get(nid) + 1);
          });
          let best = opts[0]?.id || "";
          let bestC = Infinity;
          for (const [id, c] of counts.entries()) {
            if (c < bestC) { bestC = c; best = id; }
          }
          poolState.selectedProfiles[pid] = best;
        } else {
          delete poolState.selectedProfiles[pid];
        }
        renderProxyPoolWorkspace();
      };
    });

    root.querySelectorAll("[data-dh-prof-node]").forEach((sel) => {
      sel.onchange = () => {
        poolState.selectedProfiles[sel.dataset.dhProfNode] = sel.value;
        renderProxyPoolWorkspace();
      };
    });

    const saveBtn = root.querySelector("#dhSavePoolBtn");
    if (saveBtn) {
      saveBtn.onclick = async () => {
        const name = poolState.nameDraft.trim();
        if (!name) return toast("请输入代理池名称", true);
        const bindingsList = Object.entries(poolState.selectedProfiles).map(([profile_id, node_id]) => ({
          profile_id,
          node_id: node_id || "",
        }));
        poolState.saving = true;
        poolState.poolErr = "";
        renderProxyPoolWorkspace();
        try {
          const saved = await api("/proxy-pools", {
            method: "POST",
            body: JSON.stringify({
              id: poolState.activePoolId,
              name,
              subscription_url: poolState.subUrlDraft.trim(),
              node_filter: poolState.subFilterDraft.trim(),
              subscription_nodes: poolState.subNodes,
              proxies: manualLinesFromText(poolState.manualDraft),
              timezone: poolState.timezoneDraft.trim(),
              bypass_tun: poolState.bypassTunDraft,
              dynamic_rotating: poolState.dynamicRotatingDraft,
              profile_bindings: bindingsList,
            }),
          });
          poolState.activePoolId = saved.id;
          toast(`代理池「${saved.name}」已保存`);
          await refreshProxyPools({ preserveDraft: false });
          if (typeof refresh === "function") await refresh({ silent: true });
        } catch (err) {
          poolState.poolErr = err.message || "保存代理池失败";
          toast(poolState.poolErr, true);
        } finally {
          poolState.saving = false;
          renderProxyPoolWorkspace();
        }
      };
    }
  }

  /* ---------------- 2. 窗口列表代理列展示 ---------------- */
  window.proxyPoolLabel = function proxyPoolLabel(p) {
    const b = p?.proxy_pool_binding;
    if (!b || !b.pool_id) return null;
    const protoShort = (b.node_protocol || "POOL").toUpperCase().slice(0, 2);
    const pFlag = b.country && typeof flagOf === "function" ? flagOf(b.country) : inferGeoFlag(b.node_name);
    const countryTxt = b.country && typeof countryNameZh === "function" ? countryNameZh(b.country) : "";
    const title = `代理池：${b.pool_name || b.pool_id} · ${b.node_name || "自动分配"}`;
    const mainText = b.exit_ip || b.node_name || b.pool_name || "代理池";
    const geoParts = [
      b.pool_name ? `池:${b.pool_name}` : "",
      b.exit_ip && b.node_name ? b.node_name : countryTxt,
      b.latency_ms != null ? `${b.latency_ms}ms` : "",
    ].filter(Boolean);
    return {
      text: mainText,
      geo: geoParts.join(" · "),
      flag: pFlag || "",
      badgeHtml: `<span class="badge badge-pool" title="${safeEsc(title)}">${pFlag || safeEsc(protoShort)}</span>`,
    };
  };

  /* ---------------- 3. 叠号同款单窗口代理编辑器（复用：修改代理弹窗 + 创建/编辑窗口） ---------------- */
  function createDiehaoProxyEditor(container, { prefix, onChange = null } = {}) {
    const id = (k) => `${prefix}_${k}`;
    container.innerHTML = `
      <div class="dh-qp-wrap">
        <div class="field">
          <label for="${id("mode")}">代理方式（绑定代理池或使用独立代理）</label>
          <select class="select" id="${id("mode")}"></select>
        </div>

        <div id="${id("poolWrap")}" style="display:flex;flex-direction:column;gap:8px" hidden>
          <div class="field">
            <label for="${id("node")}">池内指定节点（推荐手动固定，多号可共用）</label>
            <div class="dh-qp-row">
              <select class="select" id="${id("node")}"></select>
              <button type="button" class="btn small" id="${id("rotatePool")}" hidden>换 IP</button>
              <button type="button" class="btn small" id="${id("testPool")}">测速查IP</button>
            </div>
          </div>
          <div class="dh-warn-box" id="${id("autoWarn")}" hidden>不建议自动分配，请手动固定节点以防节点变动导致 IP 漂移</div>
          <div class="dh-hint">固定节点后该窗口优先走所选节点；若全部池节点挂掉则拦截直连。点击「测速查IP」可实时验证命中节点与出口 IP。</div>
        </div>

        <div id="${id("manualWrap")}" style="display:flex;flex-direction:column;gap:10px" hidden>
          <div class="field">
            <label for="${id("manual")}">独立代理（HTTP / HTTPS / SOCKS5，留空使用系统网络）</label>
            <div class="dh-qp-row">
              <input class="input mono" id="${id("manual")}" dir="ltr" spellcheck="false"
                placeholder="http:// / https:// / socks5://user:pass@ip:port">
              <button type="button" class="btn small" id="${id("testManual")}">测速查IP</button>
            </div>
          </div>
          <div class="field">
            <label for="${id("relayMode")}">前置代理</label>
            <select class="select" id="${id("relayMode")}">
              <option value="system">跟随系统代理（SOCKS5 默认）</option>
              <option value="none">无（直连落地 IP，不走系统代理）</option>
              <option value="relay">经前置线路中转（全局 / 窗口专属）</option>
            </select>
          </div>
          <div class="field" id="${id("relayUrlWrap")}" hidden>
            <input class="input mono" id="${id("relayUrl")}" dir="ltr" spellcheck="false"
              placeholder="窗口专属前置（留空走全局前置）：http:// / socks5:// / vless:// / vmess:// / ss:// / trojan:// / hy2://...">
          </div>
          <div class="dh-hint" id="${id("relayHint")}"></div>
        </div>

        <div class="proxy-check-pill" id="${id("status")}" hidden></div>
      </div>
    `;

    const el = {
      mode: container.querySelector(`#${id("mode")}`),
      poolWrap: container.querySelector(`#${id("poolWrap")}`),
      node: container.querySelector(`#${id("node")}`),
      rotatePool: container.querySelector(`#${id("rotatePool")}`),
      testPool: container.querySelector(`#${id("testPool")}`),
      autoWarn: container.querySelector(`#${id("autoWarn")}`),
      manualWrap: container.querySelector(`#${id("manualWrap")}`),
      manual: container.querySelector(`#${id("manual")}`),
      testManual: container.querySelector(`#${id("testManual")}`),
      relayMode: container.querySelector(`#${id("relayMode")}`),
      relayUrlWrap: container.querySelector(`#${id("relayUrlWrap")}`),
      relayUrl: container.querySelector(`#${id("relayUrl")}`),
      relayHint: container.querySelector(`#${id("relayHint")}`),
      status: container.querySelector(`#${id("status")}`),
    };

    const ctx = { profileId: null, savedProxyId: "", disabled: false, dirty: false };

    function populateNodes(pendingNodeId) {
      const pool = poolState.pools.find((x) => x.id === el.mode.value);
      const usage = pool ? countNodeUsageAcrossProfiles(pool.id) : new Map();
      const opts = pool ? buildPoolNodeOptions(pool) : [];
      el.node.innerHTML = opts.length
        ? opts.map((o) => {
            const c = usage.get(o.id) || 0;
            return `<option value="${safeEsc(o.id)}">${safeEsc(o.label + (c ? `（已绑 ${c} 窗）` : ""))}</option>`;
          }).join("") + '<option value="">自动分配（不建议，节点变动易串 IP）</option>'
        : '<option value="">该代理池暂无可用节点</option>';
      if (pendingNodeId && [...el.node.options].some((o) => o.value === pendingNodeId)) {
        el.node.value = pendingNodeId;
      } else if (pendingNodeId === "" && opts.length) {
        el.node.value = "";
      } else if (opts.length) {
        el.node.value = opts[0].id;
      }
      syncNodeMeta();
    }

    function syncNodeMeta() {
      const pool = poolState.pools.find((x) => x.id === el.mode.value);
      const opts = pool ? buildPoolNodeOptions(pool) : [];
      const cur = opts.find((o) => o.id === el.node.value);
      el.rotatePool.hidden = !(ctx.profileId && cur && cur.hasSession);
      el.autoWarn.hidden = !(pool && !pool.dynamic_rotating && opts.length > 0 && !el.node.value);
    }

    function syncRelayHint() {
      const rm = el.relayMode.value;
      const customRelay = el.relayUrl.value.trim();
      const manualVal = el.manual.value.trim();
      el.relayUrlWrap.hidden = rm !== "relay";
      if (rm === "relay") {
        if (customRelay) {
          el.relayHint.textContent = "当前窗口使用上方专属前置线路（支持 HTTP/HTTPS/SOCKS5/VLESS/VMess/SS/Trojan/Hysteria2/TUIC），经 sing-box 链式转发到落地 IP。";
        } else if (poolState.relay?.enabled) {
          el.relayHint.textContent = "留空则沿用全局前置线路；本机无需运行 Clash / 小火箭即可完成「前置线路 → 落地 IP」双层链式访问。";
        } else {
          el.relayHint.textContent = "尚未启用全局前置线路；可直接填写上方窗口专属前置，或在「代理 IP」配置全局前置。";
        }
      } else if (rm === "none") {
        el.relayHint.textContent = "直连落地代理服务器，不经本机系统代理或前置线路中转。";
      } else if (/^socks5h?:\/\//i.test(manualVal)) {
        el.relayHint.textContent = "SOCKS5 模式默认先经系统代理连接 SOCKS5 服务器，最终出口 IP 为 SOCKS5 配置；无需系统代理可选择「无」。";
      } else if (/^https?:\/\//i.test(manualVal)) {
        el.relayHint.textContent = "启用系统代理时将先经系统代理连接落地代理服务器，最终出口 IP 为落地配置；无需系统代理可选择「无」。";
      } else {
        el.relayHint.textContent = "支持粘贴 http:// / https:// / socks5://、curl 命令或 host:port:user:pass；留空跟随系统网络。";
      }
    }

    function syncLayout() {
      const isPool = Boolean(el.mode.value);
      el.poolWrap.hidden = !isPool;
      el.manualWrap.hidden = isPool;
      if (isPool) syncNodeMeta();
      else syncRelayHint();
      if (typeof onChange === "function") onChange(apiObj);
    }

    function setDisabled(flag) {
      ctx.disabled = Boolean(flag);
      [el.mode, el.node, el.rotatePool, el.testPool, el.manual, el.testManual, el.relayMode, el.relayUrl].forEach((c) => {
        if (c) c.disabled = ctx.disabled;
      });
    }

    async function runProbe(btn) {
      const poolId = el.mode.value;
      const manualText = el.manual.value.trim();
      btn.disabled = true;
      const origTxt = btn.textContent;
      btn.textContent = "探测中…";
      el.status.hidden = false;
      el.status.className = "proxy-check-pill";
      el.status.textContent = "正在探测出口 IP 与延迟…";
      try {
        if (poolId) {
          const res = await api("/proxy-pools/probe-node", {
            method: "POST",
            body: JSON.stringify({
              pool_id: poolId,
              node_id: el.node.value || null,
              channel: "ipinfo",
              exclude_profile_id: ctx.profileId || null,
            }),
          });
          renderProbeResult(el.status, res, false);
          await refreshProxyPools({ preserveDraft: true });
        } else if (!manualText) {
          const res = await loadDirectIp("ipinfo");
          renderProbeResult(el.status, res, true);
        } else if (el.relayMode.value === "relay") {
          const res = await api("/proxy-pools/probe-node", {
            method: "POST",
            body: JSON.stringify({
              raw_url: manualText,
              via_relay: true,
              relay_url: el.relayUrl.value.trim() || null,
              channel: "ipinfo",
              exclude_profile_id: ctx.profileId || null,
            }),
          });
          renderProbeResult(el.status, res, false);
        } else if (ctx.savedProxyId && manualText.includes(":••••@")) {
          const qs = new URLSearchParams({ channel: "ipinfo" });
          if (ctx.profileId) qs.set("exclude_profile_id", ctx.profileId);
          const res = await api(`/proxies/${encodeURIComponent(ctx.savedProxyId)}/check?${qs.toString()}`, { method: "POST" });
          renderProbeResult(el.status, res, false);
        } else {
          const res = await api("/proxies/test", {
            method: "POST",
            body: JSON.stringify({
              text: manualText,
              channel: "ipinfo",
              exclude_profile_id: ctx.profileId || null,
            }),
          });
          renderProbeResult(el.status, res, false);
        }
      } catch (err) {
        el.status.className = "proxy-check-pill err";
        el.status.textContent = err.message || "探测失败";
      } finally {
        btn.disabled = ctx.disabled;
        btn.textContent = origTxt;
      }
    }

    el.mode.onchange = () => {
      ctx.dirty = true;
      if (el.mode.value) populateNodes(undefined);
      syncLayout();
    };
    el.node.onchange = () => { ctx.dirty = true; syncNodeMeta(); if (typeof onChange === "function") onChange(apiObj); };
    el.manual.oninput = () => { ctx.dirty = true; syncRelayHint(); if (typeof onChange === "function") onChange(apiObj); };
    el.relayMode.onchange = () => { ctx.dirty = true; syncRelayHint(); if (typeof onChange === "function") onChange(apiObj); };
    el.relayUrl.oninput = () => { ctx.dirty = true; syncRelayHint(); };

    el.testPool.onclick = () => runProbe(el.testPool);
    el.testManual.onclick = () => runProbe(el.testManual);
    el.rotatePool.onclick = async () => {
      if (!ctx.profileId) return;
      el.rotatePool.disabled = true;
      el.rotatePool.textContent = "切换中…";
      try {
        await api(`/profiles/${encodeURIComponent(ctx.profileId)}/rotate-session`, { method: "POST" });
        toast("已切换新会话 IP");
      } catch (err) {
        toast(err.message, true);
      } finally {
        el.rotatePool.disabled = ctx.disabled;
        el.rotatePool.textContent = "换 IP";
      }
    };

    const apiObj = {
      load(profile, { disabled = false } = {}) {
        ctx.profileId = profile?.id || null;
        ctx.savedProxyId = "";
        ctx.dirty = false;
        el.status.hidden = true;
        el.status.textContent = "";

        const b = profile?.proxy_pool_binding || (profile?.id ? poolState.bindings[profile.id] : null) || null;
        el.mode.innerHTML =
          '<option value="">不使用代理池（独立代理 / 系统直连）</option>' +
          poolState.pools
            .map((pl) => `<option value="${safeEsc(pl.id)}">代理池 · ${safeEsc(pl.name)}${pl.dynamic_rotating ? " [动态]" : ""}</option>`)
            .join("");

        if (b && b.pool_id && poolState.pools.some((pl) => pl.id === b.pool_id)) {
          el.mode.value = b.pool_id;
          populateNodes(b.node_id || "");
          el.manual.value = "";
          el.relayMode.value = "system";
          el.relayUrl.value = "";
        } else {
          el.mode.value = "";
          const saved = profile?.proxy?.id
            ? (state.proxies || []).find((x) => x.id === profile.proxy.id) || profile.proxy
            : null;
          if (saved && saved.host && saved.port) {
            const auth = saved.username ? `${saved.username}${saved.has_password ? ":••••" : ""}@` : "";
            el.manual.value = `${saved.protocol || "http"}://${auth}${saved.host}:${saved.port}`;
            ctx.savedProxyId = saved.id || "";
          } else {
            el.manual.value = "";
          }
          el.relayMode.value = b?.via_relay ? "relay" : b?.skip_system_proxy ? "none" : "system";
          el.relayUrl.value = b?.relay_url || "";
        }
        setDisabled(disabled);
        syncLayout();
      },

      summaryText() {
        const poolId = el.mode.value;
        if (poolId) {
          const pool = poolState.pools.find((x) => x.id === poolId);
          const opts = pool ? buildPoolNodeOptions(pool) : [];
          const picked = opts.find((o) => o.id === el.node.value);
          return pool ? `代理池 · ${pool.name}${picked ? " · " + picked.rawName : ""}` : "代理池";
        }
        const m = el.manual.value.trim();
        if (!m) return "系统网络（直连）";
        return el.relayMode.value === "relay" ? "独立代理 · 经前置中转" : "独立代理";
      },

      isDirty() {
        return ctx.dirty;
      },

      async save(profileId, { onlyIfDirty = false } = {}) {
        if (!profileId || ctx.disabled) return false;
        if (onlyIfDirty && !ctx.dirty) return false;
        const poolId = el.mode.value;
        if (poolId) {
          await api(`/profiles/${encodeURIComponent(profileId)}/pool-binding`, {
            method: "PUT",
            body: JSON.stringify({
              pool_id: poolId,
              node_id: el.node.value || null,
            }),
          });
          return true;
        }
        const manualText = el.manual.value.trim();
        const relayMode = el.relayMode.value;
        const relayUrl = el.relayUrl.value.trim();
        if (!manualText) {
          await api(`/profiles/${encodeURIComponent(profileId)}/proxy`, {
            method: "PUT",
            body: JSON.stringify({ mode: "direct", channel: "ipinfo" }),
          });
          return true;
        }
        const keepExisting = Boolean(ctx.savedProxyId && manualText.includes(":••••@"));
        await api(`/profiles/${encodeURIComponent(profileId)}/proxy`, {
          method: "PUT",
          body: JSON.stringify(
            keepExisting
              ? { mode: "pool", proxy_id: ctx.savedProxyId, channel: "ipinfo", auto_check: false }
              : { mode: "custom", text: manualText, channel: "ipinfo", auto_check: relayMode !== "relay" }
          ),
        });
        if (relayMode === "relay" || relayMode === "none") {
          await api(`/profiles/${encodeURIComponent(profileId)}/pool-binding`, {
            method: "PUT",
            body: JSON.stringify({
              pool_id: null,
              via_relay: relayMode === "relay",
              relay_url: relayMode === "relay" ? (relayUrl || null) : null,
              skip_system_proxy: relayMode === "none",
            }),
          });
        }
        return true;
      },
    };
    return apiObj;
  }

  function enhanceQuickProxyModal() {
    const mask = document.getElementById("quickProxyMask");
    if (!mask || mask.dataset.dhEnhanced) return;
    mask.dataset.dhEnhanced = "1";
    mask.classList.add("dh-clean-qp");

    const body = mask.querySelector(".body");
    const host = document.createElement("div");
    host.id = "dhQpHost";
    if (body) body.prepend(host);
    const editor = createDiehaoProxyEditor(host, { prefix: "dhQp" });

    const origOpen = window.openQuickProxyModal;
    if (typeof origOpen === "function") {
      window.openQuickProxyModal = function patchedOpenQuickProxyModal(profileId, seqLabel = "") {
        origOpen(profileId, seqLabel);
        const p = (state.profiles || []).find((x) => x.id === profileId);
        editor.load(p, { disabled: p?.status === "running" });
      };
    }

    const confirmBtn = document.getElementById("qpConfirmBtn");
    if (confirmBtn) {
      confirmBtn.addEventListener("click", async (ev) => {
        if (!quickProxyProfileId) return;
        ev.stopImmediatePropagation();
        ev.preventDefault();
        confirmBtn.disabled = true;
        confirmBtn.textContent = "保存中…";
        try {
          await editor.save(quickProxyProfileId, { onlyIfDirty: false });
          closeModal("quickProxyMask");
          await refreshProxies();
          await refreshProxyPools({ preserveDraft: true });
          if (typeof refresh === "function") await refresh();
          toast("代理已更新");
        } catch (err) {
          toast(err.message, true);
        } finally {
          confirmBtn.disabled = false;
          confirmBtn.textContent = "确定";
        }
      }, true);
    }
  }

  function enhanceProfileEditorNetwork() {
    const sec = document.getElementById("profileNetwork");
    if (!sec || sec.dataset.dhEnhanced) return;
    sec.dataset.dhEnhanced = "1";
    sec.classList.add("dh-clean-net");

    const fields = sec.querySelector(".editor-fields");
    if (!fields) return;
    const host = document.createElement("div");
    host.className = "dh-net-host";
    fields.prepend(host);

    const updateSummary = (ed) => {
      const sum = document.getElementById("fNetworkSummary");
      if (sum) sum.textContent = ed.summaryText();
    };
    const editor = createDiehaoProxyEditor(host, { prefix: "dhProfNet", onChange: updateSummary });

    const origOpenProfile = window.openProfileModal;
    if (typeof origOpenProfile === "function") {
      window.openProfileModal = async function patchedOpenProfileModal(id = null, opts = {}) {
        const origOnCreated = opts?.onCreated;
        const origOnSaved = opts?.onSaved;
        const wrappedOpts = {
          ...(opts || {}),
          onCreated: async (savedProfile) => {
            try {
              await editor.save(savedProfile?.id, { onlyIfDirty: true });
              await refreshProxyPools({ preserveDraft: true });
            } catch (err) {
              toast(`代理保存失败：${err.message}`, true);
            }
            if (typeof origOnCreated === "function") await origOnCreated(savedProfile);
            else toast("创建成功");
          },
          onSaved: async (savedProfile) => {
            try {
              await editor.save(savedProfile?.id, { onlyIfDirty: true });
              await refreshProxyPools({ preserveDraft: true });
            } catch (err) {
              toast(`代理保存失败：${err.message}`, true);
            }
            if (typeof origOnSaved === "function") await origOnSaved(savedProfile);
          },
        };
        const res = await origOpenProfile(id, wrappedOpts);
        const p = id ? (state.profiles || []).find((x) => x.id === id) || null : null;
        // Clear legacy inline custom inputs so profiles.js never creates duplicate proxies on submit
        if (typeof resetInlineCustomProxyFields === "function") resetInlineCustomProxyFields();
        editor.load(p, { disabled: p?.status === "running" });
        updateSummary(editor);
        return res;
      };
    }
  }

  function boot() {
    enhanceQuickProxyModal();
    enhanceProfileEditorNetwork();
    refreshProxyPools();
    document.addEventListener("click", (e) => {
      const nav = e.target.closest?.('[data-page="proxies"], #navProxies');
      if (nav) setTimeout(() => refreshProxyPools({ preserveDraft: true }), 80);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }

  window.refreshProxyPools = refreshProxyPools;
})();
