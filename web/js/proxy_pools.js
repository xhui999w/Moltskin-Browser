/* DieHao-style Router Proxy Pool (many-to-many binding + sing-box subscriptions + front-line relay) */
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
    runtime: { binary_found: false, running: false, active_node_ports: 0, last_error: "" },
    testTargets: [
      { key: "generic", label: "通用 (204)" },
      { key: "xiaohongshu", label: "小红书" },
      { key: "google", label: "Google" },
      { key: "openai", label: "ChatGPT" },
      { key: "x", label: "X / Twitter" },
      { key: "tiktok", label: "TikTok" },
    ],

    // Editor draft
    activePoolId: null, // null => creating new pool
    nameDraft: "默认代理池",
    sourceTab: "sub", // 'sub' | 'manual'
    subUrlDraft: "",
    subFilterDraft: "",
    subNodes: [],
    manualDraft: "",
    timezoneDraft: "",
    bypassTunDraft: true,
    dynamicRotatingDraft: false,
    testTargetKey: "generic",
    subLatencies: {}, // node_id -> { ok, latency_ms, message, exit_ip, country, purity_score }
    manualTestResults: [],
    selectedProfiles: {}, // profile_id -> node_id ("" = auto)
    profSearch: "",
    batchNodeId: "",

    // Relay draft
    relayEnabled: false,
    relayPoolId: "",
    relayNodeId: "",
    relayManualUrl: "",
    relayBypassTun: true,
    relayEnableIpv6: false,
    relaySaving: false,
    relayMsg: "",
    relayErr: "",

    // Busy states
    subFetching: false,
    testing: false,
    saving: false,
    probingNodeId: "",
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
      opts.push({
        id: `manual:${line}`,
        label: formatManualShort(line),
      });
    }
    return opts;
  }

  function countNodeUsageAcrossProfiles(poolId) {
    const counts = new Map();
    for (const [pid, b] of Object.entries(poolState.bindings || {})) {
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
      [/俄罗斯|莫斯科|russia|\bru\b/, "🇷🇺"],
      [/印度|孟买|india|\bin\b/, "🇮🇳"],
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
      if (b && b.pool_id === pool.id) {
        sel[profId] = b.node_id || "";
      }
    }
    poolState.selectedProfiles = sel;
    const opts = buildDraftNodeOptions();
    poolState.batchNodeId = opts[0]?.id || "";
  }

  function syncRelayDraftFromState() {
    const r = poolState.relay || {};
    poolState.relayEnabled = Boolean(r.enabled);
    poolState.relayPoolId = r.pool_id || "";
    poolState.relayNodeId = r.node_id || "";
    poolState.relayManualUrl = r.manual_url || "";
    poolState.relayBypassTun = r.bypass_tun !== false;
    poolState.relayEnableIpv6 = Boolean(r.enable_ipv6);
  }

  async function refreshProxyPools({ preserveDraft = false } = {}) {
    try {
      const data = await api("/proxy-pools");
      poolState.pools = data.pools || [];
      poolState.relay = data.relay || poolState.relay;
      poolState.bindings = data.bindings || {};
      poolState.runtime = data.runtime || poolState.runtime;
      if (Array.isArray(data.test_targets) && data.test_targets.length) {
        poolState.testTargets = data.test_targets;
      }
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

  /* ---------------- 1. 代理页：叠号式路由器代理池工作区 ---------------- */
  function ensureMountPoint() {
    const page = document.querySelector("#page-proxies .proxy-workspace");
    if (!page) return null;
    let root = document.getElementById("dhProxyPoolRoot");
    if (!root) {
      root = document.createElement("div");
      root.id = "dhProxyPoolRoot";
      root.className = "dh-pool-root";
      const hero = page.querySelector(".proxy-hero");
      if (hero && hero.nextSibling) {
        page.insertBefore(root, hero.nextSibling);
      } else {
        page.prepend(root);
      }

      // Wrap legacy single-proxy inventory inside a collapsible section so DieHao pool is the hero
      const legacyCard = page.querySelector(".proxy-inventory");
      if (legacyCard && !legacyCard.closest(".dh-legacy-details")) {
        const details = document.createElement("details");
        details.className = "dh-legacy-details";
        const sum = document.createElement("summary");
        sum.innerHTML = '<span>单条独立代理库（HTTP / SOCKS5 传统列表，兼容旧数据）</span><span class="dh-hint">点击展开 / 收起</span>';
        details.appendChild(sum);
        legacyCard.parentNode.insertBefore(details, legacyCard);
        details.appendChild(legacyCard);
      }

      // Hide redundant Moltskin preproxy bar because DieHao global relay card replaces it cleanly
      const oldPreproxy = document.getElementById("proxyPagePreproxyBar");
      if (oldPreproxy) oldPreproxy.hidden = true;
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
    const rt = poolState.runtime || {};
    const rtCls = !rt.binary_found ? "err" : rt.running ? "ok" : "";
    const rtText = !rt.binary_found
      ? "未检测到 sing-box"
      : rt.running
        ? `sing-box 运行中 · ${rt.active_node_ports || 0} 节点端口`
        : "sing-box 待命";

    // Relay card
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
            ${!poolState.relayEnabled ? '<span class="dh-check-sub">用于「前置机场 → 落地静态 IP」双层链式访问，普通订阅池无需开启</span>' : ""}
          </label>
          <div style="display:flex;align-items:center;gap:8px">
            <span class="dh-runtime-pill" title="${safeEsc(rt.last_error || rt.binary_path || "")}">
              <i class="dh-runtime-dot ${rtCls}"></i>${safeEsc(rtText)}
            </span>
            ${showRelaySave ? `<button type="button" class="btn small primary" id="dhRelaySaveBtn" ${poolState.relaySaving ? "disabled" : ""}>${poolState.relaySaving ? "保存中…" : "保存前置线路"}</button>` : ""}
          </div>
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
                <label class="dh-field-label" for="dhRelayManualInput">手填节点地址（支持全协议）</label>
                <input class="input mono" id="dhRelayManualInput" dir="ltr" spellcheck="false"
                  placeholder="http://127.0.0.1:7890 / socks5://... / vless:// / trojan:// / ss:// / hy2://..."
                  value="${safeEsc(poolState.relayManualUrl)}" ${poolState.relaySaving ? "disabled" : ""}>
              </div>
            `}
          </div>
          <div class="dh-relay-opts">
            <label class="dh-check-row">
              <input type="checkbox" id="dhRelayBypassTun" ${poolState.relayBypassTun ? "checked" : ""} ${poolState.relaySaving ? "disabled" : ""}>
              <span>绕过系统 TUN 直连节点（避免与 Clash / 小火箭双层代理）</span>
            </label>
            <label class="dh-check-row">
              <input type="checkbox" id="dhRelayIpv6" ${poolState.relayEnableIpv6 ? "checked" : ""} ${poolState.relaySaving ? "disabled" : ""}>
              <span>开启 IPv6 双栈支持（全局作用于订阅池与前置线路）</span>
            </label>
          </div>
        ` : ""}
        ${poolState.relayErr ? `<div class="proxy-check-pill err">${safeEsc(poolState.relayErr)}</div>` : ""}
        ${poolState.relayMsg ? `<div class="proxy-check-pill ok">${safeEsc(poolState.relayMsg)}</div>` : ""}
      </div>
    `;

    // Pool tabs bar
    const poolTabsHtml = `
      <div class="dh-pool-bar">
        <div class="dh-pool-tabs">
          ${poolState.pools.map((p) => {
            const cnt = (p.proxies || []).length + (p.subscription_nodes || []).filter((n) => n.enabled !== false).length;
            return `<button type="button" class="dh-pool-tab ${poolState.activePoolId === p.id ? "active" : ""}" data-dh-pool="${safeEsc(p.id)}" ${busy ? "disabled" : ""}>${safeEsc(p.name)} <span>(${cnt})</span></button>`;
          }).join("")}
          <button type="button" class="dh-pool-tab ${!poolState.activePoolId ? "active" : ""}" id="dhNewPoolBtn" ${busy ? "disabled" : ""}>+ 新建池</button>
        </div>
        ${poolState.activePoolId ? `<button type="button" class="btn small danger" id="dhDeletePoolBtn" ${busy ? "disabled" : ""}>删除此池</button>` : ""}
      </div>
    `;

    // Sub nodes filtering
    const filterTerms = poolState.subFilterDraft
      .split(/[|,，\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const matchesFilter = (name) =>
      filterTerms.length === 0 || filterTerms.some((t) => String(name || "").toLowerCase().includes(t));
    const visibleSubNodes = poolState.subNodes.filter((n) => matchesFilter(n.name));
    const enabledSubCnt = poolState.subNodes.filter((n) => n.enabled).length;
    const manualLines = manualLinesFromText(poolState.manualDraft);
    const hasLatencies = Object.keys(poolState.subLatencies || {}).some((k) => poolState.subLatencies[k]?.latency_ms || poolState.subLatencies[k]?.ok === false);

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
      if (poolState.testing && n.enabled && !r) return '<span class="dh-lat">测速中…</span>';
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
            placeholder="粘贴机场订阅链接（Clash YAML / Base64 / sing-box JSON）或 vless:// / ss:// / trojan:// 节点链接"
            value="${safeEsc(poolState.subUrlDraft)}" ${busy ? "disabled" : ""}>
          <button type="button" class="btn small primary" id="dhSubFetchBtn" ${busy ? "disabled" : ""}>${poolState.subFetching ? "解析中…" : "拉取解析"}</button>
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
                  const cache = poolState.subLatencies[n.id];
                  const exitTxt = cache?.exit_ip
                    ? `${cache.country ? (typeof flagOf === "function" ? flagOf(cache.country) : "") + " " : ""}${cache.exit_ip}${cache.purity_score != null ? ` (${cache.purity_score}分)` : ""}`
                    : "";
                  const flag = inferGeoFlag(n.name);
                  const isProbing = poolState.probingNodeId === n.id;
                  return `
                    <div class="dh-node-row ${n.enabled ? "checked" : ""} ${fastestId === n.id ? "is-champion" : ""}">
                      <input type="checkbox" data-dh-sub-toggle="${safeEsc(n.id)}" ${n.enabled ? "checked" : ""} ${busy ? "disabled" : ""}>
                      ${flag ? `<span>${flag}</span>` : ""}
                      <span class="dh-proto-tag">${safeEsc(String(n.protocol || "PROXY").toUpperCase())}</span>
                      <span class="dh-node-name" title="${safeEsc(`${n.name} (${n.server}:${n.port})`)}">${safeEsc(n.name)}</span>
                      ${exitTxt ? `<span class="dh-node-exit" title="实测出口 IP">${safeEsc(exitTxt)}</span>` : ""}
                      ${renderSubLatency(n)}
                      <button type="button" class="dh-probe-btn" data-dh-probe-sub="${safeEsc(n.id)}" ${busy || isProbing ? "disabled" : ""}>${isProbing ? "…" : "查IP"}</button>
                    </div>
                  `;
                }).join("")}
          </div>
        ` : `<div class="dh-hint">支持 <b>VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS / SOCKS5 / HTTP</b>。由内置 sing-box 仅监听本机随机端口供绑定窗口使用，不改系统代理。</div>`}
      `
      : `
        <textarea class="input mono" id="dhManualInput" rows="7" dir="ltr" spellcheck="false"
          placeholder="每行一条，支持全协议混填与端口段：&#10;socks5://user:pass@1.2.3.4:1080&#10;http://{session}:pass@gate.provider.com:10001&#10;vless://uuid@host:443?security=reality&pbk=...#US-01&#10;http://127.0.0.1:17891-17895"
          ${busy ? "disabled" : ""}>${safeEsc(poolState.manualDraft)}</textarea>
        <div class="dh-hint">支持 <code>http / https / socks5 / vless / vmess / ss / trojan / hy2 / tuic / anytls</code>，并支持粘性模板 <code>{account}</code>、<code>{session}</code>（换 IP）、<code>{rand}</code> 及端口段展开。</div>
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

    // Right column: many-to-many profile assignment
    const allProfs = selectableProfilesList();
    const profQ = poolState.profSearch.trim().toLowerCase();
    const visibleProfs = profQ
      ? allProfs.filter((p) => (p.name || "").toLowerCase().includes(profQ) || (p.remark || "").toLowerCase().includes(profQ))
      : allProfs;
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

    const profListHtml = visibleProfs.length === 0
      ? '<div class="dh-hint" style="padding:12px">暂无匹配的浏览器环境</div>'
      : visibleProfs.map((prof) => {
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
                    const suffix = c > 0 ? ` (${c}窗)` : "";
                    return `<option value="${safeEsc(o.id)}" ${chosenNode === o.id ? "selected" : ""}>${safeEsc(o.label + suffix)}</option>`;
                  }).join("")}
                  <option value="" ${!chosenNode ? "selected" : ""}>自动分配（不建议）</option>
                </select>
              ` : ""}
            </div>
          `;
        }).join("");

    root.innerHTML = `
      ${relayHtml}
      <div class="dh-card" style="display:flex;flex-direction:column;gap:12px">
        ${poolTabsHtml}
        <div class="dh-pool-grid">
          <div class="dh-col">
            <div>
              <label class="dh-field-label" for="dhPoolNameInput">代理池名称</label>
              <input class="input" id="dhPoolNameInput" maxlength="48" placeholder="例如：小红书美西池 / 默认代理池" value="${safeEsc(poolState.nameDraft)}" ${busy ? "disabled" : ""}>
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
                <div class="dh-source-actions">
                  <select class="select" id="dhTestTarget" style="height:30px;font-size:12px;width:auto;padding-inline:8px 24px" ${busy ? "disabled" : ""}>
                    ${poolState.testTargets.map((t) => `<option value="${safeEsc(t.key)}" ${poolState.testTargetKey === t.key ? "selected" : ""}>${safeEsc(t.label)}</option>`).join("")}
                  </select>
                  <button type="button" class="btn small" id="dhPoolTestBtn" ${busy ? "disabled" : ""}>${poolState.testing ? "测速中…" : "测速"}</button>
                </div>
              </div>
              ${sourceBodyHtml}
            </div>

            <div style="display:flex;flex-direction:column;gap:6px">
              <label class="dh-check-row">
                <input type="checkbox" id="dhBypassTun" ${poolState.bypassTunDraft ? "checked" : ""} ${busy ? "disabled" : ""}>
                <span>当前代理池绕过系统 TUN 直连节点（避免与 Clash / 小火箭双层代理）</span>
              </label>
              <label class="dh-check-row">
                <input type="checkbox" id="dhDynamicRotating" ${poolState.dynamicRotatingDraft ? "checked" : ""} ${busy ? "disabled" : ""}>
                <span>动态轮换模式（按连接/会话自动换 IP，适配住宅动态代理）</span>
              </label>
            </div>

            <div>
              <label class="dh-field-label" for="dhPoolTzInput">联动默认时区（可选，新绑定环境自动应用）</label>
              <input class="input" id="dhPoolTzInput" maxlength="64" placeholder="如 America/Los_Angeles 或 Asia/Shanghai" value="${safeEsc(poolState.timezoneDraft)}" ${busy ? "disabled" : ""}>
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

            <input class="input" id="dhProfSearchInput" type="search" placeholder="筛选环境名称或备注…" value="${safeEsc(poolState.profSearch)}" style="height:32px;font-size:12.5px">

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
              ? '<div class="dh-warn-box">不建议自动分配：节点增减可能导致环境 IP 漂移，建议点击「智能均分」或手动为每个环境固定节点。</div>'
              : ""}

            <div class="dh-prof-list">${profListHtml}</div>
            <div class="dh-hint">已取消自动故障切直连：环境固定走所选节点，节点禁用或不可用时启动会直接拦截报错，绝不泄露本机真实 IP。</div>
          </div>
        </div>

        ${poolState.poolErr ? `<div class="proxy-check-pill err">${safeEsc(poolState.poolErr)}</div>` : ""}

        <div class="dh-footer-bar">
          <span class="dh-hint">${poolState.activePoolId ? "修改节点或环境分配后点击右侧「保存代理池」立即生效" : "填写名称并添加订阅或手动节点后保存"}</span>
          <button type="button" class="btn primary" id="dhSavePoolBtn" ${busy ? "disabled" : ""}>${poolState.saving ? "保存中…" : "保存代理池"}</button>
        </div>
      </div>
    `;

    bindWorkspaceEvents(root);
  }

  function bindWorkspaceEvents(root) {
    // Relay events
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
    const rIpv6 = root.querySelector("#dhRelayIpv6");
    if (rIpv6) rIpv6.onchange = () => { poolState.relayEnableIpv6 = rIpv6.checked; };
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
              enable_ipv6: poolState.relayEnableIpv6,
            }),
          });
          poolState.relay = res.relay || poolState.relay;
          poolState.runtime = res.runtime || poolState.runtime;
          syncRelayDraftFromState();
          poolState.relayMsg = poolState.relayEnabled ? "全局前置线路已保存并同步到 sing-box" : "已关闭全局前置线路";
          toast(poolState.relayMsg);
        } catch (err) {
          poolState.relayErr = err.message || "保存前置线路失败";
        } finally {
          poolState.relaySaving = false;
          renderProxyPoolWorkspace();
        }
      };
    }

    // Pool tab switching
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

    // Pool fields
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
    const tgtSel = root.querySelector("#dhTestTarget");
    if (tgtSel) tgtSel.onchange = () => { poolState.testTargetKey = tgtSel.value; };

    root.querySelectorAll("[data-dh-tab]").forEach((btn) => {
      btn.onclick = () => { poolState.sourceTab = btn.dataset.dhTab; renderProxyPoolWorkspace(); };
    });

    root.querySelectorAll("[data-dh-tz]").forEach((btn) => {
      btn.onclick = () => { poolState.timezoneDraft = btn.dataset.dhTz; renderProxyPoolWorkspace(); };
    });

    // Fetch subscription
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

    // Sub node selection actions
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

    // Single node exit-IP probe
    root.querySelectorAll("[data-dh-probe-sub]").forEach((btn) => {
      btn.onclick = async () => {
        const nid = btn.dataset.dhProbeSub;
        const node = poolState.subNodes.find((x) => x.id === nid);
        if (!node) return;
        poolState.probingNodeId = nid;
        renderProxyPoolWorkspace();
        try {
          const res = await api("/proxy-pools/probe-node", {
            method: "POST",
            body: JSON.stringify({
              pool_id: poolState.activePoolId,
              node_id: nid,
              node,
              bypass_tun: poolState.bypassTunDraft,
            }),
          });
          if (res.status === "ok" || res.status === "slow") {
            poolState.subLatencies[nid] = {
              ...(poolState.subLatencies[nid] || {}),
              ok: true,
              latency_ms: res.latency_ms,
              exit_ip: res.exit_ip,
              country: res.country,
              timezone: res.timezone,
              purity_score: res.purity_score,
            };
            toast(`${node.name} → ${res.exit_ip} (${res.country || ""} · ${res.latency_ms}ms)`);
          } else {
            poolState.subLatencies[nid] = { ok: false, latency_ms: 0, message: res.error || "探测失败" };
            toast(`探测失败：${res.error || res.status}`, true);
          }
        } catch (err) {
          toast(err.message, true);
        } finally {
          poolState.probingNodeId = "";
          renderProxyPoolWorkspace();
        }
      };
    });

    // Batch speed test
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
              target_key: poolState.testTargetKey,
              bypass_tun: poolState.bypassTunDraft,
              enable_ipv6: poolState.relayEnableIpv6,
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

    // Right column profile binding events
    const pSearch = root.querySelector("#dhProfSearchInput");
    if (pSearch) pSearch.oninput = () => {
      const pos = pSearch.selectionStart;
      poolState.profSearch = pSearch.value;
      renderProxyPoolWorkspace();
      const again = document.getElementById("dhProfSearchInput");
      if (again) { again.focus(); try { again.setSelectionRange(pos, pos); } catch {} }
    };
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
          // Pick least-loaded node by default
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

    // Save pool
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
          toast(`代理池「${saved.name}」已保存，已绑定 ${bindingsList.length} 个环境`);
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

  /* ---------------- 2. 窗口列表代理列展示（hook core.js proxyLabel） ---------------- */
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

  /* ---------------- 3. 升级行内「修改代理」弹窗 (#quickProxyMask) ---------------- */
  function enhanceQuickProxyModal() {
    const mask = document.getElementById("quickProxyMask");
    if (!mask || mask.dataset.dhEnhanced) return;
    mask.dataset.dhEnhanced = "1";

    const tabs = mask.querySelector(".proxy-mode-tabs");
    if (tabs) {
      const lbl = document.createElement("label");
      lbl.innerHTML = '<input type="radio" name="qpSource" value="router_pool" id="qpSourceRouterPool">路由器代理池（叠号模式）';
      tabs.prepend(lbl);
    }

    const typeRow = document.getElementById("qpTypeRow");
    const routerBox = document.createElement("div");
    routerBox.id = "qpRouterPoolBox";
    routerBox.className = "dh-qp-section";
    routerBox.hidden = true;
    routerBox.innerHTML = `
      <div class="field">
        <label for="qpRouterPoolSelect">选择路由器代理池</label>
        <select class="select" id="qpRouterPoolSelect"></select>
      </div>
      <div class="field">
        <label for="qpRouterNodeSelect">池内固定节点（推荐固定，避免 IP 漂移）</label>
        <div class="dh-inline-row">
          <select class="select" id="qpRouterNodeSelect" style="flex:1"></select>
          <button type="button" class="btn small" id="qpRotateSessionBtn" hidden>换 IP</button>
        </div>
      </div>
      <div class="dh-hint" id="qpRouterHint">固定节点后该窗口优先走所选节点；若节点被禁用或移除，启动将拦截直连以防泄露真实 IP。</div>
    `;
    if (typeRow && typeRow.parentNode) {
      typeRow.parentNode.insertBefore(routerBox, typeRow);
    }

    // Add per-profile relay mode inside custom proxy section
    const smartWrap = document.getElementById("qpSmartWrap");
    const relayRow = document.createElement("div");
    relayRow.id = "qpDiehaoRelayBox";
    relayRow.className = "dh-qp-section";
    relayRow.style.marginTop = "4px";
    relayRow.hidden = true;
    relayRow.innerHTML = `
      <div class="field">
        <label for="qpRelayModeSelect">前置线路（落地代理中转方式）</label>
        <select class="select" id="qpRelayModeSelect">
          <option value="system">跟随系统代理（默认）</option>
          <option value="none">无（直连落地代理，不走系统代理）</option>
          <option value="relay">经 sing-box 前置线路中转（全局 / 本窗口专属）</option>
        </select>
      </div>
      <div class="field" id="qpRelayCustomWrap" hidden>
        <label for="qpRelayCustomUrl">窗口专属前置（留空沿用全局前置，支持 vless / trojan / ss / hy2 / http / socks5）</label>
        <input class="input mono" id="qpRelayCustomUrl" dir="ltr" spellcheck="false" placeholder="留空走全局前置，或粘贴 vless:// / trojan:// / socks5://...">
      </div>
    `;
    if (smartWrap && smartWrap.parentNode) {
      smartWrap.parentNode.insertBefore(relayRow, smartWrap.nextSibling);
    }

    function populateRouterNodes() {
      const pid = $("qpRouterPoolSelect").value;
      const pool = poolState.pools.find((x) => x.id === pid);
      const nodeSel = $("qpRouterNodeSelect");
      const usage = pool ? countNodeUsageAcrossProfiles(pool.id) : new Map();
      const opts = pool ? buildPoolNodeOptions(pool) : [];
      const prevVal = nodeSel.dataset.pendingValue || nodeSel.value || "";
      nodeSel.dataset.pendingValue = "";
      nodeSel.innerHTML = opts.length
        ? opts.map((o) => {
            const c = usage.get(o.id) || 0;
            return `<option value="${safeEsc(o.id)}">${safeEsc(o.label + (c ? `（已绑 ${c} 窗）` : ""))}</option>`;
          }).join("") + '<option value="">自动分配（不建议）</option>'
        : '<option value="">该代理池暂无可用节点</option>';
      if (prevVal && [...nodeSel.options].some((o) => o.value === prevVal)) {
        nodeSel.value = prevVal;
      } else if (opts.length) {
        nodeSel.value = opts[0].id;
      }
      const curOpt = opts.find((o) => o.id === nodeSel.value);
      $("qpRotateSessionBtn").hidden = !(curOpt && curOpt.hasSession);
    }

    function syncEnhancedLayout() {
      const isRouter = Boolean($("qpSourceRouterPool")?.checked);
      routerBox.hidden = !isRouter;
      const hideIds = ["qpTypeRow", "qpDirectCard", "qpSmartWrap", "qpRefreshUrlRow"];
      if (isRouter) {
        hideIds.forEach((id) => { const el = $(id); if (el) el.hidden = true; });
        relayRow.hidden = true;
        const lblSpan = $("qpTestBtn")?.querySelector("span");
        if (lblSpan) lblSpan.textContent = "测速查IP";
      } else {
        if ($("qpTypeRow")) $("qpTypeRow").hidden = false;
        if (typeof syncQuickProxyLayout === "function") syncQuickProxyLayout();
        const isCustomNonDirect = $("qpSourceCustom")?.checked && $("qpType")?.value !== "direct";
        relayRow.hidden = !isCustomNonDirect;
        $("qpRelayCustomWrap").hidden = $("qpRelayModeSelect").value !== "relay";
      }
    }

    $("qpSourceRouterPool").addEventListener("change", syncEnhancedLayout);
    $("qpSourceCustom")?.addEventListener("change", syncEnhancedLayout);
    $("qpSourcePool")?.addEventListener("change", syncEnhancedLayout);
    $("qpType")?.addEventListener("change", syncEnhancedLayout);
    $("qpRouterPoolSelect").addEventListener("change", populateRouterNodes);
    $("qpRouterNodeSelect").addEventListener("change", () => {
      const pool = poolState.pools.find((x) => x.id === $("qpRouterPoolSelect").value);
      const opts = pool ? buildPoolNodeOptions(pool) : [];
      const curOpt = opts.find((o) => o.id === $("qpRouterNodeSelect").value);
      $("qpRotateSessionBtn").hidden = !(curOpt && curOpt.hasSession);
    });
    $("qpRelayModeSelect").addEventListener("change", syncEnhancedLayout);

    $("qpRotateSessionBtn").addEventListener("click", async () => {
      if (!quickProxyProfileId) return;
      try {
        await api(`/profiles/${encodeURIComponent(quickProxyProfileId)}/rotate-session`, { method: "POST" });
        toast("已切换新会话 IP");
      } catch (err) {
        toast(err.message, true);
      }
    });

    // Wrap global openQuickProxyModal so it pre-populates router pool & relay state
    const origOpen = window.openQuickProxyModal;
    if (typeof origOpen === "function") {
      window.openQuickProxyModal = function patchedOpenQuickProxyModal(profileId, seqLabel = "") {
        origOpen(profileId, seqLabel);
        const p = (state.profiles || []).find((x) => x.id === profileId);
        const b = p?.proxy_pool_binding || poolState.bindings[profileId] || null;

        const poolSel = $("qpRouterPoolSelect");
        poolSel.innerHTML = poolState.pools.length
          ? poolState.pools.map((pl) => `<option value="${safeEsc(pl.id)}">${safeEsc(pl.name)}${pl.dynamic_rotating ? " [动态]" : ""}</option>`).join("")
          : '<option value="">尚未创建代理池（请先到「代理 IP」页创建）</option>';

        if (b && b.pool_id && poolState.pools.some((pl) => pl.id === b.pool_id)) {
          $("qpSourceRouterPool").checked = true;
          poolSel.value = b.pool_id;
          $("qpRouterNodeSelect").dataset.pendingValue = b.node_id || "";
          populateRouterNodes();
        } else {
          if (poolState.pools.length) {
            poolSel.value = poolState.pools[0].id;
            populateRouterNodes();
          }
          $("qpRelayModeSelect").value = b?.via_relay ? "relay" : b?.skip_system_proxy ? "none" : "system";
          $("qpRelayCustomUrl").value = b?.relay_url || "";
        }
        syncEnhancedLayout();
      };
    }

    // Intercept Test button in capture phase when router pool or sing-box relay is selected
    const testBtn = document.getElementById("qpTestBtn");
    if (testBtn) {
      testBtn.addEventListener("click", async (ev) => {
        const isRouter = Boolean($("qpSourceRouterPool")?.checked);
        const isCustomRelay = Boolean(
          $("qpSourceCustom")?.checked && $("qpType")?.value !== "direct" && $("qpRelayModeSelect")?.value === "relay"
        );
        if (!isRouter && !isCustomRelay) return;

        ev.stopImmediatePropagation();
        ev.preventDefault();
        const status = $("qpCheckStatus");
        testBtn.disabled = true;
        status.hidden = false;
        status.className = "proxy-check-pill";
        status.textContent = "正在通过 sing-box 探测真实出口 IP 与纯净度…";
        try {
          let payload;
          if (isRouter) {
            const poolId = $("qpRouterPoolSelect").value;
            const nodeId = $("qpRouterNodeSelect").value;
            if (!poolId) throw new Error("请先在「代理 IP」页创建路由器代理池");
            payload = {
              pool_id: poolId,
              node_id: nodeId || null,
              channel: $("qpChannel").value,
              exclude_profile_id: quickProxyProfileId || null,
            };
          } else {
            const host = $("qpHost").value.trim();
            const port = Number($("qpPort").value);
            if (!host || !port) throw new Error("请填写落地代理主机与端口");
            const u = $("qpUser").value.trim();
            const pw = $("qpPass").value;
            const auth = u ? `${encodeURIComponent(u)}:${encodeURIComponent(pw || "")}@` : "";
            payload = {
              raw_url: `${$("qpType").value}://${auth}${host}:${port}`,
              via_relay: true,
              relay_url: $("qpRelayCustomUrl").value.trim() || null,
              channel: $("qpChannel").value,
              exclude_profile_id: quickProxyProfileId || null,
            };
          }
          const res = await api("/proxy-pools/probe-node", { method: "POST", body: JSON.stringify(payload) });
          renderProbeResult(status, res, false);
          if (isRouter) await refreshProxyPools({ preserveDraft: true });
        } catch (err) {
          status.className = "proxy-check-pill err";
          status.textContent = err.message;
        } finally {
          testBtn.disabled = false;
        }
      }, true);
    }

    // Intercept Confirm button in capture phase for router pool or relay metadata
    const confirmBtn = document.getElementById("qpConfirmBtn");
    if (confirmBtn) {
      confirmBtn.addEventListener("click", async (ev) => {
        if (!quickProxyProfileId) return;
        const isRouter = Boolean($("qpSourceRouterPool")?.checked);
        if (isRouter) {
          ev.stopImmediatePropagation();
          ev.preventDefault();
          const poolId = $("qpRouterPoolSelect").value;
          const nodeId = $("qpRouterNodeSelect").value;
          if (!poolId) return toast("请先选择代理池", true);
          confirmBtn.disabled = true;
          confirmBtn.textContent = "保存中…";
          try {
            await api(`/profiles/${encodeURIComponent(quickProxyProfileId)}/pool-binding`, {
              method: "PUT",
              body: JSON.stringify({ pool_id: poolId, node_id: nodeId || null }),
            });
            closeModal("quickProxyMask");
            await refreshProxyPools({ preserveDraft: true });
            if (typeof refresh === "function") await refresh();
            toast("已绑定到路由器代理池");
          } catch (err) {
            toast(err.message, true);
          } finally {
            confirmBtn.disabled = false;
            confirmBtn.textContent = "确定";
          }
          return;
        }

        // For custom proxy mode with non-default relay mode ('relay' or 'none'), handle sequentially with zero race
        if ($("qpSourceCustom")?.checked && $("qpType")?.value !== "direct") {
          const relayMode = $("qpRelayModeSelect").value;
          if (relayMode === "relay" || relayMode === "none") {
            ev.stopImmediatePropagation();
            ev.preventDefault();
            const host = $("qpHost").value.trim();
            const port = Number($("qpPort").value);
            if (!host || !port) return toast("请填写代理主机和端口", true);
            const relayUrl = $("qpRelayCustomUrl").value.trim();
            const targetId = quickProxyProfileId;
            confirmBtn.disabled = true;
            confirmBtn.textContent = "保存中…";
            try {
              await api(`/profiles/${encodeURIComponent(targetId)}/proxy`, {
                method: "PUT",
                body: JSON.stringify({
                  mode: "custom",
                  name: $("qpName").value.trim() || null,
                  protocol: $("qpType").value,
                  host,
                  port,
                  username: $("qpUser").value.trim() || null,
                  password: $("qpPass").value || null,
                  refresh_url: ($("qpRefreshUrl")?.value || "").trim(),
                  auto_refresh: Boolean($("qpAutoRefresh")?.checked),
                  channel: $("qpChannel").value,
                  auto_check: false,
                }),
              });
              await api(`/profiles/${encodeURIComponent(targetId)}/pool-binding`, {
                method: "PUT",
                body: JSON.stringify({
                  pool_id: null,
                  via_relay: relayMode === "relay",
                  relay_url: relayMode === "relay" ? (relayUrl || null) : null,
                  skip_system_proxy: relayMode === "none",
                }),
              });
              closeModal("quickProxyMask");
              await refreshProxies();
              await refreshProxyPools({ preserveDraft: true });
              if (typeof refresh === "function") await refresh();
              toast(relayMode === "relay" ? "已保存代理（经 sing-box 前置线路中转）" : "已保存代理（直连落地，不走系统代理）");
            } catch (err) {
              toast(err.message, true);
            } finally {
              confirmBtn.disabled = false;
              confirmBtn.textContent = "确定";
            }
          }
        }
      }, true);
    }
  }

  /* ---------------- Bootstrap ---------------- */
  function boot() {
    enhanceQuickProxyModal();
    refreshProxyPools();

    // Re-sync right-column profile list whenever user navigates to Proxies page
    document.addEventListener("click", (e) => {
      const nav = e.target.closest?.('[data-page="proxies"], #navProxies');
      if (nav) {
        setTimeout(() => refreshProxyPools({ preserveDraft: true }), 80);
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }

  window.refreshProxyPools = refreshProxyPools;
})();
