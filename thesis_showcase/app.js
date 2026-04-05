const modules = [
  {
    id: "register",
    theme: "register",
    short: "注册",
    title: "车辆注册",
    subtitle: "生成成员凭证",
    endpoint: "/api/register",
    primaryAction: "发起注册",
    secondaryAction: "读取状态",
    fields: [
      {
        name: "vehicle_id",
        label: "车辆编号",
        type: "text",
        defaultValue: "veh-001",
        placeholder: "例如 veh-001",
        note: "输入车辆标识后直接执行。",
      },
    ],
    showContextCard: false,
    summary: [
      { label: "执行状态", getter: (payload) => formatRunStatus(payload) },
      { label: "成员标识", getter: (payload) => payload?.result?.member_id || payload?.state?.member_id || "--" },
      { label: "TPM 模式", getter: (payload) => payload?.result?.tpm_mode || payload?.state?.tpm_mode || "--" },
      { label: "耗时", getter: (payload) => formatMilliseconds(payload?.result?.elapsed_ms) },
    ],
  },
  {
    id: "strong-auth",
    theme: "strong",
    short: "强认证",
    title: "强认证",
    subtitle: "签发短期凭证",
    endpoint: "/api/strong-auth",
    primaryAction: "执行强认证",
    secondaryAction: "读取状态",
    fields: [
      {
        name: "vehicle_id",
        label: "车辆编号",
        type: "text",
        defaultValue: "veh-001",
        placeholder: "例如 veh-001",
        note: "执行成功后将签发短期凭证，供快速认证直接复用。",
      },
    ],
    showContextCard: false,
    summary: [
      { label: "执行状态", getter: (payload) => formatRunStatus(payload) },
      { label: "事件标识", getter: (payload) => payload?.result?.event_id || payload?.state?.last_event_id || "--" },
      { label: "版本号", getter: (payload) => asDisplayValue(payload?.result?.version) },
      { label: "耗时", getter: (payload) => formatMilliseconds(payload?.result?.elapsed_ms) },
    ],
  },
  {
    id: "fast-auth",
    theme: "fast",
    short: "快速认证",
    title: "快速认证",
    subtitle: "复用短期凭证认证",
    endpoint: "/api/fast-auth",
    primaryAction: "执行快速认证",
    secondaryAction: "读取状态",
    fields: [],
    showContextCard: true,
    contextTitle: "当前车辆",
    contextNote: "直接复用强认证阶段签发的短期凭证，无需再次输入车辆编号。",
    summary: [
      { label: "执行状态", getter: (payload) => formatRunStatus(payload) },
      { label: "返回原因", getter: (payload) => payload?.result?.reason || "--" },
      { label: "最近事件", getter: (payload) => payload?.state?.last_event_id || "--" },
      { label: "耗时", getter: (payload) => formatMilliseconds(payload?.result?.elapsed_ms) },
    ],
  },
  {
    id: "trace-revoke",
    theme: "trace",
    short: "追踪撤销",
    title: "追踪与撤销",
    subtitle: "按 event_id 推进撤销",
    endpoint: "/api/trace-revoke",
    primaryAction: "执行追踪撤销",
    secondaryAction: "读取状态",
    fields: [
      {
        name: "event_id",
        label: "事件编号",
        type: "text",
        defaultValue: "",
        placeholder: "留空时自动读取最近一次强认证事件",
        note: "业务输入以 event_id 为主。",
      },
    ],
    showContextCard: true,
    contextTitle: "当前车辆",
    contextNote: "车辆上下文沿用前序阶段状态；若已完成强认证，可直接复用最近一次 event_id。",
    summary: [
      { label: "追踪状态", getter: (payload) => payload?.result ? (payload.result.trace_ok ? "已完成" : "失败") : "--" },
      { label: "追踪成员", getter: (payload) => payload?.result?.trace_member_id || "--" },
      { label: "复验结果", getter: (payload) => payload?.result?.retry_reason || "--" },
      { label: "耗时", getter: (payload) => formatMilliseconds(payload?.result?.elapsed_ms) },
    ],
  },
];

const uiState = {
  activeModuleId: modules[0].id,
  activeVehicleId: "",
  apiBase: "",
  services: null,
  busyModuleId: null,
  outputs: {},
  forms: {},
};

const nav = document.getElementById("module-nav");
const detail = document.getElementById("module-detail");
const apiBaseInput = document.getElementById("api-base");
const refreshHealthButton = document.getElementById("refresh-health");
const serviceStatus = document.getElementById("service-status");
const healthUpdated = document.getElementById("health-updated");

initializeForms();
bindGlobalEvents();
renderAll();
refreshHealth();

function initializeForms() {
  modules.forEach((module) => {
    uiState.forms[module.id] = Object.fromEntries(
      module.fields.map((field) => [field.name, field.defaultValue ?? ""]),
    );
  });
}

function bindGlobalEvents() {
  apiBaseInput.addEventListener("input", (event) => {
    uiState.apiBase = event.target.value.trim();
  });
  refreshHealthButton.addEventListener("click", () => {
    refreshHealth();
  });
}

function renderAll() {
  renderNav();
  renderServices();
  renderDetail();
}

function renderNav() {
  nav.innerHTML = modules.map((module) => {
    const output = uiState.outputs[module.id];
    return `
      <button class="module-tab ${module.id === uiState.activeModuleId ? "active" : ""}" data-module-id="${module.id}" type="button">
        <span class="tab-title">${module.short}</span>
        <span class="tab-subtitle">${module.subtitle}</span>
        <span class="tab-status">${moduleStatusText(output)}</span>
      </button>
    `;
  }).join("");

  nav.querySelectorAll(".module-tab").forEach((button) => {
    button.addEventListener("click", () => {
      uiState.activeModuleId = button.dataset.moduleId;
      renderAll();
    });
  });
}

function renderServices() {
  if (!uiState.services) {
    serviceStatus.innerHTML = `
      <div class="service-card warn">
        <strong>等待检测</strong>
        <span>点击刷新获取服务状态</span>
      </div>
    `;
    healthUpdated.textContent = "未检测";
    return;
  }

  healthUpdated.textContent = `更新于 ${uiState.services.checked_at || "--"}`;
  serviceStatus.innerHTML = Object.values(uiState.services.items).map((item) => `
    <div class="service-card ${healthClass(item)}">
      <strong>${escapeHtml(item.label)}</strong>
      <span>${escapeHtml(compactEndpoint(item.url || "--"))}</span>
      <div class="service-state ${healthClass(item)}">${escapeHtml(item.message || "--")}</div>
    </div>
  `).join("");
}

function renderDetail() {
  const module = getActiveModule();
  const output = uiState.outputs[module.id];
  const isBusy = uiState.busyModuleId === module.id;

  detail.innerHTML = `
    <section class="module-stage theme-${module.theme}">
      <div class="module-banner">
        <div>
          <p class="eyebrow">${module.short}</p>
          <h3>${module.title}</h3>
          <p class="module-meta">${module.subtitle}</p>
        </div>
        <div class="module-pill">${module.endpoint}</div>
      </div>

      <div class="module-grid">
        <article class="panel input-panel">
          <div class="panel-header">
            <div>
              <p class="section-label">Input</p>
              <h4 class="panel-title">业务输入</h4>
            </div>
            <span class="panel-tag">表单</span>
          </div>
          <div class="form-grid">
            ${renderFields(module)}
          </div>
          <div class="button-row">
            <button class="action-btn primary" id="run-module" type="button" ${isBusy ? "disabled" : ""}>
              ${isBusy ? "执行中..." : module.primaryAction}
            </button>
            <button class="action-btn secondary" id="refresh-module-state" type="button" ${isBusy ? "disabled" : ""}>
              ${module.secondaryAction}
            </button>
          </div>
        </article>

        <article class="panel summary-panel">
          <div class="panel-header">
            <div>
              <p class="section-label">Summary</p>
              <h4 class="panel-title">状态摘要</h4>
            </div>
            <span class="panel-tag">概览</span>
          </div>
          <div class="summary-grid">
            ${module.summary.map((item) => `
              <div class="stat-card">
                <span>${item.label}</span>
                <strong>${escapeHtml(asDisplayValue(item.getter(output)))}</strong>
              </div>
            `).join("")}
          </div>
          <div class="status-strip">
            <div class="status-box">
              <p>当前模块：<strong>${module.title}</strong></p>
              <p>最近更新：<strong>${escapeHtml(output?.timestamp || "--")}</strong></p>
            </div>
            <div class="status-box">
              <p>后端状态：<strong>${backendSummaryText(uiState.services)}</strong></p>
              <p>当前车辆：<strong>${escapeHtml(currentVehicleId(module) || "--")}</strong></p>
            </div>
          </div>
        </article>

        <article class="panel output-panel">
          <div class="panel-header">
            <div>
              <p class="section-label">Output</p>
              <h4 class="panel-title">结果与日志</h4>
            </div>
            <span class="panel-tag">输出</span>
          </div>
          ${renderOutput(output)}
        </article>
      </div>
    </section>
  `;

  bindModuleEvents(module);
}

function renderFields(module) {
  const cards = [];

  if (module.showContextCard) {
    cards.push(`
      <div class="field-card context-card">
        <label class="field-label">${escapeHtml(module.contextTitle || "当前车辆")}</label>
        <div class="context-value">${escapeHtml(resolveVehicleId(module.id) || "--")}</div>
        <p class="field-note">${escapeHtml(module.contextNote || "沿用当前车辆上下文执行。")}</p>
      </div>
    `);
  }

  module.fields.forEach((field) => {
    const value = uiState.forms[module.id][field.name] ?? "";
    if (field.type === "textarea") {
      cards.push(`
        <div class="field-card">
          <label class="field-label" for="${module.id}-${field.name}">${field.label}</label>
          <textarea class="field-textarea" id="${module.id}-${field.name}" data-field-name="${field.name}" placeholder="${escapeHtml(field.placeholder || "")}">${escapeHtml(value)}</textarea>
          <p class="field-note">${field.note}</p>
        </div>
      `);
      return;
    }

    cards.push(`
      <div class="field-card">
        <label class="field-label" for="${module.id}-${field.name}">${field.label}</label>
        <input class="field-input" id="${module.id}-${field.name}" data-field-name="${field.name}" type="text" value="${escapeHtml(value)}" placeholder="${escapeHtml(field.placeholder || "")}">
        <p class="field-note">${field.note}</p>
      </div>
    `);
  });

  return cards.join("");
}

function renderOutput(output) {
  if (!output) {
    return `
      <div class="output-empty">
        执行当前模块后，这里会显示结果、状态快照和日志。
      </div>
    `;
  }

  return `
    <div class="output-grid">
      <div class="output-card">
        <div class="output-card-header">
          <h5>执行结果</h5>
        </div>
        <pre class="json-block">${escapeHtml(prettyJson(output.result || { message: output.message || "已读取状态" }))}</pre>
      </div>
      <div class="output-card">
        <div class="output-card-header">
          <h5>状态快照</h5>
        </div>
        <pre class="json-block">${escapeHtml(prettyJson(output.state || {}))}</pre>
      </div>
    </div>
    <div class="log-grid">
      ${renderLogs(output.logs)}
    </div>
  `;
}

function renderLogs(logs) {
  if (!logs || Object.keys(logs).length === 0) {
    return `
      <div class="log-card">
        <h5>暂无日志</h5>
        <pre class="log-block">当前模块还没有关联日志。</pre>
      </div>
    `;
  }

  return Object.entries(logs).map(([groupName, records]) => `
    <div class="log-card">
      <h5>${escapeHtml(groupName)}</h5>
      <pre class="log-block">${escapeHtml(formatLogRecords(records))}</pre>
    </div>
  `).join("");
}

function bindModuleEvents(module) {
  detail.querySelectorAll("[data-field-name]").forEach((element) => {
    element.addEventListener("input", (event) => {
      const fieldName = event.target.dataset.fieldName;
      uiState.forms[module.id][fieldName] = event.target.value;
    });
  });

  document.getElementById("run-module").addEventListener("click", () => {
    runModule(module);
  });

  document.getElementById("refresh-module-state").addEventListener("click", () => {
    loadModuleState(module);
  });
}

async function runModule(module) {
  const payload = collectPayload(module);
  uiState.busyModuleId = module.id;
  renderDetail();

  try {
    const response = await requestJson(module.endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    syncContextAfterResponse(module, payload, response);
    uiState.outputs[module.id] = stampOutput(response);
    uiState.services = response.services || uiState.services;
  } catch (error) {
    uiState.outputs[module.id] = stampOutput({
      ok: false,
      error: error.message,
      result: { reason: error.message },
      logs: {},
      state: {},
    });
  } finally {
    uiState.busyModuleId = null;
    renderAll();
  }
}

async function loadModuleState(module) {
  const vehicleId = resolveVehicleId(module.id);
  if (!vehicleId) {
    uiState.outputs[module.id] = stampOutput({
      ok: false,
      error: "缺少车辆上下文，请先完成注册或输入车辆编号",
      result: { reason: "缺少车辆上下文，请先完成注册或输入车辆编号" },
      logs: {},
      state: {},
    });
    renderAll();
    return;
  }

  uiState.busyModuleId = module.id;
  renderDetail();
  try {
    const response = await requestJson(`/api/state/${encodeURIComponent(vehicleId)}?module=${encodeURIComponent(module.id)}`);
    syncContextAfterResponse(module, { vehicle_id: vehicleId }, response);
    uiState.outputs[module.id] = stampOutput(response);
    uiState.services = response.services || uiState.services;
  } catch (error) {
    uiState.outputs[module.id] = stampOutput({
      ok: false,
      error: error.message,
      result: { reason: error.message },
      logs: {},
      state: {},
    });
  } finally {
    uiState.busyModuleId = null;
    renderAll();
  }
}

async function refreshHealth() {
  refreshHealthButton.disabled = true;
  try {
    const response = await requestJson("/api/health");
    uiState.services = response.services;
  } catch (error) {
    uiState.services = {
      checked_at: new Date().toLocaleString("zh-CN"),
      items: {
        showcase: {
          label: "Showcase API",
          ok: false,
          message: error.message,
          url: buildUrl("/api/health"),
        },
      },
    };
  } finally {
    refreshHealthButton.disabled = false;
    renderServices();
  }
}

function collectPayload(module) {
  const payload = {};
  module.fields.forEach((field) => {
    const value = uiState.forms[module.id][field.name];
    if (typeof value === "string") {
      if (value.trim() !== "") {
        payload[field.name] = value.trim();
      }
    } else if (value !== undefined && value !== null && value !== "") {
      payload[field.name] = value;
    }
  });

  const resolvedVehicleId = resolveVehicleId(module.id);
  if (module.id !== "register" && module.id !== "strong-auth" && resolvedVehicleId) {
    payload.vehicle_id = resolvedVehicleId;
  }

  return payload;
}

function syncContextAfterResponse(module, payload, response) {
  const responseVehicleId = String(response?.vehicle_id || response?.state?.vehicle_id || payload?.vehicle_id || "").trim();
  if (responseVehicleId) {
    uiState.activeVehicleId = responseVehicleId;
  }

  if ((module.id === "register" || module.id === "strong-auth") && payload?.vehicle_id) {
    uiState.activeVehicleId = payload.vehicle_id;
  }

  const latestEventId = response?.result?.event_id || response?.state?.last_event_id || "";
  if (module.id === "strong-auth" && latestEventId) {
    uiState.forms["trace-revoke"].event_id = latestEventId;
  }

  if (module.id === "trace-revoke" && !uiState.forms[module.id].event_id && latestEventId) {
    uiState.forms[module.id].event_id = latestEventId;
  }
}

function resolveVehicleId(moduleId = uiState.activeModuleId) {
  const moduleVehicle = (uiState.forms[moduleId]?.vehicle_id || "").trim();
  const activeVehicle = (uiState.activeVehicleId || "").trim();
  const strongVehicle = (uiState.forms["strong-auth"]?.vehicle_id || "").trim();
  const registerVehicle = (uiState.forms["register"]?.vehicle_id || "").trim();
  return moduleVehicle || activeVehicle || strongVehicle || registerVehicle;
}

function currentVehicleId(module) {
  return resolveVehicleId(module.id);
}

function getActiveModule() {
  return modules.find((module) => module.id === uiState.activeModuleId);
}

async function requestJson(path, options = {}) {
  const response = await fetch(buildUrl(path), options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const reason = data?.error || data?.reason || `请求失败 (${response.status})`;
    throw new Error(reason);
  }
  return data;
}

function buildUrl(path) {
  const base = uiState.apiBase.replace(/\/$/, "");
  return base ? `${base}${path}` : path;
}

function stampOutput(payload) {
  return {
    ...payload,
    timestamp: new Date().toLocaleString("zh-CN"),
  };
}

function formatRunStatus(payload) {
  if (!payload) {
    return "--";
  }
  if (payload.ok) {
    return "成功";
  }
  return payload?.error || payload?.result?.reason || payload?.reason || "失败";
}

function moduleStatusText(output) {
  if (!output) {
    return "尚未执行";
  }
  return output.ok ? "最近成功" : `最近失败: ${formatRunStatus(output)}`;
}

function backendSummaryText(services) {
  if (!services?.items) {
    return "未检测";
  }
  const values = Object.values(services.items);
  const down = values.filter((item) => !item.ok).length;
  if (down === 0) {
    return "全部可达";
  }
  return `${down} 个服务未就绪`;
}

function compactEndpoint(rawUrl) {
  if (!rawUrl || rawUrl === "--") {
    return "--";
  }
  try {
    const url = new URL(rawUrl);
    return `${url.host}${url.pathname && url.pathname !== "/" ? url.pathname : ""}`;
  } catch {
    return rawUrl;
  }
}

function healthClass(item) {
  if (item?.ok) {
    return "ok";
  }
  if (item?.warning) {
    return "warn";
  }
  return "bad";
}

function formatMilliseconds(value) {
  if (value === undefined || value === null || value === "") {
    return "--";
  }
  return `${Number(value).toFixed(3)} ms`;
}

function asDisplayValue(value) {
  if (value === undefined || value === null || value === "") {
    return "--";
  }
  if (typeof value === "object") {
    return prettyJson(value);
  }
  return String(value);
}

function formatLogRecords(records) {
  if (!records || records.length === 0) {
    return "暂无记录";
  }
  return records.map((item) => prettyJson(item)).join("\n\n");
}

function prettyJson(value) {
  return JSON.stringify(value, null, 2);
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
