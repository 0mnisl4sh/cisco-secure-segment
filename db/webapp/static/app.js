/* MaxPatrol-style SIEM frontend wired to Flask + PostgreSQL 18 RBAC API */
(function () {
  const state = {
    user: null,
    view: "events",
    evCat: "all",
    evQuery: "",
    events: [],
    selectedEventId: null,
    incidents: [],
    selectedIncidentId: null,
    incidentDetail: null,
    hosts: [],
    attackers: [],
    selectedHostId: null,
    policies: null,
    policyTab: "zbfw",
    autoTimer: null,
  };

  const TITLES = {
    events: "События",
    incidents: "Инциденты",
    assets: "Активы",
    policies: "Политики и правила",
  };

  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  const fmtTime = (iso) => {
    if (!iso) return "–";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString("ru-RU", { hour12: false });
  };

  const fmtDateTime = (iso) => {
    if (!iso) return "–";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString("ru-RU", { hour12: false });
  };

  const sevOfEvent = (e) => {
    if (e.base_risk >= 80 || e.mnemonic === "QUIET_MODE_ON") return "critical";
    if (e.base_risk >= 35) return "high";
    if (e.base_risk >= 15) return "medium";
    return "low";
  };

  const sevBadge = (s) => {
    const map = {
      critical: ["b-crit", "Critical"],
      high: ["b-high", "High"],
      medium: ["b-med", "Medium"],
      low: ["b-low", "Low"],
    };
    const [cls, txt] = map[s] || ["b-low", s];
    return `<span class="badge ${cls}">${esc(txt)}</span>`;
  };

  const stBadge = (s) => {
    const map = {
      open: ["b-crit", "Открыт"],
      investigating: ["b-high", "В работе"],
      closed: ["b-ok", "Закрыт"],
    };
    const [cls, txt] = map[s] || ["b-low", s];
    return `<span class="badge ${cls}">${esc(txt)}</span>`;
  };

  const riskBadge = (score) => {
    const cls = score >= 85 ? "b-crit" : score >= 65 ? "b-high" : score >= 40 ? "b-med" : "b-low";
    return `<span class="badge ${cls} mono">${score} / 100</span>`;
  };

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && url !== "/api/login") {
      showLogin();
    }
    return { ok: res.ok, status: res.status, data };
  }

  function showLogin(errMsg = "") {
    document.getElementById("loginOverlay").classList.remove("hidden");
    const box = document.getElementById("loginError");
    if (errMsg) {
      box.textContent = errMsg;
      box.classList.remove("hidden");
    } else {
      box.classList.add("hidden");
    }
  }

  function hideLogin() {
    document.getElementById("loginOverlay").classList.add("hidden");
  }

  function updateTopbarUser() {
    const pill = document.getElementById("rolePill");
    if (!state.user) {
      pill.textContent = "–";
      pill.classList.remove("is-admin");
      return;
    }
    pill.textContent = `${state.user.username} (${state.user.db_role})`;
    pill.classList.toggle("is-admin", state.user.username === "admin");
  }

  /* ======================== EVENTS ======================== */
  function renderHistogram(buckets) {
    const svg = document.getElementById("histSvg");
    const meta = document.getElementById("histMeta");
    if (!buckets || !buckets.length) {
      svg.innerHTML = "";
      meta.textContent = "Нет данных";
      return;
    }
    const maxVal = Math.max(1, ...buckets.map((b) => b.total));
    const totalSum = buckets.reduce((a, b) => a + b.total, 0);
    const alertSum = buckets.reduce((a, b) => a + b.alerts, 0);
    meta.textContent = `Событий в окне: ${totalSum} · Нарушений/атак: ${alertSum}`;

    const padX = 12;
    const width = 920 - padX * 2;
    const step = width / buckets.length;
    const barW = Math.max(4, Math.min(26, step - 3));
    const labelEvery = Math.max(1, Math.ceil(buckets.length / 12));

    let html = "";
    buckets.forEach((b, i) => {
      const x = padX + i * step + (step - barW) / 2;
      const h = b.total > 0 ? Math.max(4, Math.round((b.total / maxVal) * 40)) : 2;
      const y = 44 - h;
      const fill = b.total === 0 ? "#e4e7ec" : b.alerts >= 5 ? "#d92d20" : b.alerts > 0 ? "#f79009" : "#667085";
      html += `<rect x="${x.toFixed(1)}" y="${y}" width="${barW.toFixed(1)}" height="${h}" rx="1.5" fill="${fill}">
        <title>${b.label} MSK: всего ${b.total}, нарушений ${b.alerts}</title>
      </rect>`;
      if (i % labelEvery === 0 || i === buckets.length - 1) {
        html += `<text x="${(x + barW / 2).toFixed(1)}" y="57" text-anchor="middle" font-size="10" font-family="Consolas, monospace" fill="#667085">${b.label}</text>`;
      }
    });
    svg.innerHTML = html;
  }

  async function loadEvents() {
    const qs = new URLSearchParams({
      category: state.evCat,
      q: state.evQuery,
      limit: "250",
    });
    const { ok, data } = await api(`/api/events?${qs.toString()}`);
    if (!ok) return;

    state.events = data.events || [];
    const c = data.counters || {};
    document.getElementById("cnt-all").textContent = c.all_cnt ?? 0;
    document.getElementById("cnt-drop").textContent = c.drop_cnt ?? 0;
    document.getElementById("cnt-acl").textContent = c.acl_cnt ?? 0;
    document.getElementById("cnt-ssh").textContent = c.ssh_cnt ?? 0;
    document.getElementById("cnt-config").textContent = c.config_cnt ?? 0;
    document.getElementById("cnt-audit").textContent = c.audit_cnt ?? 0;

    renderHistogram(data.histogram || []);

    if (!state.selectedEventId || !state.events.some((e) => e.event_id === state.selectedEventId)) {
      state.selectedEventId = state.events.length ? state.events[0].event_id : null;
    }
    renderEventsTable();
  }

  function renderEventsTable() {
    const tbody = document.getElementById("eventsBody");
    tbody.innerHTML = state.events
      .map((e) => {
        const sev = sevOfEvent(e);
        const src = e.src_ip ? `${e.src_ip}${e.src_port != null ? ":" + e.src_port : ""}` : "–";
        const dst = e.dst_ip ? `${e.dst_ip}${e.dst_port != null ? ":" + e.dst_port : ""}` : "–";
        const target = e.zone_pair_name || e.acl_name || "–";
        const incBadges = (e.incident_ids || [])
          .map((id) => `<span class="badge b-crit mono">INC #${id}</span>`)
          .join(" ");
        return `
          <tr data-eid="${e.event_id}" class="${e.event_id === state.selectedEventId ? "selected" : ""}">
            <td class="sev-cell mono"><span class="sev-bar sev-${sev}"></span>${fmtTime(e.occurred_at)}</td>
            <td class="mono" style="color:#667085;">${e.seq_no ?? "–"}</td>
            <td class="mono">${esc(e.facility)}/${esc(e.mnemonic)}</td>
            <td class="mono">${esc(src)} ${e.src_zone ? `<span style="color:#667085;">(${esc(e.src_zone)})</span>` : ""}</td>
            <td class="mono">${esc(dst)}</td>
            <td class="mono">${esc(target)}</td>
            <td class="mono">${esc(e.account_username || "–")}</td>
            <td>${incBadges || '<span style="color:#98a2b3;">–</span>'}</td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("tr").forEach((tr) => {
      tr.onclick = () => {
        state.selectedEventId = Number(tr.dataset.eid);
        renderEventsTable();
      };
    });

    renderEventInspector();
  }

  function renderEventInspector() {
    const box = document.getElementById("eventInspector");
    const ev = state.events.find((e) => e.event_id === state.selectedEventId);
    if (!ev) {
      box.innerHTML = `<div class="insp-body" style="color:#667085;">Нет выбранного события.</div>`;
      return;
    }
    const sev = sevOfEvent(ev);
    const incLinks = (ev.incident_ids || [])
      .map((id) => `<button class="btn-sec btn-xs mono jump-inc" data-iid="${id}">Открыть INC #${id}</button>`)
      .join(" ");
    box.innerHTML = `
      <div class="insp-head">
        <div style="display:flex; align-items:center; justify-content:space-between;">
          <span class="mono" style="font-size:11.5px; color:#667085;">EVENT #${ev.event_id} · seq_no ${ev.seq_no ?? "–"}</span>
          ${sevBadge(sev)}
        </div>
        <div class="insp-title mono">${esc(ev.facility)}/${esc(ev.mnemonic)}</div>
      </div>
      <div class="insp-body">
        <div>
          <div class="insp-sec-title">Нормализованные поля (v_events_enriched)</div>
          <div class="kv-grid">
            <div class="kv-k">Время (MSK)</div><div class="kv-v mono">${fmtDateTime(ev.occurred_at)}</div>
            <div class="kv-k">Источник</div><div class="kv-v mono">${esc(ev.src_ip || "–")}${ev.src_port != null ? ":" + ev.src_port : ""}</div>
            <div class="kv-k">Зона (src_ip &lt;&lt;=)</div><div class="kv-v mono">${esc(ev.src_zone || "–")}</div>
            <div class="kv-k">Назначение</div><div class="kv-v mono">${esc(ev.dst_ip || "–")}${ev.dst_port != null ? ":" + ev.dst_port : ""} (${esc(ev.dst_zone || "–")})</div>
            <div class="kv-k">Протокол</div><div class="kv-v mono">${esc(ev.protocol || "–")}</div>
            <div class="kv-k">ZBFW / Policy</div><div class="kv-v mono">${esc(ev.zone_pair_name || "–")} ${ev.policy_map ? "(" + esc(ev.policy_map) + ")" : ""}</div>
            <div class="kv-k">ACL</div><div class="kv-v mono">${esc(ev.acl_name || "–")} ${ev.acl_action ? "(" + esc(ev.acl_action) + ")" : ""}</div>
            <div class="kv-k">Учётка</div><div class="kv-v mono">${esc(ev.account_username || "–")}</div>
            <div class="kv-k">Базовый риск</div><div class="kv-v mono">${ev.base_risk} / 100</div>
            <div class="kv-k">Инциденты</div><div class="kv-v">${incLinks || '<span style="color:#667085;">Не связано (фон)</span>'}</div>
          </div>
        </div>
        <div>
          <div class="insp-sec-title">Сырая строка Cisco IOS (raw_message)</div>
          <div class="raw-box">${esc(ev.raw_message)}</div>
        </div>
      </div>
    `;
    box.querySelectorAll(".jump-inc").forEach((b) => {
      b.onclick = () => {
        state.selectedIncidentId = Number(b.dataset.iid);
        switchView("incidents");
      };
    });
  }

  /* ======================== INCIDENTS ======================== */
  async function loadIncidents() {
    const { ok, data } = await api("/api/incidents");
    if (!ok) return;
    state.incidents = data.incidents || [];
    document.getElementById("openIncBadge").textContent = data.open_count ?? 0;

    if (!state.selectedIncidentId || !state.incidents.some((i) => i.incident_id === state.selectedIncidentId)) {
      state.selectedIncidentId = state.incidents.length ? state.incidents[0].incident_id : null;
    }
    renderIncidentsTable();
    if (state.selectedIncidentId) {
      await loadIncidentDetail(state.selectedIncidentId);
    } else {
      document.getElementById("incidentInspector").innerHTML =
        `<div class="insp-body" style="color:#667085;">Инцидентов пока нет.</div>`;
    }
  }

  function renderIncidentsTable() {
    const tbody = document.getElementById("incidentsBody");
    tbody.innerHTML = state.incidents
      .map(
        (i) => `
      <tr data-iid="${i.incident_id}" class="${i.incident_id === state.selectedIncidentId ? "selected" : ""}">
        <td class="sev-cell mono"><span class="sev-bar sev-${esc(i.severity)}"></span>INC #${i.incident_id}</td>
        <td>${sevBadge(i.severity)}</td>
        <td>${riskBadge(i.risk_score)}</td>
        <td class="mono" style="color:#475467;">${i.raw_risk_sum}</td>
        <td style="font-weight:600;">${esc(i.rule_name)}</td>
        <td class="mono">${esc(i.src_ip)} <span style="color:#667085;">(${esc(i.src_zone)})</span></td>
        <td>${stBadge(i.status)}</td>
        <td class="mono">${esc(i.assigned_to || "–")}</td>
        <td class="mono">${i.active_evidence_count}/${i.evidence_count}</td>
      </tr>
    `
      )
      .join("");

    tbody.querySelectorAll("tr").forEach((tr) => {
      tr.onclick = () => {
        state.selectedIncidentId = Number(tr.dataset.iid);
        renderIncidentsTable();
        loadIncidentDetail(state.selectedIncidentId);
      };
    });
  }

  async function loadIncidentDetail(id) {
    const { ok, data } = await api(`/api/incidents/${id}`);
    if (!ok) return;
    state.incidentDetail = data;
    renderIncidentInspector();
  }

  function showIncNotice(msg, isOk = false) {
    const el = document.getElementById("incNotice");
    el.textContent = msg;
    el.classList.toggle("notice-ok", isOk);
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 4500);
  }

  function renderIncidentInspector() {
    const box = document.getElementById("incidentInspector");
    const detail = state.incidentDetail;
    if (!detail || !detail.incident) return;
    const inc = detail.incident;
    const evList = detail.evidence || [];
    const clList = detail.changelog || [];

    box.innerHTML = `
      <div class="insp-head">
        <div style="display:flex; align-items:center; justify-content:space-between;">
          <span class="mono" style="font-size:11.5px; color:#667085;">INCIDENT #${inc.incident_id}</span>
          <div style="display:flex; gap:5px; align-items:center;">
            ${sevBadge(inc.severity)} ${riskBadge(inc.risk_score)} ${stBadge(inc.status)}
          </div>
        </div>
        <div class="insp-title">${esc(inc.rule_name)}</div>
      </div>
      <div class="insp-body">
        <div>
          <div class="insp-sec-title">Параметры кейса (v_incidents_summary)</div>
          <div class="kv-grid">
            <div class="kv-k">Источник</div><div class="kv-v mono">${esc(inc.src_ip)} (${esc(inc.src_zone)})</div>
            <div class="kv-k">Ответственный</div><div class="kv-v mono">${esc(inc.assigned_to || "–")}</div>
            <div class="kv-k">Оценка риска</div><div class="kv-v mono">${inc.risk_score}/100 (сумма улик: ${inc.raw_risk_sum})</div>
            <div class="kv-k">Открыт</div><div class="kv-v mono">${fmtDateTime(inc.opened_at)}</div>
            <div class="kv-k">Закрыт</div><div class="kv-v mono">${fmtDateTime(inc.closed_at)}</div>
          </div>
        </div>

        <div>
          <div class="insp-sec-title">Смена статуса (fn_update_incident_status → Триггер 2)</div>
          <div style="display:flex; flex-direction:column; gap:6px;">
            <div style="display:flex; gap:6px; align-items:center;">
              <select id="assignSelect" class="input-sm mono" style="flex:1;">
                <option value="">Ответственный (без изменений)</option>
                <option value="auditor" ${inc.assigned_to === "auditor" ? "selected" : ""}>auditor</option>
                <option value="admin" ${inc.assigned_to === "admin" ? "selected" : ""}>admin</option>
              </select>
            </div>
            <input id="statusComment" class="input-sm" placeholder="Комментарий в changelog (необязательно)..." />
            <div style="display:flex; gap:6px; flex-wrap:wrap;">
              ${["open", "investigating", "closed"]
                .map(
                  (s) =>
                    `<button data-set-st="${s}" class="btn-sec mono ${inc.status === s ? "active" : ""}">${s}</button>`
                )
                .join("")}
            </div>
          </div>
        </div>

        <div>
          <div class="insp-sec-title">Улики M:N (evidence · ${inc.active_evidence_count} акт. / ${inc.evidence_count} всего)</div>
          <div style="display:flex; flex-direction:column; gap:6px;">
            ${evList
              .map(
                (ev) => `
              <div class="ev-card ${ev.verdict === "noise" ? "is-noise" : ""}">
                <div style="display:flex; justify-content:space-between; gap:6px; align-items:center;">
                  <strong class="mono">#${ev.event_id} · ${esc(ev.facility)}/${esc(ev.mnemonic)}</strong>
                  <span class="badge b-low mono">вес ${ev.risk_points}</span>
                </div>
                <div class="mono" style="color:#475467;">
                  ${fmtTime(ev.occurred_at)} · ${esc(ev.src_ip || "–")} → ${esc(ev.dst_ip || "–")}${ev.dst_port != null ? ":" + ev.dst_port : ""} ${ev.zone_pair_name ? "(" + esc(ev.zone_pair_name) + ")" : ""}
                </div>
                <div style="color:#667085;">${esc(ev.reason)} (добавил: <span class="mono">${esc(ev.added_by)}</span>)</div>
                <div style="display:flex; gap:4px; align-items:center;">
                  <span style="color:#667085; margin-right:4px;">Вердикт:</span>
                  ${["primary", "supporting", "noise"]
                    .map(
                      (v) =>
                        `<button class="btn-sec btn-xs mono set-verdict ${ev.verdict === v ? "active" : ""}" data-eid="${ev.event_id}" data-verdict="${v}">${v}</button>`
                    )
                    .join("")}
                </div>
              </div>
            `
              )
              .join("")}
          </div>

          <form id="attachEvForm" style="display:flex; gap:5px; margin-top:8px; flex-wrap:wrap;">
            <input id="attachEvId" type="number" min="1" class="input-sm mono" style="width:110px;" placeholder="event_id" required />
            <input id="attachEvReason" class="input-sm" style="flex:1; min-width:120px;" placeholder="Причина прикрепления..." />
            <button type="submit" class="btn-sec">Прикрепить</button>
          </form>
        </div>

        <div>
          <div class="insp-sec-title">Журнал аудита (changelog · ${clList.length})</div>
          <div style="display:flex; flex-direction:column; gap:5px;">
            ${clList
              .map(
                (h) => `
              <div class="cl-row">
                <div>
                  <span class="mono" style="color:#667085;">${fmtDateTime(h.changed_at)}</span> ·
                  <strong class="mono">${esc(h.changed_by)}</strong>:
                  <span class="mono">${esc(h.old_status || "NULL")} → ${esc(h.new_status)}</span>
                </div>
                <div style="color:#475467; margin-top:2px;">${esc(h.comment)}</div>
              </div>
            `
              )
              .join("")}
          </div>
        </div>
      </div>
    `;

    box.querySelectorAll("[data-set-st]").forEach((btn) => {
      btn.onclick = async () => {
        const newStatus = btn.dataset.setSt;
        const assigned = document.getElementById("assignSelect").value || null;
        const comment = document.getElementById("statusComment").value.trim();
        const { ok, data } = await api(`/api/incidents/${inc.incident_id}/status`, {
          method: "POST",
          body: JSON.stringify({ status: newStatus, assigned_to: assigned, comment }),
        });
        if (!ok) {
          showIncNotice(data.error || "Ошибка обновления статуса");
          return;
        }
        state.incidentDetail = data;
        showIncNotice(`Статус инцидента #${inc.incident_id} обновлён на ${newStatus}.`, true);
        await loadIncidents();
      };
    });

    box.querySelectorAll(".set-verdict").forEach((btn) => {
      btn.onclick = async () => {
        const eid = Number(btn.dataset.eid);
        const verdict = btn.dataset.verdict;
        const { ok, data } = await api(`/api/incidents/${inc.incident_id}/evidence/${eid}`, {
          method: "PATCH",
          body: JSON.stringify({ verdict }),
        });
        if (!ok) {
          showIncNotice(data.error || "Ошибка обновления вердикта");
          return;
        }
        state.incidentDetail = data;
        showIncNotice(`Улика #${eid} помечена как ${verdict}; риск пересчитан.`, true);
        await loadIncidents();
      };
    });

    document.getElementById("attachEvForm").onsubmit = async (e) => {
      e.preventDefault();
      const eid = Number(document.getElementById("attachEvId").value);
      const reason = document.getElementById("attachEvReason").value.trim();
      const { ok, data } = await api(`/api/incidents/${inc.incident_id}/evidence`, {
        method: "POST",
        body: JSON.stringify({ event_id: eid, verdict: "supporting", reason }),
      });
      if (!ok) {
        showIncNotice(data.error || "Не удалось прикрепить событие");
        return;
      }
      state.incidentDetail = data;
      showIncNotice(`Событие #${eid} прикреплено к инциденту #${inc.incident_id}.`, true);
      await loadIncidents();
    };
  }

  /* ======================== ASSETS ======================== */
  async function loadAssets() {
    const { ok, data } = await api("/api/assets");
    if (!ok) return;
    state.hosts = data.hosts || [];
    state.attackers = data.top_attackers || [];
    if (!state.selectedHostId && state.hosts.length) {
      state.selectedHostId = state.hosts[0].host_id;
    }
    renderAssets();
  }

  function renderAssets() {
    const tbody = document.getElementById("assetsBody");
    tbody.innerHTML = state.hosts
      .map(
        (h) => `
      <tr data-hid="${h.host_id}" class="${h.host_id === state.selectedHostId ? "selected" : ""}">
        <td class="mono" style="font-weight:700;">${esc(h.hostname)}</td>
        <td class="mono">${esc(h.cml_node)}</td>
        <td>${esc(h.os)}</td>
        <td>${esc(h.role)}</td>
        <td class="mono">${h.interfaces.length}</td>
        <td class="mono" style="color:#475467;">${h.interfaces.map((i) => esc(i.ip_address)).join(", ")}</td>
      </tr>
    `
      )
      .join("");

    tbody.querySelectorAll("tr").forEach((tr) => {
      tr.onclick = () => {
        state.selectedHostId = Number(tr.dataset.hid);
        renderAssets();
      };
    });

    document.getElementById("attackersBody").innerHTML = state.attackers
      .map(
        (a) => `
      <tr>
        <td class="mono" style="font-weight:600;">${esc(a.src_ip)}</td>
        <td class="mono">${esc(a.src_zone)}</td>
        <td class="mono">${a.suspicious_events}</td>
        <td class="mono">${a.drop_events}</td>
        <td class="mono">${a.acl_deny_events}</td>
        <td class="mono">${a.login_fail_events}</td>
        <td class="mono">${a.incidents_total} (${a.incidents_open})</td>
        <td>${riskBadge(a.max_risk_score)}</td>
        <td class="mono">${a.cumulative_risk_sum}</td>
      </tr>
    `
      )
      .join("");

    const h = state.hosts.find((x) => x.host_id === state.selectedHostId) || state.hosts[0];
    if (!h) return;
    document.getElementById("assetInspector").innerHTML = `
      <div class="insp-head">
        <span class="mono" style="font-size:11.5px; color:#667085;">HOST #${h.host_id} · ${esc(h.cml_node)}</span>
        <div class="insp-title mono">${esc(h.hostname)}</div>
      </div>
      <div class="insp-body">
        <div class="kv-grid">
          <div class="kv-k">ОС / ПО</div><div class="kv-v">${esc(h.os)}</div>
          <div class="kv-k">Роль</div><div class="kv-v">${esc(h.role)}</div>
        </div>
        <div>
          <div class="insp-sec-title">Интерфейсы и зоны (v_assets_inventory)</div>
          <div style="display:flex; flex-direction:column; gap:6px;">
            ${h.interfaces
              .map(
                (i) => `
              <div class="ev-card">
                <div style="display:flex; justify-content:space-between; align-items:center;">
                  <strong class="mono">${esc(i.if_name)}</strong>
                  <span class="badge b-med mono">${esc(i.zone_name)} (${esc(i.zone_subnet || "SELF")})</span>
                </div>
                <div class="mono">IP: ${esc(i.ip_address)}</div>
                <div class="mono" style="color:#667085;">NAT: ${esc(i.nat_mode)} · uRPF: ${esc(i.urpf_mode)}</div>
              </div>
            `
              )
              .join("")}
          </div>
        </div>
      </div>
    `;
  }

  /* ======================== POLICIES ======================== */
  async function loadPolicies() {
    const { ok, data } = await api("/api/policies");
    if (!ok) return;
    state.policies = data;
    renderPolicies();
  }

  function showPolicyNotice(msg, isOk = false) {
    const el = document.getElementById("policyNotice");
    el.textContent = msg;
    el.classList.toggle("notice-ok", isOk);
    el.classList.remove("hidden");
  }

  function renderPolicies() {
    const notice = document.getElementById("policyNotice");
    const box = document.getElementById("policyContent");
    notice.classList.add("hidden");
    if (!state.policies) return;

    if (state.policyTab === "zbfw") {
      const cols = [
        ["to_users", "USERS"],
        ["to_servers", "SERVERS"],
        ["to_dmz", "DMZ"],
        ["to_outside", "OUTSIDE"],
        ["to_self", "SELF"],
      ];
      box.innerHTML = `
        <p style="margin:0 0 10px 0; font-size:12px; color:#475467;">
          Представление <span class="mono">siem.v_zone_security_matrix</span> – сформировано динамически из 20 пар зон <span class="mono">zone_pairs</span> и <span class="mono">firewall_rules</span>.
        </p>
        <table class="siem" style="border:1px solid #d4d9e2;">
          <thead><tr><th>Откуда \\ Куда</th>${cols.map(([, l]) => `<th class="mono">${l}</th>`).join("")}</tr></thead>
          <tbody>
            ${state.policies.matrix
              .map(
                (row) => `
              <tr>
                <td class="mono" style="font-weight:700; background:#f4f6f9;">${esc(row.src_zone)}</td>
                ${cols
                  .map(([k]) => {
                    const v = row[k] || "-";
                    const b =
                      v === "DENY"
                        ? `<span class="badge b-crit mono">DENY</span>`
                        : v === "-"
                        ? "–"
                        : `<span class="badge b-ok mono">${esc(v)}</span>`;
                    return `<td>${b}</td>`;
                  })
                  .join("")}
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>
      `;
    } else if (state.policyTab === "acl") {
      box.innerHTML = `
        <table class="siem">
          <thead><tr><th>#</th><th>ACL</th><th>Порядок</th><th>Действие</th><th>Сеть источника</th><th>Порт</th><th>Log</th><th>Описание</th></tr></thead>
          <tbody>
            ${state.policies.acl_rules
              .map(
                (a) => `
              <tr>
                <td class="mono">${a.acl_rule_id}</td>
                <td class="mono" style="font-weight:600;">${esc(a.acl_name)}</td>
                <td class="mono">${a.seq_order}</td>
                <td><span class="badge ${a.action === "deny" ? "b-crit" : "b-ok"} mono">${esc(a.action)}</span></td>
                <td class="mono">${esc(a.src_network)}</td>
                <td class="mono">${a.dst_port ?? "any"}</td>
                <td class="mono">${a.log_enabled ? "yes" : "no"}</td>
                <td style="white-space:normal;">${esc(a.description || "")}</td>
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>
      `;
    } else {
      if (!state.policies.can_edit_rules) {
        showPolicyNotice(
          "Вы вошли под auditor (роль sec_analyst): просмотр правил разрешён, попытка сохранить изменения вернёт реальную ошибку прав PostgreSQL (SQLSTATE 42501). Для редактирования переключитесь на admin."
        );
      }
      box.innerHTML = `
        <table class="siem">
          <thead>
            <tr>
              <th>ID</th>
              <th>Правило</th>
              <th>Мнемоник</th>
              <th>Пара зон</th>
              <th>Порог</th>
              <th>Окно (с)</th>
              <th>Вес риска</th>
              <th>Критичность</th>
              <th>Активно</th>
              <th>Действие</th>
            </tr>
          </thead>
          <tbody>
            ${state.policies.detection_rules
              .map(
                (r) => `
              <tr data-rid="${r.rule_id}">
                <td class="mono">${r.rule_id}</td>
                <td style="font-weight:600;">${esc(r.name)}</td>
                <td class="mono">${esc(r.facility)}/${esc(r.mnemonic)}</td>
                <td class="mono">${esc(r.zone_pair_name || "any")}</td>
                <td><input class="num-in r-thr" type="number" min="1" value="${r.threshold}" /></td>
                <td><input class="num-in r-win" type="number" min="1" value="${r.window_sec}" /></td>
                <td><input class="num-in r-wgt" type="number" min="0" max="100" value="${r.risk_weight}" /></td>
                <td>${sevBadge(r.severity)}</td>
                <td><input class="r-en" type="checkbox" ${r.enabled ? "checked" : ""} /></td>
                <td><button class="btn-sec btn-xs save-rule">Сохранить</button></td>
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>
      `;

      box.querySelectorAll(".save-rule").forEach((btn) => {
        btn.onclick = async () => {
          const tr = btn.closest("tr");
          const rid = Number(tr.dataset.rid);
          const payload = {
            threshold: Number(tr.querySelector(".r-thr").value),
            window_sec: Number(tr.querySelector(".r-win").value),
            risk_weight: Number(tr.querySelector(".r-wgt").value),
            enabled: tr.querySelector(".r-en").checked,
          };
          const { ok, data } = await api(`/api/detection-rules/${rid}`, {
            method: "PATCH",
            body: JSON.stringify(payload),
          });
          if (!ok) {
            showPolicyNotice(`${data.error || "Ошибка"} ${data.pg_detail ? "(" + data.pg_detail + ")" : ""}`);
            return;
          }
          showPolicyNotice(`Правило #${rid} обновлено в PostgreSQL под ролью ${state.user.db_role}.`, true);
          await loadPolicies();
        };
      });
    }
  }

  /* ======================== NAVIGATION & LIFECYCLE ======================== */
  async function refreshCurrent() {
    if (!state.user) return;
    if (state.view === "events") {
      await Promise.all([loadEvents(), loadIncidentsBadgeOnly()]);
    } else if (state.view === "incidents") {
      await loadIncidents();
    } else if (state.view === "assets") {
      await loadAssets();
    } else {
      await loadPolicies();
    }
  }

  async function loadIncidentsBadgeOnly() {
    const { ok, data } = await api("/api/incidents");
    if (ok) document.getElementById("openIncBadge").textContent = data.open_count ?? 0;
  }

  function switchView(v) {
    state.view = v;
    document.getElementById("viewTitle").textContent = TITLES[v];
    document.querySelectorAll(".workspace").forEach((w) => w.classList.add("hidden"));
    document.getElementById("view-" + v).classList.remove("hidden");
    document.querySelectorAll(".rail-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
    refreshCurrent();
  }

  document.querySelectorAll(".rail-btn").forEach((b) => (b.onclick = () => switchView(b.dataset.view)));

  document.querySelectorAll(".ev-chip").forEach((b) => {
    b.onclick = () => {
      state.evCat = b.dataset.cat;
      document.querySelectorAll(".ev-chip").forEach((x) => x.classList.toggle("active", x === b));
      loadEvents();
    };
  });

  let searchTimer = null;
  document.getElementById("evSearch").oninput = (e) => {
    state.evQuery = e.target.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => loadEvents(), 250);
  };

  document.querySelectorAll(".pol-tab").forEach((b) => {
    b.onclick = () => {
      state.policyTab = b.dataset.pt;
      document.querySelectorAll(".pol-tab").forEach((x) => x.classList.toggle("active", x === b));
      renderPolicies();
    };
  });

  document.getElementById("refreshBtn").onclick = () => refreshCurrent();

  document.getElementById("autoRefreshChk").onchange = (e) => {
    if (state.autoTimer) clearInterval(state.autoTimer);
    state.autoTimer = null;
    if (e.target.checked) {
      state.autoTimer = setInterval(() => refreshCurrent(), 10000);
    }
  };

  document.getElementById("logoutBtn").onclick = async () => {
    await api("/api/logout", { method: "POST" });
    state.user = null;
    updateTopbarUser();
    document.getElementById("loginPass").value = "";
    showLogin();
  };

  document.getElementById("loginForm").onsubmit = async (e) => {
    e.preventDefault();
    const username = document.getElementById("loginUser").value;
    const password = document.getElementById("loginPass").value;
    const { ok, data } = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    if (!ok) {
      showLogin(data.error || "Ошибка входа");
      return;
    }
    state.user = data;
    updateTopbarUser();
    hideLogin();
    refreshCurrent();
  };

  (async function init() {
    const { ok, data } = await api("/api/me");
    if (ok && data.authenticated) {
      state.user = data;
      updateTopbarUser();
      hideLogin();
      refreshCurrent();
    } else {
      showLogin();
    }
  })();
})();
