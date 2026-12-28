(() => {
  // Dialog modals
  document.querySelectorAll("[data-open-dialog]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const dlg = document.getElementById(btn.getAttribute("data-open-dialog"));
      if (dlg && dlg.showModal) dlg.showModal();
    });
  });
  document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const dlg = btn.closest("dialog");
      if (dlg) dlg.close();
    });
  });
  document.querySelectorAll("dialog.modal").forEach((dlg) => {
    dlg.addEventListener("click", (e) => {
      if (e.target === dlg) dlg.close();
    });
  });

  // Workbench section switcher with URL hash persistence
  const viewBtns = document.querySelectorAll("[data-view-btn]");
  const views = document.querySelectorAll("[data-view]");
  function showView(name) {
    let hit = false;
    views.forEach((v) => {
      const active = v.getAttribute("data-view") === name;
      v.classList.toggle("active", active);
      if (active) hit = true;
    });
    if (!hit) return;
    viewBtns.forEach((b) => {
      const active = b.getAttribute("data-view-btn") === name;
      b.classList.toggle("active", active);
      b.setAttribute("aria-current", active ? "true" : "false");
    });
    if (history.replaceState) history.replaceState(null, "", "#" + name);
  }
  window.rlabShowView = showView;
  if (viewBtns.length > 0) {
    const hash = location.hash.replace("#", "");
    if (hash) showView(hash);
    viewBtns.forEach((b) => b.addEventListener("click", () => showView(b.getAttribute("data-view-btn"))));
  }

  // Instant search filters
  document.querySelectorAll("[data-filter-input]").forEach((input) => {
    const target = document.querySelector(input.getAttribute("data-filter-input"));
    if (!target) return;
    input.addEventListener("input", () => {
      const q = input.value.trim().toLowerCase();
      target.querySelectorAll("[data-filter-item]").forEach((row) => {
        const hay = (row.getAttribute("data-filter-text") || row.textContent).toLowerCase();
        row.style.display = !q || hay.includes(q) ? "" : "none";
      });
    });
  });

  // Copy buttons
  document.querySelectorAll("[data-copy], [data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      let text = btn.getAttribute("data-copy") || "";
      const tid = btn.getAttribute("data-copy-target");
      if (tid) {
        const el = document.getElementById(tid);
        text = el ? el.textContent || "" : "";
      }
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        const prev = btn.textContent;
        btn.textContent = "Copiado";
        setTimeout(() => (btn.textContent = prev), 1200);
      } catch {
        // Ignore restricted clipboard
      }
    });
  });

  // Confirm destructive actions
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (e) => {
      if (!window.confirm(form.getAttribute("data-confirm") || "Confirmar?")) e.preventDefault();
    });
  });

  // Live range slider readouts
  document.querySelectorAll("input[type='range'][data-output]").forEach((slider) => {
    const out = document.getElementById(slider.getAttribute("data-output"));
    const unit = slider.getAttribute("data-unit") || "";
    if (!out) return;
    const sync = () => {
      out.textContent = `${slider.value}${unit}`;
    };
    slider.addEventListener("input", sync);
    sync();
  });

  // Error banner helper (never swallow server/network errors!)
  const errBanner = document.getElementById("project-error-banner");
  const errMsgEl = document.getElementById("project-error-msg");
  const errLogWrap = document.getElementById("project-error-log-wrap");
  const errLogPre = document.getElementById("project-error-log");
  const errDismiss = document.getElementById("project-error-dismiss");

  function showProjectError(message, logTail) {
    if (!errBanner || !errMsgEl) {
      window.alert(message);
      return;
    }
    errMsgEl.textContent = message;
    if (errLogWrap && errLogPre) {
      if (logTail && logTail.trim()) {
        errLogPre.textContent = logTail;
        errLogWrap.hidden = false;
      } else {
        errLogWrap.hidden = true;
      }
    }
    errBanner.hidden = false;
  }
  if (errDismiss && errBanner) {
    errDismiss.addEventListener("click", () => {
      errBanner.hidden = true;
    });
  }

  // Persistent Background Jobs polling & async job submission on project page
  const wbRoot = document.querySelector("[data-project-slug]");
  const projectSlug = wbRoot ? wbRoot.getAttribute("data-project-slug") : null;
  const jobBanner = document.getElementById("project-job-banner");
  const jobTitleEl = document.getElementById("project-job-title");
  const jobStageEl = document.getElementById("project-job-stage");
  const jobLogEl = document.getElementById("project-job-log");

  let trackedRunningIds = new Set(
    (wbRoot ? (wbRoot.getAttribute("data-initial-running-ids") || "") : "")
      .split(",")
      .map((s) => Number(s.trim()))
      .filter((n) => n > 0)
  );
  let jobPollTimer = null;

  function syncJobButtons(runningKinds) {
    const activeSet = new Set(runningKinds || []);
    document.querySelectorAll("form[data-job-kind]").forEach((form) => {
      const kind = form.getAttribute("data-job-kind");
      const btn = form.querySelector("button[type='submit']");
      const dot = form.closest(".pipe-row")?.querySelector(".pipe-dot");
      if (!btn) return;
      if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent.trim();
      if (activeSet.has(kind)) {
        btn.disabled = true;
        btn.setAttribute("aria-busy", "true");
        btn.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>Executando</span>`;
        if (dot) dot.classList.add("running");
      } else {
        btn.disabled = false;
        btn.removeAttribute("aria-busy");
        btn.textContent = btn.dataset.origLabel;
        if (dot) dot.classList.remove("running");
      }
    });
  }

  async function pollProjectJobs() {
    if (!projectSlug) return;
    try {
      const res = await fetch(`/api/projects/${encodeURIComponent(projectSlug)}/jobs`, { cache: "no-store" });
      if (!res.ok) {
        showProjectError(`Erro ao consultar status do servidor (HTTP ${res.status}).`);
        return;
      }
      const data = await res.json();
      const running = data.running || [];
      syncJobButtons(data.running_kinds || []);

      if (running.length > 0) {
        const cur = running[0];
        const extra = running.length > 1 ? ` (+${running.length - 1})` : "";
        if (jobBanner) jobBanner.hidden = false;
        if (jobTitleEl) jobTitleEl.textContent = `${cur.label}${extra}`;
        if (jobStageEl) jobStageEl.textContent = cur.stage || "Em execução…";
        if (jobLogEl) jobLogEl.textContent = cur.log_tail || "Aguardando saída…";
        running.forEach((j) => trackedRunningIds.add(j.id));
        scheduleJobPoll(1200);
      } else {
        if (jobBanner) jobBanner.hidden = true;
        if (trackedRunningIds.size > 0) {
          // A job we were tracking just finished! Check whether it succeeded or failed.
          const finishedJobs = (data.jobs || []).filter((j) => trackedRunningIds.has(j.id));
          trackedRunningIds.clear();
          const failed = finishedJobs.find((j) => j.status === "error" || j.status === "interrupted");
          if (failed) {
            showProjectError(
              `${failed.label}: ${failed.error_message || "Falha durante a execução."}`,
              failed.log_tail || ""
            );
          } else {
            // Reload cleanly keeping current #view hash so fresh artifacts/tables render!
            const currentHash = location.hash || "";
            const doneSummary = finishedJobs[0]?.result_summary || "Processo concluído.";
            location.href = `/projects/${encodeURIComponent(projectSlug)}?msg=${encodeURIComponent(doneSummary)}${currentHash}`;
            return;
          }
        }
        scheduleJobPoll(4000);
      }
    } catch {
      showProjectError("Conexão com o servidor ReverseLab perdida temporariamente. Tentando reconectar…");
      scheduleJobPoll(3000);
    }
  }

  function scheduleJobPoll(ms) {
    if (jobPollTimer) clearTimeout(jobPollTimer);
    jobPollTimer = setTimeout(pollProjectJobs, ms);
  }

  if (projectSlug) {
    document.querySelectorAll("form[data-job-kind]").forEach((form) => {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const kind = form.getAttribute("data-job-kind");
        if (errBanner) errBanner.hidden = true;
        syncJobButtons([kind]);
        try {
          const res = await fetch(`/api/projects/${encodeURIComponent(projectSlug)}/jobs/${encodeURIComponent(kind)}`, {
            method: "POST",
          });
          const payload = await res.json().catch(() => ({}));
          if (!res.ok || !payload.ok) {
            syncJobButtons([]);
            showProjectError(payload.error || `Falha ao iniciar tarefa (HTTP ${res.status}).`);
            return;
          }
          trackedRunningIds.add(payload.job.id);
          await pollProjectJobs();
        } catch (err) {
          syncJobButtons([]);
          showProjectError(`Erro de comunicação com o servidor: ${err.message || err}`);
        }
      });
    });

    // Start polling immediately so returning to the tab restores any running job state
    pollProjectJobs();
  }

  // Artifact code browser & on-demand single-class jadx decompilation
  const codeViewer = document.getElementById("artifact-code-viewer");
  const codeTitle = document.getElementById("artifact-code-title");
  const codeMeta = document.getElementById("artifact-code-meta");

  async function loadArtifactPath(relPath) {
    if (!projectSlug || !codeViewer) return;
    codeTitle.textContent = relPath;
    codeMeta.textContent = "Carregando…";
    try {
      const res = await fetch(
        `/api/projects/${encodeURIComponent(projectSlug)}/artifact?path=${encodeURIComponent(relPath)}`,
        { cache: "no-store" }
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showProjectError(data.error || `Erro ao abrir arquivo (${res.status}).`);
        codeMeta.textContent = "erro";
        return;
      }
      const art = data.artifact;
      codeTitle.textContent = art.path;
      codeMeta.textContent = `${art.size_bytes.toLocaleString()} bytes${art.truncated ? " (truncado em 256 KiB)" : ""}`;
      codeViewer.textContent = art.content;
      document.querySelectorAll("[data-artifact-path]").forEach((b) => {
        b.classList.toggle("active", b.getAttribute("data-artifact-path") === art.path);
      });
    } catch (err) {
      showProjectError(`Erro ao carregar artefato: ${err.message || err}`);
    }
  }

  document.querySelectorAll("[data-artifact-path]").forEach((btn) => {
    btn.addEventListener("click", () => loadArtifactPath(btn.getAttribute("data-artifact-path")));
  });

  async function triggerClassDecompile(className, dexName, btnEl) {
    if (!projectSlug || !className) return;
    if (errBanner) errBanner.hidden = true;
    const orig = btnEl ? btnEl.textContent : "";
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>jadx…</span>`;
    }
    try {
      const fd = new FormData();
      fd.append("class_name", className);
      if (dexName) fd.append("dex_name", dexName);
      const res = await fetch(`/api/projects/${encodeURIComponent(projectSlug)}/decompile-class`, {
        method: "POST",
        body: fd,
      });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok || !payload.ok) {
        showProjectError(
          payload.error || `Falha ao decompilar ${className}`,
          payload.job?.log_tail || ""
        );
        return;
      }
      if (payload.artifact && codeViewer) {
        // Add button to file tree if not already present
        const treeList = document.getElementById("artifact-tree-list");
        if (treeList && !treeList.querySelector(`[data-artifact-path="${CSS.escape(payload.artifact.path)}"]`)) {
          const b = document.createElement("button");
          b.type = "button";
          b.className = "artifact-btn active";
          b.setAttribute("data-artifact-path", payload.artifact.path);
          b.setAttribute("data-filter-item", "");
          b.setAttribute("data-filter-text", payload.artifact.path);
          b.innerHTML = `<span>${payload.artifact.name}</span><span class="artifact-meta">jadx-java · ${payload.artifact.size_bytes} B</span>`;
          b.addEventListener("click", () => loadArtifactPath(payload.artifact.path));
          treeList.prepend(b);
        }
        codeTitle.textContent = payload.artifact.path;
        codeMeta.textContent = `${payload.artifact.size_bytes.toLocaleString()} bytes`;
        codeViewer.textContent = payload.artifact.content;
        showView("code");
      } else {
        location.href = `/projects/${encodeURIComponent(projectSlug)}?msg=${encodeURIComponent("Classe decompilada: " + className)}#code`;
      }
    } catch (err) {
      showProjectError(`Erro ao decompilar classe: ${err.message || err}`);
    } finally {
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.textContent = orig;
      }
    }
  }

  document.querySelectorAll("[data-decompile-class]").forEach((btn) => {
    btn.addEventListener("click", () =>
      triggerClassDecompile(
        btn.getAttribute("data-decompile-class"),
        btn.getAttribute("data-decompile-dex") || "",
        btn
      )
    );
  });

  const singleClassForm = document.getElementById("decompile-class-form");
  if (singleClassForm) {
    singleClassForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = singleClassForm.querySelector("input[name='class_name']");
      const btn = singleClassForm.querySelector("button[type='submit']");
      if (inp && inp.value.trim()) {
        triggerClassDecompile(inp.value.trim(), "", btn);
      }
    });
  }

  // Colab-style live CPU/RAM + global active jobs polling
  const intervalMs = Math.max(1000, Number(document.body.getAttribute("data-metrics-interval") || 2) * 1000);
  async function pollMetrics() {
    try {
      const res = await fetch("/api/metrics", { cache: "no-store" });
      if (!res.ok) return;
      const m = await res.json();

      // Topbar compact meter
      const tbCpuVal = document.getElementById("tb-cpu-val");
      const tbCpuBar = document.getElementById("tb-cpu-bar");
      const tbRamVal = document.getElementById("tb-ram-val");
      const tbRamBar = document.getElementById("tb-ram-bar");
      const tbJobs = document.getElementById("tb-active-jobs");
      const tbJobsText = document.getElementById("tb-active-jobs-text");

      if (tbCpuVal && tbCpuBar) {
        tbCpuVal.textContent = `${m.cpu_percent.toFixed(0)}%`;
        tbCpuBar.style.width = `${Math.max(2, m.cpu_percent)}%`;
        tbCpuBar.classList.toggle("hot", m.cpu_percent >= 85);
      }
      if (tbRamVal && tbRamBar) {
        const usedGb = (m.ram.used_mb / 1024).toFixed(1);
        const totalGb = (m.ram.total_mb / 1024).toFixed(1);
        tbRamVal.textContent = `${usedGb}/${totalGb}G`;
        tbRamBar.style.width = `${Math.max(2, m.ram.percent)}%`;
        tbRamBar.classList.toggle("hot", m.ram.percent >= 85);
      }
      if (tbJobs && tbJobsText) {
        const rj = m.running_jobs || [];
        if (rj.length > 0) {
          tbJobs.hidden = false;
          tbJobs.href = `/projects/${encodeURIComponent(rj[0].project_slug)}`;
          tbJobsText.textContent =
            rj.length === 1
              ? `${rj[0].project_slug}: ${rj[0].stage || rj[0].label}`
              : `${rj.length} processos ativos`;
        } else {
          tbJobs.hidden = true;
        }
      }

      // Detailed /system page
      const sysCpu = document.getElementById("sys-cpu-pct");
      const sysCpuBar = document.getElementById("sys-cpu-bar");
      const sysLoad = document.getElementById("sys-load");
      const sysThreads = document.getElementById("sys-threads");
      const sysRam = document.getElementById("sys-ram-pct");
      const sysRamUsed = document.getElementById("sys-ram-used");
      const sysRamBar = document.getElementById("sys-ram-bar");
      const sysRamCacheBar = document.getElementById("sys-ram-cache-bar");
      const sysRamDetail = document.getElementById("sys-ram-detail");
      const sysSwap = document.getElementById("sys-swap-pct");
      const sysSwapBar = document.getElementById("sys-swap-bar");
      const sysSwapDetail = document.getElementById("sys-swap-detail");
      const coreGrid = document.getElementById("sys-core-grid");

      if (sysCpu) sysCpu.textContent = `${m.cpu_percent.toFixed(1)}%`;
      if (sysCpuBar) sysCpuBar.style.width = `${m.cpu_percent}%`;
      if (sysLoad) sysLoad.textContent = m.load_avg.join(" / ");
      if (sysThreads) sysThreads.textContent = `${m.threads_running} ativos / ${m.threads_total} threads`;
      if (sysRam) sysRam.textContent = `${m.ram.percent.toFixed(1)}%`;
      if (sysRamUsed) sysRamUsed.textContent = `${m.ram.used_mb} / ${m.ram.total_mb} MiB`;
      if (sysRamBar) sysRamBar.style.width = `${m.ram.percent}%`;
      if (sysRamCacheBar && m.ram.total_mb) {
        const cachePct = Math.min(100 - m.ram.percent, (m.ram.cached_mb / m.ram.total_mb) * 100);
        sysRamCacheBar.style.width = `${Math.max(0, cachePct).toFixed(1)}%`;
      }
      if (sysRamDetail) {
        sysRamDetail.textContent = `Livre: ${m.ram.available_mb} MiB · Cache/Buffers: ${m.ram.cached_mb} MiB`;
      }
      if (sysSwap) sysSwap.textContent = `${m.swap.percent.toFixed(1)}%`;
      if (sysSwapBar) sysSwapBar.style.width = `${m.swap.percent}%`;
      if (sysSwapDetail) sysSwapDetail.textContent = `${m.swap.used_mb} / ${m.swap.total_mb} MiB usados · ${m.swap.free_mb} MiB livres`;

      if (coreGrid && Array.isArray(m.cpu_cores)) {
        coreGrid.innerHTML = m.cpu_cores
          .map(
            (c) =>
              `<div class="core-box">
                <div class="core-head"><span>Core ${c.core}</span><span>${c.percent.toFixed(1)}%</span></div>
                <div class="core-track"><div class="core-fill ${c.percent >= 85 ? "hot" : ""}" style="width:${c.percent}%"></div></div>
              </div>`
          )
          .join("");
      }
    } catch {
      // Ignore transient polling failures
    }
  }

  pollMetrics();
  setInterval(pollMetrics, intervalMs);

  // Create-project upload with live progress, ETA, cancel and visible server errors
  const newProjectForm = document.getElementById("new-project-form");
  if (newProjectForm) {
    const submitBtn = document.getElementById("new-project-submit");
    const cancelBtn = document.getElementById("new-project-cancel");
    const abortBtn = document.getElementById("upload-abort");
    const errBox = document.getElementById("new-project-error");
    const progressWrap = document.getElementById("upload-progress");
    const progressBar = document.getElementById("upload-bar");
    const progressPct = document.getElementById("upload-pct");
    const progressDetail = document.getElementById("upload-detail");
    const sampleInput = document.getElementById("sample");
    const sampleHint = document.getElementById("sample-hint");
    let activeXhr = null;

    function formatBytes(n) {
      if (n < 1024) return `${n} B`;
      if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KiB`;
      return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
    }
    function formatEta(sec) {
      if (sec < 60) return `${Math.ceil(sec)}s`;
      const min = Math.ceil(sec / 60);
      return min < 60 ? `${min} min` : `${Math.floor(min / 60)}h ${min % 60}min`;
    }
    function modalError(msg) {
      errBox.textContent = msg;
      errBox.hidden = false;
    }
    function resetUploadUI() {
      activeXhr = null;
      submitBtn.disabled = false;
      submitBtn.textContent = "Criar";
      abortBtn.hidden = true;
      cancelBtn.hidden = false;
      progressWrap.hidden = true;
      progressBar.style.width = "0%";
    }

    if (sampleInput && sampleHint) {
      sampleInput.addEventListener("change", () => {
        const f = sampleInput.files && sampleInput.files[0];
        if (!f) { sampleHint.hidden = true; return; }
        const mib = f.size / (1024 * 1024);
        sampleHint.textContent = mib > 20
          ? `${formatBytes(f.size)} — pelo túnel SSM (~200 KB/s) pode levar ~${formatEta((mib / 0.2) * 60)}.`
          : `${formatBytes(f.size)} selecionados`;
        sampleHint.hidden = false;
      });
    }

    if (abortBtn) abortBtn.addEventListener("click", () => { if (activeXhr) activeXhr.abort(); });
    const dlg = newProjectForm.closest("dialog");
    if (dlg) dlg.addEventListener("close", () => { if (activeXhr) activeXhr.abort(); resetUploadUI(); });

    newProjectForm.addEventListener("submit", (e) => {
      e.preventDefault();
      errBox.hidden = true;
      const fd = new FormData(newProjectForm);
      const total = sampleInput.files && sampleInput.files[0] ? sampleInput.files[0].size : 0;
      const xhr = new XMLHttpRequest();
      activeXhr = xhr;
      submitBtn.disabled = true;
      submitBtn.textContent = "Enviando…";
      cancelBtn.hidden = true;
      abortBtn.hidden = false;
      progressWrap.hidden = false;
      progressBar.style.width = "2%";
      progressPct.textContent = "0%";
      progressDetail.textContent = total ? `0 / ${formatBytes(total)}` : "Criando projeto…";
      let lastLoaded = 0, lastTs = performance.now(), speedBps = 0;

      xhr.upload.addEventListener("progress", (ev) => {
        const loaded = ev.loaded;
        const len = ev.lengthComputable && ev.total ? ev.total : total;
        if (!len) return;
        const now = performance.now();
        const dt = (now - lastTs) / 1000;
        if (dt >= 0.4) {
          const inst = Math.max(0, (loaded - lastLoaded) / dt);
          speedBps = speedBps ? speedBps * 0.6 + inst * 0.4 : inst;
          lastLoaded = loaded;
          lastTs = now;
        }
        const pct = Math.min(100, (loaded / len) * 100);
        progressBar.style.width = `${pct.toFixed(1)}%`;
        progressPct.textContent = `${pct.toFixed(0)}%`;
        const eta = speedBps > 1024 && len > loaded ? formatEta((len - loaded) / speedBps) : "";
        progressDetail.textContent = `${formatBytes(loaded)} / ${formatBytes(len)}` +
          (speedBps > 1024 ? ` · ${formatBytes(speedBps)}/s` : "") +
          (eta ? ` · ~${eta}` : "");
      });
      xhr.addEventListener("load", () => {
        let payload = null;
        try { payload = JSON.parse(xhr.responseText); } catch { /* HTML error page */ }
        if (xhr.status >= 200 && xhr.status < 300 && payload && payload.ok && payload.url) {
          location.href = payload.url;
          return;
        }
        resetUploadUI();
        modalError((payload && payload.error) || `Falha ao criar projeto (HTTP ${xhr.status}). Veja /system → Log do serviço.`);
      });
      xhr.addEventListener("error", () => {
        resetUploadUI();
        modalError("Conexão perdida durante o envio. Verifique o túnel SSM e tente novamente.");
      });
      xhr.addEventListener("abort", () => {
        resetUploadUI();
        modalError("Envio interrompido. Nenhum projeto foi criado.");
      });
      xhr.open("POST", newProjectForm.action, true);
      xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
      xhr.send(fd);
    });
  }

  // Service log viewer on /system
  const logPre = document.getElementById("service-logs");
  const logSource = document.getElementById("service-logs-source");
  const logRefresh = document.getElementById("service-logs-refresh");
  async function refreshServiceLogs() {
    if (!logPre) return;
    if (logRefresh) logRefresh.disabled = true;
    try {
      const res = await fetch("/api/service-logs", { cache: "no-store" });
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || `HTTP ${res.status}`);
      logPre.textContent = (data.lines || []).join("\n") || "(sem entradas)";
      if (logSource) logSource.textContent = `· ${data.source}`;
    } catch (err) {
      logPre.textContent = `Erro ao consultar logs: ${err.message || err}`;
    } finally {
      if (logRefresh) logRefresh.disabled = false;
    }
  }
  if (logRefresh) logRefresh.addEventListener("click", refreshServiceLogs);
  if (logPre) refreshServiceLogs();
})();
