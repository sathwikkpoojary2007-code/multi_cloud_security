(() => {
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const toast = document.getElementById("scan-toast");
  const scanModal = document.getElementById("scan-modal");
  const fixModal = document.getElementById("fix-modal");
  const manualModal = document.getElementById("manual-modal");
  let toastTimer;
  let autoScanTimer;

  const cursorOrb = document.getElementById("cursor-orb");
  if (cursorOrb && window.matchMedia("(hover: hover) and (pointer: fine)").matches && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    let targetX = -400, targetY = -400, currentX = targetX, currentY = targetY, frame = 0;
    const moveOrb = () => {
      currentX += (targetX - currentX) * 0.18;
      currentY += (targetY - currentY) * 0.18;
      cursorOrb.style.transform = `translate3d(${currentX - 145}px, ${currentY - 145}px, 0)`;
      if (Math.abs(targetX - currentX) > 0.5 || Math.abs(targetY - currentY) > 0.5) frame = requestAnimationFrame(moveOrb);
      else frame = 0;
    };
    window.addEventListener("pointermove", event => {
      targetX = event.clientX;
      targetY = event.clientY;
      cursorOrb.classList.add("visible");
      if (!frame) frame = requestAnimationFrame(moveOrb);
    }, {passive:true});
    document.documentElement.addEventListener("pointerleave", () => cursorOrb.classList.remove("visible"));
  }

  function notify(message, error = false) {
    if (document.body.dataset.page === "dashboard" && error) {
      message = "Check Settings → Recent scans or Connections for details.";
      error = false;
    }
    if (!toast) return;
    toast.textContent = message;
    toast.style.background = error ? "#9f3440" : "#182d44";
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 6500);
  }

  function openModal(modal) { modal?.classList.add("open"); }
  function closeModal(modal) { modal?.classList.remove("open"); }

  function base64urlToBuffer(value) {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
    return Uint8Array.from(binary, char => char.charCodeAt(0)).buffer;
  }
  function bufferToBase64url(value) {
    const bytes = new Uint8Array(value);
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  function prepareWebAuthnOptions(options, registration = false) {
    const prepared = {...options, challenge:base64urlToBuffer(options.challenge)};
    if (registration) {
      prepared.user = {...options.user, id:base64urlToBuffer(options.user.id)};
      prepared.excludeCredentials = (options.excludeCredentials || []).map(item => ({...item, id:base64urlToBuffer(item.id)}));
    } else {
      prepared.allowCredentials = (options.allowCredentials || []).map(item => ({...item, id:base64urlToBuffer(item.id)}));
    }
    return prepared;
  }
  function serializeCredential(credential, registration = false) {
    const response = credential.response;
    const serializedResponse = registration ? {
      attestationObject:bufferToBase64url(response.attestationObject),
      clientDataJSON:bufferToBase64url(response.clientDataJSON),
      transports:response.getTransports?.() || [],
    } : {
      authenticatorData:bufferToBase64url(response.authenticatorData),
      clientDataJSON:bufferToBase64url(response.clientDataJSON),
      signature:bufferToBase64url(response.signature),
      userHandle:response.userHandle ? bufferToBase64url(response.userHandle) : null,
    };
    return {
      id:credential.id,
      rawId:bufferToBase64url(credential.rawId),
      type:credential.type,
      response:serializedResponse,
      authenticatorAttachment:credential.authenticatorAttachment,
      clientExtensionResults:credential.getClientExtensionResults(),
    };
  }
  async function postJson(url, payload) {
    const response = await fetch(url, {
      method:"POST",
      headers:{"Content-Type":"application/json", "X-CSRFToken":csrf},
      body:JSON.stringify(payload),
    });
    if (response.redirected && response.url.includes("/login")) {
      window.location.assign(`/login?next=${encodeURIComponent(window.location.pathname)}`);
      throw new Error("Your sign-in expired. Please sign in again.");
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || "The request could not be completed.");
    return data;
  }

  document.querySelectorAll("[data-open-scan]").forEach(button => button.addEventListener("click", () => openModal(scanModal)));
  document.querySelectorAll("[data-close-modal]").forEach(button => button.addEventListener("click", () => {
    closeModal(button.closest(".modal-backdrop"));
  }));
  for (const modal of [scanModal, fixModal, manualModal]) {
    modal?.addEventListener("click", event => { if (event.target === modal) closeModal(modal); });
  }

  async function pollJob(jobId) {
    for (;;) {
      await new Promise(resolve => setTimeout(resolve, 1600));
      const response = await fetch(`/api/scan/${encodeURIComponent(jobId)}`, {cache:"no-store"});
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Could not read scan status.");
      notify(data.message || "Scanning…");
      if (["completed", "completed_with_errors", "failed"].includes(data.status)) {
        if (data.status === "failed") throw new Error(data.result?.error || data.message || "Scan failed.");
        if (data.status === "completed_with_errors") {
          notify("Scan finished. Provider details are available in Settings → Recent scans.");
        }
        else notify("Scan complete. Refreshing the security overview.");
        await new Promise(resolve => setTimeout(resolve, 800));
        window.location.reload();
        return;
      }
    }
  }

  async function startScan(providers) {
    if (!providers.length) throw new Error("Choose at least one provider.");
    const response = await fetch("/api/scan", {
      method:"POST",
      headers:{"Content-Type":"application/json", "X-CSRFToken":csrf},
      body:JSON.stringify({providers}),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not start scan.");
    notify("Scan queued. Connecting to providers…");
    pollJob(data.job_id).catch(error => notify(error.message, true));
    return data;
  }

  document.getElementById("scan-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const providers = [...form.querySelectorAll('input[name="providers"]:checked')].map(input => input.value);
    try {
      await startScan(providers);
      closeModal(scanModal);
      if (document.getElementById("auto-scan")?.checked) {
        sessionStorage.setItem("mcs_auto_scan", "1");
        sessionStorage.setItem("mcs_scan_providers", JSON.stringify(providers));
        if (autoScanTimer) clearInterval(autoScanTimer);
        autoScanTimer = setInterval(() => startScan(providers).catch(error => notify(error.message, true)), 5 * 60 * 1000);
        notify("Automatic scans enabled for this browser tab (every 5 minutes).");
      } else {
        sessionStorage.removeItem("mcs_auto_scan");
        sessionStorage.removeItem("mcs_scan_providers");
        if (autoScanTimer) clearInterval(autoScanTimer);
      }
    } catch (error) { notify(error.message, true); }
  });

  const autoToggle = document.getElementById("auto-scan");
  if (autoToggle) {
    autoToggle.checked = sessionStorage.getItem("mcs_auto_scan") === "1";
    autoToggle.addEventListener("change", () => {
      if (!autoToggle.checked) {
        sessionStorage.removeItem("mcs_auto_scan");
        sessionStorage.removeItem("mcs_scan_providers");
        if (autoScanTimer) clearInterval(autoScanTimer);
      }
    });
  }
  if (sessionStorage.getItem("mcs_auto_scan") === "1" && document.getElementById("scan-form")) {
    const providers = JSON.parse(sessionStorage.getItem("mcs_scan_providers") || "[]");
    if (providers.length) autoScanTimer = setInterval(() => startScan(providers).catch(error => notify(error.message, true)), 5 * 60 * 1000);
  }

  document.querySelectorAll("[data-fix-resource]").forEach(button => button.addEventListener("click", () => {
    document.getElementById("fix-target").textContent = button.dataset.fixResource;
    fixModal.dataset.resource = button.dataset.fixResource;
    fixModal.dataset.provider = button.dataset.fixProvider;
    fixModal.dataset.demo = button.dataset.demoResource === "true" ? "true" : "false";
    fixModal.dataset.rule = button.dataset.rule;
    const impacts = {
      "AWS-S3-001":"Enables all four S3 Block Public Access controls. Public ACL and bucket-policy access can stop working.",
      "AWS-S3-002":"Enables Amazon S3 default server-side encryption (SSE-S3 AES-256) on the bucket.",
      "AZURE-STORAGE-001":"Disables public network and anonymous blob access, and requires HTTPS with TLS 1.2. Publicly reachable workloads may stop working.",
      "CISCO-FW-001":"Changes broad any-source, any-destination allow rules to deny on this network. Traffic may be interrupted.",
      "CLOUDFLARE-WEB-001":"Adds Cloudflare Managed WAF to active zones that lack it, preserving existing phase rules. Requests may be blocked by managed rules."
    };
    document.getElementById("fix-impact").textContent = impacts[button.dataset.rule] || "Applies the reviewed provider remediation.";
    openModal(fixModal);
  }));
  document.getElementById("fix-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector('button[type="submit"]');
    const confirmed = form.querySelector('[name="confirm"]')?.checked === true;
    submit.disabled = true;
    try {
      const resource = fixModal.dataset.resource;
      const provider = fixModal.dataset.provider;
      if (fixModal.dataset.demo === "true") {
        const result = await postJson(`/demo/remediation/${encodeURIComponent(provider)}`, {
          confirm:confirmed,
          resource_id:resource,
          rule:fixModal.dataset.rule,
        });
        closeModal(fixModal);
        notify(result.message || "Demo fix simulated locally. No cloud service was contacted.");
        setTimeout(() => window.location.reload(), 1100);
        return;
      }
      const password = form.querySelector('[name="admin_password"]')?.value;
      const data = await postJson(`/remediation/apply/${encodeURIComponent(provider)}/${encodeURIComponent(resource)}`, {
        confirm:confirmed,
        password:password,
        rule:fixModal.dataset.rule,
      });
      closeModal(fixModal);
      notify(data.status === "simulated" ? "Demo fix simulated locally. No cloud service was contacted." : data.status === "verified" ? "Fix applied and verified after a fresh scan." : "Fix was applied, but verification needs review.", data.status !== "verified" && data.status !== "simulated");
      setTimeout(() => window.location.reload(), 1600);
    } catch (error) {
      notify(error.message, true);
    } finally { submit.disabled = false; }
  });

  let pendingManual = null;
  document.getElementById("manual-config-form")?.addEventListener("submit", event => {
    event.preventDefault();
    const form = event.currentTarget;
    const provider = form.dataset.provider;
    let changes;
    try {
      if (provider === "aws") {
        changes = {public_access_block:{}};
        form.querySelectorAll('input[type="checkbox"]').forEach(input => changes.public_access_block[input.name] = input.checked);
      } else if (provider === "azure") {
        changes = {};
        form.querySelectorAll("select").forEach(input => changes[input.name] = input.value === "true" ? true : input.value === "false" ? false : input.value);
      } else if (provider === "cisco") {
        changes = {
          rules:JSON.parse(form.elements.rules.value),
          expected_rules:JSON.parse(form.elements.expected_rules.value),
        };
      } else if (provider === "cloudflare") {
        changes = {zones:{}};
        form.querySelectorAll('select[name^="zone:"]').forEach(input => changes.zones[input.name.slice(5)] = input.value === "true");
      }
      pendingManual = {provider, resource:form.dataset.resource, demo:form.dataset.demo === "true", changes};
      document.getElementById("manual-target").textContent = `${provider} · ${form.dataset.resource}`;
      const summary = provider === "cisco" ? changes.rules : changes;
      document.getElementById("manual-summary").textContent = JSON.stringify(summary, null, 2);
      openModal(manualModal);
    } catch (error) {
      notify(`Configuration could not be read: ${error.message}`, true);
    }
  });

  document.getElementById("manual-approve-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector('button[type="submit"]');
    submit.disabled = true;
    try {
      if (!pendingManual) throw new Error("Reopen the configuration editor and try again.");
      const {provider, resource, changes, demo} = pendingManual;
      if (demo) {
        const result = await postJson(`/demo/configuration/${encodeURIComponent(provider)}`, {confirm:true, resource_id:resource, changes});
        closeModal(manualModal);
        pendingManual = null;
        notify(result.message || "Manual demo configuration saved locally. No cloud service was contacted.", result.status === "still_at_risk");
        setTimeout(() => window.location.reload(), 1100);
        return;
      }
      const path = `${encodeURIComponent(provider)}/${encodeURIComponent(resource)}`;
      const password = form.querySelector('[name="admin_password"]')?.value;
      const result = await postJson(`/configuration/apply/${path}`, {confirm:true, changes, password:password});
      closeModal(manualModal);
      pendingManual = null;
      notify(result.status === "verified" ? "Configuration saved and verified after a fresh scan." : "Configuration saved. Review the new scan results.", result.status !== "verified");
      setTimeout(() => window.location.reload(), 1600);
    } catch (error) {
      notify(error.message, true);
    } finally { submit.disabled = false; }
  });

  const addModal = document.getElementById("add-resource-modal");
  document.querySelectorAll("[data-open-add-resource]").forEach(btn => btn.addEventListener("click", () => {
    if (addModal) openModal(addModal);
  }));

  const addProviderSelect = document.getElementById("add-resource-provider");
  if (addProviderSelect) {
    addProviderSelect.addEventListener("change", () => {
      const p = addProviderSelect.value;
      const resLabel = document.getElementById("add-resource-id-label");
      const resInput = document.getElementById("add-resource-id");
      const regionRow = document.getElementById("add-resource-region-row");
      const rgRow = document.getElementById("add-resource-rg-row");

      if (p === "aws") {
        if (resLabel) resLabel.textContent = "S3 Bucket Name *";
        if (resInput) resInput.placeholder = "e.g. my-company-secure-bucket";
        if (regionRow) regionRow.style.display = "block";
        if (rgRow) rgRow.style.display = "none";
      } else if (p === "azure") {
        if (resLabel) resLabel.textContent = "Storage Account Name *";
        if (resInput) resInput.placeholder = "e.g. mycompanyazurestorage";
        if (regionRow) regionRow.style.display = "none";
        if (rgRow) rgRow.style.display = "block";
      } else if (p === "cisco") {
        if (resLabel) resLabel.textContent = "Meraki Network ID *";
        if (resInput) resInput.placeholder = "e.g. L_709879891264275114";
        if (regionRow) regionRow.style.display = "none";
        if (rgRow) rgRow.style.display = "none";
      } else if (p === "cloudflare") {
        if (resLabel) resLabel.textContent = "Cloudflare Zone ID *";
        if (resInput) resInput.placeholder = "e.g. 023e105f4ecef8ad9ca31a8372d0c353";
        if (regionRow) regionRow.style.display = "none";
        if (rgRow) rgRow.style.display = "none";
      }
    });
  }

  document.getElementById("add-resource-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector('button[type="submit"]');
    submit.disabled = true;
    submit.textContent = "Scanning cloud resource...";
    try {
      const provider = form.elements.provider.value;
      const resource_id = form.elements.resource_id.value.trim();
      const region = form.elements.region ? form.elements.region.value.trim() : null;
      const resource_group = form.elements.resource_group ? form.elements.resource_group.value.trim() : null;

      const result = await postJson("/api/resources/scan-single", {
        provider,
        resource_id,
        region: region || null,
        resource_group: resource_group || null
      });

      notify(result.message || "Resource scanned successfully!");
      if (addModal) closeModal(addModal);
      if (result.redirect_url) {
        window.location.href = result.redirect_url;
      } else {
        setTimeout(() => window.location.reload(), 1000);
      }
    } catch (error) {
      notify(error.message, true);
    } finally {
      submit.disabled = false;
      submit.textContent = "Scan & Add Existing Resource";
    }
  });

  document.getElementById("passkey-enroll-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');
    const status = document.getElementById("passkey-status");
    const password = form.querySelector('[name="password"]');
    button.disabled = true;
    try {
      if (!window.PublicKeyCredential || !navigator.credentials) throw new Error("This browser does not support Windows Hello passkeys.");
      if (!window.isSecureContext) throw new Error("Passkey setup requires localhost or HTTPS.");
      const request = await postJson("/security/passkeys/register/options", {
        name:form.querySelector('[name="name"]').value,
        password:password.value,
      });
      const attestation = await navigator.credentials.create({publicKey:prepareWebAuthnOptions(request.options, true)});
      if (!attestation) throw new Error("Windows Hello setup was cancelled.");
      await postJson("/security/passkeys/register/verify", {credential:serializeCredential(attestation, true)});
      status.textContent = "Windows Hello passkey enrolled. Future fixes will ask for device verification instead of your password.";
      password.value = "";
      setTimeout(() => window.location.reload(), 1200);
    } catch (error) {
      status.textContent = error.message;
      status.classList.add("error-text");
    } finally { button.disabled = false; }
  });

  const assistant = document.getElementById("cloud-assistant");
  const assistantLaunch = document.getElementById("assistant-launch");
  const assistantMessages = document.getElementById("assistant-messages");
  function setAssistantOpen(open) {
    if (!assistant || !assistantLaunch) return;
    assistant.hidden = !open;
    assistantLaunch.setAttribute("aria-expanded", String(open));
    if (open) document.getElementById("assistant-input")?.focus();
  }
  assistantLaunch?.addEventListener("click", () => setAssistantOpen(assistant.hidden));
  assistant?.querySelector(".assistant-close")?.addEventListener("click", () => setAssistantOpen(false));
  function addAssistantMessage(text, role) {
    const bubble = document.createElement("div");
    bubble.className = `assistant-message ${role === "user" ? "assistant-user" : "assistant-bot"}`;
    bubble.textContent = text;
    assistantMessages?.append(bubble);
    if (assistantMessages) assistantMessages.scrollTop = assistantMessages.scrollHeight;
    return bubble;
  }
  document.getElementById("assistant-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const input = document.getElementById("assistant-input");
    const button = event.currentTarget.querySelector('button[type="submit"]');
    const message = input.value.trim();
    if (!message) return;
    addAssistantMessage(message, "user");
    input.value = "";
    input.disabled = true;
    button.disabled = true;
    const pending = addAssistantMessage("Checking the cloud guidance…", "bot");
    try {
      const result = await postJson("/api/assistant", {
        message,
        provider:assistant.dataset.provider || "",
        resource_id:assistant.dataset.resourceId || "",
      });
      pending.textContent = result.answer;
    } catch (error) {
      pending.textContent = error.message;
      pending.classList.add("assistant-error");
    } finally {
      input.disabled = false;
      button.disabled = false;
      input.focus();
      if (assistantMessages) assistantMessages.scrollTop = assistantMessages.scrollHeight;
    }
  });

  const search = document.getElementById("table-search");
  const providerSelect = document.getElementById("provider-select");
  const companySelect = document.getElementById("company-select");
  const severitySelect = document.getElementById("severity-select");
  function filterRows() {
    const text = search?.value.trim().toLowerCase() || "";
    const provider = providerSelect?.value || "";
    const company = companySelect?.value || "";
    const severity = severitySelect?.value || "";
    document.querySelectorAll("[data-search]").forEach(row => {
      row.hidden = !(row.dataset.search.includes(text) && (!provider || row.dataset.provider === provider) && (!company || row.dataset.company === company) && (!severity || row.dataset.severity === severity));
    });
  }
  search?.addEventListener("input", filterRows);
  providerSelect?.addEventListener("change", filterRows);
  companySelect?.addEventListener("change", filterRows);
  severitySelect?.addEventListener("change", filterRows);

  const resourcesSearch = document.getElementById("table-search");
  const resourceProvider = document.getElementById("provider-select");
  const resourceCompany = document.getElementById("company-select");
  function filterResources() {
    document.querySelectorAll("#resource-table tbody tr[data-search]").forEach(row => {
      row.hidden = !(row.dataset.search.includes((resourcesSearch?.value || "").toLowerCase()) && (!resourceProvider?.value || row.dataset.provider === resourceProvider.value) && (!resourceCompany?.value || row.dataset.company === resourceCompany.value));
    });
  }
  resourcesSearch?.addEventListener("input", filterResources);
  resourceProvider?.addEventListener("change", filterResources);
  resourceCompany?.addEventListener("change", filterResources);

  // Policy Profile Selector Handler
  document.getElementById("policy-select-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const submitBtn = form.querySelector('button[type="submit"]');
    const profileId = form.elements.profile_id?.value;
    if (!profileId) return;
    submitBtn.disabled = true;
    try {
      const res = await postJson("/api/policies/select", {profile_id: profileId});
      notify(res.message || "Security baseline updated.", false);
      setTimeout(() => window.location.reload(), 1200);
    } catch (err) {
      notify(err.message, true);
    } finally {
      submitBtn.disabled = false;
    }
  });

  // Supabase Configuration Handler
  document.getElementById("supabase-config-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const submitBtn = form.querySelector('button[type="submit"]');
    const url = form.elements.url?.value?.trim();
    const key = form.elements.key?.value?.trim();
    submitBtn.disabled = true;
    try {
      const res = await postJson("/api/supabase/config", {url, key});
      notify(res.message || "Supabase configuration saved.", res.status !== "connected");
      setTimeout(() => window.location.reload(), 1200);
    } catch (err) {
      notify(err.message, true);
    } finally {
      submitBtn.disabled = false;
    }
  });

  // Supabase Modal & Sync Handlers
  const supabaseModal = document.getElementById("supabase-modal");
  document.querySelectorAll("[data-open-supabase-modal]").forEach(btn => btn.addEventListener("click", () => {
    openModal(supabaseModal);
  }));

  const handleSupabaseSync = async (btn) => {
    if (!btn) return;
    btn.disabled = true;
    const orig = btn.textContent;
    btn.textContent = "Syncing PostgreSQL...";
    try {
      const res = await postJson("/api/supabase/sync", {});
      notify(res.message || "Successfully synced to Supabase!", false);
      setTimeout(() => window.location.reload(), 1400);
    } catch (err) {
      notify(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  };

  document.getElementById("supabase-sync-btn")?.addEventListener("click", e => handleSupabaseSync(e.currentTarget));
  document.getElementById("supabase-quick-sync-btn")?.addEventListener("click", e => handleSupabaseSync(e.currentTarget));

  // Organic Water Ripple & Fluid Wave Canvas Simulation
  function initWaterRippleCanvas() {
    const canvas = document.getElementById("water-effect-canvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    window.addEventListener("resize", () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    });

    const ripples = [];
    const mouse = {
      x: width / 2,
      y: height / 2,
      lastX: width / 2,
      lastY: height / 2,
      speed: 0,
      active: false,
    };

    window.addEventListener("mousemove", e => {
      mouse.active = true;
      const dx = e.clientX - mouse.lastX;
      const dy = e.clientY - mouse.lastY;
      mouse.speed = Math.sqrt(dx * dx + dy * dy);
      mouse.x = e.clientX;
      mouse.y = e.clientY;

      if (mouse.speed > 3 && Math.random() < 0.45) {
        ripples.push({
          x: e.clientX,
          y: e.clientY,
          radius: 2,
          maxRadius: Math.min(140 + mouse.speed * 2.5, 260),
          alpha: Math.min(0.28 + mouse.speed * 0.015, 0.58),
          speed: 1.8 + mouse.speed * 0.08,
          hue: 195 + Math.random() * 25,
        });
      }
      mouse.lastX = e.clientX;
      mouse.lastY = e.clientY;
    });

    window.addEventListener("mouseleave", () => {
      mouse.active = false;
    });

    window.addEventListener("click", e => {
      for (let i = 0; i < 2; i++) {
        ripples.push({
          x: e.clientX,
          y: e.clientY,
          radius: 1 + i * 14,
          maxRadius: Math.max(width, height) * 0.38,
          alpha: 0.75 - i * 0.22,
          speed: 4.2 - i * 0.8,
          hue: 190 + i * 20,
        });
      }
    });

    let time = 0;

    function renderWater() {
      time += 0.014;

      ctx.clearRect(0, 0, width, height);

      // Atmospheric Deep Ocean Gradient
      const bgGrad = ctx.createRadialGradient(
        width * 0.5 + Math.sin(time * 0.5) * 80,
        height * 0.35 + Math.cos(time * 0.5) * 60,
        80,
        width * 0.5,
        height * 0.5,
        Math.max(width, height) * 0.85
      );
      bgGrad.addColorStop(0, "rgba(8, 20, 38, 0.45)");
      bgGrad.addColorStop(0.5, "rgba(5, 12, 24, 0.25)");
      bgGrad.addColorStop(1, "rgba(4, 7, 17, 0.0)");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, width, height);

      // Ambient oceanic swells
      for (let s = 0; s < 4; s++) {
        const swellX = (width * (0.2 + s * 0.22)) + Math.sin(time * 0.8 + s * 1.5) * 90;
        const swellY = (height * (0.3 + (s % 2) * 0.35)) + Math.cos(time * 0.6 + s) * 70;
        const rad = 180 + Math.sin(time + s) * 40;

        const swellGrad = ctx.createRadialGradient(swellX, swellY, 0, swellX, swellY, rad);
        swellGrad.addColorStop(0, "rgba(56, 189, 248, 0.055)");
        swellGrad.addColorStop(0.6, "rgba(16, 185, 129, 0.022)");
        swellGrad.addColorStop(1, "transparent");

        ctx.fillStyle = swellGrad;
        ctx.beginPath();
        ctx.arc(swellX, swellY, rad, 0, Math.PI * 2);
        ctx.fill();
      }

      // Concentric liquid ripples
      for (let i = ripples.length - 1; i >= 0; i--) {
        const rip = ripples[i];
        rip.radius += rip.speed;
        rip.alpha *= 0.965;

        if (rip.alpha < 0.015 || rip.radius > rip.maxRadius) {
          ripples.splice(i, 1);
          continue;
        }

        ctx.beginPath();
        ctx.arc(rip.x, rip.y, rip.radius, 0, Math.PI * 2);
        ctx.strokeStyle = `hsla(${rip.hue}, 90%, 65%, ${rip.alpha * 0.6})`;
        ctx.lineWidth = Math.max(1, 2.5 * (1 - rip.radius / rip.maxRadius));
        ctx.stroke();

        if (rip.radius > 20) {
          ctx.beginPath();
          ctx.arc(rip.x, rip.y, rip.radius * 0.78, 0, Math.PI * 2);
          ctx.strokeStyle = `hsla(${rip.hue + 15}, 85%, 60%, ${rip.alpha * 0.25})`;
          ctx.lineWidth = 1;
          ctx.stroke();
        }
      }

      requestAnimationFrame(renderWater);
    }

    requestAnimationFrame(renderWater);
  }

  const prowlerForm = document.getElementById("prowler-scan-form");
  prowlerForm?.addEventListener("submit", async event => {
    event.preventDefault();
    const button = prowlerForm.querySelector('button[type="submit"]');
    button.disabled = true;
    button.textContent = "Starting assessment…";
    try {
      const {job_id} = await postJson("/api/prowler/scan", {provider:prowlerForm.elements.provider.value});
      button.textContent = "Scanning provider…";
      const started = Date.now();
      const poll = async () => {
        const response = await fetch(`/api/scan/${encodeURIComponent(job_id)}`, {headers:{"Accept":"application/json"}});
        const state = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(state.error || "Could not read assessment status.");
        if (state.status === "completed" && state.result?.scan_id) {
          window.location.assign(`/prowler?scan_id=${encodeURIComponent(state.result.scan_id)}`);
          return;
        }
        if (["failed", "completed_with_errors"].includes(state.status)) throw new Error(state.result?.error || state.message || "Prowler assessment failed.");
        if (Date.now() - started > 30 * 60 * 1000) throw new Error("This assessment is taking longer than 30 minutes. Check the server logs and provider access.");
        setTimeout(() => poll().catch(error => { notify(error.message, true); button.disabled = false; button.textContent = "Run assessment"; }), 2500);
      };
      await poll();
    } catch (error) {
      notify(error.message, true);
      button.disabled = false;
      button.textContent = "Run assessment";
    }
  });

  const prowlerSearch = document.getElementById("prowler-search");
  const prowlerStatus = document.getElementById("prowler-status");
  const prowlerSeverity = document.getElementById("prowler-severity");
  const filterProwlerFindings = () => {
    const query = (prowlerSearch?.value || "").trim().toLowerCase();
    const status = (prowlerStatus?.value || "").toUpperCase();
    const severity = (prowlerSeverity?.value || "").toLowerCase();
    document.querySelectorAll("#prowler-findings-table tbody tr[data-status]").forEach(row => {
      row.hidden = (query && !row.dataset.search.includes(query)) || (status && row.dataset.status !== status) || (severity && row.dataset.severity.toLowerCase() !== severity);
    });
  };
  [prowlerSearch, prowlerStatus, prowlerSeverity].forEach(input => input?.addEventListener("input", filterProwlerFindings));
  [prowlerStatus, prowlerSeverity].forEach(input => input?.addEventListener("change", filterProwlerFindings));

  initWaterRippleCanvas();
})();
