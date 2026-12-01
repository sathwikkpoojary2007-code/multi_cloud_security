(() => {
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const feed = document.getElementById("landing-feed");
  if (!feed) return;

  const examples = [
    {cloud:"AWS", title:"S3 Block Public Access disabled", resource:"s3://prod-customer-archive", recommendation:"Enable all 4 Block Public Access flags"},
    {cloud:"Azure", title:"Storage allows unencrypted HTTP", resource:"stprodeast01 / blob", recommendation:"Enforce supportsHttpsTrafficOnly"},
    {cloud:"Cisco", title:"Permissive ingress ACL detected", resource:"cisco-nso / edge-fw-01", recommendation:"Apply hardened NSO ACL template"},
    {cloud:"Cloudflare", title:"Edge SSL mode set to Flexible", resource:"zone: api.enterprise.io", recommendation:"Upgrade SSL/TLS mode to Full (Strict)"},
  ];
  const detected = document.getElementById("landing-detected");
  const reviews = document.getElementById("landing-review");
  const clock = document.getElementById("landing-clock");
  const status = document.getElementById("landing-status");
  const dot = document.getElementById("landing-dot");
  const glow = document.getElementById("landing-glow");
  let index = 0;
  let findingCount = 0;
  let reviewCount = 0;

  const updateClock = () => { if (clock) clock.textContent = new Date().toLocaleTimeString([], {hour12:false}); };
  updateClock();
  window.setInterval(updateClock, 1000);

  function addExample() {
    const item = examples[index++ % examples.length];
    const card = document.createElement("article");
    card.className = "landing-event is-risk";
    const top = document.createElement("div");
    top.className = "landing-event-top";
    const badge = document.createElement("span");
    badge.className = "landing-event-badge";
    badge.textContent = "Sample finding";
    const timestamp = document.createElement("time");
    timestamp.className = "landing-event-time";
    timestamp.textContent = new Date().toLocaleTimeString([], {hour12:false});
    top.append(badge, timestamp);
    const title = document.createElement("strong");
    title.className = "landing-event-title";
    title.textContent = item.title;
    const meta = document.createElement("div");
    meta.className = "landing-event-meta";
    meta.textContent = `${item.cloud} · ${item.resource}`;
    const action = document.createElement("div");
    action.className = "landing-event-action";
    action.textContent = "Review recommendation";
    const progress = document.createElement("div");
    progress.className = "landing-progress";
    const fill = document.createElement("i");
    progress.append(fill);
    card.append(top, title, meta, action, progress);
    feed.prepend(card);
    feed.querySelector(".landing-empty-feed")?.remove();
    while (feed.children.length > 5) feed.lastElementChild.remove();

    findingCount += 1;
    if (detected) detected.textContent = String(findingCount);
    document.querySelectorAll(`[data-cloud="${item.cloud}"]`).forEach(tile => tile.classList.add("is-active"));
    if (status) status.textContent = "Preview event · recommendation available";
    dot?.classList.add("is-alert");
    glow?.classList.add("is-alert");

    window.setTimeout(() => {
      card.classList.remove("is-risk");
      card.classList.add("is-review");
      badge.textContent = "Approval required";
      action.textContent = item.recommendation;
      if (reviews) reviews.textContent = String(++reviewCount);
      document.querySelectorAll(`[data-cloud="${item.cloud}"]`).forEach(tile => tile.classList.remove("is-active"));
      if (status) status.textContent = "Preview event · awaiting an authorized review";
      dot?.classList.remove("is-alert");
      glow?.classList.remove("is-alert");
    }, reduceMotion ? 100 : 2200);
  }

  addExample();
  if (!reduceMotion) window.setInterval(addExample, 5200);
})();
