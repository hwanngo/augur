const listEl = document.getElementById("list");
const slider = document.getElementById("minprox");
const sliderVal = document.getElementById("minproxval");

// Fetch the full detection list ONCE, then filter client-side as the slider moves.
// (The slider's `input` event fires on every drag tick; re-fetching each time would
//  spam the backend and re-run the engine. Local filtering is instant.)
let ALL = [];

async function load() {
  listEl.className = "empty";
  listEl.textContent = "Loading…";
  const res = await fetch("/api/detections?min_proximity=0");
  ALL = await res.json();
  render();
}

function render() {
  const mp = Number(slider.value);
  sliderVal.textContent = mp.toFixed(2);
  const dets = ALL.filter(d => d.proximity >= mp);
  if (!dets.length) {
    listEl.className = "empty";
    listEl.textContent = "No scenarios matched at this threshold.";
    return;
  }
  listEl.className = "";
  listEl.innerHTML = `<div class="count">${dets.length} detection(s) at ≥ ${mp.toFixed(2)} proximity</div>`
    + dets.map(card).join("");
  document.querySelectorAll("[data-copy]").forEach(b => b.onclick = () => {
    navigator.clipboard.writeText(b.getAttribute("data-copy")); b.textContent = "copied"; setTimeout(()=>b.textContent="copy",1200);
  });
}

function card(d) {
  const pct = Math.round(d.proximity * 100);
  const matched = d.matched_steps.length, total = matched + d.missing_steps.length;
  const steps = d.matched_steps.map(s => `<li class="done">&#10004; ${s.step_id}. ${s.name} <span class="meta">@${s.host} ${s.timestamp ?? ""}</span></li>`).join("")
    + d.missing_steps.map(s => `<li class="miss">&#9675; ${s.step_id}. ${s.name}</li>`).join("");
  const queries = d.hunting_queries.map(q => {
    const text = q.query ?? q.query_path ?? "";
    return `<div class="q"><button data-copy="${text.replace(/"/g,'&quot;')}">copy</button><div class="meta">${q.engine}</div><pre>${escapeHtml(text)}</pre></div>`;
  }).join("");
  return `<div class="card">
    <div class="row">
      <span class="sev ${d.severity}">${d.severity}</span>
      <strong>${d.name}</strong>
      <span class="bar"><i style="width:${pct}%"></i></span>
      <span class="prox">${matched}/${total} &bull; ${pct}%</span>
    </div>
    <div class="meta">${d.scenario_id} &bull; hosts: ${d.affected_hosts.join(", ")} &bull; zones: ${d.affected_zones.join(", ")}</div>
    <details><summary>steps &amp; hunting queries</summary>
      <ul class="steps">${steps}</ul>${queries}
    </details>
  </div>`;
}

function escapeHtml(s){return s.replace(/[&<>]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;"}[c]));}
slider.addEventListener("input", render);   // local filter — no network call
load();                                      // single fetch on page load
