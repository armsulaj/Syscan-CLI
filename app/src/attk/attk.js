// ---------------------------------------------------------------------------
// Syscan ATTK (AI Red Teaming) — not built yet. This is the placeholder module
// so the product reads as three apps (CLI / SIEM / ATTK) from day one.
// ---------------------------------------------------------------------------
const ATTK_NAV = [{ key: 'attk-overview', label: 'Overview', icon: 'overview' }];

function renderAttkPage(page) {
  const content = document.getElementById('content');
  content.innerHTML = `
    <h1 class="page-title">Syscan ATTK</h1>
    <div class="page-sub">AI-driven red teaming &mdash; automated attack simulation against your own environment, Picus-style.</div>
    <div class="module-card">
      <div class="mc-icon">&#9889;</div>
      <div class="mc-title">Not built yet</div>
      <div class="mc-desc">
        Syscan ATTK will run AI-directed red-team exercises (safe, scoped attack simulations) against
        systems you own, and feed the findings straight into Syscan SIEM as alerts and cases so the
        loop closes: attack &rarr; detect &rarr; respond. It gets its own red theme once it ships.
      </div>
    </div>
  `;
}
