<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (c) 2024-2026 Friehub -->
<template>
  <section class="home-section">
    <header class="home-section__head">
      <p class="home-section__eyebrow">Why Frensense</p>
      <h2 class="home-section__title">Findings you can audit, not a verdict you have to trust.</h2>
      <p class="home-section__lede">
        A scanner should show the route, not just the destination. Every Frensense
        finding is a readable path through your own code — with the source, the
        steps in between, and the dangerous call at the end.
      </p>
    </header>

    <div class="home-grid">
      <article class="home-card">
        <span class="home-card__num">01</span>
        <h3>Deterministic by design</h3>
        <p>
          The same input produces the same output. No model, no sampling, no network
          call, no rules that quietly change between runs. A finding is reproducible
          and a scan is diffable.
        </p>
      </article>

      <article class="home-card">
        <span class="home-card__num">02</span>
        <h3>Paths, not guesses</h3>
        <p>
          The engine builds a program graph and asks one question per dangerous call:
          can untrusted data reach this argument? If it cannot prove the flow, it
          stays quiet instead of guessing.
        </p>
      </article>

      <article class="home-card">
        <span class="home-card__num">03</span>
        <h3>Teachable, not a rule pack</h3>
        <p>
          Add your framework's sources, sinks and sanitizers as a compiled bundle.
          Facts are proven against positive and negative examples before they ship —
          no YAML, and no new engine code.
        </p>
      </article>
    </div>
  </section>

  <section class="home-section home-section--surfaces">
    <div class="home-surfaces">
      <div class="home-surface">
        <code>frensense .</code>
        <h3>CLI and CI</h3>
        <p>Scan a repository, gate a pull request, or diff against a baseline.</p>
      </div>
      <div class="home-surface">
        <code>frensense mcp</code>
        <h3>AI agents</h3>
        <p>Let a coding agent audit its own edits before it hands them back.</p>
      </div>
      <div class="home-surface">
        <code>frensense lsp</code>
        <h3>Editors</h3>
        <p>See the same findings in your editor, without a second engine.</p>
      </div>
    </div>
  </section>
</template>

<style scoped>
.home-section {
  padding: 68px 0;
  border-bottom: 1px solid var(--vp-c-divider);
}

.home-section__head {
  max-width: 720px;
}

.home-section__eyebrow {
  margin: 0 0 10px;
  font-family: var(--fs-font-display);
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.09em;
  text-transform: uppercase;
  color: var(--vp-c-brand-1);
}

.home-section__title {
  margin: 0 0 14px;
  font-family: var(--fs-font-display);
  font-size: clamp(1.7rem, 3vw, 2.15rem);
  font-weight: 700;
  line-height: 1.15;
  letter-spacing: -0.03em;
  color: var(--vp-c-text-1);
}

.home-section__lede {
  max-width: 640px;
  margin: 0;
  font-size: 16.5px;
  line-height: 1.65;
  color: var(--vp-c-text-2);
}

.home-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 18px;
  margin-top: 38px;
}

.home-card {
  padding: 26px 24px 24px;
  border: 1px solid var(--vp-c-divider);
  border-radius: 12px;
  background: var(--vp-c-bg);
  transition: border-color 0.2s, box-shadow 0.2s;
}

.home-card:hover {
  border-color: var(--vp-c-border);
  box-shadow: 0 10px 30px rgba(16, 40, 24, 0.05);
}

.home-card__num {
  font-family: var(--vp-font-family-mono);
  font-size: 11.5px;
  font-weight: 600;
  color: var(--vp-c-brand-1);
}

.home-card h3 {
  margin: 14px 0 8px;
  font-family: var(--fs-font-display);
  font-size: 1.12rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--vp-c-text-1);
}

.home-card p {
  margin: 0;
  font-size: 14.5px;
  line-height: 1.65;
  color: var(--vp-c-text-2);
}

.home-section--surfaces {
  padding: 44px 0;
}

.home-surfaces {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  overflow: hidden;
  border: 1px solid var(--vp-c-divider);
  border-radius: 14px;
  background: var(--vp-c-bg-soft);
}

.home-surface {
  padding: 22px 24px;
}

.home-surface + .home-surface {
  border-left: 1px solid var(--vp-c-divider);
}

.home-surface code {
  display: inline-block;
  padding: 3px 8px;
  border: 1px solid var(--vp-c-divider);
  border-radius: 6px;
  background: var(--vp-c-bg);
  color: var(--vp-c-brand-1);
  font-family: var(--vp-font-family-mono);
  font-size: 12px;
  font-weight: 500;
}

.home-surface h3 {
  margin: 12px 0 4px;
  font-family: var(--fs-font-display);
  font-size: 1rem;
  font-weight: 700;
  letter-spacing: -0.015em;
  color: var(--vp-c-text-1);
}

.home-surface p {
  margin: 0;
  font-size: 14px;
  line-height: 1.55;
  color: var(--vp-c-text-2);
}

@media (max-width: 959px) {
  .home-grid,
  .home-surfaces {
    grid-template-columns: 1fr;
  }
  .home-surface + .home-surface {
    border-left: 0;
    border-top: 1px solid var(--vp-c-divider);
  }
}

@media (max-width: 639px) {
  .home-section {
    padding: 48px 0;
  }
  .home-section--surfaces {
    padding: 32px 0;
  }
}
</style>
