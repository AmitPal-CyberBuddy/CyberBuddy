/* ==========================================================================
   CyberBuddy — shared app helpers + live scan engines
   GitHub Pages cannot run Python. When /api/* is absent we run the same
   scoring logic in the browser and fetch headers through a public lookup
   (local server.py is always preferred when it is online).
   ========================================================================== */
"use strict";

document.documentElement.classList.add("js");

// This file is always loaded deferred: the DOM is parsed by the time it
// runs, so the fragment target (if any) can be looked up immediately.
initAnchorResnap();

/* ---------- Icon set ---------------------------------------------------- */
const ICONS = {
  logo: '<svg viewBox="0 0 32 32" fill="none" aria-hidden="true"><rect x="2" y="2" width="28" height="28" rx="7" stroke="currentColor" stroke-width="2.2"/><path d="M8 16h4l3-7 6 14 3-7h4" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  frame: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><path class="dashed" d="M9 3v18M15 3v18" stroke-dasharray="3 3"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>',
  cors: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="5.5" cy="12" r="2.5"/><circle cx="18.5" cy="12" r="2.5"/><path class="dashed" d="M8 12h3M13 12h3" stroke-dasharray="2 2"/></svg>',
  policy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M6 3h12a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/><path d="M8 8h8M8 12h8M8 16h5"/></svg>',
  csrf: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.07 0l2-2a5 5 0 0 0-7.07-7.07l-1.1 1.1"/><path d="M14 11a5 5 0 0 0-7.07 0l-2 2A5 5 0 0 0 12 20.07l1.1-1.1"/></svg>',
  // JWT Security Workbench icon (a shield/token). Decorative only.
  jwt: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M10 2l-8 4v6c0 5 3.5 8 8 10 4.5-2 8-5 8-10V6l-8-4z"/><path d="M7.5 12l2.5 2.5L16.5 8"/></svg>',
  dns: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18" stroke-dasharray="2 2"/><path d="M12 3c2.5 2.5 2.5 15 0 18M12 3c-2.5 2.5-2.5 15 0 18"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 5v14M5 12h14" stroke-linecap="round"/></svg>',
  chevron: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M9 6l6 6-6 6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>',
  arrowUp: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 19V5M5 12l7-7 7 7"/></svg>',
  linkedin: '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433c-1.144 0-2.063-.926-2.063-2.065 0-1.138.92-2.063 2.063-2.063 1.14 0 2.064.925 2.064 2.063 0 1.139-.925 2.065-2.064 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/></svg>',
  medium: '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M6.7 8.4a1 1 0 0 0-.33-.85L4.3 5.1V4.7h5.2l4 8.9 3.55-8.9H22v.4l-1.6 1.55a.5.5 0 0 0-.2.47v11.76a.5.5 0 0 0 .2.47l1.55 1.52v.4h-7.8v-.4l1.6-1.56a.5.5 0 0 0 .2-.47V8.2L11.2 18.9h-.55l-5-10.7v7.2a.7.7 0 0 0 .2.55l2.1 2.56v.4H2.6v-.4l2.1-2.56a.7.7 0 0 0 .2-.55l.03-7.2a.5.5 0 0 0-.23-.4z"/></svg>',
  github: '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 2C6.477 2 2 6.477 2 12c0 4.42 2.865 8.166 6.839 9.489.5.092.682-.217.682-.482 0-.237-.008-.866-.013-1.7-2.782.603-3.369-1.342-3.369-1.342-.454-1.155-1.11-1.462-1.11-1.462-.908-.62.069-.608.069-.608 1.003.07 1.531 1.03 1.531 1.03.892 1.529 2.341 1.087 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.11-4.555-4.943 0-1.091.39-1.984 1.029-2.683-.103-.253-.446-1.27.098-2.647 0 0 .84-.269 2.75 1.025A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.294 2.747-1.025 2.747-1.025.546 1.377.203 2.394.1 2.647.64.699 1.028 1.592 1.028 2.683 0 3.842-2.339 4.687-4.566 4.935.359.309.678.919.678 1.852 0 1.336-.012 2.415-.012 2.743 0 .267.18.578.688.48C19.138 20.161 22 16.418 22 12c0-5.523-4.477-10-10-10z"/></svg>'
};

/* ---------- Site root + optional hosted API ------------------------------ */

function appBase() {
  // Slice the *pathname*, never an index into the full URL.
  const marker = "/js/app.js";
  const scripts = document.getElementsByTagName("script");
  for (let i = 0; i < scripts.length; i++) {
    const raw = scripts[i].getAttribute("src") || scripts[i].src || "";
    if (!raw) continue;
    try {
      const path = new URL(raw, window.location.href).pathname.replace(/\\/g, "/");
      if (!path.endsWith(marker)) continue;
      let base = path.slice(0, -marker.length);
      if (base === "/") base = "";
      return base;
    } catch (_) { /* ignore */ }
  }
  const path = (window.location.pathname || "").replace(/\\/g, "/");
  const fromDir = path.match(/^(.*)\/(?:tools\/[^/]+|methodology)\/?$/);
  if (fromDir) return fromDir[1];
  const known = path.match(/^(\/CyberBuddy)(?=\/|$)/i);
  return known ? known[1] : "";
}

// Set this to the base URL of a hosted deployment of api/ (e.g.
// "https://cyberbuddy-api.vercel.app") to run scans with the real
// Python engine from the GitHub Pages site instead of live relays.
const API_BASE = "";

function pagePath() {
  return (window.location.pathname || "").replace(/\/index\.html$/, "/") || "/";
}

function apiUrl(path) {
  return (API_BASE || appBase()) + path;
}

function apiHeadersInit() {
  return { cache: "no-store", headers: { "X-Requested-With": "CyberBuddy" } };
}

/* ---------- Theme (dark / light) ---------------------------------------- */

const THEME_KEY = "cb-theme";

function currentTheme() {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

function applyTheme(theme, persist) {
  const root = document.documentElement;
  if (theme === "light") root.setAttribute("data-theme", "light");
  else root.removeAttribute("data-theme");
  if (persist !== false) {
    try { localStorage.setItem(THEME_KEY, theme); } catch (_) { /* private mode */ }
  }
  document.querySelectorAll('meta[name="theme-color"]').forEach((meta) => {
    meta.setAttribute("content", theme === "light" ? "#eef2f7" : "#07090d");
  });
  const btn = document.getElementById("themeToggle");
  if (btn) {
    const next = theme === "light" ? "dark" : "light";
    btn.innerHTML = ICONS[next === "dark" ? "moon" : "sun"];
    btn.setAttribute("aria-label", "Switch to " + next + " mode");
    btn.title = "Switch to " + next + " mode";
    btn.classList.toggle("is-light", theme === "light");
  }
}

function initThemeToggle() {
  const btn = document.getElementById("themeToggle");
  applyTheme(currentTheme(), false);
  if (!btn) return;
  btn.addEventListener("click", () => {
    const next = currentTheme() === "light" ? "dark" : "light";
    applyTheme(next, true);
    // spin the icon as feedback (respect reduced motion via CSS)
    btn.classList.remove("spin");
    void btn.offsetWidth;
    btn.classList.add("spin");
  });
  // Follow OS preference when the user has not explicitly chosen a theme
  if (window.matchMedia) {
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    mq.addEventListener("change", (e) => {
      try {
        if (!localStorage.getItem(THEME_KEY)) {
          applyTheme(e.matches ? "light" : "dark", false);
        }
      } catch (_) { applyTheme(e.matches ? "light" : "dark", false); }
    });
  }
}

/* ---------- Scroll chrome (header state + back-to-top) ------------------ */

/* Fragment targets are scrolled to by the browser BEFORE the reveal
   animations (translateY → 0) and webfonts settle, so cross-page
   "/page/#section" links could land noticeably off — further compounded by
   the sticky header overlapping the heading. html{scroll-padding-top}
   covers the header; this one-shot re-snap on load fixes the residual
   transform/font shift. It only fires when the user has not scrolled since
   the navigation, so it never fights a deliberate scroll. */
function initAnchorResnap() {
  const hash = window.location.hash;
  if (!hash || hash.length < 2) return;
  let el = null;
  try { el = document.getElementById(decodeURIComponent(hash.slice(1))); }
  catch (_) { el = null; }
  if (!el) return;
  const initialY = window.scrollY || 0;
  const resnap = () => {
    if ((window.scrollY || 0) !== initialY) return; // the user already took over
    requestAnimationFrame(() => {
      if ((window.scrollY || 0) !== initialY) return;
      try { el.scrollIntoView({ block: "start", behavior: "auto" }); }
      catch (_) { /* older engines: ignore */ }
    });
  };
  if (document.readyState === "complete") resnap();
  else window.addEventListener("load", resnap);
}

function initScrollChrome() {
  const header = document.querySelector(".site-header");
  const toTop = document.getElementById("toTop");
  const progress = document.getElementById("scrollProgress");
  if (!header && !toTop && !progress) return;
  let ticking = false;
  const onScroll = () => {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(() => {
      const y = window.scrollY || 0;
      if (header) header.classList.toggle("scrolled", y > 24);
      if (toTop) toTop.classList.toggle("show", y > 640);
      if (progress) {
        const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
        progress.style.width = Math.min(100, (y / max) * 100) + "%";
      }
      ticking = false;
    });
  };
  window.addEventListener("scroll", onScroll, { passive: true });
  if (toTop) {
    toTop.addEventListener("click", () => {
      window.scrollTo({ top: 0, behavior: prefersReduced() ? "auto" : "smooth" });
    });
  }
  onScroll();
}

/* ---------- Shell ------------------------------------------------------- */

function renderHeader(current) {
  const base = appBase();
  const html =
    '<div class="page-load-bar" aria-hidden="true"></div>' +
    '<div class="scroll-progress" id="scrollProgress" aria-hidden="true"></div>' +
    '<div class="aurora" aria-hidden="true"><i></i><i></i><i></i></div>' +
    '<div class="ambient" aria-hidden="true"></div>' +
    '<a class="skip-link" href="#main">Skip to content</a>' +
    '<header class="site-header"><div class="container header-inner">' +
    '<a class="brand" href="' + base + '/">' +
    '<span class="brand-mark">' + ICONS.logo + "</span><span>CyberBuddy</span></a>" +
    '<nav class="main-nav" aria-label="Tools">' +
    navLink(base, "/", "Hub", current) +
    navLink(base, "/guides/", "Guides", current) +
    navLink(base, "/methodology/", "Methodology", current) +
    toolsMenu(base, "hdr") +
    "</nav>" +
    '<button type="button" id="themeToggle" class="theme-toggle" aria-label="Switch theme" title="Switch theme">' +
    ICONS.sun + "</button>" +
    '<button type="button" id="kbdShortcut" class="kbd-shortcut" aria-label="Keyboard shortcuts" title="Keyboard shortcuts — press ?">?</button>' +
    '<button type="button" id="engineChip" class="engine-chip" aria-haspopup="dialog" aria-expanded="false" aria-controls="enginePopover" title="Checking scan engine — click to learn what this means">' +
    '<span class="engine-dot" id="engineDot"></span>' +
    '<span id="engineText">engine · …</span></button>' +
    '<div id="enginePopover" class="engine-popover hidden" role="dialog" aria-label="About the scan engine">' +
    '<p class="ep-title">Scan engine</p>' +
    '<p class="ep-status" id="enginePopStatus"><span class="engine-dot"></span><span>checking…</span></p>' +
    '<p class="ep-explain">CyberBuddy runs the same OWASP-aligned checks in three ways, and every report names the one that produced it:</p>' +
    "<ul>" +
    "<li><strong>Python engine</strong> — when <code>server.py</code> or the hosted API is online, scans run server-side with complete evidence (two-origin CORS proof, full header reads).</li>" +
    "<li><strong>In-browser graders</strong> — on this hosted page the same scoring runs in your browser. Reading headers of other sites may use a public relay, only with your consent.</li>" +
    "<li><strong>Published reports</strong> — demo targets are pre-scanned by CI and served from a cache. Their results are labelled <code>CACHED</code>, never <code>LIVE</code>.</li>" +
    "</ul>" +
    '<a class="ep-link" href="' + base + '/methodology/#hosted-scans">How the hosted site scans →</a>' +
    "</div>" +
    "</div></header>" +
    '<button type="button" id="toTop" class="to-top" aria-label="Back to top" title="Back to top">' +
    ICONS.arrowUp + "</button>";
  document.body.insertAdjacentHTML("afterbegin", html);
  // Keep the promise: the relay-consent gate must not prompt while engine
  // detection is still in flight (a local server.py means no relay is ever
  // reached, so there is nothing to consent to).
  window.__cbEngineReady = detectEngine();
  initAmbient();
  initThemeToggle();
  initScrollChrome();
  initKeyboard();
  initEnginePopover();

  document.addEventListener("click", (e) => {
    document.querySelectorAll("details.nav-menu[open]").forEach((m) => {
      if (!m.contains(e.target)) m.removeAttribute("open");
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      document.querySelectorAll("details.nav-menu[open]").forEach((m) => m.removeAttribute("open"));
    }
  });
}

/* Single registry for every live tool. The header Tools menu, the hub cards,
   the tools catalog (/tools/) and the footer all render from this one array —
   add a tool here and it appears everywhere. Metadata fields:

   - category: assess = URL-based target assessment (part of the hub suite);
               local = generator/analyzer that never scans a target.
   - input:    what the user hands the tool.
   - mode:     whether it contacts a target or stays entirely local.
   - evidence: the artifact the tool produces (never a fake LIVE/CACHED scan
               result or score for generators). */
const TOOL_CATEGORIES = {
  assess: {
    label: "Assess targets",
    hubLabel: "Assess a target",
    blurb: "Target-based checks that read a target you point them at — a URL for the HTTP tools, a domain for the DNS analyzer. All five run together in the hub “Run suite”; the DNS analyzer derives the domain from your URL’s hostname.",
    suite: true
  },
  local: {
    label: "Local utilities",
    hubLabel: "Local security utilities",
    blurb: "Generators and analyzers that run entirely in your browser. They do not scan a target, do not join the “Run suite”, and produce no LIVE/CACHED result or score.",
    suite: false
  }
};

const TOOLS_MENU = [
  {
    href: "/tools/clickjacking/",
    label: "Clickjacking Validator",
    status: "live",
    icon: "frame",
    category: "assess",
    input: "URL",
    mode: "Contacts the target (read-only GET + live frame)",
    evidence: "Live frame proof + framing-header report card",
    desc: "Load a target in a live frame. If the real UI appears, the page can be clickjacked — screenshot the result as proof.",
    tags: ["X-Frame-Options", "frame-ancestors", "iframe PoC"],
    std: ["OWASP WSTG-CLNT-09", "CWE-1021"]
  },
  {
    href: "/tools/headers/",
    label: "Security Headers",
    status: "live",
    icon: "shield",
    category: "assess",
    input: "URL",
    mode: "Contacts the target (read-only GET)",
    evidence: "0–100 score + A–F grade report card",
    desc: "Grade CSP, X-Frame-Options, HSTS, cookie flags and the COOP/COEP family into an A–F score with the raw header behind every finding.",
    tags: ["CSP", "HSTS", "COOP/COEP", "grade A–F"],
    std: ["OWASP WSTG-CONF-07", "WSTG-CONF-12", "CWE-693"]
  },
  {
    href: "/tools/cors/",
    label: "CORS Validator",
    status: "live",
    icon: "cors",
    category: "assess",
    input: "URL",
    mode: "Contacts the target (GET baseline + selected HEAD/OPTIONS/preflight)",
    evidence: "Origin reflection + credentials report card",
    desc: "See how the target treats this page as a cross-origin caller — origin access, credentials, and Vary: Origin.",
    tags: ["ACAO", "credentials", "Vary: Origin"],
    std: ["OWASP WSTG-CLNT-07", "CWE-942"]
  },
  {
    href: "/tools/csp/",
    label: "CSP Policy Auditor",
    status: "live",
    icon: "policy",
    category: "assess",
    input: "URL",
    mode: "Contacts the target (read-only GET)",
    evidence: "Policy audit + directive-findings report card",
    desc: "Audit the enforced CSP for dangerous script sources, missing navigation controls, duplicate directives, and reporting gaps.",
    tags: ["script-src", "unsafe-inline", "frame-ancestors", "Report-Only"],
    std: ["OWASP WSTG-CONF-12", "CWE-79", "CWE-693"]
  },
  {
    // Assesses a *domain* via public DNS, never the target's own servers.
    // Joins the hub "Run suite": the domain is derived from the suite URL's
    // hostname, so one input drives the HTTP tools and the DNS grader.
    href: "/tools/dns/",
    label: "DNS & Domain Security Analyzer",
    status: "live",
    icon: "dns",
    category: "assess",
    suite: true,
    input: "Domain",
    mode: "Reads public DNS (resolver only — never the target's servers)",
    evidence: "0–100 score + A–F grade report card with raw DNS evidence",
    desc: "Grade a domain's DNS posture — SPF, DMARC, DKIM, DNSSEC, CAA and name-server redundancy — with the raw record behind every finding.",
    tags: ["SPF", "DMARC", "DKIM", "DNSSEC", "CAA"],
    std: ["RFC 7489", "RFC 7208", "RFC 6376", "RFC 4033", "CWE-290"]
  },
  {
    href: "/tools/csrf/",
    label: "CSRF PoC Generator",
    status: "live",
    icon: "csrf",
    category: "local",
    input: "Raw HTTP request (Burp)",
    mode: "Local only — nothing sent, stored or relayed",
    evidence: "Standalone HTML PoC variants (no score, no LIVE/CACHED tag)",
    desc: "Paste a raw Burp request and get a standalone HTML proof-of-concept for authorized CSRF testing — parsed and generated fully in your browser.",
    tags: ["Burp request", "hidden form", "JSON fetch", "auto-submit"],
    std: ["OWASP WSTG-SESS-05", "CWE-352"]
  },
  {
    // All Workbench panels are functional. category "local" — it never
    // scans a target or joins the URL assessment suite.
    href: "/tools/jwt/",
    label: "JWT Security Workbench",
    status: "live",
    icon: "jwt",
    category: "local",
    input: "JWT / Bearer token",
    mode: "Local in your browser — no token leaves the page",
    evidence: "Decoded claims, signature verification, prioritized VAPT test payloads, semantic diff, signed variants, and bounded secret-test results",
    desc: "Decode, inspect, verify, edit, re-sign and test JWTs locally — HMAC, RSA, RSA-PSS and ECDSA via Web Crypto — with prioritized VAPT suggestions and one-click Burp-ready test payloads. No token or key leaves your browser.",
    tags: ["JWT", "decode", "verify", "sign", "vapt payloads", "variants", "secret test"],
    std: ["RFC 7519", "RFC 7515", "OWASP WSTG-SESS-10", "CWE-347"]
  }
];
const TOOLS_SOON = ["HAR Security Analyzer"];

function toolsMenu(base, uid) {
  const id = "toolsMenu-" + (uid || "x");
  const up = uid === "ftr" ? " up" : "";
  const path = pagePath();

  const item = (t) => {
    const active = (base + t.href) === path;
    // "preview" reads as "preview" in the menu (not "live"), keeping any
    // non-live tool visually distinct from operational ones. No tool is in
    // preview today; the branch stays so the next one lands correctly.
    const label = t.status === "preview" ? "preview" : t.status;
    return '<a class="nav-menu-item' + (active ? " active" : "") + '" href="' + base + t.href + '">' +
      '<span class="nav-menu-label"><span class="nav-menu-icon" aria-hidden="true">' + ICONS[t.icon] + '</span>' + esc(t.label) + '</span>' +
      '<span class="nav-status ' + t.status + '">' + label + "</span></a>";
  };

  // Group live tools by category (assess vs local) so the menu stays small
  // even as more tools ship — never one top-level link per tool.
  const groups = [];
  ["assess", "local"].forEach((category) => {
    const tools = TOOLS_MENU.filter((t) => t.category === category);
    if (!tools.length) return;
    groups.push(
      '<div class="nav-menu-group">' + esc(TOOL_CATEGORIES[category].label) + "</div>" +
      tools.map(item).join("")
    );
  });

  const catalogActive = (base + "/tools/") === path;
  const catalog =
    '<a class="nav-menu-item' + (catalogActive ? " active" : "") + '" href="' + base + '/tools/">' +
    "All tools" + '<span class="nav-status live">catalog</span></a>';

  const soon = TOOLS_SOON.map((s) =>
    '<span class="nav-menu-item disabled" aria-disabled="true">' + s +
    '<span class="nav-status soon">soon</span></span>'
  ).join("");
  return '<details class="nav-menu' + up + '" id="' + id + '">' +
    "<summary>Tools " + ICONS.chevron + "</summary>" +
    '<div class="nav-menu-panel">' + catalog + groups.join("") +
    '<div class="nav-menu-divider">In development</div>' + soon +
    "</div></details>";
}

function navLink(base, href, label, current) {
  const path = pagePath();
  const isCurrent = (base + href) === path || (href === "/" && (path === base + "/" || path === base));
  return '<a href="' + base + href + '"' + (isCurrent ? ' aria-current="page"' : "") + ">" + label + "</a>";
}

function renderFooter() {
  const base = appBase();
  const html =
    '<footer class="site-footer"><div class="container footer-inner">' +
    '<div class="footer-brand"><span class="brand-mark">' + ICONS.logo + "</span>" +
    "<div><strong>CyberBuddy</strong><span>Browser security assessment suite</span>" +
    '<span class="footer-engine">Engine: in-browser on Pages · <code>python3 server.py</code> locally</span>' +
    '<span class="footer-contact">' +
    '<a class="social-link" href="https://www.linkedin.com/in/amitpal-wb/" target="_blank" rel="noopener noreferrer">' +
    ICONS.linkedin + "Connect on LinkedIn</a>" +
    '<a class="social-link" href="https://amitpxl.medium.com/" target="_blank" rel="noopener noreferrer">' +
    ICONS.medium + "Read My Blog · Medium</a>" +
    "</span></div></div>" +
    // Scalable footer: category links, not a growing per-tool list. New tools
    // appear here automatically via the catalog — no footer edit needed.
    '<nav class="footer-col" aria-label="Tools">' +
    "<strong>Tools</strong>" +
    '<a href="' + base + '/tools/">All tools</a>' +
    '<a href="' + base + '/tools/#assess-targets">Target assessments</a>' +
    '<a href="' + base + '/tools/#local-utilities">Local utilities</a>' +
    "</nav>" +
    // Guides are a section link, not one entry per guide — the same
    // scalability rule the Tools column follows.
    '<nav class="footer-col" aria-label="Learn">' +
    "<strong>Learn</strong>" +
    '<a href="' + base + '/guides/">Guides</a>' +
    // One Methodology entry only. The hub's #methodology section is a summary
    // of this page, so a second "Scoring methodology" link sent two footer
    // rows to the same content under different names.
    '<a href="' + base + '/methodology/">Methodology</a>' +
    '<a href="' + base + '/methodology/#scoring">Scoring &amp; weights</a>' +
    '<a href="' + base + '/methodology/#privacy">Privacy</a>' +
    "</nav>" +
    '<nav class="footer-col" aria-label="Project">' +
    "<strong>Project</strong>" +
    '<a href="https://github.com/AmitPal-CyberBuddy/CyberBuddy" target="_blank" rel="noopener noreferrer">GitHub</a>' +
    '<a href="' + base + '/.well-known/security.txt">Security policy</a>' +
    // Documentation is a first-class page, not a hop to the repo README: the
    // README is mostly contributor material (file tree, engine internals).
    '<a href="' + base + '/documentation/">Documentation</a>' +
    "</nav>" +
    '<p class="footer-legal">' +
    "Authorized testing only. CyberBuddy performs read-only checks against URLs you provide; " +
    "you are responsible for having permission to test them. Scan history stays in your browser " +
    "and is never uploaded. On GitHub Pages the graders run in your browser; demo targets are " +
    "served from a published CI-built report, and header reads for other targets are proxied by " +
    "public relays only with your explicit consent. Run server.py locally for a same-origin " +
    "engine with no CyberBuddy relay or storage; the engine still contacts the target you chose. " +
    "Apache-2.0 licensed. © 2026 CyberBuddy." +
    "</p>" +
    "</div></footer>";
  document.body.insertAdjacentHTML("beforeend", html);
}

/* ---------- Blog (data-driven) ------------------------------------------ */
/* Add a post to BLOG_POSTS and it appears in the hub's "From the blog" grid —
   no HTML edits needed as new write-ups publish. */

/* Hub grid is a sample, not the full catalog — Medium is the complete list.
   The CORS write-up lives on the CORS guide, not here. No "Newest" badge:
   that tag would go stale the moment another post ships. */
const BLOG_POSTS = [
  {
    href: "https://amitpxl.medium.com/http-request-smuggling-vs-http-request-pipelining-why-theyre-often-confused-44ffe6e528eb",
    tags: ["HTTP", "Smuggling", "Burp"],
    title: "HTTP Request Smuggling vs HTTP Request Pipelining: Why They're Often Confused",
    excerpt: "Stop screenshotting every double response in Burp Repeater. I walk through how I separate harmless pipelining from actual queue poisoning.",
    date: "Jun 19, 2026"
  },
  {
    href: "https://amitpxl.medium.com/how-i-broke-encrypted-requests-by-reading-frontend-javascript-b016c5b9078d",
    tags: ["Client-side", "Crypto", "JS analysis"],
    title: "How I Broke Client-Side Encryption By Frontend JavaScript Analysis",
    excerpt: "A walkthrough of finding hardcoded AES keys in frontend JavaScript and decrypting protected API traffic outside the browser.",
    date: "May 27, 2026"
  }
];

function renderBlog() {
  const grid = document.getElementById("blogGrid");
  if (!grid) return;
  const readIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M9 6l6 6-6 6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  grid.innerHTML = BLOG_POSTS.map((p, i) => {
    const badge = p.badge ? '<span class="blog-badge">' + esc(p.badge) + "</span>" : "";
    const tags = (p.tags || []).map((t) => '<span class="tool-tag">' + esc(t) + "</span>").join("");
    return '<a class="blog-post reveal" style="--d: ' + (0.12 + i * 0.07) + 's" href="' + esc(p.href) +
      '" target="_blank" rel="noopener noreferrer">' +
      '<div class="blog-post-tags">' + badge + tags + "</div>" +
      "<h3>" + esc(p.title) + "</h3>" +
      '<p class="blog-excerpt">' + esc(p.excerpt) + "</p>" +
      '<div class="blog-post-foot">' +
      '<span class="blog-date">' + esc(p.date) + "</span>" +
      '<span class="blog-open">Read on Medium ' + readIcon + "</span>" +
      "</div></a>";
  }).join("");
}

/* One-line plain-language descriptions of the methodology IDs, so a
   visitor who has never heard of WSTG or CWE can hover and learn. */
const STD_TITLES = {
  "OWASP WSTG-CLNT-09": "OWASP Web Security Testing Guide — Testing for Clickjacking",
  "CWE-1021": "CWE-1021 — Improper Restriction of Rendered UI Layers or Frames",
  "OWASP WSTG-CONF-07": "OWASP Web Security Testing Guide — Testing for Weak Transport Layer Security",
  "WSTG-CONF-12": "OWASP Web Security Testing Guide — Testing for Content Security Policy Weaknesses",
  "OWASP WSTG-CONF-12": "OWASP Web Security Testing Guide — Testing for Content Security Policy Weaknesses",
  "CWE-79": "CWE-79 — Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)",
  "CWE-693": "CWE-693 — Protection Mechanism Failure",
  "OWASP WSTG-CLNT-07": "OWASP Web Security Testing Guide — Testing for Cross-Origin Resource Sharing",
  "CWE-942": "CWE-942 — Permissive Cross-domain Policy with Untrusted Domains",
  "OWASP WSTG-SESS-05": "OWASP Web Security Testing Guide — Testing for Cross Site Request Forgery",
  "CWE-352": "CWE-352 — Cross-Site Request Forgery (CSRF)",
  "RFC 7489": "RFC 7489 — Domain-based Message Authentication, Reporting & Conformance (DMARC)",
  "RFC 7208": "RFC 7208 — Sender Policy Framework (SPF)",
  "RFC 6376": "RFC 6376 — DomainKeys Identified Mail (DKIM)",
  "RFC 4033": "RFC 4033 — DNS Security Introduction and Requirements (DNSSEC)",
  "CWE-290": "CWE-290 — Authentication Bypass by Spoofing"
};

function stdBadgeHtml(code) {
  const t = STD_TITLES[code] ? ' title="' + esc(STD_TITLES[code]) + '"' : "";
  return '<span class="std-id"' + t + ">" + esc(code) + "</span>";
}

/* One shared card builder so the hub and the catalog can never drift apart. */
function toolCardHtml(t, i, base, ghostAction) {
  const icon = ICONS[t.icon] || ICONS.plus;
  const tags = (t.tags || []).map((tag) => '<span class="tool-tag">' + esc(tag) + "</span>").join("");
  const std = (t.std || []).map(stdBadgeHtml).join("");
  const led = t.status === "live" ? "status-led" : "status-led " + t.status;
  // A preview/non-live tool must not read as "Run check" (an action) or
  // display the raw lowercase status; it shows "Preview" and a
  // "View preview" affordance instead.
  const ledText = t.status === "preview" ? "Preview" : t.status;
  const action = ghostAction || (t.status === "preview" ? "View preview" : "Run check");
  return '<a class="tool-card card corner-card reveal" style="--d: ' + (0.05 + i * 0.07) + 's" href="' +
    base + t.href + '">' +
    '<div class="tool-card-top"><span class="tool-card-icon">' + icon +
    '</span><span class="' + led + '">' + esc(ledText) + "</span></div>" +
    "<div><h3>" + esc(t.label) + '</h3><p class="tool-card-desc">' + esc(t.desc) + "</p></div>" +
    '<div class="tool-card-tags">' + tags + "</div>" +
    '<div class="tool-card-std">' + std + "</div>" +
    '<span class="tool-card-open">' + esc(action) + " " + ICONS.chevron + "</span></a>";
}

function renderToolCards() {
  const assessGrid = document.getElementById("assessGrid");
  const localGrid = document.getElementById("localGrid");
  if (!assessGrid || !localGrid) return;
  const base = appBase();
  const live = TOOLS_MENU.filter((t) => t.status === "live").length;
  const count = document.getElementById("toolCount");
  if (count) count.textContent = String(live).padStart(2, "0") + " live";

  const assess = TOOLS_MENU.filter((t) => t.category === "assess");
  const local = TOOLS_MENU.filter((t) => t.category === "local");

  const soonTags = TOOLS_SOON.map((s) => '<span class="tool-tag">' + esc(s.split(" ")[0]) + "</span>").join("");
  const ghost =
    '<div class="tool-card card tool-card--ghost reveal" style="--d: .26s">' +
    '<div class="tool-card-top"><span class="tool-card-icon">' + ICONS.plus +
    '</span><span class="status-led soon">soon</span></div>' +
    "<div><h3>More tools coming soon</h3>" +
    '<p class="tool-card-desc">' + esc(TOOLS_SOON.join(", ")) +
    " and more are on the bench — this slot is reserved for the next check to ship.</p></div>" +
    '<div class="tool-card-tags">' + soonTags + "</div></div>";

  assessGrid.innerHTML = assess.map((t, i) => toolCardHtml(t, i, base)).join("") + ghost;
  localGrid.innerHTML = local.map((t, i) => toolCardHtml(t, i, base)).join("");
  initCardSpotlights(assessGrid);
  initCardSpotlights(localGrid);
}

/* Renders the dedicated tools catalog (/tools/) from the same registry as the
   menu, hub cards and footer. One card per tool: purpose, category, input,
   target vs local, evidence, and OWASP/CWE mapping. */
function renderToolCatalog() {
  const wrap = document.getElementById("toolCatalog");
  if (!wrap) return;
  const base = appBase();
  const live = TOOLS_MENU.filter((t) => t.status === "live").length;
  const count = document.getElementById("toolCount");
  if (count) count.textContent = String(live).padStart(2, "0") + " live";

  const card = (t, i) => {
    const icon = ICONS[t.icon] || ICONS.plus;
    const std = (t.std || []).map(stdBadgeHtml).join("");
    const cat = TOOL_CATEGORIES[t.category] || { label: t.category };
    // A development-preview tool is labelled "Preview" (never "Launch") and
    // carries its category badge plus an explicit preview status badge so it
    // is not mistaken for an operational tool.
    const isPreview = t.status === "preview";
    const statusBadge = isPreview
      ? ' <span class="cat-badge cat-preview" title="Development preview — not operational">Preview</span>'
      : "";
    // Suite membership is per tool: the four HTTP tools and the DNS analyzer
    // (fed the URL's hostname) join the hub "Run suite".
    const suiteBadge = t.category === "assess"
      ? (t.suite === false
        ? ' <span class="cat-badge cat-local">standalone — not in Run suite</span>'
        : ' <span class="cat-badge cat-suite">part of Run suite</span>')
      : "";
    const button = isPreview
      ? '<a class="btn btn-ghost btn-sm" href="' + base + t.href + '">View preview</a>'
      : '<a class="btn btn-primary btn-sm" href="' + base + t.href + '">Launch ' + esc(t.label) + "</a>";
    return '<article class="card tool-catalog-card reveal" style="--d: ' + (0.05 + i * 0.06) + 's">' +
      '<div class="tool-catalog-head">' +
      '<span class="tool-card-icon">' + icon + "</span>" +
      '<h3>' + esc(t.label) + "</h3>" +
      '<span class="cat-badge cat-' + esc(t.category) + '">' + esc(cat.label) + "</span>" +
      statusBadge +
      suiteBadge +
      "</div>" +
      '<p class="tool-catalog-purpose">' + esc(t.desc) + "</p>" +
      '<dl class="catalog-meta">' +
      "<dt>Input</dt><dd>" + esc(t.input) + "</dd>" +
      "<dt>Mode</dt><dd>" + esc(t.mode) + "</dd>" +
      "<dt>Evidence</dt><dd>" + esc(t.evidence) + "</dd>" +
      "<dt>Standards</dt><dd class=\"catalog-std\">" + (std || "—") + "</dd>" +
      "</dl>" +
      button +
      "</article>";
  };

  const groups = ["assess", "local"].map((category) => {
    const tools = TOOLS_MENU.filter((t) => t.category === category);
    if (!tools.length) return "";
    const cat = TOOL_CATEGORIES[category];
    return '<section class="catalog-group" id="' + (category === "assess" ? "assess-targets" : "local-utilities") + '" aria-labelledby="' + (category === "assess" ? "assess-heading" : "local-heading") + '">' +
      // The heading reveals just ahead of its cards (which start at --d:
      // .05s), so each group reads as one movement instead of a static
      // heading over cards that fade in beneath it.
      '<div class="category-head reveal">' +
      '<h2 id="' + (category === "assess" ? "assess-heading" : "local-heading") + '">' + esc(cat.hubLabel) + "</h2>" +
      // assess membership is mixed now, so the group carries no suite badge;
      // each assess card states its own Run-suite membership above.
      (!cat.suite ? '<span class="cat-badge cat-local">not in Run suite</span>' : "") +
      '<p>' + esc(cat.blurb) + "</p>" +
      "</div>" +
      '<div class="tool-catalog-grid">' + tools.map(card).join("") + "</div>" +
      "</section>";
  });

  wrap.innerHTML = groups.join("");
}

/* ---------- Engine detection -------------------------------------------- */

window.__cbEngine = { mode: "checking" };

/* The chip's popover is how a first-time visitor learns what the cryptic
   "browser · no engine" state means — every mode gets a plain-language
   sentence, and the chip stays a button so the explanation is one click
   away on every page. */
function setEnginePopStatus(cls, label) {
  const status = document.getElementById("enginePopStatus");
  if (!status) return;
  status.className = "ep-status" + (cls ? " " + cls : "");
  const text = status.querySelector("span:last-child");
  if (text) text.textContent = label;
}

function initEnginePopover() {
  const chip = document.getElementById("engineChip");
  const pop = document.getElementById("enginePopover");
  if (!chip || !pop) return;
  // Escape the header's backdrop-filter, which would otherwise become the
  // containing block for position:fixed (breaking the mobile bottom sheet).
  document.body.appendChild(pop);
  const close = () => {
    pop.classList.add("hidden");
    chip.setAttribute("aria-expanded", "false");
  };
  const open = () => {
    if (window.innerWidth > 760) {
      const r = chip.getBoundingClientRect();
      const w = Math.min(420, window.innerWidth - 28);
      pop.style.cssText = "position:fixed;width:" + w + "px;" +
        "left:" + Math.max(14, Math.min(r.right - w, window.innerWidth - w - 14)) + "px;" +
        "top:" + (r.bottom + 8) + "px;";
    } else {
      // Small screens: clear inline styles and let the stylesheet's
      // bottom-sheet media query position it.
      pop.style.cssText = "";
    }
    pop.classList.remove("hidden");
    chip.setAttribute("aria-expanded", "true");
  };
  chip.addEventListener("click", (e) => {
    e.stopPropagation();
    if (pop.classList.contains("hidden")) open();
    else close();
  });
  document.addEventListener("click", (e) => {
    if (!pop.classList.contains("hidden") && !pop.contains(e.target) &&
        e.target !== chip && !chip.contains(e.target)) close();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") close();
  });
  window.addEventListener("scroll", close, { passive: true, capture: true });
}

async function detectEngine() {
  const chip = document.getElementById("engineChip");
  const dot = document.getElementById("engineDot");
  const text = document.getElementById("engineText");
  if (!chip || !dot || !text) return { online: false, reason: "no-chip" };

  const timeout = new Promise((resolve) => setTimeout(() => resolve("timeout"), 2500));
  try {
    const res = await Promise.race([
      fetch(apiUrl("/api/health"), apiHeadersInit()),
      timeout
    ]);
    if (res !== "timeout" && res && res.ok) {
      const ctype = (res.headers.get("content-type") || "").toLowerCase();
      if (ctype.includes("application/json")) {
        const data = await res.json();
        if (data && data.ok === true) {
          window.__cbEngine = { mode: "python" };
          chip.title = "Python engine online — scans run on this host. Click for details.";
          chip.classList.add("is-on");
          dot.classList.add("on");
          text.textContent = "python · online";
          setEnginePopStatus("is-on", "python engine online — same-origin scans on this host, complete evidence");
          return { online: true, reason: "python" };
        }
      }
    }
  } catch (_) { /* fall through to live */ }

  window.__cbEngine = { mode: "live" };
  // Be specific about the trust level rather than a vague "live". A security
  // audience needs to know the grading is client-side and that reading
  // headers may involve a relay they have to approve.
  chip.title =
    "No Python engine detected. Graders run in this browser; reading " +
    "cross-origin headers needs your consent to use a public relay. " +
    "Run server.py locally for a same-origin scan. Click for details.";
  chip.classList.add("is-live");
  dot.classList.add("on", "live");
  text.textContent = "browser · no engine";
  setEnginePopStatus("is-live", "in-browser graders — no python engine detected; header reads for other sites may use public relays after your consent");
  return { online: false, reason: "live" };
}

async function apiCall(path, url, key, extra) {
  // Once detection has proved this is static Pages, avoid a guaranteed HTML
  // 404 for every selected tool. This saves requests and prevents noisy logs.
  if (!API_BASE && window.__cbEngine && window.__cbEngine.mode === "live") return null;
  const params = {};
  params[key || "url"] = url;
  if (extra) {
    if (extra.methods && extra.methods.length) params.methods = extra.methods.join(",");
    if (extra.preflight && extra.preflight.length) params.preflight = extra.preflight.join(",");
    if (extra.preflight_headers && extra.preflight_headers.length) params.preflight_headers = extra.preflight_headers.join(",");
  }
  try {
    const res = await fetch(apiUrl(path) + "?" + new URLSearchParams(params), apiHeadersInit());
    const ctype = (res.headers.get("content-type") || "").toLowerCase();
    if (!ctype.includes("application/json")) return null;
    let data = null;
    try { data = await res.json(); } catch (_) { return null; }
    if (!res.ok) {
      return { error: (data && data.error) || ("API " + res.status), status: res.status };
    }
    return data;
  } catch (err) {
    return null;
  }
}

function isUsableScan(data, kind) {
  if (!data || data.error && !data.checks && !data.findings) return false;
  // status_code != null means the engine actually reached the target —
  // error payloads (unreachable target) are handled by isUnreachable below.
  if (kind === "headers") return data.status_code != null && Array.isArray(data.checks) && data.grade;
  if (kind === "csp") return data.status_code != null && Array.isArray(data.checks) && data.risk;
  if (kind === "scan") return data.status_code != null && Array.isArray(data.findings);
  if (kind === "cors") return data.status_code != null && Array.isArray(data.checks);
  return false;
}

// A live engine (Python) that answered us but could not reach the *target*
// returns status_code: null plus a "request" check in status "error"
// (DNS failure, connection refused, or a timeout). That is a genuinely
// different outcome from "no engine / relay blocked" — surface it as
// "target not reachable" instead of silently falling through to a relay
// that cannot tell the difference either.
function isUnreachable(data, listKey) {
  if (!data || data.status_code != null) return false;
  const list = data[listKey];
  if (!Array.isArray(list) || !list.length) return false;
  const err = list.find((c) => c && c.status === "error");
  if (!err) return false;
  // A policy refusal ("blocked scan target: …") is a guard, not a dead host.
  return !/blocked scan target/i.test(err.detail || "");
}

function markUnreachable(data, source) {
  data._source = source || data._source || "python";
  data._unreachable = true;
  return data;
}

// Human-readable reason for an unreachable target, from the engine's own
// error text (e.g. "Request failed: <urlopen error timed out>").
function unreachableDetail(data) {
  const list = (data && (data.checks || data.findings)) || [];
  const err = list.find((c) => c && c.status === "error");
  return (err && err.detail) || (data && data.summary) || "No response received.";
}

/* On a static Pages deployment a failed fetch cannot distinguish NXDOMAIN
   from CORS, a timeout, or a relay outage. Before falling back to browser
   graders, query public DNS (only after the existing relay/privacy consent)
   so a made-up domain gets an honest, terminal UNREACHABLE result. DNS is a
   hint rather than a security boundary; the Python engine remains authoritative. */
const dnsChecksInFlight = new Map();

async function hostedDomainStatus(url) {
  let host = "";
  try { host = new URL(url).hostname.replace(/\.$/, ""); } catch (_) { return null; }
  if (!host || host === "localhost" || host.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return null;
  if (window.__cbEngine && window.__cbEngine.mode === "python") return null;
  if (dnsChecksInFlight.has(host)) return dnsChecksInFlight.get(host);

  const query = async (type) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    try {
      const endpoint = "https://dns.google/resolve?" + new URLSearchParams({ name: host, type: type });
      const res = await fetch(endpoint, { cache: "no-store", signal: ctrl.signal });
      if (!res.ok) return null;
      const data = await res.json();
      return { status: Number(data.Status), answers: Array.isArray(data.Answer) ? data.Answer.length : 0 };
    } catch (_) { return null; }
    finally { clearTimeout(timer); }
  };

  const task = Promise.all([query("A"), query("AAAA")]).then((answers) => {
    const known = answers.filter(Boolean);
    if (!known.length) return null; // DNS provider unavailable: continue normally.
    if (known.some((item) => item.answers > 0)) return { exists: true, host: host };
    if (known.every((item) => item.status === 3)) {
      return { exists: false, host: host, detail: "DNS reports NXDOMAIN — the domain does not exist." };
    }
    if (known.every((item) => item.status === 0 && item.answers === 0)) {
      return { exists: false, host: host, detail: "DNS returned no IPv4 or IPv6 web address for this domain." };
    }
    return null;
  }).finally(() => dnsChecksInFlight.delete(host));
  dnsChecksInFlight.set(host, task);
  return task;
}

function unreachableScanResult(kind, url, detail) {
  const item = { name: "Target reachability", status: "error", detail: detail, evidence: "DNS" };
  const common = {
    url: url, final_url: url, status_code: null, risk: "unknown",
    summary: "Target not reachable. " + detail, headers: {}, _source: "browser", _unreachable: true
  };
  if (kind === "scan") common.findings = [item];
  else common.checks = [item];
  // An unreachable host has no score or grade; assigning 0/F would falsely
  // describe transport failure as a measured security posture.
  if (kind === "csp") Object.assign(common, {
    policy: "", report_only_policy: "", directives: {}, suggested_policy: CSP_SUGGESTED_POLICY
  });
  if (kind === "cors") common.origins_tested = [];
  return common;
}

async function hostedUnreachable(kind, url) {
  const dns = await hostedDomainStatus(url);
  return dns && dns.exists === false ? unreachableScanResult(kind, url, dns.detail) : null;
}

async function apiScan(url) {
  const local = await apiCall("/api/scan", url);
  if (isUsableScan(local, "scan")) {
    local._source = "python";
    return local;
  }
  if (isUnreachable(local, "findings")) return markUnreachable(local, "python");
  const cached = await cachedReportFor(url);
  if (cached && cached.clickjacking && cached.clickjacking.status_code != null &&
      isUsableScan(cached.clickjacking, "scan")) {
    cached.clickjacking._source = "cache";
    cached.clickjacking._cached_at = cached.generated_at || "";
    return cached.clickjacking;
  }
  const unreachable = await hostedUnreachable("scan", url);
  if (unreachable) return unreachable;
  return gradeClickjackingLive(url);
}

async function apiHeaders(url) {
  const local = await apiCall("/api/headers", url);
  if (isUsableScan(local, "headers")) {
    local._source = "python";
    return local;
  }
  if (isUnreachable(local, "checks")) return markUnreachable(local, "python");
  const cached = await cachedReportFor(url);
  if (cached && cached.headers && cached.headers.status_code != null &&
      isUsableScan(cached.headers, "headers")) {
    cached.headers._source = "cache";
    cached.headers._cached_at = cached.generated_at || "";
    return cached.headers;
  }
  const unreachable = await hostedUnreachable("headers", url);
  if (unreachable) return unreachable;
  return gradeHeadersLive(url);
}

async function apiCors(url, opts) {
  const extra = opts && (opts.methods || opts.preflight || opts.preflight_headers) ? opts : null;
  const local = await apiCall("/api/cors", url, "url", extra);
  if (isUsableScan(local, "cors")) {
    local._source = "python";
    return local;
  }
  if (isUnreachable(local, "checks")) return markUnreachable(local, "python");
  const cached = await cachedReportFor(url);
  if (cached && cached.cors && cached.cors.status_code != null &&
      isUsableScan(cached.cors, "cors")) {
    cached.cors._source = "cache";
    cached.cors._cached_at = cached.generated_at || "";
    return cached.cors;
  }
  const unreachable = await hostedUnreachable("cors", url);
  if (unreachable) return unreachable;
  return probeCorsLive(url, opts);
}

async function apiCsp(url) {
  const local = await apiCall("/api/csp", url);
  if (isUsableScan(local, "csp")) {
    local._source = "python";
    return local;
  }
  if (isUnreachable(local, "checks")) return markUnreachable(local, "python");
  const cached = await cachedReportFor(url);
  if (cached && cached.csp && cached.csp.status_code != null &&
      isUsableScan(cached.csp, "csp")) {
    cached.csp._source = "cache";
    cached.csp._cached_at = cached.generated_at || "";
    return cached.csp;
  }
  // Backwards-compatible with a report built before the dedicated CSP entry
  // existed: the Security Headers cache already carries both CSP fields.
  if (cached && cached.headers && cached.headers.status_code != null && cached.headers.headers) {
    const derived = gradeCspFromMap(
      url,
      cached.headers.status_code,
      cached.headers.final_url || url,
      cached.headers.headers,
      "cache"
    );
    derived._cached_at = cached.generated_at || "";
    return derived;
  }
  const unreachable = await hostedUnreachable("csp", url);
  if (unreachable) return unreachable;
  return gradeCspLive(url);
}

/* ---------- Cached reports (pre-scanned reports served by Pages) ------- */
/* When enabled (see README), tools/build_cache.py pre-scans the URLs in
   urls.txt with the real Python engines and writes cache/<host>.json into
   the site. Pages serves those same-origin, so configured targets get
   full-strength results (two-origin CORS proof, server-side header reads,
   metadata blocking) with no third-party relays. If the file is absent,
   scans fall through to the live engines. */

const CACHE_MAX_AGE_MS = 48 * 60 * 60 * 1000; // prefer cache fresher than 48h

function cacheLookupKeys(url) {
  const keys = [];
  const add = (u) => { if (u && keys.indexOf(u) === -1) keys.push(u); };
  add(url);
  try {
    const u = new URL(url);
    const path = u.pathname || "/";
    const trimmed = path !== "/" ? path.replace(/\/+$/, "") : "/";
    const withSlash = trimmed === "/" ? "/" : trimmed + "/";
    add(u.origin + trimmed + u.search);
    add(u.origin + withSlash + u.search);
    add(u.origin);
    add(u.origin + "/");
  } catch (_) { /* ignore */ }
  return keys;
}

async function cachedReportFor(url) {
  let host = "";
  try { host = new URL(url).hostname; } catch (_) { return null; }
  let data = null;
  try {
    // Cached reports live on the Pages origin (GitHub Actions publishes them
    // into the site), so always use appBase() — never API_BASE.
    // Leading slash is required: appBase() is "/CyberBuddy" on Pages, "" locally.
    const res = await fetch(appBase() + "/cache/" + encodeURIComponent(host) + ".json", { cache: "no-store" });
    if (!res.ok) return null;
    data = await res.json();
  } catch (_) { return null; }
  const urls = (data && data.urls) ? data.urls : {};
  let entry = null;
  const keys = cacheLookupKeys(url);
  for (let i = 0; i < keys.length; i++) {
    if (urls[keys[i]]) { entry = urls[keys[i]]; break; }
  }
  if (!entry) return null;
  // Only accept entries where at least one engine actually reached the
  // target (a full network failure means the cache job could not scan it),
  // and skip ancient reports.
  const reachable = [entry.clickjacking, entry.headers, entry.cors, entry.csp]
    .some((r) => r && r.status_code != null);
  if (!reachable) return null;
  const at = new Date(entry.generated_at || 0).getTime();
  if (!at || (Date.now() - at) > CACHE_MAX_AGE_MS) return null;
  return entry;
}

function isEngineDown(data) {
  return data == null;
}

function apiErrorMessage(data) {
  if (!data) return "";
  if (data.error) return String(data.error);
  if (data.summary && data.risk === "unknown") return String(data.summary);
  return "";
}

function sourceLabel(data) {
  const s = data && data._source;
  if (s === "python") return "python engine";
  // "published report" — a pre-scanned demo target from urls.txt, built in
  // CI and served to everyone. NOT another user's scan of your target.
  if (s === "cache") return "published report";
  if (s === "relay") return "third-party relay";
  if (s === "relay-cached") return "third-party relay (cached 10 min)";
  if (s === "dns-relay") return "public DNS (Google)";
  if (s === "cache-lookup") return "this browser (cached 10 min)";
  if (s === "browser") return "this browser";
  if (s === "pasted") return "pasted header (local)";
  if (s === "none") return "no engine";
  return s || "live";
}

/* ---------- Shared helpers ---------------------------------------------- */

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function cleanPastedUrl(raw) {
  let value = String(raw == null ? "" : raw).trim();
  // Chat, email and spreadsheets commonly wrap pasted URLs in straight or
  // curly quotes. They are presentation punctuation, not part of the URL.
  value = value.replace(/^["'“”‘’]+|["'“”‘’]+$/g, "").trim();
  // A sentence-ending full stop is another common paste artefact. Strip it,
  // then make a second quote pass for input copied as `"example.com".`.
  value = value.replace(/\.$/, "");
  value = value.replace(/^["'“”‘’]+|["'“”‘’]+$/g, "").trim();
  return value;
}

function looksLikeHostPort(value) {
  // A domain/localhost followed by a numeric port is an authority, not an
  // unknown scheme. Keep this narrow so javascript:, data:, ftp: and typos
  // such as httpss:// still hit the unsupported-scheme guard below.
  return /^(?:localhost|(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)):\d+(?:[/?#]|$)/i.test(value);
}

function normalizeUrl(raw) {
  let value = cleanPastedUrl(raw);
  if (!value) return "";
  const hasHttp = /^https?:\/\//i.test(value);
  const scheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value);
  if (scheme && !hasHttp && !looksLikeHostPort(value)) return "";
  if (!hasHttp) {
    // server.py is an HTTP development server. Default loopback names to
    // HTTP so the documented localhost workflow works without manual edits;
    // public hostnames continue to default to HTTPS.
    const local = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d+)?(?:[/?#]|$)/i.test(value);
    value = (local ? "http://" : "https://") + value;
  }
  return value;
}

function urlValidation(raw) {
  const cleaned = cleanPastedUrl(raw);
  if (!cleaned) {
    return { valid: false, url: "", code: "empty", message: "Enter a URL to scan." };
  }
  if (/\s/.test(cleaned) && !/^https?:\/\//i.test(cleaned)) {
    return {
      valid: false, url: "", code: "search",
      message: "This looks like a search term. Enter a hostname such as example.com."
    };
  }
  const scheme = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(cleaned);
  if (scheme && !/^https?:\/\//i.test(cleaned) && !looksLikeHostPort(cleaned)) {
    return {
      valid: false, url: "", code: "scheme",
      message: "Only http:// and https:// URLs can be scanned."
    };
  }

  const normalized = normalizeUrl(cleaned);
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch (_) {
    return {
      valid: false, url: "", code: "malformed",
      message: "Enter a valid URL, such as https://example.com."
    };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      valid: false, url: "", code: "scheme",
      message: "Only http:// and https:// URLs can be scanned."
    };
  }
  if (parsed.username || parsed.password) {
    return {
      valid: false, url: "", code: "credentials",
      message: "Remove the username and password from the URL before scanning."
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    return {
      valid: false, url: "", code: "hostname",
      message: "The URL needs a hostname."
    };
  }
  const isIpv6 = hostname.startsWith("[") && hostname.endsWith("]");
  const ipv4Parts = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)
    ? hostname.split(".").map(Number) : null;
  const isIpv4 = !!(ipv4Parts && ipv4Parts.every((part) => part >= 0 && part <= 255));
  const isLocalhost = hostname === "localhost";

  if (!isIpv4 && !isIpv6 && !isLocalhost) {
    const labels = hostname.replace(/\.$/, "").split(".");
    if (labels.some((label) => !label)) {
      return {
        valid: false, url: "", code: "empty-label",
        message: "Hostname labels cannot be empty (for example, a..b is invalid)."
      };
    }
    if (labels.length < 2) {
      return {
        valid: false, url: "", code: "public-tld",
        message: "Public hostnames need a dot and a plausible TLD (for example, example.com)."
      };
    }
    if (hostname.length > 253 || labels.some((label) =>
      label.length > 63 || !/^[a-z0-9-]+$/i.test(label))) {
      return {
        valid: false, url: "", code: "hostname",
        message: "The hostname contains an invalid label."
      };
    }
    if (labels.some((label) => label.startsWith("-") || label.endsWith("-"))) {
      return {
        valid: false, url: "", code: "hyphen",
        message: "Hostname labels cannot start or end with a hyphen."
      };
    }
    const tld = labels[labels.length - 1];
    if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i.test(tld)) {
      return {
        valid: false, url: "", code: "public-tld",
        message: "Public hostnames need a plausible TLD, such as .com or .org."
      };
    }
  }

  return { valid: true, url: normalized, code: "ok", message: "" };
}

function validUrl(raw) {
  return urlValidation(raw).valid;
}

/* ---------- Domain validation (DNS & Domain Security Analyzer) ---------
   Mirrors the Python ``normalize_domain`` rules: bare domain or http(s) URL,
   punycode-encodes IDN input, and rejects IPs, localhost and implausible
   labels. Reuses the same visible error contract as the URL tools. */

function cleanDomain(raw) {
  let value = String(raw == null ? "" : raw).trim();
  const pairs = { '"': '"', "'": "'", '“': '”', '‘': '’' };
  if (value.length >= 2 && pairs[value[0]] === value.at(-1)) {
    value = value.slice(1, -1).trim();
  }
  value = value.replace(/\.$/, "");
  return value;
}

function bareDomainPort(value) {
  const match = /^([^:/?#]+):(\d+)(?=[/?#]|$)/.exec(value);
  if (!match) return null;
  return { host: match[1], port: Number(match[2]) };
}

function normalizeDomain(raw) {
  let value = cleanDomain(raw);
  if (!value) return "";
  const barePort = bareDomainPort(value);
  if (barePort && barePort.port > 65535) return "";
  if (/^https?:\/\//i.test(value)) {
    try { value = new URL(value).hostname; } catch (_) { return ""; }
  } else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value) && !barePort) {
    return "";
  }
  value = value.split(/[/?#]/)[0].trim();
  value = value.replace(/:\d+$/, "");  // strip a valid trailing host:port
  if (!value) return "";
  try {
    // URL hostname parsing punycode-encodes IDN labels for us.
    value = new URL("http://" + value).hostname;
  } catch (_) { return ""; }
  return value.toLowerCase().replace(/\.$/, "");
}

function domainValidation(raw) {
  const cleaned = cleanDomain(raw);
  if (!cleaned) {
    return { valid: false, domain: "", code: "empty", message: "Enter a domain to analyze." };
  }
  if (/\s/.test(cleaned) && !/^https?:\/\//i.test(cleaned)) {
    return { valid: false, domain: "", code: "search", message: "This looks like a search term. Enter a domain such as example.com." };
  }
  const scheme = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(cleaned);
  const barePort = bareDomainPort(cleaned);
  if (barePort && barePort.port > 65535) {
    return { valid: false, domain: "", code: "malformed", message: "Enter a valid domain and port (0-65535)." };
  }
  if (scheme && !/^https?:\/\//i.test(cleaned) && !barePort) {
    return { valid: false, domain: "", code: "scheme", message: "Enter a bare domain or an http(s) URL, such as example.com." };
  }
  if (/^https?:\/\//i.test(cleaned)) {
    try {
      const parsed = new URL(cleaned);
      const authority = cleaned.slice(cleaned.indexOf("//") + 2).split(/[/?#]/, 1)[0];
      if (parsed.username || parsed.password || authority.includes("@")) {
        return { valid: false, domain: "", code: "credentials", message: "Remove username/password credentials before analyzing the domain." };
      }
    } catch (_) { /* normalizeDomain returns the malformed-input result below */ }
  }
  const hostname = normalizeDomain(cleaned);
  if (!hostname) {
    return { valid: false, domain: "", code: "malformed", message: "Enter a valid domain, such as example.com." };
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
    return { valid: false, domain: "", code: "ip", message: "IP addresses cannot be analyzed as domains — enter a hostname such as example.com." };
  }
  if (hostname === "localhost") {
    return { valid: false, domain: "", code: "localhost", message: "localhost is not a public domain — enter a hostname such as example.com." };
  }
  const labels = hostname.split(".");
  if (labels.some((label) => !label)) {
    return { valid: false, domain: "", code: "empty-label", message: "Hostname labels cannot be empty (for example, a..b is invalid)." };
  }
  if (labels.length < 2) {
    return { valid: false, domain: "", code: "public-tld", message: "Public domains need a dot and a plausible TLD (for example, example.com)." };
  }
  if (hostname.length > 253 || labels.some((label) => label.length > 63 || !/^[a-z0-9-]+$/i.test(label))) {
    return { valid: false, domain: "", code: "hostname", message: "The domain contains an invalid label." };
  }
  if (labels.some((label) => label.startsWith("-") || label.endsWith("-"))) {
    return { valid: false, domain: "", code: "hyphen", message: "Domain labels cannot start or end with a hyphen." };
  }
  const tld = labels[labels.length - 1];
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i.test(tld)) {
    return { valid: false, domain: "", code: "public-tld", message: "Public domains need a plausible TLD, such as .com or .org." };
  }
  return { valid: true, domain: hostname, code: "ok", message: "" };
}

function validateDomainField(input, focusOnError) {
  if (!input) return "";
  const result = domainValidation(input.value);
  if (!result.valid) {
    showUrlError(input, result.message);
    if (focusOnError !== false) input.focus();
    return "";
  }
  input.value = result.domain;
  clearUrlError(input);
  return result.domain;
}

function initDomainInput(input) {
  if (!input || input.dataset.domainValidationBound === "1") return;
  input.dataset.domainValidationBound = "1";
  urlErrorElement(input);
  input.addEventListener("input", () => clearUrlError(input));
  input.addEventListener("blur", () => {
    if (cleanDomain(input.value)) validateDomainField(input, false);
  });
  input.addEventListener("paste", () => {
    setTimeout(() => {
      if (cleanDomain(input.value)) validateDomainField(input, false);
    }, 0);
  });
}

function urlErrorElement(input) {
  if (!input) return null;
  const id = input.id + "Error";
  let error = document.getElementById(id);
  if (!error) {
    error = document.createElement("p");
    error.id = id;
    error.className = "field-error hidden";
    error.setAttribute("role", "alert");
    input.insertAdjacentElement("afterend", error);
  }
  const described = (input.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean);
  if (!described.includes(id)) described.push(id);
  input.setAttribute("aria-describedby", described.join(" "));
  return error;
}

function clearUrlError(input) {
  const error = urlErrorElement(input);
  if (error) {
    error.textContent = "";
    error.classList.add("hidden");
  }
  input.removeAttribute("aria-invalid");
}

function showUrlError(input, message) {
  const error = urlErrorElement(input);
  if (error) {
    error.classList.remove("hidden");
    error.textContent = message;
  }
  input.setAttribute("aria-invalid", "true");
}

function validateUrlField(input, focusOnError) {
  if (!input) return "";
  const result = urlValidation(input.value);
  if (!result.valid) {
    showUrlError(input, result.message);
    if (focusOnError !== false) input.focus();
    return "";
  }
  input.value = result.url;
  clearUrlError(input);
  return result.url;
}

function initUrlInput(input) {
  if (!input || input.dataset.urlValidationBound === "1") return;
  input.dataset.urlValidationBound = "1";
  urlErrorElement(input);
  input.addEventListener("input", () => clearUrlError(input));
  input.addEventListener("blur", () => {
    if (cleanPastedUrl(input.value)) validateUrlField(input, false);
  });
  input.addEventListener("paste", () => {
    setTimeout(() => {
      if (cleanPastedUrl(input.value)) validateUrlField(input, false);
    }, 0);
  });
}

/* A letter is only a measurement when it names a band. The engines use "—"
   (or "") for "nothing was graded" on an HTTP error, a refused lookup, an
   unreachable host or an incomplete evidence set; every export and every
   headline has to read those through here, or it prints a graded zero that
   the page never showed. */
function isGradedResult(data) {
  if (!data || data._unreachable) return false;
  const grade = String(data.grade || "").toUpperCase();
  if (!grade || grade === "—" || grade === "-") return false;
  return data.score != null && Number.isFinite(Number(data.score));
}

function gradeFor(score) {
  score = Number(score) || 0;
  if (score >= 90) return "a";
  if (score >= 75) return "b";
  if (score >= 60) return "c";
  if (score >= 45) return "d";
  return "f";
}

function gradeLetter(score) {
  return gradeFor(score).toUpperCase();
}

function pushUrlParam(url) {
  const next = new URL(window.location.href);
  next.searchParams.set("url", url);
  history.replaceState(null, "", next);
}

function pushDomainParam(domain) {
  const next = new URL(window.location.href);
  next.searchParams.set("domain", domain);
  history.replaceState(null, "", next);
}

/* Reports get an unambiguous timestamp — a screenshot pasted into an
   assessment should not depend on the reader guessing the tester's zone.
   Every rendered timestamp is IST (Asia/Kolkata, UTC+5:30). */
const IST_OFFSET_MS = (5 * 60 + 30) * 60 * 1000; // IST is UTC+5:30

function fmtStampUtc(d) {
  d = d || new Date();
  // Add the fixed IST offset to the UTC epoch so the result is correct no
  // matter which timezone the viewer's browser happens to be in.
  const ist = new Date(d.getTime() + IST_OFFSET_MS);
  return ist.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " IST");
}

/* ---------- Score gauge ------------------------------------------------
   The 0–100 result rendered as an SVG ring that animates to the real score.
   The number stays as SVG <text> (not only an arc), so screenshots and
   assistive tech always read the actual value; the arc is decoration. */

const GAUGE_BANDS = [
  [90, "excellent"],
  [75, "good"],
  [60, "fair"],
  [45, "weak"],
  [0, "critical"]
];

function gaugeBand(score) {
  score = Number(score) || 0;
  for (let i = 0; i < GAUGE_BANDS.length; i++) {
    if (score >= GAUGE_BANDS[i][0]) return GAUGE_BANDS[i][1];
  }
  return "critical";
}

/* `filled` renders the final arc immediately (used where the gauge replaces
   an already-computed result rather than animating in). */
function gaugeHtml(score, grade, filled) {
  const s = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  const g = String(grade || gradeLetter(s)).toLowerCase();
  const offset = filled ? String(100 - s) : "100";
  return '<div class="score-gauge gauge-' + g + '" role="img" aria-label="Score ' + s +
    " out of 100 — " + gaugeBand(s) + '"' +
    ' title="Security headers score out of 100. Grade bands: A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 45 · F below.">' +
    '<svg viewBox="0 0 120 120" aria-hidden="true">' +
    '<circle class="gauge-track" cx="60" cy="60" r="52" pathLength="100"/>' +
    '<circle class="gauge-arc" cx="60" cy="60" r="52" pathLength="100" ' +
    'stroke-dasharray="100" stroke-dashoffset="' + offset + '" transform="rotate(-90 60 60)"/>' +
    '<text class="gauge-num" x="60" y="57">' + s + "</text>" +
    '<text class="gauge-den" x="60" y="75">/ 100</text>' +
    '</svg><span class="gauge-band">' + gaugeBand(s).toUpperCase() + "</span></div>";
}

function renderGauge(el, score, grade) {
  if (!el) return;
  const s = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  el.innerHTML = gaugeHtml(s, grade);
  const arc = el.querySelector(".gauge-arc");
  if (!arc) return;
  if (prefersReduced() || !("requestAnimationFrame" in window)) {
    arc.style.strokeDashoffset = String(100 - s);
    return;
  }
  // Two frames: insert with a full gap, then animate to the real score.
  requestAnimationFrame(() => {
    requestAnimationFrame(() => { arc.style.strokeDashoffset = String(100 - s); });
    const num = el.querySelector(".gauge-num");
    if (num) countUp(num, s, "");
  });
}

/* ---------- Report provenance ------------------------------------------
   Burned into the report card so a cropped screenshot still identifies the
   tool, target, engine and time. */

function renderProvenance(data, toolName) {
  const el = document.getElementById("reportProvenance");
  if (!el) return;
  const bits = [
    '<span class="prov-brand">CyberBuddy · ' + esc(toolName) + "</span>",
    '<span class="prov-sep">|</span>',
    "<span>" + esc((data && data._pasted) ? "pasted header" : (redactUrlCredentials((data && data.url) || "—"))) + "</span>",
    '<span class="prov-sep">|</span>',
    "<span>" + esc(fmtStampUtc()) + "</span>",
    '<span class="prov-sep">|</span>',
    "<span>source: " + esc(sourceLabel(data)) + "</span>"
  ];
  if (data && data.confirmation === "manual") {
    bits.push('<span class="prov-sep">|</span>',
      '<span class="prov-manual" title="Recorded from your visual confirmation of the frame — not a measured header value">analyst-attested</span>');
  }
  if (isUnverified(data)) {
    bits.push('<span class="prov-sep">|</span>',
      '<span class="prov-manual">unverified relay data</span>');
  }
  el.innerHTML = bits.join(" ");
}

/* ---------- Evidence mode ----------------------------------------------
   Collapses the page chrome after a scan so the whole report card fits one
   viewport and a snipping-tool capture gets everything in one shot. */

const EVIDENCE_KEY = "cb-evidence-mode";

function evidenceEnabled() {
  try { return localStorage.getItem(EVIDENCE_KEY) !== "0"; } catch (_) { return true; }
}

function applyEvidenceMode(on) {
  document.body.classList.toggle("evidence", !!on);
}

/* Bring a result region to the top of the viewport after a run completes.
   Reduced-motion users still get the navigation, just without the smooth
   animation — before this helper existed they (and anyone who had toggled
   evidence mode off) were left at the scan form with results rendered
   below the fold, reading as "nothing happened". */
function scrollResultsIntoView(el) {
  if (!el || typeof el.scrollIntoView !== "function") return;
  requestAnimationFrame(() => {
    try {
      el.scrollIntoView({ block: "start", behavior: prefersReduced() ? "auto" : "smooth" });
    } catch (_) {
      try { el.scrollIntoView(); } catch (_) { /* older engines: ignore */ }
    }
  });
}

function enterEvidenceMode() {
  if (evidenceEnabled()) applyEvidenceMode(true);
  scrollResultsIntoView(document.getElementById("results"));
}

function initEvidenceToggle() {
  const wrap = document.getElementById("evidenceToggle");
  if (!wrap) return;
  wrap.innerHTML =
    '<label class="evidence-toggle" title="After a scan, collapses the page sections around the report so the whole result fits one screenshot">' +
    '<input type="checkbox" id="evidenceChk"' + (evidenceEnabled() ? " checked" : "") + " /> " +
    "Evidence mode — after a scan, collapse the page around the report so it fits one screenshot" +
    "</label>";
  const chk = document.getElementById("evidenceChk");
  chk.addEventListener("change", () => {
    try { localStorage.setItem(EVIDENCE_KEY, chk.checked ? "1" : "0"); } catch (_) { /* ignore */ }
    const hasResults = document.getElementById("results") &&
      !document.getElementById("results").classList.contains("hidden");
    applyEvidenceMode(chk.checked && hasResults);
  });
}

function setLoading(btn, loading) {
  if (!btn) return;
  btn.disabled = loading;
  btn.setAttribute("aria-busy", loading ? "true" : "false");
  btn.classList.toggle("is-loading", loading);
  if (loading) {
    if (!btn.querySelector(".spinner")) {
      btn.insertAdjacentHTML("afterbegin", '<span class="spinner" aria-hidden="true"></span>');
    }
  } else {
    const s = btn.querySelector(".spinner");
    if (s) s.remove();
  }
}

function bump(el) {
  if (!el) return;
  el.classList.remove("bump");
  void el.offsetWidth;
  el.classList.add("bump");
}

function prefersReduced() {
  return !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
}

function countUp(el, target, suffix) {
  if (!el) return;
  suffix = suffix || "";
  if (prefersReduced() || !("requestAnimationFrame" in window)) {
    el.textContent = target + suffix;
    return;
  }
  const t0 = performance.now();
  const dur = 650;
  (function frame(t) {
    const p = Math.min(1, (t - t0) / dur);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(target * eased) + suffix;
    if (p < 1) requestAnimationFrame(frame);
  })(t0);
}

function initStats() {
  const els = Array.prototype.slice.call(document.querySelectorAll("[data-count]"));
  if (!els.length) return;
  const pad = (n, w) => String(n).padStart(w || 0, "0");
  const run = (el) => {
    const target = parseInt(el.getAttribute("data-count") || "0", 10);
    const suffix = el.getAttribute("data-suffix") || "";
    const width = parseInt(el.getAttribute("data-pad") || "0", 10);
    if (prefersReduced() || !("requestAnimationFrame" in window)) {
      el.textContent = pad(target, width) + suffix;
      return;
    }
    const t0 = performance.now();
    const dur = 900;
    (function frame(t) {
      const p = Math.min(1, (t - t0) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = pad(Math.round(target * eased), width) + suffix;
      if (p < 1) requestAnimationFrame(frame);
    })(t0);
  };
  if (!("IntersectionObserver" in window)) {
    els.forEach(run);
    return;
  }
  const io = new IntersectionObserver((entries) => {
    entries.forEach((e) => {
      if (e.isIntersecting) {
        run(e.target);
        io.unobserve(e.target);
      }
    });
  }, { threshold: 0.4 });
  els.forEach((el) => io.observe(el));
}

function initReveal() {
  const inView = (el) => {
    const r = el.getBoundingClientRect();
    return r.top < window.innerHeight && r.bottom > 0;
  };
  let io = null;
  if ("IntersectionObserver" in window) {
    io = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (e.isIntersecting) {
          e.target.classList.add("in");
          io.unobserve(e.target);
        }
      });
    }, { threshold: 0.05 });
  }
  const track = (root) => {
    if (!root || root.nodeType !== 1 && root.nodeType !== 9) return;
    const list = Array.prototype.slice.call(root.querySelectorAll(".reveal"));
    if (root.classList && root.classList.contains("reveal")) list.push(root);
    list.forEach((el) => {
      if (el.classList.contains("in")) return;
      if (io) {
        if (inView(el)) el.classList.add("in");
        else io.observe(el);
      } else {
        el.classList.add("in");
      }
    });
  };
  track(document);
  // The hub injects its tool cards and blog grid AFTER boot
  // (renderToolCards / renderBlog). Without this watch, those .reveal nodes
  // stay at opacity: 0 forever — present and clickable, but invisible.
  if (window.MutationObserver) {
    const mo = new MutationObserver((muts) => {
      muts.forEach((m) => {
        m.addedNodes.forEach((n) => { if (n.nodeType === 1) track(n); });
      });
    });
    mo.observe(document.body, { childList: true, subtree: true });
  }
  // Safety net: re-query at fire time so anything the observers missed
  // (including late-injected content) is visible after 2s, guaranteed.
  setTimeout(() => {
    document.querySelectorAll(".reveal:not(.in)").forEach((el) => el.classList.add("in"));
  }, 2000);
}

function exportReport() {
  window.print();
}

/* ==========================================================================
   Export menu — print, evidence card, clipboard
   ========================================================================== */

function downloadBlob(blob, filename) {
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(href), 4000);
}

function redactUrlCredentials(raw) {
  const value = String(raw == null ? "" : raw);
  try {
    const parsed = new URL(value);
    if (!parsed.username && !parsed.password) return value;
    parsed.username = "";
    parsed.password = "";
    return parsed.toString();
  } catch (_) {
    // Defensive fallback for malformed imported scan data. User-entered
    // credential URLs are rejected before a scan, but exports must still
    // never echo a pasted password.
    return value.replace(/^(https?:\/\/)[^/@\s]+@/i, "$1");
  }
}

function redactCredentialText(raw) {
  return String(raw == null ? "" : raw).replace(/\b(https?:\/\/)[^\s/@]+@/gi, "$1");
}

function reportSafeCopy(data) {
  if (typeof data === "string") return redactCredentialText(data);
  if (!data || typeof data !== "object") return data;
  if (Array.isArray(data)) return data.map(reportSafeCopy);
  const out = {};
  Object.keys(data).forEach((key) => {
    const value = data[key];
    out[key] = (key === "url" || key === "final_url")
      ? redactUrlCredentials(value)
      : reportSafeCopy(value);
  });
  return out;
}

function safeSlug(url) {
  try {
    return (new URL(redactUrlCredentials(url)).hostname || "target").replace(/[^a-z0-9.-]/gi, "-");
  } catch (_) {
    return "target";
  }
}

function stampName(prefix, url, ext) {
  const t = new Date(new Date().getTime() + IST_OFFSET_MS)
    .toISOString().replace(/[:.]/g, "-").replace(/Z$/, "");
  return prefix + "-" + safeSlug(url) + "-" + t + "." + ext;
}

/* Deterministic, dependency-free evidence card drawn from the scan JSON.
   Same-origin canvas only, so it never taints and always downloads — the
   trade-off is that it cannot show the live framed site. */
function evidenceCardKind(data, toolName) {
  const name = String(toolName || "").toLowerCase();
  if (name.includes("clickjack") || Array.isArray(data && data.findings)) return "clickjacking";
  if (name.includes("cors") || (data && Array.isArray(data.origins_tested))) return "cors";
  if (name.includes("csp") || (data && Object.prototype.hasOwnProperty.call(data, "policy"))) return "csp";
  // `domain` / `checks` already identify these two, graded or not: an
  // ungraded result (grade "—") still needs its own evidence card, not the
  // generic one.
  if (name.includes("dns") || (data && data.domain)) return "dns";
  if (name.includes("header") || (data && Array.isArray(data.checks))) return "headers";
  return "generic";
}

/* A small per-tool specification keeps the canvas renderer shared while each
   card leads with the evidence that actually answers that tool's question. */
function buildEvidenceCardSpec(data, toolName) {
  data = data || {};
  const kind = evidenceCardKind(data, toolName);
  const risk = String(data.risk || "unknown").toLowerCase();
  const target = redactUrlCredentials(data.url || "—");
  const finalUrl = redactUrlCredentials(data.final_url || data.url || "—");
  const commonMeta = [
    ["Target", target],
    ["Final URL", finalUrl],
    ["HTTP status", data.status_code != null ? String(data.status_code) : "—"],
    ["Source", sourceLabel(data)],
    ["Generated", fmtStampUtc()]
  ];
  const caveats = [];
  if (data.confirmation === "manual") caveats.push(["Confirmation", "analyst-attested visual observation"]);
  if (isUnverified(data)) caveats.push(["Caveat", "relay data — not independently verified"]);
  if (data._unreachable) {
    const title = kind === "clickjacking" ? "CLICKJACKING VALIDATOR"
      : kind === "headers" ? "SECURITY HEADERS"
      : kind === "cors" ? "CORS VALIDATOR"
      : kind === "csp" ? "CSP POLICY AUDITOR" : "CYBERBUDDY";
    return {
      kind: kind, title: title, hero: "TARGET UNREACHABLE · NOT GRADED", risk: "unknown",
      meta: commonMeta.concat(caveats), summary: data.summary || "No target response was received.",
      contextTitle: "", context: [], rowsTitle: "REACHABILITY EVIDENCE", rows: reportRows(data)
    };
  }

  if (kind === "clickjacking") {
    const protection = risk === "low" ? "PROTECTION ENABLED"
      : risk === "medium" ? "PROTECTION PARTIAL"
      : risk === "high" ? "PROTECTION NOT ENABLED"
      : "MANUAL FRAME CHECK";
    const observed = data.frame_observation || {};
    let rendered = "NOT YET OBSERVED";
    if (observed.rendered === true) {
      rendered = "YES — target UI rendered (analyst-attested)";
    } else if (observed.rendered === false && data.confirmation === "manual") {
      rendered = "NO — blank or refused (analyst-attested)";
    } else if (observed.event === "error") {
      rendered = "NO RENDER OBSERVED — frame error event fired";
    } else if (observed.event === "load") {
      rendered = "NOT MACHINE-VERIFIABLE — iframe load event fired; inspect the live stage";
    }
    const overlay = data.poc_overlay || {};
    const context = [
      {
        name: "Observed frame rendering", status: observed.rendered === true ? "weak" : "info",
        detail: rendered,
        evidence: data.confirmation === "manual" ? "Manual visual confirmation" : "Cross-origin pixels are not readable by this page"
      },
      {
        name: "Frame-load peek", status: "info",
        detail: observed.peek || "No frame-load observation was recorded.",
        evidence: "A cross-origin document is intentionally unreadable"
      },
      {
        name: "PoC evidence", status: "info",
        detail: "The live cross-origin frame cannot be drawn to canvas. This card records the observed outcome in words rather than implying a captured frame.",
        evidence: overlay.visible
          ? "Illustrative attacker layer shown at " + (overlay.opacity_percent || 72) + "% opacity"
          : "Illustrative attacker layer was not shown when this card was generated"
      }
    ];
    return {
      kind: kind,
      title: "CLICKJACKING VALIDATOR",
      hero: protection + " · " + risk.toUpperCase(),
      risk: risk,
      meta: commonMeta.concat(caveats),
      summary: data.summary || "",
      contextTitle: "FRAME OUTCOME",
      context: context,
      rowsTitle: "FRAMING CONTROLS",
      rows: data.findings || []
    };
  }

  if (kind === "cors") {
    const headers = data.headers || {};
    const origins = data.origins_tested || [];
    const genuineProof = origins.length >= 2;
    const methods = data.methods || (data.tested_methods || []);
    const tested = data.tested_methods || [];
    const unassessed = data.unassessed_methods || [];
    const preflight = data.preflight_methods || [];
    const methodCoverage = tested.length ? tested.join(", ") + (unassessed.length ? " · unassessed: " + unassessed.join(", ") : "") : (methods.length ? methods.join(", ") : "—");
    const coverageLabel = data._source === "browser"
      ? "SINGLE-ORIGIN BROWSER PROBE (not proof of reflection) — cannot forge Origin, cannot set Access-Control-Request-Method/Headers, cannot inspect preflight"
      : (genuineProof ? "TWO-ORIGIN REFLECTION PROOF (python engine / published scan)" : "TWO-ORIGIN REFLECTION PROOF (python engine / published scan)");
    /* An unknown outcome is not a pass. "NO ARBITRARY-ORIGIN REFLECTION
       OBSERVED · UNKNOWN" claims an observation the probe never made — the
       on-screen verdict for this same result says NOT ASSESSED, and the test:
       a 415 or a 4xx to every probe reaches here with risk "unknown". */
    const outcome = risk === "high" ? "REFLECTION + CREDENTIALS CONFIRMED"
      : risk === "medium" ? "PERMISSIVE CORS OUTCOME"
      : risk === "low" ? "NO ARBITRARY-ORIGIN REFLECTION OBSERVED"
      : "CORS POSTURE NOT ASSESSED";
    const outcomeTag = risk === "low" ? "PASS" : risk === "unknown" ? "NOT ASSESSED" : risk.toUpperCase();
    return {
      kind: kind,
      title: "CORS VALIDATOR",
      // Same PASS wording as the on-screen verdict and the exports, so a
      // PNG evidence card cannot disagree with the Markdown beside it.
      hero: outcome + " · " + outcomeTag,
      risk: risk,
      meta: commonMeta.concat([
        ["Probe coverage", coverageLabel],
        ["Methods selected", methods.length ? methods.join(", ") : "GET (default)"],
        ["Methods tested", tested.length ? tested.join(", ") : "—"],
        ["Unassessed", unassessed.length ? unassessed.join(", ") : "—"],
        ["Preflight", preflight.length ? preflight.join(", ") + (data.preflight_headers && data.preflight_headers.length ? " headers=" + data.preflight_headers.join(", ") : "") : "—"],
        ["Origins tested", origins.length ? origins.join(" · ") : "—"]
      ], caveats),
      summary: data.summary || "",
      contextTitle: "CORS RESPONSE TRIPLE",
      context: [
        { name: "ACAO", status: "info", detail: headers["access-control-allow-origin"] || "(absent)", evidence: "Access-Control-Allow-Origin" },
        { name: "ACAC", status: "info", detail: headers["access-control-allow-credentials"] || "(absent)", evidence: "Access-Control-Allow-Credentials" },
        { name: "Vary", status: "info", detail: headers.vary || "(absent)", evidence: "Expected token for origin-specific responses: Origin" }
      ],
      rowsTitle: "PROBE FINDINGS",
      rows: data.checks || []
    };
  }

  if (kind === "csp") {
    const directives = Object.keys(data.directives || {}).sort();
    const gradeHero = isGradedResult(data)
      ? "GRADE " + String(data.grade).toUpperCase() + " · " + data.score + "/100" : "";
    const posture = risk === "low" ? "ENFORCED POLICY IS RESTRICTIVE" : "POLICY NEEDS ATTENTION";
    return {
      kind: kind,
      title: "CSP POLICY AUDITOR",
      hero: (gradeHero ? gradeHero + " · " : "") + posture,
      risk: risk,
      meta: commonMeta.concat(caveats),
      summary: data.summary || "",
      contextTitle: "POLICY EVIDENCE",
      context: [
        {
          name: "Enforced policy", status: data.policy ? "ok" : "missing",
          detail: data.policy || "(not present)",
          evidence: data.policy ? "Content-Security-Policy response header" : "No enforced policy was returned"
        },
        {
          name: "Report-only policy", status: "info",
          detail: data.report_only_policy || "(not present)",
          evidence: "Report-Only records violations but does not enforce them"
        },
        {
          name: "Directives evaluated", status: "info",
          detail: directives.length ? directives.join(", ") : "(none)",
          evidence: directives.length + " parsed directive" + (directives.length === 1 ? "" : "s")
        }
      ],
      rowsTitle: "DIRECTIVE FINDINGS",
      rows: data.checks || []
    };
  }

  if (kind === "dns") {
    const rec = data.records || {};
    const spf = (rec.TXT || []).find((t) => /^v=spf1/i.test(String(t))) || "";
    const dmarc = (rec.DMARC || []).join(" ") || "";
    const dkimCount = Object.keys(rec).filter((k) => k.indexOf("DKIM:") === 0 && (rec[k] || []).length).length;
    const dnssec = (data.checks || []).find((check) => check.name === "DNSSEC");
    const gradeHero = isGradedResult(data)
      ? "GRADE " + String(data.grade).toUpperCase() + " · " + data.score + "/100 · " : "";
    return {
      kind: kind,
      title: "DNS & DOMAIN SECURITY",
      hero: gradeHero + risk.toUpperCase(),
      risk: risk,
      meta: [
        ["Domain", target],
        ["Resolver", data.resolver || sourceLabel(data)],
        ["Source", sourceLabel(data)],
        ["Generated", fmtStampUtc()]
      ].concat(caveats),
      summary: data.summary || "",
      contextTitle: "KEY RECORDS",
      context: [
        { name: "SPF", status: /^v=spf1/i.test(spf) ? "ok" : "missing", detail: String(spf || "(absent)").slice(0, 140), evidence: "TXT (v=spf1)" },
        { name: "DMARC", status: dmarc ? "ok" : "missing", detail: String(dmarc || "(absent)").slice(0, 140), evidence: "_dmarc TXT" },
        { name: "DKIM", status: dkimCount ? "ok" : "info", detail: dkimCount ? dkimCount + " common selector(s) publish keys" : "No key on common selectors (not proof of absence)", evidence: "selector._domainkey TXT" },
        { name: "DNSSEC", status: dnssec ? dnssec.status : "info", detail: dnssec ? dnssec.detail : "DNSSEC evidence unavailable", evidence: dnssec ? dnssec.evidence : "DS / DNSKEY" },
        { name: "CAA", status: (data.checks || []).find((check) => check.name === "CAA")?.status || "info", detail: (rec.CAA || []).length ? (rec.CAA || []).slice(0, 2).join(", ") : "(absent after parent walk)", evidence: "CAA at " + ((rec.CAA_SOURCE || [data.domain || target])[0]) }
      ],
      rowsTitle: "DNS FINDINGS",
      rows: data.checks || []
    };
  }

  const grade = isGradedResult(data)
    ? "GRADE " + String(data.grade).toUpperCase() + " · " + data.score + "/100 · " : "";
  return {
    kind: kind,
    title: kind === "headers" ? "SECURITY HEADERS" : String(toolName || "CYBERBUDDY").toUpperCase(),
    hero: grade + risk.toUpperCase(),
    risk: risk,
    meta: commonMeta.concat(caveats),
    summary: data.summary || "",
    contextTitle: "",
    context: [],
    rowsTitle: "HEADER CHECKS",
    rows: data.checks || data.findings || []
  };
}

function buildEvidenceCard(data, toolName) {
  const W = 1200;
  const pad = 48;
  const lineH = 21;
  const canvas = document.createElement("canvas");
  canvas.width = W;
  const ctx = canvas.getContext("2d");
  const mono = '13px "IBM Plex Mono", ui-monospace, Menlo, Consolas, monospace';
  const spec = buildEvidenceCardSpec(data, toolName);

  ctx.font = mono;
  const wrapText = (text, maxW) => {
    const source = redactCredentialText(text).replace(/\s+/g, " ").trim();
    if (!source) return [];
    const words = source.split(" ");
    const out = [];
    let line = "";
    words.forEach((word) => {
      const next = line ? line + " " + word : word;
      if (ctx.measureText(next).width > maxW && line) {
        out.push(line);
        line = word;
      } else {
        line = next;
      }
    });
    if (line) out.push(line);
    return out;
  };

  const measureRows = (rows) => (rows || []).map((row) => ({
    row: row,
    detail: wrapText(row.detail, W - pad * 2 - 210),
    evidence: row.evidence ? wrapText("Evidence: " + row.evidence, W - pad * 2 - 210).slice(0, 8) : [],
    recommendation: reportRecommendation(row)
      ? wrapText("Recommendation: " + reportRecommendation(row), W - pad * 2 - 210).slice(0, 8) : []
  }));
  const measuredContext = measureRows(spec.context);
  const measuredRows = measureRows(spec.rows);
  const meta = spec.meta.map(([key, value]) => ({ key: key, lines: wrapText(value, W - pad * 2 - 160) }));
  const summary = wrapText(spec.summary, W - pad * 2);
  const rowsHeight = (items) => items.reduce((height, item) =>
    height + lineH * (1 + Math.max(1, item.detail.length) + item.evidence.length + item.recommendation.length) + 15, 0);
  const H = Math.max(430,
    205 + meta.reduce((height, item) => height + lineH * Math.max(1, item.lines.length), 0) +
    (summary.length ? summary.length * lineH + 34 : 0) +
    (measuredContext.length ? 35 + rowsHeight(measuredContext) : 0) +
    (measuredRows.length ? 35 + rowsHeight(measuredRows) : 0) + 78);
  canvas.height = H;

  const C = {
    bg: "#07090d", card: "#0e121a", line: "#232a36", ink: "#eef3f8",
    ink2: "#c5ced8", faint: "#7d8798", brand: "#3ee0c2",
    high: "#ff6b7a", med: "#ffc857", low: "#3ee0a6", info: "#7aa2ff"
  };
  const statusColour = (status) => ({
    ok: C.low, protected: C.low, missing: C.high, error: C.high,
    weak: C.med, info: C.info
  }[status] || C.faint);

  ctx.fillStyle = C.bg;
  ctx.fillRect(0, 0, W, H);
  ctx.fillStyle = C.card;
  ctx.fillRect(pad - 18, pad - 18, W - (pad - 18) * 2, H - (pad - 18) * 2);
  ctx.strokeStyle = C.line;
  ctx.strokeRect(pad - 18, pad - 18, W - (pad - 18) * 2, H - (pad - 18) * 2);

  let y = pad + 12;
  ctx.fillStyle = C.brand;
  ctx.font = '600 13px "IBM Plex Mono", ui-monospace, monospace';
  ctx.fillText("CYBERBUDDY · " + spec.title, pad, y);
  y += 34;
  ctx.fillStyle = C.ink;
  ctx.font = '700 25px "Sora", system-ui, sans-serif';
  ctx.fillText(spec.hero, pad, y);
  ctx.fillStyle = spec.risk === "high" ? C.high : spec.risk === "medium" ? C.med
    : spec.risk === "low" ? C.low : C.info;
  ctx.fillRect(pad, y + 10, Math.min(W - pad * 2, ctx.measureText(spec.hero).width), 3);
  y += 41;

  ctx.font = mono;
  meta.forEach((item) => {
    ctx.fillStyle = C.faint;
    ctx.fillText(item.key, pad, y);
    ctx.fillStyle = C.ink2;
    const lines = item.lines.length ? item.lines : ["—"];
    lines.forEach((line, index) => {
      ctx.fillText(line, pad + 150, y + index * lineH);
    });
    y += lineH * lines.length;
  });

  y += 12;
  ctx.strokeStyle = C.line;
  ctx.beginPath();
  ctx.moveTo(pad, y);
  ctx.lineTo(W - pad, y);
  ctx.stroke();
  y += 25;

  if (summary.length) {
    ctx.font = mono;
    ctx.fillStyle = C.ink2;
    summary.forEach((line) => { ctx.fillText(line, pad, y); y += lineH; });
    y += 13;
  }

  const drawRows = (title, items) => {
    if (!items.length) return;
    ctx.fillStyle = C.faint;
    ctx.font = '700 11px "IBM Plex Mono", ui-monospace, monospace';
    ctx.fillText(title, pad, y);
    y += 25;
    items.forEach((item) => {
      const status = item.row.status || "info";
      ctx.fillStyle = statusColour(status);
      ctx.font = '700 11px "IBM Plex Mono", ui-monospace, monospace';
      ctx.fillText(String(status).toUpperCase(), pad, y);
      ctx.fillStyle = C.ink;
      ctx.font = '600 13px "IBM Plex Mono", ui-monospace, monospace';
      ctx.fillText(String(item.row.name || ""), pad + 110, y);
      y += lineH;
      ctx.font = mono;
      ctx.fillStyle = C.ink2;
      (item.detail.length ? item.detail : ["—"]).forEach((line) => {
        ctx.fillText(line, pad + 110, y);
        y += lineH;
      });
      ctx.fillStyle = C.faint;
      item.evidence.forEach((line) => {
        ctx.fillText(line, pad + 110, y);
        y += lineH;
      });
      ctx.fillStyle = C.brand;
      item.recommendation.forEach((line) => {
        ctx.fillText(line, pad + 110, y);
        y += lineH;
      });
      y += 15;
    });
  };

  drawRows(spec.contextTitle, measuredContext);
  drawRows(spec.rowsTitle, measuredRows);

  ctx.fillStyle = C.faint;
  ctx.font = '11px "IBM Plex Mono", ui-monospace, monospace';
  ctx.fillText("Authorized testing only. Non-destructive check. Results are advisory.", pad, H - pad + 6);
  return canvas;
}

async function downloadEvidenceCard(data, toolName, btn) {
  if (!data) return false;
  try {
    const canvas = buildEvidenceCard(data, toolName);
    const blob = await new Promise((r) => canvas.toBlob(r, "image/png"));
    if (!blob) throw new Error("encode failed");
    downloadBlob(blob, stampName("cyberbuddy-evidence", data.url || "", "png"));
    if (btn) flashBtn(btn, true, "Card saved ✓");
    return true;
  } catch (_) {
    if (btn) flashBtn(btn, false, "");
    return false;
  }
}

/* Renders the split Export control into #exportMenu. getData() returns the
   last scan result so the menu always acts on current data. */
function initExportMenu(toolName, getData) {
  const wrap = document.getElementById("exportMenu");
  if (!wrap) return;
  wrap.innerHTML =
    '<details class="export-menu" id="exportDetails">' +
    '<summary aria-haspopup="menu">Export ' + ICONS.chevron + "</summary>" +
    '<div class="export-menu-panel" role="menu">' +
    '<button type="button" class="export-menu-item" role="menuitem" data-act="print">' +
    "Print / Save as PDF<span>Full report card, paper layout</span></button>" +
    '<button type="button" class="export-menu-item" role="menuitem" data-act="card">' +
    "Download evidence card (PNG)<span>Tool-specific evidence drawn from scan data</span></button>" +
    '<div class="export-menu-divider"></div>' +
    '<button type="button" class="export-menu-item" role="menuitem" data-act="md">' +
    "Copy Markdown<span>Paste-ready findings, evidence and recommendations</span></button>" +
    '<button type="button" class="export-menu-item" role="menuitem" data-act="json">' +
    "Copy JSON<span>Versioned, machine-readable report</span></button>" +
    '<div class="export-menu-divider"></div>' +
    '<button type="button" class="export-menu-item" role="menuitem" data-act="md-file">' +
    "Download Markdown (.md)<span>Portable report source</span></button>" +
    '<button type="button" class="export-menu-item" role="menuitem" data-act="json-file">' +
    "Download JSON (.json)<span>Versioned structured report</span></button>" +
    '<button type="button" class="export-menu-item" role="menuitem" data-act="csv">' +
    "Download CSV (.csv)<span>Spreadsheet-safe findings and metadata</span></button>" +
    '<button type="button" class="export-menu-item" role="menuitem" data-act="html">' +
    "Download HTML (.html)<span>Standalone, printable report with no scripts</span></button>" +
    "</div></details>";

  const details = document.getElementById("exportDetails");
  const panel = details.querySelector(".export-menu-panel");
  function fitExportPanel() {
    if (!details.open) return;
    // Clamp against the actual viewport, not a fixed height allowance: the
    // toolbar can sit midway down a phone screen after scrolling.
    panel.style.top = "calc(100% + 8px)";
    panel.style.maxHeight = Math.max(120, window.innerHeight - 100) + "px";
    const rect = panel.getBoundingClientRect();
    const top = Math.max(80, Math.min(rect.top, window.innerHeight - rect.height - 12));
    panel.style.top = (panel.offsetTop + top - rect.top) + "px";
  }
  details.addEventListener("toggle", fitExportPanel);
  window.addEventListener("resize", fitExportPanel);
  window.addEventListener("scroll", fitExportPanel, { passive: true });
  wrap.querySelectorAll("[data-act]").forEach((item) => {
    item.addEventListener("click", async () => {
      const act = item.getAttribute("data-act");
      const data = getData();
      if (act !== "print" && !data) {
        flashBtn(item, false, "Run a scan first");
        return;
      }
      if (act === "print") { details.removeAttribute("open"); exportReport(); return; }
      if (act === "card") { await downloadEvidenceCard(data, toolName, item); return; }
      if (act === "md") { await copyMarkdown(data, item); return; }
      if (act === "json") { await copyJsonReport(data, item); return; }
      if (act === "md-file") {
        downloadTextReport(toMarkdown(data), "text/markdown;charset=utf-8", "cyberbuddy-report", data, "md", item, "Markdown saved ✓"); return;
      }
      if (act === "json-file") {
        downloadTextReport(JSON.stringify(reportExportEnvelope(data), null, 2), "application/json;charset=utf-8", "cyberbuddy-report", data, "json", item, "JSON saved ✓"); return;
      }
      if (act === "csv") {
        downloadTextReport(toCsv(data), "text/csv;charset=utf-8", "cyberbuddy-report", data, "csv", item, "CSV saved ✓"); return;
      }
      if (act === "html") {
        downloadTextReport(toStandaloneHtml(data), "text/html;charset=utf-8", "cyberbuddy-report", data, "html", item, "HTML saved ✓");
      }
    });
  });

  document.addEventListener("click", (e) => {
    if (details && details.hasAttribute("open") && !details.contains(e.target)) {
      details.removeAttribute("open");
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && details) details.removeAttribute("open");
  });
}

/* ---------- Copy report as Markdown ------------------------------------ */
/* Builds a paste-ready Markdown summary of the last scan result — the
   same evidence the report card shows, formatted for pentest reports.
   Pure client-side (clipboard API + execCommand fallback); works on
   GitHub Pages and server.py alike. */

function markdownKind(data) {
  if (!data) return "generic";
  // Order matters. A graded CSP audit carries `checks` *and* a grade, so the
  // old "checks + grade → headers" rule swallowed it and every CSP export was
  // titled "Security Headers". Identify a tool by a field only it emits
  // (`domain`, `policy`, `origins_tested`) before falling back to the shared
  // `checks` + grade shape that only the headers grader produces.
  if (Array.isArray(data.checks) && data.domain) return "dns";
  if (Array.isArray(data.checks) && Object.prototype.hasOwnProperty.call(data, "policy")) return "csp";
  if (Array.isArray(data.checks) && data.origins_tested) return "cors";
  if (Array.isArray(data.findings)) return "clickjacking";
  if (Array.isArray(data.checks)) return "headers";
  return "generic";
}

/* The CORS Validator's headline is a PASS/FAIL judgement, not a severity: a
   target that returns no CORS headers is correctly configured, so the card
   shows "PASS" rather than "LOW". Exports must not contradict the screenshot
   they are attached to, so every human-readable export (Markdown, standalone
   HTML, CSV) reads the label through here. The machine-readable JSON envelope
   keeps the raw `risk` value untouched for automation. */
function reportRiskLabel(data) {
  const risk = (data && data.risk) || "unknown";
  if (markdownKind(data) === "cors" && String(risk).toLowerCase() === "low") return "PASS";
  return String(risk).toUpperCase();
}

function reportToolTitle(data) {
  const kind = markdownKind(data);
  return kind === "headers" ? "Security Headers"
    : kind === "csp" ? "CSP Policy Auditor"
    : kind === "cors" ? "CORS Validator"
    : kind === "clickjacking" ? "Clickjacking Validator"
    : kind === "dns" ? "DNS & Domain Security Analyzer"
    : "CyberBuddy";
}

function reportRows(data) {
  if (!data) return [];
  if (Array.isArray(data.checks)) return data.checks;
  if (Array.isArray(data.findings)) return data.findings;
  return [];
}

function reportSeverity(item) {
  if (typeof findingSeverity === "function") return findingSeverity(item).label;
  if (item && item.severity) return String(item.severity).toUpperCase();
  const status = String(item && item.status || "info").toLowerCase();
  if (status === "ok" || status === "protected") return "PASS";
  if (status === "missing" || status === "error") return "HIGH";
  if (status === "weak") return "MEDIUM";
  return "INFO";
}

function reportRecommendation(item) {
  if (item && item.recommendation) return String(item.recommendation);
  if (typeof RECOMMENDATIONS !== "undefined" && item && RECOMMENDATIONS[item.name]) {
    return RECOMMENDATIONS[item.name];
  }
  return "";
}

function reportExportEnvelope(data) {
  return {
    schema_version: "cyberbuddy-report/v1",
    tool: reportToolTitle(data),
    generated_at: fmtStampUtc(),
    authorized_testing_only: true,
    assessment: reportSafeCopy(data)
  };
}

function mdCell(s) {
  return redactCredentialText(s).replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

function reportContextMarkdown(data, kind, lines) {
  if (data._unreachable) {
    lines.push("", "> **Reachability:** The target was not reachable. No security posture should be inferred from this report.");
  }
  if (kind === "clickjacking" && data.frame_observation) {
    const observed = data.frame_observation;
    const rendered = observed.rendered === true ? "Yes — analyst attested"
      : observed.rendered === false ? "No — analyst attested" : "Not confirmed";
    lines.push("", "## Frame observation", "", "- **Rendered:** " + rendered,
      "- **Browser event:** " + mdCell(observed.event || "—"),
      "- **Frame peek:** " + mdCell(observed.peek || "—"));
  }
  if (kind === "cors") {
    const methods = data.methods || [];
    const tested = data.tested_methods || [];
    const unassessed = data.unassessed_methods || [];
    const preflight = data.preflight_methods || [];
    const preflightH = data.preflight_headers || [];
    lines.push("", "## Probe context", "",
      "- **Origins tested:** " + mdCell((data.origins_tested || []).join(" · ") || "—"),
      "- **Methods selected:** " + mdCell((methods.length ? methods.join(", ") : "GET (default)")),
      "- **Methods tested:** " + mdCell((tested.length ? tested.join(", ") : "—")),
      "- **Unassessed:** " + mdCell((unassessed.length ? unassessed.join(", ") : "—")),
      "- **Preflight:** " + mdCell((preflight.length ? preflight.join(", ") + (preflightH.length ? " headers=" + preflightH.join(", ") : "") : "—")),
      "- **Coverage:** " + ((data.origins_tested || []).length >= 2
        ? "Two-origin reflection test" : "Single-origin browser probe — not proof of reflection"),
      "- **Browser limits:** " + mdCell("browser JS cannot forge Origin; cannot set Access-Control-Request-Method/Headers; cannot inspect automatic preflight; use server.py for two-origin/null/preflight proof"));
    if (data.method_results && data.method_results.length) {
      lines.push("", "### Coverage matrix", "", "| Method | Kind | Risk | HTTP | Evidence |", "| --- | --- | --- | --- | --- |");
      data.method_results.forEach((mr) => {
        const m = mr.method + (mr.kind === "preflight" ? " (preflight " + (mr.request_method||"") + ")" : "");
        const h = mr.headers ? (mr.headers["access-control-allow-origin"] || "(absent)") : "(absent)";
        lines.push("| " + mdCell(m) + " | " + mdCell(mr.kind || "direct") + " | " + mdCell(mr.risk || "—") + " | " + mdCell(mr.status_code != null ? String(mr.status_code) : "—") + " | " + mdCell(mr.evidence || h) + " |");
      });
    }
  }
  if (kind === "csp") {
    lines.push("", "## Policy evidence", "", "### Enforced policy", "",
      "```", String(data.policy || "(not present)"), "```", "", "### Report-only policy", "",
      "```", String(data.report_only_policy || "(not present)"), "```");
  }
  if (kind === "dns") {
    const rec = data.records || {};
    const first = (key) => (rec[key] && rec[key].length ? rec[key].join(" · ") : "—");
    lines.push("", "## DNS records", "",
      "- **Resolver:** " + mdCell(data.resolver || sourceLabel(data)),
      "- **A:** " + mdCell(first("A")),
      "- **AAAA:** " + mdCell(first("AAAA")),
      "- **NS:** " + mdCell(first("NS")),
      "- **MX:** " + mdCell(first("MX")),
      "- **SPF (TXT):** " + mdCell(first("TXT")),
      "- **DMARC (_dmarc):** " + mdCell(first("DMARC")),
      "- **CAA:** " + mdCell(first("CAA")),
      "- **DS (DNSSEC):** " + mdCell(first("DS")));
  }
}

function toMarkdown(data) {
  if (!data) return "No scan data.";
  const kind = markdownKind(data);
  const title = reportToolTitle(data);
  const risk = reportRiskLabel(data);
  const grade = isGradedResult(data)
    ? " — Grade " + String(data.grade).toUpperCase() + " (" + data.score + "/100)"
    : (data.grade ? " — not graded" : "");
  const pasted = !!data._pasted;
  const lines = [
    "# CyberBuddy — " + title + " Report",
    "",
    "- **Target:** " + (pasted ? "pasted header (no target)" : mdCell(redactUrlCredentials(data.url))),
    "- **Final URL:** " + (pasted ? "—" : mdCell(redactUrlCredentials(data.final_url || data.url))),
    "- **HTTP status:** " + (data.status_code != null ? data.status_code : "—"),
    "- **Risk:** " + risk + grade,
    "- **Source:** " + sourceLabel(data),
    "- **Generated:** " + fmtStampUtc()
  ];
  if (data.confirmation === "manual") {
    lines.push("- **Confirmation:** analyst-attested (visual frame check, not measured from headers)");
  }
  if (isUnverified(data)) {
    lines.push("- **Caveat:** header values were proxied by a third-party relay and are " +
      "not independently verified. Re-run against `server.py` before relying on them.");
  }
  if (data.summary) lines.push("", "## Summary", "", data.summary);
  reportContextMarkdown(data, kind, lines);
  const rows = reportRows(data);
  if (rows.length) {
    lines.push("", "## Findings", "",
      "| Check | Status | Severity | Assessment | Evidence | Recommendation |",
      "| --- | --- | --- | --- | --- | --- |");
    rows.forEach((c) => {
      lines.push("| " + mdCell(c.name) + " | " + mdCell(c.status) + " | " +
        mdCell(c.severity || reportSeverity(c)) + " | " + mdCell(c.detail) + " | " +
        mdCell(c.evidence) + " | " + mdCell(reportRecommendation(c)) + " |");
    });
  }
  lines.push("", "---", "Generated with CyberBuddy — authorized testing only. Results are advisory.");
  return lines.join("\n");
}

function csvSafe(value) {
  let text = redactCredentialText(value).replace(/\r?\n/g, " ");
  // Spreadsheet formula injection: exported target evidence is untrusted.
  if (/^[\t\r ]*[=+\-@]/.test(text)) text = "'" + text;
  return '"' + text.replace(/"/g, '""') + '"';
}

function toCsv(data) {
  if (!data) return "";
  const rows = [["record_type", "name", "status", "severity", "assessment", "evidence", "recommendation"]];
  const meta = {
    tool: reportToolTitle(data), target: redactUrlCredentials(data.url),
    final_url: redactUrlCredentials(data.final_url || data.url),
    http_status: data.status_code != null ? data.status_code : "",
    risk: reportRiskLabel(data),
    grade: isGradedResult(data) ? String(data.grade).toUpperCase() : "",
    score: isGradedResult(data) ? data.score : "",
    source: sourceLabel(data), generated: fmtStampUtc(), summary: data.summary || ""
  };
  Object.keys(meta).forEach((key) => rows.push(["metadata", key, "", "", meta[key], "", ""]));
  reportRows(data).forEach((item) => rows.push([
    "finding", item.name || "", item.status || "", item.severity || reportSeverity(item),
    item.detail || "", item.evidence || "", reportRecommendation(item)
  ]));
  return "\uFEFF" + rows.map((row) => row.map(csvSafe).join(",")).join("\r\n");
}

function toStandaloneHtml(data) {
  if (!data) return "";
  const safe = (value) => esc(redactCredentialText(value));
  const findings = reportRows(data).map((item) =>
    "<tr><td>" + safe(item.name) + "</td><td><strong>" + safe(item.status) +
    "</strong></td><td>" + safe(item.severity || reportSeverity(item)) +
    "</td><td>" + safe(item.detail) + "</td><td><code>" + safe(item.evidence) +
    "</code></td><td>" + safe(reportRecommendation(item)) + "</td></tr>").join("");
  const policy = Object.prototype.hasOwnProperty.call(data, "policy")
    ? "<h2>Policy evidence</h2><h3>Enforced</h3><pre>" + safe(data.policy || "(not present)") +
      "</pre><h3>Report-only</h3><pre>" + safe(data.report_only_policy || "(not present)") + "</pre>" : "";
  const caveat = isUnverified(data)
    ? '<p class="caveat"><strong>Unverified:</strong> relay-provided headers; confirm with the Python engine.</p>' : "";
  return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">" +
    "<title>CyberBuddy — " + safe(reportToolTitle(data)) + " Report</title><style>" +
    "body{font:15px/1.55 system-ui,sans-serif;color:#172033;max-width:1200px;margin:40px auto;padding:0 24px}h1{margin-bottom:8px}h2{margin-top:32px}dl{display:grid;grid-template-columns:140px 1fr;gap:6px 16px}dt{font-weight:700}dd{margin:0;overflow-wrap:anywhere}.risk{text-transform:uppercase;font-weight:800}.caveat{padding:12px;border-left:4px solid #b54708;background:#fff7ed}table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:9px;border:1px solid #d7dde7;text-align:left;vertical-align:top}th{background:#eef2f7}code,pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f6f8;padding:2px 4px}pre{padding:12px}@media print{body{margin:0;max-width:none}tr{break-inside:avoid}}</style></head><body>" +
    "<h1>CyberBuddy — " + safe(reportToolTitle(data)) + " Report</h1><p>Authorized testing only · results are advisory</p>" + caveat +
    "<dl><dt>Target</dt><dd>" + (data._pasted ? "pasted header (no target)" : safe(redactUrlCredentials(data.url))) + "</dd><dt>Final URL</dt><dd>" +
    (data._pasted ? "—" : safe(redactUrlCredentials(data.final_url || data.url))) + "</dd><dt>HTTP status</dt><dd>" +
    safe(data.status_code != null ? data.status_code : "—") + "</dd><dt>Risk</dt><dd class=\"risk\">" +
    safe(reportRiskLabel(data)) + "</dd><dt>Grade / score</dt><dd>" + safe(isGradedResult(data) ? String(data.grade).toUpperCase() + " · " + data.score + "/100" : "—") +
    "</dd><dt>Source</dt><dd>" + safe(sourceLabel(data)) + "</dd><dt>Generated</dt><dd>" + safe(fmtStampUtc()) +
    "</dd></dl><h2>Summary</h2><p>" + safe(data.summary || "No summary provided.") + "</p>" + policy +
    "<h2>Findings</h2><table><thead><tr><th>Check</th><th>Status</th><th>Severity</th><th>Assessment</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody>" +
    findings + "</tbody></table></body></html>";
}

/* Copy `text` to the clipboard, trying the async Clipboard API first and the
   legacy execCommand path second (needed on non-secure contexts such as plain
   HTTP and inside cross-origin/sandboxed iframes where navigator.clipboard is
   undefined or blocked). Returns true on success.

   When neither programmatic path works — historically the whole reason the
   CSRF "Copy HTML" button silently dropped the generated source (the PoC is a
   full HTML document, so a failed copy loses every tag) — callers should fall
   back to copyTextWithFallback(), which opens a manual-copy dialog so the text
   is always retrievable rather than swallowed. */
async function copyText(text) {
  const value = String(text == null ? "" : text);
  // 1) Async Clipboard API (secure contexts, modern browsers).
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function" &&
        window.isSecureContext !== false) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch (_) { /* fall through to execCommand */ }

  // 2) Legacy execCommand fallback — synchronous, works inside a user gesture
  //    on plain HTTP and in most embeddings the async API refuses.
  try {
    const ta = document.createElement("textarea");
    ta.value = value;
    ta.setAttribute("readonly", "");
    ta.setAttribute("aria-hidden", "true");
    // Keep it on-screen (1px) rather than off-canvas: some browsers refuse to
    // copy a selection inside an element positioned at -9999px, and iOS Safari
    // skips off-screen nodes entirely.
    ta.style.position = "fixed";
    ta.style.top = "0";
    ta.style.left = "0";
    ta.style.width = "1px";
    ta.style.height = "1px";
    ta.style.padding = "0";
    ta.style.border = "0";
    ta.style.outline = "none";
    ta.style.opacity = "0";
    const previousFocus = document.activeElement;
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    // setSelectionRange is required on iOS for the selection to take.
    if (ta.setSelectionRange) ta.setSelectionRange(0, value.length);
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(ta);
    if (previousFocus && typeof previousFocus.focus === "function") {
      try { previousFocus.focus(); } catch (_) { /* ignore */ }
    }
    if (ok) return true;
  } catch (_) { /* fall through */ }
  return false;
}

/* Copy `text`, and if every programmatic path fails open a modal containing
   the full text in a pre-selected <textarea> so the user can press Ctrl/Cmd+C
   themselves. This guarantees generated source (CSRF PoC HTML, reports) is
   never silently lost when clipboard access is denied — e.g. inside a
   cross-origin preview iframe or over HTTP — and it is the safety net behind
   the Copy buttons. Returns true when the direct copy succeeded, "manual"
   when the fallback dialog was opened, false if even the dialog could not be
   rendered. */
async function copyTextWithFallback(text, title) {
  const ok = await copyText(text);
  if (ok) return true;
  return showCopyModal(text, title) ? "manual" : false;
}

/* Render the manual-copy dialog. All content is set via textContent/value so
   the (untrusted, user-generated) text is never parsed as HTML — the dialog
   shows the raw tags exactly as the Copy button would have placed them on the
   clipboard. CSP-friendly: no inline handlers or scripts. */
function showCopyModal(text, title) {
  try {
    const value = String(text == null ? "" : text);
    let overlay = document.getElementById("cbCopyModal");
    if (overlay) overlay.remove();

    overlay = document.createElement("div");
    overlay.id = "cbCopyModal";
    overlay.className = "copy-modal";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.setAttribute("aria-labelledby", "cbCopyModalTitle");

    const panel = document.createElement("div");
    panel.className = "copy-modal-panel";

    const head = document.createElement("div");
    head.className = "copy-modal-head";
    const h = document.createElement("h3");
    h.id = "cbCopyModalTitle";
    h.textContent = title || "Copy to clipboard";
    const close = document.createElement("button");
    close.type = "button";
    close.className = "copy-modal-close";
    close.setAttribute("aria-label", "Close copy dialog");
    close.textContent = "×";
    head.appendChild(h);
    head.appendChild(close);

    const p = document.createElement("p");
    p.className = "copy-modal-lead";
    p.textContent = "Automatic copy was blocked by this browser context. Select the text below and press Ctrl+C (or Cmd+C on Mac) to copy it — or use the Download button to save it as a file.";

    const ta = document.createElement("textarea");
    ta.className = "copy-modal-text";
    ta.setAttribute("readonly", "");
    ta.setAttribute("spellcheck", "false");
    ta.value = value;

    const foot = document.createElement("div");
    foot.className = "copy-modal-foot";
    const hint = document.createElement("span");
    hint.className = "copy-modal-hint";
    hint.textContent = value.length + " characters — the full source, tags included.";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-primary btn-sm";
    btn.textContent = "Try copy again";
    foot.appendChild(hint);
    foot.appendChild(btn);

    panel.appendChild(head);
    panel.appendChild(p);
    panel.appendChild(ta);
    panel.appendChild(foot);
    overlay.appendChild(panel);
    document.body.appendChild(overlay);

    let lastFocused = document.activeElement;

    function closeModal() {
      overlay.classList.add("hidden");
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      document.removeEventListener("keydown", onKey);
      if (lastFocused && typeof lastFocused.focus === "function") {
        try { lastFocused.focus(); } catch (_) { /* ignore */ }
      }
    }
    function selectAll() {
      ta.focus();
      ta.select();
      if (ta.setSelectionRange) {
        try { ta.setSelectionRange(0, value.length); } catch (_) { /* ignore */ }
      }
    }
    async function retry() {
      const done = await copyText(value);
      if (done) closeModal();
      else selectAll();
    }
    function onKey(e) {
      if (e.key === "Escape") { e.preventDefault(); closeModal(); }
      else if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); retry(); }
    }

    close.addEventListener("click", closeModal);
    btn.addEventListener("click", retry);
    overlay.addEventListener("click", (e) => { if (e.target === overlay) closeModal(); });
    document.addEventListener("keydown", onKey);

    // Pre-select so Ctrl/Cmd+C works immediately without touching the mouse.
    setTimeout(selectAll, 0);
    return true;
  } catch (_) {
    return false;
  }
}

function flashBtn(btn, ok, okLabel) {
  if (!btn) return;
  const original = btn.textContent;
  btn.textContent = ok ? (okLabel || "Copied ✓") : "Copy failed";
  btn.classList.add("flash", ok ? "flash-ok" : "flash-err");
  setTimeout(() => {
    btn.textContent = original;
    btn.classList.remove("flash", "flash-ok", "flash-err");
  }, 1600);
}

function downloadTextReport(text, mime, prefix, data, extension, btn, label) {
  try {
    downloadBlob(new Blob([text], { type: mime }), stampName(prefix, data && data.url, extension));
    flashBtn(btn, true, label || "Report saved ✓");
    return true;
  } catch (_) {
    flashBtn(btn, false, "");
    return false;
  }
}

async function copyMarkdown(data, btn) {
  const ok = await copyText(toMarkdown(data));
  flashBtn(btn, ok);
  return ok;
}

async function copyJsonReport(data, btn) {
  if (!data) return false;
  const ok = await copyText(JSON.stringify(reportExportEnvelope(data), null, 2));
  flashBtn(btn, ok, "JSON copied ✓");
  return ok;
}

function initAmbient() {
  const el = document.querySelector(".ambient");
  if (!el || prefersReduced()) return;
  let raf = 0;
  let x = 0;
  let y = 0;
  window.addEventListener("pointermove", (e) => {
    x = e.clientX;
    y = e.clientY;
    if (raf) return;
    raf = requestAnimationFrame(() => {
      el.style.setProperty("--mx", x + "px");
      el.style.setProperty("--my", y + "px");
      raf = 0;
    });
  }, { passive: true });
}

function initCardSpotlights(root) {
  if (!root || prefersReduced()) return;
  root.querySelectorAll(".tool-card").forEach((card) => {
    card.addEventListener("pointermove", (e) => {
      const r = card.getBoundingClientRect();
      card.style.setProperty("--sx", (e.clientX - r.left) + "px");
      card.style.setProperty("--sy", (e.clientY - r.top) + "px");
    });
  });
}

/* ==========================================================================
   Live engines — faithful port of the Python graders
   ========================================================================== */

const WEIGHTS = {
  "Content-Security-Policy": 25,
  "X-Frame-Options": 15,
  "Strict-Transport-Security": 15,
  "X-Content-Type-Options": 10,
  "Referrer-Policy": 10,
  "Permissions-Policy": 5,
  "Cross-Origin-Opener-Policy": 5,
  "Cross-Origin-Embedder-Policy": 5,
  "Cross-Origin-Resource-Policy": 5,
  // DNS & Domain Security Analyzer weights (score contract mirrors
  // dns_security.py — the JS grader grades the same records/statuses shape).
  "DMARC": 20,
  "SPF": 15,
  "DKIM": 10,
  "DNSSEC": 10,
  "Name servers": 10,
  "CAA": 5
};
const XFO_MISSING_WITH_CSP = 5;
const REFERRER_OK = {
  "no-referrer": 1, "same-origin": 1, "strict-origin": 1,
  "strict-origin-when-cross-origin": 1, "origin": 1, "origin-when-cross-origin": 1
};

/* ---------- Findings presentation (report-style, display-only) ---------
   The graders above are untouched: severity chips, recommendations and the
   copy-to-clipboard block are derived from the check name/status the
   engines already produce — never from new scoring — so the Python/JS
   parity contract is unaffected. */

const FINDING_FIX = {
  "Content-Security-Policy": "Serve Content-Security-Policy with a restrictive default-src 'self' (plus explicit script/style sources) and frame-ancestors 'none' or 'self'.",
  "X-Frame-Options": "Set X-Frame-Options: DENY (or SAMEORIGIN). Prefer adding CSP frame-ancestors — the modern control — alongside it.",
  "CSP frame-ancestors": "Add frame-ancestors 'none' (or 'self') to the Content-Security-Policy header.",
  "Strict-Transport-Security": "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.",
  "X-Content-Type-Options": "Send X-Content-Type-Options: nosniff on all responses to stop MIME-sniffing.",
  "Referrer-Policy": "Set an explicit Referrer-Policy such as strict-origin-when-cross-origin.",
  "Permissions-Policy": "Ship a Permissions-Policy that restricts powerful features, e.g. camera=(), microphone=(), geolocation=(self).",
  "Cross-Origin-Opener-Policy": "Set Cross-Origin-Opener-Policy: same-origin to isolate the top-level context from cross-origin popups.",
  "Cross-Origin-Embedder-Policy": "Set Cross-Origin-Embedder-Policy: require-corp (with CORP/CORS on subresources) to enable cross-origin isolation.",
  "Cross-Origin-Resource-Policy": "Set Cross-Origin-Resource-Policy: same-origin (or same-site) to restrict which origins may load resources.",
  "Set-Cookie flags": "Add Secure; HttpOnly; SameSite=Lax (or Strict) to all session cookies.",
  "Transport": "Serve the application over HTTPS so response headers cannot be stripped or injected on the wire.",
  "Access-Control-Allow-Origin": "Never reflect arbitrary origins. Echo the caller only when it is on an explicit origin allowlist.",
  "Allow-Credentials": "Avoid Access-Control-Allow-Credentials: true unless a strict allowlist of trusted origins is enforced.",
  "Vary: Origin": "When the CORS policy varies by caller origin, send Vary: Origin so shared caches key on it.",
  "Fetch result": "Re-run the probe with the Python engine (server.py) for a two-origin reflection proof.",
  "Frame test": "Apply an effective framing control (CSP frame-ancestors or X-Frame-Options) and re-test.",
  "SPF": "Publish a single SPF record ending in -all (or ~all) that authorizes only your legitimate senders.",
  "DMARC": "Publish a DMARC record with p=quarantine or p=reject so spoofed mail is handled by receivers.",
  "DKIM": "Publish DKIM keys and sign outbound mail; re-test after adding the selector.",
  "DNSSEC": "Complete DNSSEC deployment so the apex DNSKEY and matching parent DS records are both published.",
  "CAA": "Publish a CAA record to restrict which certificate authorities may issue for the domain.",
  "Name servers": "Publish at least two authoritative name servers for delegation redundancy.",
  "Domain resolution": "Ensure the domain resolves in public DNS before measuring its security posture.",
  "MX": "Publish MX records (or a null MX) matching how the domain handles email.",
  "domain": "Enter a valid public domain, such as example.com."
};

function findingSeverity(c) {
  const s = c && c.status;
  // Dedicated graders may provide an evidence-based severity directly.
  // Existing tools omit it and continue through the display-only mapping.
  if (c && ["high", "medium", "low", "info", "pass"].includes(c.severity)) {
    return { key: c.severity, label: c.severity === "pass" ? "PASS" : c.severity.toUpperCase() };
  }
  if (s === "ok" || s === "protected") return { key: "pass", label: "PASS" };
  if (s === "info") return { key: "info", label: "INFO" };
  if (s === "error") return { key: "high", label: "HIGH" };
  const name = c && c.name ? String(c.name) : "";
  const framing = /frame/i.test(name);
  if (s === "missing") {
    if (framing) return { key: "high", label: "HIGH" };
    const w = WEIGHTS[name] || 0;
    if (w >= 15) return { key: "high", label: "HIGH" };
    if (w >= 10) return { key: "medium", label: "MEDIUM" };
    return { key: "low", label: "LOW" };
  }
  // status "weak"
  if (framing) {
    return /frame-ancestors/i.test(name)
      ? { key: "high", label: "HIGH" }
      : { key: "medium", label: "MEDIUM" };
  }
  const d = c.deduction || 0;
  if (d >= 15) return { key: "high", label: "HIGH" };
  if (d >= 10) return { key: "medium", label: "MEDIUM" };
  return { key: "low", label: "LOW" };
}

/* One shared findings-row renderer for every tool page, so a status
   chip, severity, recommendation, evidence and (where the check has a
   weight) an earned-points bar can never drift apart between tools. */
function findingRowHtml(c, opts) {
  opts = opts || {};
  const sev = findingSeverity(c);
  const ev = c.evidence ? '<code class="f-evidence">' + esc(c.evidence) + "</code>" : "";
  const needsFix = c.status === "missing" || c.status === "weak" || c.status === "error";
  const recommendation = c.recommendation || FINDING_FIX[c.name] || "";
  const fix = needsFix && recommendation
    ? '<div class="f-fix"><strong>Recommendation</strong>' + esc(recommendation) + "</div>"
    : "";
  const w = WEIGHTS[c.name] || 0;
  let weight = "";
  if (w) {
    const earned = Math.max(0, Math.min(w, w - (c.deduction || 0)));
    const pct = Math.round(100 * earned / w);
    weight = '<div class="f-weight"><span class="f-weight-bar"><i style="width:' + pct +
      '%"></i></span><span class="f-weight-label">' + earned + "/" + w + " pts</span></div>";
  }
  const copy = opts.copy
    ? '<button type="button" class="copy-finding" data-i="' + (opts.index || 0) +
      '" title="Copy this finding as report text">Copy finding</button>'
    : "";
  // The status chip and the severity chip said the same word twice on every
  // passing row ("protected" + "PASS", "ok" + "PASS"), which is pure noise on
  // a nine-row table. The status chip already carries the colour and the word
  // for those states; the severity chip is only added when it says something
  // the status does not (HIGH on a "weak" row, INFO on an unknown state).
  const sevRedundant = sev.key === "pass" && (c.status === "ok" || c.status === "protected");
  const sevChip = sevRedundant ? "" :
    '<span class="f-severity sev-' + sev.key + '">' + sev.label + "</span>";
  return "<tr class='finding-row'><td class='k'>" + esc(c.name) + "</td><td>" +
    "<div class='f-row-header'><span class='f-status " + esc(c.status) + "'>" + esc(c.status) + "</span>" +
    sevChip + "</div>" +
    "<div class='f-detail'>" + esc(c.detail) + "</div>" + ev + fix + weight + copy + "</td></tr>";
}

function findingCopyText(c, toolName, target) {
  const sev = findingSeverity(c);
  return [
    "CyberBuddy — " + (toolName || "finding"),
    "",
    c.name,
    "Status: " + String(c.status).toUpperCase() + " · Severity: " + sev.label,
    c.evidence ? "Evidence: " + c.evidence : "Evidence: " + c.name + " not present",
    "",
    "Recommendation:",
    c.recommendation || FINDING_FIX[c.name] || "Review the finding and remediate before re-testing.",
    "",
    "Target: " + (target || "—"),
    "Generated: " + fmtStampUtc(),
    "Authorized testing only — non-destructive check."
  ].join("\n");
}

function bindFindingCopy(container, rows, toolName, target) {
  if (!container) return;
  container.querySelectorAll(".copy-finding").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const i = parseInt(btn.getAttribute("data-i") || "-1", 10);
      const row = rows[i];
      if (!row) return;
      const ok = await copyText(findingCopyText(row, toolName, target));
      if (ok) {
        const label = btn.textContent;
        btn.textContent = "Copied ✓";
        btn.classList.add("copied");
        setTimeout(() => { btn.textContent = label; btn.classList.remove("copied"); }, 1400);
      }
    });
  });
}

/* Posture rollup: severity-band counts straight from the check statuses,
   plus badged header/directive names so missing/present items are immediately
   visible by name in the summary section (missing in red, present in green). */
function postureHtml(checks) {
  if (!checks || !checks.length) {
    return '<div class="posture-counts"><span class="posture-label">Findings</span><span class="posture-chip info">No checks</span></div>';
  }
  const roll = { missing: 0, weak: 0, error: 0, ok: 0, protected: 0, info: 0 };
  checks.forEach((c) => {
    const s = c && c.status;
    if (roll[s] != null) roll[s]++;
    else roll.info++;
  });
  const chip = (key, label, cls) =>
    roll[key] ? '<span class="posture-chip ' + cls + '">' + label + " · " + roll[key] + "</span>" : "";
  const countHtml =
    chip("missing", "Missing", "high") + chip("weak", "Weak", "medium") +
    chip("error", "Error", "high") + chip("ok", "OK", "low") +
    chip("protected", "Protected", "low") + chip("info", "Info", "info");

  const tagStatusCls = (status) => {
    if (status === "missing" || status === "error") return "tag-missing";
    if (status === "weak") return "tag-weak";
    if (status === "ok" || status === "protected") return "tag-ok";
    return "tag-info";
  };

  const tagIcon = (status) => {
    if (status === "missing" || status === "error") return "✕";
    if (status === "weak") return "⚠";
    if (status === "ok" || status === "protected") return "✓";
    return "ℹ";
  };

  // Group: missing/error first, then weak, then ok/protected, then info
  const sortedChecks = checks.slice().sort((a, b) => {
    const order = { missing: 0, error: 0, weak: 1, ok: 2, protected: 2, info: 3 };
    return (order[a.status] ?? 4) - (order[b.status] ?? 4);
  });

  // The icon carries the status visually; it used to be aria-hidden with no
  // text equivalent, so a screen reader heard nine bare header names and could
  // not tell a missing control from a passing one. The word is now in the
  // accessible name (sr-only) and still hidden from sighted readers.
  const STATUS_WORD = {
    missing: "missing", error: "error", weak: "weak",
    ok: "ok", protected: "protected", info: "informational"
  };
  const tagsHtml = sortedChecks.map((c) => {
    const cls = tagStatusCls(c.status);
    const icon = tagIcon(c.status);
    const word = STATUS_WORD[c.status] || "unknown";
    return '<span class="posture-tag ' + cls + '" title="' +
      esc((c.status || "").toUpperCase() + ": " + (c.detail || c.name)) + '">' +
      '<span class="tag-icon" aria-hidden="true">' + icon + "</span>" +
      '<span class="sr-only">' + esc(word) + ": </span>" +
      esc(c.name) + "</span>";
  }).join("");

  return '<div class="posture-counts"><span class="posture-label">Findings</span>' +
    (countHtml || '<span class="posture-chip info">No checks</span>') + '</div>' +
    '<div class="posture-tags" aria-label="Header check tags">' + tagsHtml + '</div>';
}

/* Every result carries a LIVE / CACHED tag. The hosted site serves CI-built
   demo reports for urls.txt targets — a cached result must never be
   mistaken for a fresh scan, and the tag says which one you are reading. */
function scanTag(data) {
  if (!data || !data._source) return "";
  // A pasted header is not a scan of a target, so it carries no LIVE/CACHED
  // tag — there is no target that was scanned.
  if (data._source === "pasted") return "";
  const cached = data._source === "cache";
  return '<span class="scan-tag ' + (cached ? "cached" : "live") + '" title="' +
    (cached
      ? "Pre-scanned demo result from the CI-built cache — not a fresh scan"
      : "Result computed during this scan") + '">' +
    (cached ? "Cached" : "Live") + "</span>";
}

function parseCsp(csp) {
  const directives = {};
  String(csp || "").replace(/[\r\n]+/g, ";").split(";").forEach((part) => {
    part = part.trim();
    if (!part) return;
    const tokens = part.split(/\s+/);
    directives[tokens[0].toLowerCase()] = tokens.slice(1).map((t) => t.toLowerCase());
  });
  return directives;
}

function srcIssues(name, tokens) {
  const issues = [];
  if (tokens.indexOf("*") !== -1) issues.push([name + " allows * (any origin can load this type)", 15]);
  if (tokens.indexOf("'unsafe-inline'") !== -1) issues.push([name + " allows 'unsafe-inline' (weakens XSS protections)", 15]);
  if (tokens.indexOf("'unsafe-eval'") !== -1) issues.push([name + " allows 'unsafe-eval'", 10]);
  if (tokens.some((t) => t === "data:" || t.indexOf("data:") === 0)) issues.push([name + " allows data: URIs", 10]);
  if (tokens.indexOf("http:") !== -1) issues.push([name + " allows http: (mixed content)", 10]);
  return issues;
}

function check(name, status, detail, evidence, deduction) {
  return { name: name, status: status, detail: detail, evidence: evidence || "", deduction: deduction || 0 };
}

function checkTransport(url) {
  try {
    if (new URL(url).protocol === "https:") {
      return check("Transport", "ok", "HTTPS in use — headers cannot be stripped on the wire.", "", 0);
    }
  } catch (_) { /* ignore */ }
  return check("Transport", "weak", "HTTP URL. Response headers can be stripped or injected on the network. Prefer HTTPS.", url, 5);
}

function checkCsp(value) {
  if (!value) {
    return check("Content-Security-Policy", "missing",
      "Header not present. CSP is the modern defense-in-depth header: restrict script sources, block mixed content, and set frame-ancestors.",
      "", WEIGHTS["Content-Security-Policy"]);
  }
  const d = parseCsp(value);
  const notes = [];
  let deduction = 0;
  const hasScript = "script-src" in d || "script-src-elem" in d;
  const hasDefault = "default-src" in d;
  if (!hasScript && !hasDefault) {
    notes.push("no script-src or default-src (scripts are unrestricted)");
    deduction = Math.max(deduction, 15);
  }
  let tokens = null;
  let label = "";
  if (d["script-src"]) { tokens = d["script-src"]; label = "script-src"; }
  else if (d["script-src-elem"]) { tokens = d["script-src-elem"]; label = "script-src-elem"; }
  else if (hasDefault) { tokens = d["default-src"]; label = "default-src"; }
  if (tokens) {
    srcIssues(label, tokens).forEach((pair) => {
      notes.push(pair[0]);
      deduction = Math.max(deduction, pair[1]);
    });
  }
  if (d["script-src"] && d["script-src-elem"]) {
    srcIssues("script-src-elem", d["script-src-elem"]).forEach((pair) => {
      notes.push(pair[0]);
      deduction = Math.max(deduction, pair[1]);
    });
  }
  if (notes.length) {
    return check("Content-Security-Policy", "weak", "Header present but " + notes.join("; ") + ".", value.slice(0, 300), deduction);
  }
  let detail = "Header present with no obvious weak directives.";
  if (d["frame-ancestors"]) detail += " Includes frame-ancestors (clickjacking control).";
  return check("Content-Security-Policy", "ok", detail, value.slice(0, 300), 0);
}

/* Only a real allowlist restricts framing. `*`, `https:` (any origin on a
   scheme), `https://*` and `host:*` all match any origin that fits the pattern,
   so treating them as protection forgave a missing X-Frame-Options on a page
   any site could frame. First declaration per policy wins, per CSP3. */
function frameAncestorsRestricts(csp) {
  if (!csp) return false;
  const policies = String(csp).split("\n").map((p) => p.trim()).filter(Boolean);
  for (const policy of policies) {
    const sources = firstDirectiveValues(policy, "frame-ancestors");
    if (sources === null) continue;
    if (!sources.length || (sources.length === 1 && (sources[0] === "'none'" || sources[0] === "'self'"))) return true;
    if (sources.indexOf("'none'") !== -1) continue;
    if (frameAncestorsAnyOrigin(sources)) continue;
    return true;
  }
  return false;
}

function checkXfo(value, faOk) {
  if (!value) {
    const ded = faOk ? XFO_MISSING_WITH_CSP : WEIGHTS["X-Frame-Options"];
    const note = faOk
      ? "CSP frame-ancestors covers framing; X-Frame-Options is optional when present."
      : "Browsers may allow framing unless CSP frame-ancestors is also set.";
    return check("X-Frame-Options", "missing", "Header not present. " + note, "", ded);
  }
  const token = value.trim().split(",")[0].trim().toUpperCase();
  if (token === "DENY" || token === "SAMEORIGIN") {
    return check("X-Frame-Options", "ok", token + " blocks cross-origin framing.", value.trim(), 0);
  }
  if (token.indexOf("ALLOW-FROM") === 0) {
    return check("X-Frame-Options", "weak", "ALLOW-FROM is obsolete and ignored by modern browsers. Use CSP frame-ancestors.", value.trim(), WEIGHTS["X-Frame-Options"]);
  }
  return check("X-Frame-Options", "weak", "Unrecognized value; treat as ineffective.", value.trim(), WEIGHTS["X-Frame-Options"]);
}

/* RFC 6797 §6.1 — keep in step with parse_hsts() in security_headers.py.
   `max-age` is "max-age" OWS "=" OWS delta-seconds, so `max-age = 31536000`
   is valid; the old regex missed the spaces and reported a live HSTS policy as
   max-age=0 ("disabled"). A repeated/invalid max-age or a valued optional
   directive makes user agents ignore the whole field, and that must be said
   instead of scoring it as protection. */
function parseHsts(value) {
  const out = { maxAge: null, includeSubdomains: false, preload: false, invalid: "", unknown: [] };
  if (value == null) return out;
  const fields = String(value).split("\n").map((v) => v.trim()).filter(Boolean);
  if (fields.length > 1) {
    out.invalid = "the response sends more than one Strict-Transport-Security field; browsers process only the first valid one";
  }
  const field = fields.length ? fields[0] : "";
  let seenMaxAge = 0;
  field.split(";").map((d) => d.trim()).filter(Boolean).forEach((directive) => {
    const eq = directive.indexOf("=");
    const name = (eq === -1 ? directive : directive.slice(0, eq)).trim().toLowerCase();
    const raw = eq === -1 ? "" : directive.slice(eq + 1).trim();
    if (name === "max-age") {
      seenMaxAge += 1;
      if (seenMaxAge > 1) {
        out.invalid = "max-age appears more than once, so user agents ignore the whole header";
        out.maxAge = null;
        return;
      }
      if (!/^\d+$/.test(raw)) {
        out.invalid = "max-age value '" + raw + "' is not a non-negative integer, so user agents ignore the whole header";
        return;
      }
      out.maxAge = parseInt(raw, 10);
    } else if (name === "includesubdomains") {
      if (eq !== -1) {
        out.invalid = "includeSubDomains is a valueless directive; giving it a value makes user agents ignore the whole header";
        return;
      }
      out.includeSubdomains = true;
    } else if (name === "preload") {
      if (eq !== -1) {
        out.invalid = "preload is a valueless directive; giving it a value makes user agents ignore the whole header";
        return;
      }
      out.preload = true;
    } else {
      out.unknown.push(name);
    }
  });
  return out;
}

function checkHsts(value, isHttps) {
  if (!isHttps) {
    return check("Strict-Transport-Security", "info", "Only meaningful over HTTPS — no HSTS check on an HTTP target.", "", 0);
  }
  if (!value) {
    return check("Strict-Transport-Security", "missing", "Header not present. HSTS forces HTTPS and prevents SSL-stripping for returning visitors.", "", WEIGHTS["Strict-Transport-Security"]);
  }
  const parsed = parseHsts(value);
  if (parsed.invalid) {
    return check("Strict-Transport-Security", "weak", "Present but not enforceable: " + parsed.invalid + ".", value.trim().slice(0, 200), WEIGHTS["Strict-Transport-Security"]);
  }
  if (parsed.maxAge === null) {
    return check("Strict-Transport-Security", "missing", "Present but without a usable max-age directive, so browsers ignore it entirely.", value.trim().slice(0, 200), WEIGHTS["Strict-Transport-Security"]);
  }
  const maxAge = parsed.maxAge;
  if (maxAge === 0) {
    return check("Strict-Transport-Security", "missing", "max-age=0 disables HSTS (browsers forget the policy). This is not a protection.", value.trim(), WEIGHTS["Strict-Transport-Security"]);
  }
  if (maxAge < 180 * 86400) {
    return check("Strict-Transport-Security", "weak", "max-age=" + maxAge + "s is short; browsers need ≥ 15552000s (180 days) for meaningful protection.", value.trim(), 5);
  }
  if (!parsed.includeSubdomains) {
    return check("Strict-Transport-Security", "weak", "Max-age is fine but includeSubDomains is missing, so plain-HTTP subdomains stay reachable.", value.trim(), 5);
  }
  let hstsDetail = "HSTS present with a strong max-age and includeSubDomains.";
  if (parsed.preload) hstsDetail += " preload is set — confirm the domain actually qualifies for the browser list.";
  if (parsed.unknown.length) hstsDetail += " Unrecognised directive(s) ignored: " + parsed.unknown.join(", ") + ".";
  return check("Strict-Transport-Security", "ok", hstsDetail, value.trim(), 0);
}

function checkNosniff(value) {
  if (!value) {
    return check("X-Content-Type-Options", "missing", "Header not present. Set 'nosniff' to stop MIME-sniffing attacks.", "", WEIGHTS["X-Content-Type-Options"]);
  }
  if (value.trim().toLowerCase() === "nosniff") {
    return check("X-Content-Type-Options", "ok", "nosniff set — browsers will not MIME-sniff responses.", value.trim(), 0);
  }
  return check("X-Content-Type-Options", "weak", "Only 'nosniff' is meaningful.", value.trim(), WEIGHTS["X-Content-Type-Options"]);
}

const REFERRER_WEAK = { "unsafe-url": 1, "no-referrer-when-downgrade": 1 };

/* A comma-separated Referrer-Policy is a fallback chain and browsers use the
   LAST value they recognise. Reading the first token scored
   "no-referrer, unsafe-url" as safe (full URL sent everywhere) and
   "unsafe-url, no-referrer" as unsafe (nothing sent) — both backwards. */
function effectiveReferrerPolicy(value) {
  const tokens = String(value || "").split(",").map((t) => t.trim().toLowerCase()).filter(Boolean);
  const valid = tokens.filter((t) => REFERRER_OK[t] || REFERRER_WEAK[t]);
  if (!valid.length) return { token: tokens.length ? tokens[tokens.length - 1] : "", recognised: tokens.length };
  return { token: valid[valid.length - 1], recognised: valid.length };
}

function checkReferrer(value) {
  if (!value) {
    return check("Referrer-Policy", "missing", "Header not present. Browsers fall back to 'strict-origin-when-cross-origin', but an explicit policy is clearer and more consistent.", "", WEIGHTS["Referrer-Policy"]);
  }
  const eff = effectiveReferrerPolicy(value);
  const token = eff.token;
  const chain = String(value).split(",").length > 1
    ? " (a comma-separated list is a fallback chain and browsers use the last value they understand, so '" + token + "' is what applies)"
    : "";
  if (REFERRER_OK[token]) {
    return check("Referrer-Policy", "ok", token + " — referrer leakage is limited" + chain + ".", value.trim(), 0);
  }
  if (REFERRER_WEAK[token]) {
    return check("Referrer-Policy", "weak", "'" + token + "' can leak full URLs (including query strings) to other origins" + chain + ".", value.trim(), WEIGHTS["Referrer-Policy"]);
  }
  return check("Referrer-Policy", "weak", "No value in this header is a recognised policy (" + eff.recognised + " token(s) checked), so browsers fall back to their default.", value.trim(), 5);
}

const PERMISSIONS_FEATURES = new Set(("accelerometer ambient-light-sensor attribution-reporting autoplay " +
  "battery bluetooth browsing-topics camera captured-surface-control ch-ua ch-ua-arch ch-ua-bitness " +
  "ch-ua-full-version ch-ua-full-version-list ch-ua-mobile ch-ua-model ch-ua-platform " +
  "ch-ua-platform-version clipboard-read clipboard-write compute-pressure conversion-measurement " +
  "cross-origin-isolated deferred-fetch deferred-fetch-minimal digital-credentials-get direct-sockets " +
  "display-capture document-domain encrypted-media execution-while-not-rendered " +
  "execution-while-out-of-viewport focus-without-user-activation fullscreen gamepad geolocation gyroscope " +
  "hid identity-credentials-get idle-detection interest-cohort join-ad-interest-group keyboard-map " +
  "local-fonts magnetometer media-playback-while-not-visible microphone midi otp-credentials payment " +
  "picture-in-picture private-aggregation private-state-token-issuance private-state-token-redemption " +
  "publickey-credentials-create publickey-credentials-get run-ad-auction screen-wake-lock serial " +
  "shared-storage shared-storage-select-url speaker-selection storage-access sync-xhr " +
  "top-level-storage-access usb window-management window-placement xr-spatial-tracking").split(/\s+/));

/* Permissions-Policy accepts `feature=(self "https://x")` or a bare
   `feature=self`, so `camera=self` used to be scored as a wildcard although it
   grants only this origin; the real wildcard is `*` anywhere in the value.
   Unknown feature names are silently ignored by browsers, so a typo hides. */
function permissionsIssues(value) {
  const wildcarded = [];
  const unknown = [];
  String(value).split(",").forEach((raw) => {
    const tok = raw.trim();
    const eq = tok.indexOf("=");
    if (!tok || eq === -1) return;
    const feature = tok.slice(0, eq).trim().toLowerCase();
    if (!PERMISSIONS_FEATURES.has(feature)) unknown.push(feature);
    const allow = tok.slice(eq + 1).trim().replace(/^\(/, "").replace(/\)$/, "");
    const parts = allow.split(/\s+/).map((p) => p.trim().replace(/"/g, "").toLowerCase()).filter(Boolean);
    if (parts.indexOf("*") !== -1) wildcarded.push(feature);
  });
  return { wildcarded: wildcarded, unknown: unknown };
}

function checkPermissions(value) {
  if (!value) {
    return check("Permissions-Policy", "missing", "Header not present. Recommended for locking down powerful features (camera, microphone, geolocation). Optional hardening.", "", WEIGHTS["Permissions-Policy"]);
  }
  const issues = permissionsIssues(value);
  const notes = [];
  if (issues.wildcarded.length) {
    notes.push("Feature(s) allowlisted as bare wildcard: " + issues.wildcarded.join(", ") + " — restrict them to 'self' or an origin allowlist");
  }
  if (issues.unknown.length) {
    notes.push("Unrecognised feature name(s) ignored by browsers: " + Array.from(new Set(issues.unknown)).sort().slice(0, 6).join(", "));
  }
  if (notes.length) {
    return check("Permissions-Policy", "weak", notes.join("; ") + ".", value.slice(0, 300), 5);
  }
  return check("Permissions-Policy", "ok", "Header present and every feature name is recognised.", value.slice(0, 300), 0);
}

function checkCoop(value) {
  if (!value) {
    return check("Cross-Origin-Opener-Policy", "missing", "Header not present. 'same-origin' isolates the browsing context from cross-origin popups (mitigates some Spectre-era attacks).", "", WEIGHTS["Cross-Origin-Opener-Policy"]);
  }
  const token = value.trim().split(";")[0].trim().toLowerCase();
  if (token === "same-origin" || token === "same-origin-allow-popups") {
    return check("Cross-Origin-Opener-Policy", "ok", token + " — cross-origin popup isolation active.", value.trim(), 0);
  }
  return check("Cross-Origin-Opener-Policy", "weak", "'unsafe-none' provides no cross-origin isolation.", value.trim(), WEIGHTS["Cross-Origin-Opener-Policy"]);
}

function checkCoep(value) {
  if (!value) {
    return check("Cross-Origin-Embedder-Policy", "missing", "Header not present. 'require-corp' forces CORP/CORS on all subresources (needed for cross-origin isolation).", "", WEIGHTS["Cross-Origin-Embedder-Policy"]);
  }
  const token = value.trim().split(";")[0].trim().toLowerCase();
  if (token === "require-corp") {
    return check("Cross-Origin-Embedder-Policy", "ok", "require-corp — subresources must opt in via CORP or CORS.", value.trim(), 0);
  }
  if (token === "credentialless") {
    return check("Cross-Origin-Embedder-Policy", "ok", "credentialless — cross-origin subresources load without credentials.", value.trim(), 0);
  }
  return check("Cross-Origin-Embedder-Policy", "weak", "'unsafe-none' does not restrict cross-origin subresources.", value.trim(), WEIGHTS["Cross-Origin-Embedder-Policy"]);
}

function checkCorp(value) {
  if (!value) {
    return check("Cross-Origin-Resource-Policy", "missing", "Header not present. Restricts which origins may load this resource ('same-origin' / 'same-site' / 'cross-origin').", "", WEIGHTS["Cross-Origin-Resource-Policy"]);
  }
  const token = value.trim().toLowerCase();
  if (token === "same-origin" || token === "same-site" || token === "cross-origin") {
    return check("Cross-Origin-Resource-Policy", "ok", token + " — resource loading policy explicit.", value.trim(), 0);
  }
  return check("Cross-Origin-Resource-Policy", "weak", "Unrecognized value.", value.trim(), 5);
}

function cookieFlagNotes(setCookie) {
  const notes = [];
  String(setCookie || "").split("\n").forEach((raw) => {
    raw = raw.trim();
    if (!raw) return;
    const parts = raw.split(";").map((p) => p.trim());
    const name = (parts[0].split("=")[0] || "cookie").trim();
    const attrs = parts.slice(1).map((p) => p.toLowerCase());
    const flags = {};
    let samesite = "";
    attrs.forEach((a) => {
      flags[a.split("=")[0].trim()] = true;
      if (a.indexOf("samesite=") === 0) samesite = a.split("=")[1].trim();
    });
    const missing = [];
    if (!flags.secure) missing.push("Secure");
    if (!flags.httponly) missing.push("HttpOnly");
    if (!flags.samesite) missing.push("SameSite");
    else if (samesite === "none" && !flags.secure) missing.push("SameSite=None requires Secure");
    if (missing.length) notes.push(name + ": " + missing.join(", ") + " missing");
  });
  return notes;
}

function checkCookies(value) {
  if (!value) return null;
  const notes = cookieFlagNotes(value);
  if (notes.length) {
    return check("Set-Cookie flags", "weak", notes.join("; ") + ".", value.slice(0, 250), 5);
  }
  return check("Set-Cookie flags", "ok", "Secure, HttpOnly and SameSite are set on the response cookies.", value.slice(0, 250), 0);
}

function riskForGrade(grade) {
  return { A: "low", B: "low", C: "medium", D: "medium", F: "high" }[grade] || "unknown";
}

function summarizeHeaders(grade, missing, checks) {
  let extra = "";
  if (missing.length && grade !== "A") {
    extra = " Missing: " + missing.slice(0, 4).join(", ") + (missing.length > 4 ? "…" : "") + ".";
  }
  if (grade === "A") return "Strong header posture. Keep it this way — and re-test after any deployment change.";
  if (grade === "B") return "Good posture with a few gaps. Close them for a bulletproof baseline." + extra;
  if (grade === "C") return "Notable gaps — attackers get signal here. Prioritize the missing headers." + extra;
  if (grade === "D") return "Weak posture. Multiple important headers missing or misconfigured." + extra;
  // The score is a plain deduction sum, so one response can hit 0 while a
  // control you already carry still works. Name the ones that are in place:
  // "treat the site as exposed" is an overclaim when, say, HSTS is live.
  const passing = (checks || [])
    .filter((c) => c.status === "ok" || c.status === "protected")
    .map((c) => c.name)
    .filter((name) => name !== "Transport");
  const held = passing.length
    ? " Still in place: " + passing.slice(0, 4).join(", ") + (passing.length > 4 ? "…" : "") + "."
    : "";
  // "treat the site as exposed" contradicts the sentence that follows it when
  // controls are still live: an analyst reading "HSTS is still in place" and
  // "treat the site as exposed" has to choose which one to believe.
  const verdict = passing.length
    ? "Critical gaps — most protections are absent. Fix the missing headers before exposing this app to untrusted input."
    : "Critical posture. Key protections are absent — treat the site as exposed until fixed.";
  return verdict + extra + held;
}

function interestingHeaders(headers) {
  const keys = [
    "content-security-policy", "content-security-policy-report-only", "x-frame-options",
    "strict-transport-security", "x-content-type-options", "referrer-policy",
    "permissions-policy", "feature-policy", "cross-origin-opener-policy",
    "cross-origin-embedder-policy", "cross-origin-resource-policy", "set-cookie"
  ];
  const out = {};
  keys.forEach((k) => { if (headers[k]) out[k] = headers[k]; });
  return out;
}

function gradeHeadersFromMap(url, status, finalUrl, headers, source) {
  headers = headers || {};
  if (status != null && status >= 400) {
    const msg = "HTTP status " + status + " received — security headers cannot be assessed from an error or rate-limited response.";
    const checks = [check("HTTP status", "info", msg, "HTTP " + status, 0)];
    return {
      url: url,
      final_url: finalUrl || url,
      status_code: status,
      checks: checks,
      score: 0,
      grade: "—",
      risk: "unknown",
      summary: msg,
      headers: interestingHeaders(headers),
      _source: source || "live"
    };
  }
  let isHttps = false;
  try { isHttps = new URL(finalUrl || url).protocol === "https:"; } catch (_) { /* ignore */ }
  const csp = headers["content-security-policy"];
  const faOk = frameAncestorsRestricts(csp);
  const checks = [
    checkTransport(finalUrl || url),
    checkCsp(csp),
    checkXfo(headers["x-frame-options"], faOk),
    checkHsts(headers["strict-transport-security"], isHttps),
    checkNosniff(headers["x-content-type-options"]),
    checkReferrer(headers["referrer-policy"]),
    checkPermissions(headers["permissions-policy"] || headers["feature-policy"]),
    checkCoop(headers["cross-origin-opener-policy"]),
    checkCoep(headers["cross-origin-embedder-policy"]),
    checkCorp(headers["cross-origin-resource-policy"])
  ];
  if (headers["content-security-policy-report-only"]) {
    checks.push(check("CSP-Report-Only", "info",
      csp
        ? "A Report-Only CSP also exists alongside the enforced policy: it reports would-be violations and does not block anything."
        : "Only a Report-Only CSP is present. It enforces nothing — violations are reported, not blocked — so no policy is actually in force.",
      headers["content-security-policy-report-only"].slice(0, 300), 0));
  }
  const ck = checkCookies(headers["set-cookie"]);
  if (ck) checks.push(ck);
  const score = Math.max(0, 100 - checks.reduce((n, c) => n + (c.deduction || 0), 0));
  const grade = gradeLetter(score);
  const missing = checks.filter((c) => c.status === "missing").map((c) => c.name);
  return {
    url: url,
    final_url: finalUrl || url,
    status_code: status,
    checks: checks,
    score: score,
    grade: grade,
    risk: riskForGrade(grade),
    summary: summarizeHeaders(grade, missing, checks),
    headers: interestingHeaders(headers),
    _source: source || "live"
  };
}

/* ---------- Content-Security-Policy audit ------------------------------
   Dedicated CSP audit used by /tools/csp/. This is a pure grader: the
   Python API, published cache and browser fallback all feed it the same
   header map, and tests/csp_fixtures.json locks the two implementations
   together. The 0-100 score is derived deterministically from finding
   severities (see cspScore); it is a configuration-posture score, never a
   vulnerability-severity rating. */

const CSP_SUGGESTED_POLICY =
  "default-src 'self'; base-uri 'self'; object-src 'none'; " +
  "frame-ancestors 'none'; form-action 'self'; script-src 'self'; " +
  "style-src 'self'; img-src 'self' data:; font-src 'self'; " +
  "connect-src 'self'; upgrade-insecure-requests";

function splitCspPolicies(value) {
  return String(value || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function parseCspPolicy(value) {
  const directives = {};
  const duplicates = [];
  String(value || "").split(";").forEach((raw) => {
    const tokens = raw.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) return;
    const name = tokens.shift().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(directives, name)) {
      duplicates.push(name);
      return;
    }
    directives[name] = tokens.map((token) => token.toLowerCase());
  });
  return { directives: directives, duplicates: duplicates };
}

function cspFinding(name, status, detail, evidence, severity, recommendation) {
  return {
    name: name,
    status: status,
    detail: detail,
    evidence: evidence || "",
    severity: severity || "info",
    recommendation: recommendation || ""
  };
}

function cspEffective(directives, names) {
  for (let i = 0; i < names.length; i++) {
    if (Object.prototype.hasOwnProperty.call(directives, names[i])) {
      return { tokens: directives[names[i]], from: names[i] };
    }
  }
  return { tokens: null, from: "" };
}

function cspTrustToken(token) {
  return ["'nonce-", "'sha256-", "'sha384-", "'sha512-"].some((prefix) =>
    String(token).startsWith(prefix));
}

/* A directive that is present with no source expressions is not "restrictive"
   in the ordinary sense: CSP3 6.7.2.7 step 2 returns "Does Not Match" for an
   empty list, so `script-src;` behaves like `script-src 'none'`. Browsers keep
   the directive with an empty set, so it fails closed — usually by accident. */
function cspEmptyListNote(name) {
  return name + " has no source expressions. Browsers treat an empty source list " +
    "as no match for any URL (the same effect as 'none'), so this fails closed - " +
    "but confirm the empty value was intended: a dropped list or a stray trailing " +
    "semicolon produces exactly this header.";
}

function cspSourceLabel(name, tokens) {
  if (tokens == null) return "not set";
  return name + (tokens.length ? " " + tokens.join(" ") : " (empty source list)");
}

function cspIssueFinding(name, issues, evidence, recommendation, okDetail, info) {
  if (issues.length) {
    const order = { low: 1, medium: 2, high: 3 };
    const severity = issues.reduce((worst, issue) =>
      (order[issue[1]] || 0) > (order[worst] || 0) ? issue[1] : worst, "low");
    return cspFinding(name, "weak", issues.map((issue) => issue[0]).join("; ") + ".",
      evidence, severity, recommendation);
  }
  if (info && info.length) {
    return cspFinding(name, "info", okDetail + " " + info.join(" "), evidence, "info");
  }
  return cspFinding(name, "ok", okDetail, evidence, "pass");
}

function cspCheckScripts(directives) {
  const element = cspEffective(directives, ["script-src-elem", "script-src", "default-src"]);
  const evaluation = cspEffective(directives, ["script-src", "default-src"]);
  const attributes = cspEffective(directives, ["script-src-attr", "script-src", "default-src"]);
  const fix = "Restrict script-src to trusted hosts or, preferably, per-response nonces/hashes. " +
    "Remove wildcards, data:, 'unsafe-eval', and unprotected 'unsafe-inline'.";
  if (element.tokens == null) {
    return cspFinding("Script execution", "missing",
      "No script-src, script-src-elem, or default-src fallback; script loading is unrestricted.",
      "", "high", fix);
  }

  const sources = new Set(element.tokens);
  const issues = [];
  const info = [];
  const hasTrust = Array.from(sources).some(cspTrustToken);
  if (sources.has("*")) issues.push(["the effective script source allows * (any matching origin)", "high"]);
  if (sources.has("data:")) issues.push(["the effective script source allows data: scripts", "high"]);
  if (sources.has("http:") || Array.from(sources).some((token) => token.startsWith("http://"))) {
    issues.push(["the effective script source allows cleartext HTTP", "high"]);
  }
  if (sources.has("https:")) {
    issues.push(["the effective script source allows scripts from any HTTPS origin", "medium"]);
  }
  if (Array.from(sources).some((token) => token.startsWith("*.") || token.includes("://*.") )) {
    issues.push(["the effective script source trusts a wildcard subdomain", "medium"]);
  } else if (Array.from(sources).some((token) => token.includes("://*"))) {
    issues.push(["the effective script source trusts a wildcard host", "medium"]);
  }
  if (sources.has("'unsafe-inline'")) {
    if (hasTrust) {
      info.push("'unsafe-inline' is ignored by modern nonce/hash-aware browsers and acts only as a legacy fallback.");
    } else {
      issues.push(["'unsafe-inline' permits inline script execution", "high"]);
    }
  }

  const evalTokens = new Set(evaluation.tokens || []);
  if (evalTokens.has("'unsafe-eval'")) issues.push(["'unsafe-eval' permits string-to-code execution", "high"]);
  if (evalTokens.has("'wasm-unsafe-eval'")) {
    issues.push(["'wasm-unsafe-eval' permits WebAssembly compilation from bytes", "medium"]);
  }
  const attrTokens = new Set(attributes.tokens || []);
  if (attributes.from === "script-src-attr" && attrTokens.has("'unsafe-inline'")) {
    issues.push(["script-src-attr 'unsafe-inline' permits inline event handlers", "high"]);
  }
  if (sources.has("'strict-dynamic'") && !hasTrust) {
    issues.push(["'strict-dynamic' has no nonce or hash trust anchor", "medium"]);
  }
  if (sources.has("'none'") && sources.size > 1) {
    issues.push(["'none' is mixed with other script sources and is ignored", "medium"]);
  }

  const evidence = [cspSourceLabel(element.from, element.tokens)];
  if (evaluation.from && evaluation.from !== element.from) {
    evidence.push(cspSourceLabel(evaluation.from, evaluation.tokens));
  }
  if (attributes.from && attributes.from !== element.from && attributes.from !== evaluation.from) {
    evidence.push(cspSourceLabel(attributes.from, attributes.tokens));
  }
  return cspIssueFinding("Script execution", issues, evidence.join(" · "), fix,
    element.tokens.length
      ? "Script execution has an explicit restrictive source list."
      : cspEmptyListNote(element.from), info);
}

function cspCheckStyles(directives) {
  const effective = cspEffective(directives, ["style-src", "default-src"]);
  const fix = "Set style-src to required origins only. Prefer nonces or hashes for inline styles; " +
    "remove *, data:, cleartext HTTP, and 'unsafe-inline' where the application permits.";
  if (effective.tokens == null) {
    return cspFinding("Style sources", "missing",
      "No style-src or default-src fallback; stylesheet loading is unrestricted.", "", "medium", fix);
  }
  const sources = new Set(effective.tokens);
  const issues = [];
  if (sources.has("*")) issues.push(["the effective style source allows *", "medium"]);
  if (sources.has("data:")) issues.push(["the effective style source allows data:", "low"]);
  if (sources.has("http:") || Array.from(sources).some((token) => token.startsWith("http://"))) {
    issues.push(["the effective style source allows cleartext HTTP", "medium"]);
  }
  if (sources.has("'unsafe-inline'") && !Array.from(sources).some(cspTrustToken)) {
    issues.push(["'unsafe-inline' permits arbitrary inline CSS", "medium"]);
  }
  if (sources.has("'none'") && sources.size > 1) {
    issues.push(["'none' is mixed with other style sources and is ignored", "low"]);
  }
  return cspIssueFinding("Style sources", issues,
    cspSourceLabel(effective.from, effective.tokens), fix,
    effective.tokens.length
      ? "Stylesheets have an explicit restrictive source list."
      : cspEmptyListNote(effective.from));
}

function cspCheckObject(directives) {
  const effective = cspEffective(directives, ["object-src", "default-src"]);
  const fix = "Set object-src 'none' to disable legacy plugin/object embedding.";
  if (effective.tokens == null) {
    return cspFinding("Object embedding", "missing",
      "No object-src or default-src fallback; object/embed content is unrestricted.", "", "medium", fix);
  }
  const evidence = cspSourceLabel(effective.from, effective.tokens);
  if (!effective.tokens.length || (effective.tokens.length === 1 && effective.tokens[0] === "'none'")) {
    return cspFinding("Object embedding", "ok", "Object/embed loading is blocked.", evidence, "pass");
  }
  return cspFinding("Object embedding", "weak",
    "Object/embed content is still allowed. CSP hardening guidance recommends blocking it.",
    evidence, "medium", fix);
}

function cspCheckNavigation(directives, name, label, missingSeverity, recommendation) {
  if (!Object.prototype.hasOwnProperty.call(directives, name)) {
    return cspFinding(label, "missing", name + " is absent and is not inherited from default-src.",
      "", missingSeverity, recommendation);
  }
  const tokens = directives[name];
  const evidence = cspSourceLabel(name, tokens);
  if (!tokens.length) {
    // Every origin fails to match an empty list, so this is maximally
    // restrictive — but say so, rather than implying an ordinary allowlist.
    return cspFinding(label, "ok", cspEmptyListNote(name), evidence, "pass");
  }
  if (tokens.length === 1 && (tokens[0] === "'none'" || tokens[0] === "'self'")) {
    return cspFinding(label, "ok", name + " uses a restrictive source list.", evidence, "pass");
  }
  const issues = [];
  if (tokens.includes("*")) {
    issues.push([name + " allows *", name === "frame-ancestors" ? "high" : "medium"]);
  }
  const framing = name === "frame-ancestors";
  if (tokens.some((token) => token === "http:" || token === "https:")) {
    // A scheme source matches every origin on that scheme: for framing that is
    // equivalent to `*`, and it must carry the same weight so the CSP auditor
    // and the clickjacking validator never disagree about one header.
    issues.push([name + " allows every origin on a URL scheme", framing ? "high" : "medium"]);
  }
  if (framing) {
    const wildcardSources = tokens.filter((token) =>
      token !== "*" && token !== "http:" && token !== "https:" && frameAncestorsAnyOrigin([token]));
    if (wildcardSources.length && !tokens.includes("*")) {
      issues.push([name + " uses a wildcard host or port (" + wildcardSources.join(" ") +
        "), which matches any matching origin", "high"]);
    }
  }
  if (tokens.includes("'none'") && tokens.length > 1) {
    issues.push([name + " mixes 'none' with other sources, so 'none' is ignored", "medium"]);
  }
  if (issues.length) return cspIssueFinding(label, issues, evidence, recommendation, "");
  return cspFinding(label, "ok",
    name + " has an explicit allowlist; verify each origin is required and trusted.", evidence, "pass");
}

function cspCheckMixed(directives, finalUrl) {
  let protocol = "";
  try { protocol = new URL(finalUrl).protocol; } catch (_) { /* leave empty */ }
  // A pasted header has no delivery context (finalUrl is empty), so skip the
  // cleartext-delivery finding and only run the directive-level source check.
  if (finalUrl && protocol !== "https:") {
    return cspFinding("Mixed-content control", "weak",
      "The final page is delivered over HTTP, so the CSP itself can be stripped or modified in transit.",
      finalUrl, "high",
      "Serve the page over HTTPS, then use upgrade-insecure-requests while migrating legacy HTTP resources.");
  }
  if (Object.prototype.hasOwnProperty.call(directives, "upgrade-insecure-requests") ||
      Object.prototype.hasOwnProperty.call(directives, "block-all-mixed-content")) {
    const name = Object.prototype.hasOwnProperty.call(directives, "upgrade-insecure-requests")
      ? "upgrade-insecure-requests" : "block-all-mixed-content";
    return cspFinding("Mixed-content control", "ok", name + " is present.", name, "pass");
  }
  const insecure = Object.keys(directives).filter((name) => {
    if (name === "report-uri" || name === "report-to") return false;
    const tokens = directives[name];
    return tokens.includes("http:") || tokens.some((token) => token.startsWith("http://"));
  }).sort();
  if (insecure.length) {
    return cspFinding("Mixed-content control", "weak",
      "Cleartext HTTP sources appear in: " + insecure.join(", ") + ".",
      insecure.join("; "), "medium",
      "Remove HTTP source expressions or add upgrade-insecure-requests during migration.");
  }
  return cspFinding("Mixed-content control", "ok",
    "No explicit cleartext HTTP sources were found.", "", "pass");
}

function auditOneCspPolicy(directives, finalUrl) {
  const checks = [
    cspCheckScripts(directives),
    cspCheckStyles(directives),
    cspCheckObject(directives),
    cspCheckNavigation(directives, "base-uri", "Base URL control", "medium",
      "Set base-uri 'self' (or 'none') to prevent injected <base> tags from rewriting relative URLs."),
    cspCheckNavigation(directives, "frame-ancestors", "Framing control", "medium",
      "Set frame-ancestors 'none' or 'self' in the response header. This directive does not work in a meta CSP."),
    cspCheckNavigation(directives, "form-action", "Form submissions", "low",
      "Set form-action 'self' or a narrow allowlist so injected forms cannot submit to arbitrary origins."),
    cspCheckMixed(directives, finalUrl)
  ];
  if (directives["require-trusted-types-for"] &&
      directives["require-trusted-types-for"].includes("'script'")) {
    checks.push(cspFinding("Trusted Types", "ok", "DOM XSS sinks require Trusted Types.",
      "require-trusted-types-for 'script'", "pass"));
  } else {
    checks.push(cspFinding("Trusted Types", "info",
      "Trusted Types is not required. This is optional defense-in-depth for DOM XSS sinks.",
      "", "info"));
  }
  return checks;
}

function cspIssueRank(check) {
  if (check.status !== "missing" && check.status !== "weak" && check.status !== "error") {
    return [0, check.status === "ok" ? 0 : 1];
  }
  return [{ low: 1, medium: 2, high: 3 }[check.severity] || 1, 0];
}

function compareCspRank(a, b) {
  const ar = cspIssueRank(a), br = cspIssueRank(b);
  return ar[0] - br[0] || ar[1] - br[1];
}

function combineCspPolicyChecks(perPolicy) {
  if (perPolicy.length === 1) return perPolicy[0];
  return perPolicy[0].map((_, index) => {
    const candidates = perPolicy.map((checks) => checks[index]);
    const best = candidates.slice().sort(compareCspRank)[0];
    const copy = Object.assign({}, best);
    if (candidates.some((candidate) => compareCspRank(candidate, best) > 0)) {
      copy.detail += " Multiple enforced policies combine; another policy supplies this restriction.";
    }
    return copy;
  });
}

/* Derive a 0-100 configuration-posture score from finding severities. These
   are posture weights, not a vulnerability-severity rating: a misconfigured
   CSP is defence-in-depth, so the score is the honest headline rather than a
   HIGH/MEDIUM/LOW that reads like exploitability. Mirrors _csp_score in
   csp_checker.py. */
const CSP_DEDUCTIONS = { high: 20, medium: 10, low: 5 };
function cspScore(checks) {
  let total = 0;
  (checks || []).forEach((item) => {
    if (item.status === "missing" || item.status === "weak" || item.status === "error") {
      total += CSP_DEDUCTIONS[item.severity] || 0;
    }
  });
  return Math.max(0, 100 - total);
}

function gradeCspFromMap(url, status, finalUrl, headers, source) {
  const normalized = {};
  Object.keys(headers || {}).forEach((key) => { normalized[String(key).toLowerCase()] = String(headers[key]); });
  const final = finalUrl || url;
  if (status != null && status >= 400) {
    const msg = "HTTP status " + status + " received — Content-Security-Policy cannot be assessed from an error or rate-limited response.";
    const checks = [cspFinding("HTTP status", "info", msg, "HTTP " + status, "info", "")];
    return {
      url: url,
      final_url: final,
      status_code: status,
      checks: checks,
      risk: "unknown",
      score: 0,
      grade: "—",
      summary: msg,
      policy: "",
      report_only_policy: "",
      directives: {},
      suggested_policy: SUGGESTED_POLICY,
      headers: {
        "content-security-policy": normalized["content-security-policy"] || "",
        "content-security-policy-report-only": normalized["content-security-policy-report-only"] || ""
      },
      _source: source || "live"
    };
  }
  const policy = (normalized["content-security-policy"] || "").trim();
  const reportOnly = (normalized["content-security-policy-report-only"] || "").trim();
  const policies = splitCspPolicies(policy);
  const checks = [];
  let directives = {};
  let perPolicy = [];

  if (!policies.length) {
    let detail = final
      ? "No enforced Content-Security-Policy response header was found."
      : "The pasted text holds no enforced Content-Security-Policy field.";
    if (reportOnly) detail += " A Report-Only policy records violations but does not block them.";
    checks.push(cspFinding("Enforced response policy", "missing", detail, "", "high",
      "Serve an enforced Content-Security-Policy HTTP response header. Start with the suggested policy and tailor sources before deployment."));
    perPolicy = [auditOneCspPolicy({}, final)];
  } else {
    const parsed = policies.map(parseCspPolicy);
    directives = parsed[0].directives;
    let https = false;
    try { https = new URL(final).protocol === "https:"; } catch (_) { /* false */ }
    // A pasted header (final == "") has no delivery context: the policy's
    // presence is what matters, not whether the page is served over HTTPS.
    const deliveryOk = !final || https;
    const found = final
      ? "Found " + policies.length + " enforced CSP response " +
        (policies.length === 1 ? "policy." : "policies. Multiple policies combine restrictively.")
      : "Found " + policies.length + " enforced polic" +
        (policies.length === 1 ? "y in the pasted header."
          : "ies in the pasted header. Multiple policies combine restrictively.");
    checks.push(cspFinding("Enforced response policy", deliveryOk ? "ok" : "weak",
      found,
      policy.slice(0, 500), deliveryOk ? "pass" : "high",
      deliveryOk ? "" : "Serve the page and its CSP over HTTPS so the policy cannot be stripped in transit."));
    const duplicates = Array.from(new Set(parsed.flatMap((item) => item.duplicates))).sort();
    if (duplicates.length) {
      checks.push(cspFinding("Policy syntax", "weak",
        "Duplicate directives found; browsers use the first occurrence and ignore later ones: " +
        duplicates.join(", ") + ".", duplicates.join(", "), "medium",
        "Remove duplicate directives and merge intended source lists into the first occurrence."));
    } else {
      checks.push(cspFinding("Policy syntax", "ok", "No duplicate directives were found.", "", "pass"));
    }
    perPolicy = parsed.map((item) => auditOneCspPolicy(item.directives, final));
  }
  checks.push.apply(checks, combineCspPolicyChecks(perPolicy));

  if (reportOnly) {
    checks.push(cspFinding("Report-only policy", "info",
      "A Report-Only policy is present. It reports violations but does not enforce restrictions.",
      reportOnly.slice(0, 500), "info"));
  }
  let reporting = null;
  let reportingName = "";
  if (directives["report-to"] && directives["report-to"].length) {
    reporting = directives["report-to"];
    reportingName = "report-to";
  } else if (directives["report-uri"] && directives["report-uri"].length) {
    reporting = directives["report-uri"];
    reportingName = "report-uri";
  }
  if (reporting) {
    checks.push(cspFinding("Violation reporting", "ok",
      "The policy declares a violation reporting destination. Confirm the endpoint is monitored and does not receive sensitive URL data.",
      reportingName + " " + reporting.join(" "), "pass"));
  } else {
    checks.push(cspFinding("Violation reporting", "info",
      "No CSP reporting destination is configured. Reporting is optional but helps detect breakage and attacks.",
      "", "info"));
  }

  const issueOrder = { low: 1, medium: 2, high: 3 };
  const worst = checks.reduce((level, item) => {
    if (!["missing", "weak", "error"].includes(item.status)) return level;
    return Math.max(level, issueOrder[item.severity] || 0);
  }, 0);
  const risk = worst >= 3 ? "high" : worst === 2 ? "medium" : "low";
  const actionable = checks.filter((item) => ["missing", "weak", "error"].includes(item.status)).length;
  let summary = "";
  if (risk === "high") {
    summary = "High-risk CSP gaps found (" + actionable + " actionable finding" +
      (actionable === 1 ? "" : "s") + "). Prioritize script execution and policy delivery.";
  } else if (risk === "medium") {
    summary = "CSP is enforced but has " + actionable + " hardening gap" +
      (actionable === 1 ? "" : "s") + ". Review the findings before relying on it for XSS defense-in-depth.";
  } else {
    summary = "No obvious exploitable CSP source pattern was found. Validate the policy in report-only mode against real application flows before tightening it further.";
  }
  const interesting = {};
  ["content-security-policy", "content-security-policy-report-only"].forEach((key) => {
    if (Object.prototype.hasOwnProperty.call(normalized, key)) interesting[key] = normalized[key];
  });
  const score = cspScore(checks);
  return {
    url: url,
    final_url: final,
    status_code: status,
    checks: checks,
    risk: risk,
    score: score,
    grade: gradeLetter(score),
    summary: summary,
    policy: policy,
    report_only_policy: reportOnly,
    directives: directives,
    suggested_policy: CSP_SUGGESTED_POLICY,
    headers: interesting,
    _source: source || "live"
  };
}

/* A pasted CSP header is graded entirely locally — no target is contacted.
   Mirrors ``grade_csp_from_header`` in csp_checker.py. */
/* Mirror of split_pasted_header_fields() in csp_checker.py. A field copied
   from a proxy/devtools dump is often wrapped, so a labelled line may be
   followed by continuation lines with no label, and a genuinely repeated
   field must stay a second policy. Treating every line as its own policy made
   one wrapped header report as "2 enforced policies" and pushed a stray
   "Content-Security-Policy:" label into the directive parser. */
const CSP_PASTED_FIELD_RE = /^(content-security-policy(?:-report-only)?)\s*:\s*(.*)$/i;

/* Mirror of KNOWN_CSP_DIRECTIVES in csp_checker.py. Only answers "is this text
   a CSP at all?" — an unrecognised directive inside a real policy is graded
   normally, because browsers ignore directives they do not implement. */
const KNOWN_CSP_DIRECTIVES = new Set([
  "base-uri", "block-all-mixed-content", "child-src", "connect-src",
  "default-src", "fenced-frame-src", "font-src", "form-action",
  "frame-ancestors", "frame-src", "img-src", "manifest-src", "media-src",
  "navigate-to", "object-src", "plugin-types", "prefetch-src", "referrer",
  "report-to", "report-uri", "require-sri-for", "require-trusted-types-for",
  "sandbox", "script-src", "script-src-attr", "script-src-elem",
  "style-src", "style-src-attr", "style-src-elem", "trusted-types",
  "upgrade-insecure-requests", "worker-src"
]);

function looksLikeCspPolicy(value) {
  // Strip the header name first: a report-only field is only ever labelled
  // ("Content-Security-Policy-Report-Only: …"), and the label itself is not a
  // directive, so testing the raw text rejected every report-only paste.
  const lines = String(value || "").replace(/\r/g, "").split(";")
    .reduce((acc, chunk) => acc.concat(chunk.split("\n")), []);
  return lines.some((line) => {
    let segment = line.trim();
    const labelled = CSP_PASTED_FIELD_RE.exec(segment);
    if (labelled) segment = labelled[2].trim();
    const tokens = segment.split(/\s+/).filter(Boolean);
    return tokens.length > 0 && KNOWN_CSP_DIRECTIVES.has(tokens[0].toLowerCase());
  });
}

function splitPastedCspFields(raw) {
  const fields = [];
  String(raw == null ? "" : raw).replace(/\r\n/g, "\n").replace(/\r/g, "\n")
    .split("\n").forEach((rawLine) => {
      const line = rawLine.trim();
      if (!line) return;
      const m = CSP_PASTED_FIELD_RE.exec(line);
      if (m) fields.push({ name: m[1].toLowerCase(), parts: [m[2].trim()] });
      else if (fields.length) fields[fields.length - 1].parts.push(line);
      else fields.push({ name: "content-security-policy", parts: [line] });
    });
  const headers = {};
  fields.forEach((field) => {
    const body = field.parts.filter(Boolean).join(" ");
    headers[field.name] = Object.prototype.hasOwnProperty.call(headers, field.name)
      ? headers[field.name] + "\n" + body
      : body;
  });
  return headers;
}

function gradeCspFromHeader(raw) {
  const headers = splitPastedCspFields(raw);
  if (!Object.keys(headers).length) headers["content-security-policy"] = "";
  const result = gradeCspFromMap("", null, "", headers, "pasted");
  result._pasted = true;
  return result;
}

/* ---------- Clickjacking scoring ---------------------------------------- */

function assessXfo(value) {
  if (!value) {
    return { name: "X-Frame-Options", status: "missing", detail: "Header not present. Browsers may allow framing unless CSP frame-ancestors is set.", evidence: "" };
  }
  const raw = value.trim();
  const token = raw.split(",")[0].trim().toUpperCase();
  if (token === "DENY") {
    return { name: "X-Frame-Options", status: "protected", detail: "DENY blocks framing from any origin, including the site itself.", evidence: raw };
  }
  if (token === "SAMEORIGIN") {
    return { name: "X-Frame-Options", status: "protected", detail: "SAMEORIGIN allows framing only by the same origin.", evidence: raw };
  }
  if (token.indexOf("ALLOW-FROM") === 0) {
    return { name: "X-Frame-Options", status: "weak", detail: "ALLOW-FROM is obsolete and ignored by modern browsers. Use CSP frame-ancestors.", evidence: raw };
  }
  return { name: "X-Frame-Options", status: "weak", detail: "Unrecognized X-Frame-Options value; treat as ineffective.", evidence: raw };
}

/* CSP3: the first declaration of a directive in one policy wins; repeats are
   ignored. Keep that separate from parseCsp(), which keeps the last value and
   is fine for headers-level checks but can silently flip a framing verdict. */
function firstDirectiveValues(policy, name) {
  const parts = String(policy || "").replace(/[\r\n]+/g, ";").split(";");
  for (let i = 0; i < parts.length; i++) {
    const tokens = parts[i].trim().split(/\s+/).filter(Boolean);
    if (tokens.length && tokens[0].toLowerCase() === name) {
      return tokens.slice(1).map((t) => t.toLowerCase());
    }
  }
  return null;
}

function duplicateDirective(policy, name) {
  let seen = 0;
  const parts = String(policy || "").replace(/[\r\n]+/g, ";").split(";");
  for (let i = 0; i < parts.length; i++) {
    const tokens = parts[i].trim().split(/\s+/).filter(Boolean);
    if (tokens.length && tokens[0].toLowerCase() === name) {
      seen += 1;
      if (seen > 1) return true;
    }
  }
  return false;
}

/* True when a frame-ancestors source matches any origin at all. `*` is the
   obvious one; `https:`, `https://*` and `host:*` are CSP3 wildcards that look
   like an allowlist but are just as open for framing. */
function frameAncestorsAnyOrigin(sources) {
  return (sources || []).some((raw) => {
    const source = String(raw || "").trim().toLowerCase();
    if (!source || source === "'none'") return false;
    if (source === "*") return true;
    if (/^[a-z][a-z0-9+.-]*:$/.test(source)) return true;          // https:
    if (/^([a-z][a-z0-9+.-]*:)?\/\/\*/.test(source)) return true;  // https://*
    if (/:\*$/.test(source)) return true;                           // host:*
    return false;
  });
}

function assessFrameAncestors(cspValue) {
  if (!cspValue) {
    return { name: "CSP frame-ancestors", status: "missing", detail: "No Content-Security-Policy header. frame-ancestors is the modern clickjacking control.", evidence: "" };
  }
  const policies = cspValue.split("\n").map((p) => p.trim()).filter(Boolean);
  const list = policies.length ? policies : [cspValue];
  let hasProtected = false, hasWeak = false;
  let weakEv = "", protEv = "";
  let duplicates = false;
  for (const policy of list) {
    const sources = firstDirectiveValues(policy, "frame-ancestors");
    if (sources === null) continue;
    if (duplicateDirective(policy, "frame-ancestors")) duplicates = true;
    const ev = "frame-ancestors " + sources.join(" ");
    // An empty source list matches no ancestor (CSP3 6.7.2.7 step 2), so it
    // fails closed — but it is usually a truncated or templated header, so the
    // evidence must show that nothing was listed rather than a blank value.
    if (!sources.length) { hasProtected = true; protEv = "frame-ancestors (empty source list)"; }
    else if (sources.length === 1 && sources[0] === "'none'") { hasProtected = true; protEv = ev; }
    else if (sources.length === 1 && sources[0] === "'self'") { hasProtected = true; protEv = ev; }
    else if (sources.indexOf("'none'") !== -1) { hasWeak = true; weakEv = ev; }
    else if (frameAncestorsAnyOrigin(sources)) { hasWeak = true; weakEv = ev; }
    else { hasProtected = true; protEv = ev; }
  }
  const duplicateSuffix = duplicates
    ? " This policy declares frame-ancestors more than once; browsers enforce the first declaration and ignore the rest — remove the duplicate so the intent is unambiguous."
    : "";
  if (hasProtected) {
    let detail = "frame-ancestors allowlist is set. Confirm every listed origin is trusted.";
    if (protEv === "frame-ancestors 'none'") detail = "frame-ancestors 'none' forbids all framing (strongest modern control).";
    else if (protEv === "frame-ancestors 'self'") detail = "frame-ancestors 'self' allows only same-origin frames.";
    else if (protEv === "frame-ancestors (empty source list)") detail =
      "frame-ancestors has no source expressions. Browsers treat an empty source list as no " +
      "match for any ancestor (the same effect as 'none'), so framing fails closed - but " +
      "confirm the empty value was intended: a dropped list or a stray trailing semicolon " +
      "produces exactly this header.";
    return { name: "CSP frame-ancestors", status: "protected", detail: detail + duplicateSuffix, evidence: protEv || cspValue.slice(0, 300) };
  }
  if (hasWeak) {
    const sourceList = weakEv.replace(/^frame-ancestors\s*/, "").trim();
    const detail = sourceList === "*"
      ? "frame-ancestors * allows any origin to frame the page."
      : "frame-ancestors " + sourceList + " matches any origin with that scheme, host wildcard or port — CSP3 treats it as effectively open, so any site can frame the page.";
    return { name: "CSP frame-ancestors", status: "weak", detail: detail + duplicateSuffix, evidence: weakEv };
  }
  return { name: "CSP frame-ancestors", status: "missing", detail: "CSP is present but frame-ancestors is not set. Other CSP directives do not stop framing.", evidence: cspValue.slice(0, 300) };
}

function duplicateFrameAncestorsNote(cspValue) {
  if (!cspValue) return null;
  const policies = cspValue.split("\n").map((p) => p.trim()).filter(Boolean);
  for (const policy of policies) {
    if (duplicateDirective(policy, "frame-ancestors")) {
      return {
        name: "CSP duplicate directive", status: "info",
        detail: "frame-ancestors is declared more than once in the same policy. Browsers enforce the first declaration and ignore later ones, so the effective framing rule is not the one written last.",
        evidence: cspValue.slice(0, 300)
      };
    }
  }
  return null;
}

function scoreClickjacking(findings) {
  const xfo = findings.filter((f) => f.name === "X-Frame-Options")[0];
  const csp = findings.filter((f) => f.name === "CSP frame-ancestors")[0];
  const xfoOk = xfo && xfo.status === "protected";
  const cspOk = csp && csp.status === "protected";
  const cspWeak = csp && csp.status === "weak";
  if (cspWeak) {
    return ["high", "frame-ancestors is too permissive (e.g. *). Modern browsers honour CSP over X-Frame-Options, so the page can be framed by untrusted origins."];
  }
  if (cspOk) return ["low", "Modern CSP frame-ancestors is in force. Residual risk is low for standard browsers."];
  if (xfoOk) {
    return ["low", "Framing is prevented by X-Frame-Options in current browsers. Add CSP frame-ancestors as modern defense-in-depth, but its absence does not make this protected response a medium-risk outcome."];
  }
  return ["high", "No effective framing protection detected. The page is likely clickjackable."];
}

function gradeClickjackingFromMap(url, status, finalUrl, headers, source) {
  headers = headers || {};
  if (status != null && status >= 400) {
    const msg = "HTTP status " + status + " received — framing protections cannot be assessed from an error or rate-limited response.";
    const findings = [{ name: "HTTP status", status: "info", detail: msg, evidence: "HTTP " + status }];
    return {
      url: url,
      final_url: finalUrl || url,
      status_code: status,
      findings: findings,
      risk: "unknown",
      summary: msg,
      headers: {},
      _source: source || "live"
    };
  }
  // Clickjacking is specifically about framing — keep the findings to the two
  // framing controls, mirroring the Python engine. (Transport, cookies and
  // Permissions-Policy live in the Security Headers tool.)
  const findings = [
    assessXfo(headers["x-frame-options"]),
    assessFrameAncestors(headers["content-security-policy"])
  ];
  const duplicateNote = duplicateFrameAncestorsNote(headers["content-security-policy"]);
  if (duplicateNote) findings.push(duplicateNote);
  const scored = scoreClickjacking(findings);
  return {
    url: url,
    final_url: finalUrl || url,
    status_code: status,
    findings: findings,
    risk: scored[0],
    summary: scored[1],
    headers: interestingHeaders(headers),
    _source: source || "live"
  };
}

/* ---------- Header lookup (Python first, then live relays) -------------- */

function parseRawHeaderDump(text) {
  const headers = {};
  let status = null;
  String(text || "").split(/\r?\n/).forEach((line) => {
    const st = /^HTTP\/\S+\s+(\d+)/i.exec(line);
    if (st) {
      status = parseInt(st[1], 10);
      return;
    }
    const m = /^([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:\s*(.*)$/.exec(line);
    if (!m) return;
    const k = m[1].toLowerCase();
    const repeatable = k === "set-cookie" || k === "content-security-policy" ||
      k === "content-security-policy-report-only";
    if (repeatable && headers[k]) headers[k] += "\n" + m[2];
    else headers[k] = m[2];
  });
  return { status_code: status, headers: headers };
}

function dumpLooksLikeHeaders(parsed) {
  if (!parsed || !parsed.headers) return false;
  const keys = Object.keys(parsed.headers);
  if (!keys.length) return false;
  return keys.some((k) =>
    k === "content-security-policy" || k === "x-frame-options" ||
    k === "strict-transport-security" || k === "x-content-type-options" ||
    k === "content-type" || k === "server" || k === "cache-control" ||
    k === "referrer-policy" || k.indexOf("access-control") === 0
  );
}

async function fetchText(href, ms) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms || 10000);
  try {
    const res = await fetch(href, { signal: ctrl.signal, cache: "no-store" });
    if (!res.ok) return "";
    return await res.text();
  } catch (_) {
    return "";
  } finally {
    clearTimeout(t);
  }
}

/* ---------- Header lookup cache (dedupe + TTL) -------------------------- */
/* Concurrent scans of the same URL (the hub suite runs every tool at once)
   share one lookup, and repeat scans reuse a 10-minute local cache —
   so public relays are hit far less often and rate limits rarely bite. */

const HEADER_CACHE_KEY = "cb-header-lookup-v1";
const HEADER_CACHE_TTL = 10 * 60 * 1000;

const headerLookupInFlight = new Map();

function headerCacheGet(url) {
  try {
    const raw = localStorage.getItem(HEADER_CACHE_KEY);
    if (!raw) return null;
    const map = JSON.parse(raw);
    const entry = map[url];
    if (!entry || !entry.at || !entry.value) return null;
    if (Date.now() - entry.at > HEADER_CACHE_TTL) return null;
    return entry.value;
  } catch (_) { return null; }
}

function headerCachePut(url, value) {
  try {
    const map = JSON.parse(localStorage.getItem(HEADER_CACHE_KEY) || "{}");
    const now = Date.now();
    Object.keys(map).forEach((k) => {
      if (!map[k].at || now - map[k].at > HEADER_CACHE_TTL) delete map[k];
    });
    map[url] = { at: now, value: value };
    localStorage.setItem(HEADER_CACHE_KEY, JSON.stringify(map));
  } catch (_) { /* private mode / quota — cache is best-effort */ }
}

async function lookupHeadersLive(url) {
  const cached = headerCacheGet(url);
  // A cached RELAY read is still relayed data: keep the relay source so the
  // report stays flagged `unverified` instead of claiming "this browser"
  // read the headers first-hand on the second scan within the TTL.
  if (cached) {
    return Object.assign({}, cached, {
      source: cached.source === "relay" ? "relay-cached" : "cache-lookup"
    });
  }
  if (headerLookupInFlight.has(url)) return headerLookupInFlight.get(url);
  const p = lookupHeadersRemote(url)
    .then((res) => {
      if (res) headerCachePut(url, res);
      return res;
    })
    .catch(() => null)
    .finally(() => { headerLookupInFlight.delete(url); });
  headerLookupInFlight.set(url, p);
  return p;
}

/* ---------- Third-party relay disclosure -------------------------------
   On GitHub Pages with no API_BASE configured, header reads are proxied by
   public services. That discloses the target URL — and the tester's IP — to
   operators outside the engagement, which many VAPT NDAs prohibit. So:
   ask first, send the hostname rather than the full URL by default, and
   label anything they return as unverified. */

const RELAY_HOSTS = ["hackertarget.com", "allorigins.win", "corsproxy.io", "codetabs.com"];
const RELAY_CONSENT_KEY = "cb-relay-consent";
// Session-scoped on purpose: consent should not silently persist across days.
function relayConsent() {
  try { return sessionStorage.getItem(RELAY_CONSENT_KEY) || ""; } catch (_) { return ""; }
}
function setRelayConsent(mode) {
  try { sessionStorage.setItem(RELAY_CONSENT_KEY, mode); } catch (_) { /* ignore */ }
}
function relayAllowed() {
  const c = relayConsent();
  return c === "host" || c === "full";
}
// "host" (default) sends only the hostname; "full" sends path + query too.
function relaySendsFullUrl() {
  return relayConsent() === "full";
}

// A direct cross-origin fetch involves no third party — the analyst's own
// browser talks to the target. Always worth trying first; it only succeeds
// when the target sends permissive CORS, but when it does the result is
// first-hand rather than relayed.
async function lookupHeadersDirect(url) {
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 8000);
    const res = await fetch(url, { mode: "cors", credentials: "omit", cache: "no-store", signal: ctrl.signal });
    clearTimeout(t);
    const headers = {};
    res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    if (Object.keys(headers).length) {
      return { status_code: res.status, headers: headers, source: "browser", final_url: res.url || url };
    }
  } catch (_) { /* CORS blocked — expected for most targets */ }
  return null;
}

async function lookupHeadersRemote(url) {
  const direct = await lookupHeadersDirect(url);
  if (direct) return direct;
  if (!relayAllowed()) return null;
  const encoded = encodeURIComponent(url);
  let host = "";
  try { host = new URL(url).hostname; } catch (_) { /* ignore */ }
  const ht = "https://api.hackertarget.com/httpheaders/?q=";
  // Host-only probes go first: most header checks are origin-level, and the
  // path/query is the part most likely to carry tokens or tenant IDs.
  const hostProbes = host ? [
    ht + encodeURIComponent(host),
    "https://api.allorigins.win/raw?url=" + encodeURIComponent(ht + host),
    "https://corsproxy.io/?url=" + encodeURIComponent(ht + host),
    "https://api.codetabs.com/v1/proxy?quest=" + encodeURIComponent(ht + host)
  ] : [];
  const fullProbes = relaySendsFullUrl() ? [
    ht + encoded,
    "https://api.allorigins.win/raw?url=" + encodeURIComponent(ht + url),
    "https://corsproxy.io/?url=" + encodeURIComponent(ht + url),
    "https://api.codetabs.com/v1/proxy?quest=" + encodeURIComponent(ht + url)
  ] : [];
  const probes = hostProbes.concat(fullProbes).filter(Boolean);

  for (let i = 0; i < probes.length; i++) {
    const text = await fetchText(probes[i], 12000);
    if (!text || /error|rate limit|api count/i.test(text) && text.length < 80) continue;
    let body = text;
    try {
      const json = JSON.parse(text);
      if (json && typeof json.contents === "string") body = json.contents;
    } catch (_) { /* plain text */ }
    const parsed = parseRawHeaderDump(body);
    if (dumpLooksLikeHeaders(parsed)) {
      return { status_code: parsed.status_code, headers: parsed.headers, source: "relay" };
    }
  }

  return null;
}

async function gradeHeadersLive(url) {
  const looked = await lookupHeadersLive(url);
  if (!looked) {
    return {
      url: url, final_url: url, status_code: null,
      checks: [check("request", "error", "Could not read response headers from this hosted page. The target may be unreachable, the lookup may have been declined or rate-limited, or the Python engine is offline.", "", 0)],
      // Nothing was measured: no score, no letter. The sibling graders
      // (CSP, CORS, clickjacking) already omit a grade on this path; this one
      // used to return 0/"F", so the page and the exports reported a graded
      // zero for a lookup that never happened.
      score: null, grade: "", risk: "unknown",
      summary: "No header data. The target may be unreachable, the lookup may have been declined or rate-limited, or its headers are blocked. Run python3 server.py for a same-origin scan, or retry.",
      headers: {}, _source: "none"
    };
  }
  return gradeHeadersFromMap(url, looked.status_code, looked.final_url || url, looked.headers, looked.source);
}

async function gradeCspLive(url) {
  const looked = await lookupHeadersLive(url);
  if (!looked) {
    return {
      url: url, final_url: url, status_code: null,
      checks: [cspFinding("request", "error", "Could not read CSP response headers from this hosted page. The target may be unreachable, the lookup may have been declined or rate-limited, or the Python engine is offline.", "", "high")],
      risk: "unknown",
      summary: "No CSP header data. Run python3 server.py for a same-origin scan, or retry.",
      policy: "", report_only_policy: "", directives: {},
      suggested_policy: CSP_SUGGESTED_POLICY, headers: {}, _source: "none"
    };
  }
  return gradeCspFromMap(
    url,
    looked.status_code,
    looked.final_url || url,
    looked.headers,
    looked.source
  );
}

async function gradeClickjackingLive(url) {
  const looked = await lookupHeadersLive(url);
  if (!looked) {
    return {
      url: url, final_url: url, status_code: null,
      findings: [{
        name: "Frame test",
        status: "info",
        detail: "Visual proof only. Header values were not available from this host — if the real UI is visible in the frame, treat the page as clickjackable.",
        evidence: ""
      }],
      risk: "unknown",
      summary: "If you can see the real site in the frame, it is clickjackable in this browser.",
      headers: {},
      _source: "browser"
    };
  }
  return gradeClickjackingFromMap(url, looked.status_code, looked.final_url || url, looked.headers, looked.source);
}

function browserCorsRisk(acao, acac, origin) {
  const credentials = String(acac || "").trim().toLowerCase() === "true";
  // A concrete echo plus credentials is suspicious evidence, not two-origin
  // proof; never call it PASS from the hosted single-origin fallback.
  if (acao === origin && origin && origin !== "null" && credentials) return "medium";
  // A null-origin browser context is uncommon, but when present it can observe
  // the explicit null bypass just like the Python probe.
  if (acao === "null" && origin === "null") return credentials ? "high" : "medium";
  // Wildcard + credentials is a broken configuration, not an exposure: Fetch's
  // CORS check refuses ACAO: * for a credentialed request, so the browser never
  // shows that response. MEDIUM, and never treated as a pass. A concrete echo
  // stays MEDIUM too — the single-origin probe cannot tell an allowlist entry
  // from a reflection, so only server.py's two-origin probe may say HIGH.
  return acao === "*" && credentials ? "medium" : "low";
}

async function probeCorsLive(url, opts) {
  const origin = (window.location && window.location.origin) || "null";
  const selectedMethods = (opts && opts.methods && opts.methods.length) ? opts.methods.map((m) => String(m).toUpperCase()) : ["GET"];
  // Ensure GET baseline
  const methods = selectedMethods.indexOf("GET") === -1 ? ["GET"].concat(selectedMethods) : selectedMethods;
  // Preflight cannot be simulated in browser JS: we cannot forge Origin,
  // cannot set Access-Control-Request-Method/Headers, and cannot inspect
  // the browser's automatic preflight response.
  const requestedPreflight = (opts && opts.preflight && opts.preflight.length) ? opts.preflight : [];
  const requestedPreflightHeaders = (opts && opts.preflight_headers && opts.preflight_headers.length) ? opts.preflight_headers : [];
  const allChecks = [];
  const methodResults = [];
  const tested = [];
  const unassessed = [];
  let maxRisk = "low";
  const riskOrder = { low: 0, medium: 1, high: 2 };
  function updateMax(r) { if ((riskOrder[r]||0) > (riskOrder[maxRisk]||0)) maxRisk = r; }

  for (const method of methods) {
    // Browser can attempt GET/HEAD/direct OPTIONS where CORS permits.
    // POST is not automatically sent (state mutating).
    const canAttempt = method === "GET" || method === "HEAD" || method === "OPTIONS";
    if (!canAttempt) {
      const c = check(method + ": CORS probe", "info", method + " was not attempted in the browser — use server.py for authorized testing of this method.", "Browser limits: only GET/HEAD/OPTIONS attempted directly", 0);
      methodResults.push({ method: method, kind: "direct", status_code: null, risk: "unknown", checks: [c], headers: {}, origins: [origin], unassessed: true, reason: "browser limit" });
      unassessed.push(method);
      allChecks.push(c);
      continue;
    }
    let res = null;
    let status = null;
    let acao = null, acac = null, vary = "";
    try {
      // For HEAD/OPTIONS, use fetch with that method; the browser will add Origin automatically.
      res = await fetch(url, { method: method, mode: "cors", credentials: "omit", cache: "no-store" });
      status = res.status;
      acao = res.headers.get("access-control-allow-origin");
      acac = res.headers.get("access-control-allow-credentials");
      vary = res.headers.get("vary") || "";
    } catch (err) {
      // A thrown fetch cannot distinguish "CORS refused the read" from
      // "the request never left" (offline, DNS, TLS). Reporting that as `ok`
      // / tested let a completely dead probe produce a green PASS; the honest
      // answer is that nothing was measured.
      const detail = String(err && err.message ? err.message : err);
      const c = check(method + ": Fetch result", "info",
        "The browser did not return a readable response for " + method +
        ". That is either a CORS refusal or a failed request — from JavaScript alone the two are indistinguishable, so " + method + " was not assessed.",
        detail || "no response", 0);
      methodResults.push({ method: method, kind: "direct", status_code: null, risk: "unknown",
        checks: [c], headers: {}, origins: [origin], unassessed: true, reason: "no readable response" });
      unassessed.push(method);
      allChecks.push(c);
      continue;
    }
    // Handle unsupported method (405/501) — browser may still get response if CORS allows reading
    if (status === 405 || status === 501) {
      const c = check(method + ": CORS probe", "info", method + " not supported by endpoint (HTTP " + status + ") — CORS for " + method + " was not assessed.", "HTTP " + status, 0);
      methodResults.push({ method: method, kind: "direct", status_code: status, risk: "unknown", checks: [c], headers: { "access-control-allow-origin": acao || "", "vary": vary }, origins: [origin], unassessed: true, reason: "HTTP " + status });
      unassessed.push(method);
      allChecks.push(c);
      continue;
    }
    const checks = [];
    const credentials = String(acac || "").trim().toLowerCase() === "true";
    const concreteReflection = acao === origin && origin !== "null" && credentials;
    const nullReflection = acao === "null" && origin === "null";
    const label = method === "GET" ? null : method;
    const prefix = label ? label + ": " : "";
    // `acao === "null"` used to fall into the wildcard branch below and was
    // reported as "Any website can read this resource … Fine only for fully
    // public data" — the inverse of the finding. Check it first.
    if (nullReflection) {
      checks.push(check(prefix + "Access-Control-Allow-Origin: null", "weak", "This null-origin browser context was allowed via " + method + ". Opaque origins must not be trusted.", "ACAO: null", 0));
    } else if (!acao) {
      checks.push(check(prefix + "Access-Control-Allow-Origin", "ok", "This origin cannot read the response via " + method + ". Restrictive and safe.", "ACAO: (absent)", 0));
    } else if (acao === "*") {
      checks.push(check(prefix + "Access-Control-Allow-Origin", "info", "Any website can read this resource via " + method + ". Fine only for fully public data.", "ACAO: *", 0));
    } else if (concreteReflection) {
      checks.push(check(prefix + "Access-Control-Allow-Origin", "weak", "This concrete browser Origin was echoed with credentials via " + method + ". Single-origin probe — arbitrary reflection cannot be ruled out; run python3 server.py for two-origin/null/preflight proof.", "ACAO: " + acao + "   ACAC: true", 0));
    } else {
      checks.push(check(prefix + "Access-Control-Allow-Origin", "info", "This origin is allowed via " + method + ". Confirm it is an intentional allowlist, not a reflection of every caller. A second-origin reflection proof needs the Python engine.", "ACAO: " + acao, 0));
    }
    if (credentials) checks.push(check(prefix + "Allow-Credentials", "info", "The server is willing to allow credentials for CORS reads via " + method + ".", "ACAC: " + acac, 0));
    if (acao && acao !== "*" && !/origin/i.test(vary)) checks.push(check(prefix + "Vary: Origin", "weak", "Origin-specific CORS headers via " + method + " without Vary: Origin. Shared caches may reuse one caller’s policy.", "Vary: " + (vary || "(absent)"), 0));
    else if (/origin/i.test(vary)) checks.push(check(prefix + "Vary: Origin", "ok", "Cached responses via " + method + " are partitioned by caller origin.", "Vary: " + vary, 0));
    const risk = browserCorsRisk(acao, acac, origin);
    methodResults.push({ method: method, kind: "direct", status_code: status, risk: risk, checks: checks, headers: { "access-control-allow-origin": acao || "", "access-control-allow-credentials": acac || "", "vary": vary || "" }, origins: [origin], unassessed: false });
    tested.push(method);
    for (const c of checks) allChecks.push(c);
    updateMax(risk);
  }

  // Preflight cannot be probed from browser JS
  for (const pre of requestedPreflight) {
    const label = "Preflight " + pre;
    const c = check(label + ": CORS probe", "info", "Preflight for " + pre + " cannot be probed from browser JS — it cannot set Access-Control-Request-Method/Headers or inspect the browser's automatic preflight response. Run python3 server.py for two-origin/null/preflight proof.", "Browser limit: use server.py", 0);
    methodResults.push({ method: "OPTIONS", kind: "preflight", request_method: pre, request_headers: requestedPreflightHeaders, status_code: null, risk: "unknown", checks: [c], headers: {}, origins: [origin], unassessed: true, reason: "browser limit" });
    unassessed.push("preflight:" + pre);
    allChecks.push(c);
  }

  // Determine overall summary with method awareness and browser limits
  let summary = "";
  // Nothing measured is not a pass. A hosted probe whose fetch is blocked
  // from JavaScript cannot tell a CORS refusal from a dead network, so the
  // only honest headline is "not assessed".
  let overallRisk = tested.length ? maxRisk : "unassessed";
  // Ensure single-origin concrete reflection with credentials never reads PASS
  // browserCorsRisk already returns medium for that case, so PASS (low) will not happen when reflected with creds.
  if (overallRisk === "high") {
    const risky = methodResults.filter((r) => r.risk === "high" && !r.unassessed).map((r) => r.method === "OPTIONS" && r.kind === "preflight" ? "preflight " + r.request_method : r.method);
    summary = "High-risk CORS behavior observed for " + risky.join(", ") + " — reflected Origin + credentials (single-origin probe). Run python3 server.py for two-origin confirmation.";
  } else if (overallRisk === "medium") {
    const risky = methodResults.filter((r) => r.risk === "medium" && !r.unassessed).map((r) => r.method);
    summary = "Medium-risk CORS behavior observed for " + risky.join(", ") + " — reflection or wildcard with credentials (single-origin probe).";
  } else {
    if (tested.length === 1 && tested[0] === "GET" && requestedPreflight.length === 0 && methods.length === 1) {
      summary = "No risky CORS behavior observed for GET via single-origin browser probe. Coverage: GET only; other methods and preflight were not tested in this browser probe — run python3 server.py for two-origin/null/preflight proof.";
    } else if (!tested.length) {
      summary = "No CORS probe could be assessed in this browser: the requests either failed or " +
        "the browser refused to expose the response, and JavaScript cannot tell those apart. " +
        "Run python3 server.py for a measured result.";
    } else {
      summary = "No risky CORS behavior observed for tested methods (" + tested.join(", ") + ") via single-origin browser probe.";
    }
  }
  // Append browser limits note if any unassessed
  if (unassessed.length) {
    summary += " Unassessed in browser: " + unassessed.join(", ") + " — server.py is required for two-origin/null/preflight proof.";
  }
  // If only browser, explicitly say so
  summary += " Browser limits: cannot forge Origin, cannot set Access-Control-Request-Method/Headers, cannot inspect automatic preflight.";

  // For compatibility, set origins_tested to single origin
  const finalUrl = methodResults.length && methodResults[0].headers ? url : url;
  return {
    url: url, final_url: finalUrl, status_code: methodResults.find((r) => r.status_code != null)?.status_code ?? null,
    checks: allChecks,
    risk: overallRisk,
    summary: summary,
    headers: methodResults.find((r) => r.headers && r.headers["access-control-allow-origin"])?.headers || {},
    origins_tested: [origin],
    methods: methods,
    preflight_methods: requestedPreflight,
    preflight_headers: requestedPreflightHeaders,
    tested_methods: tested,
    unassessed_methods: unassessed,
    method_results: methodResults,
    coverage: methodResults,
    _source: "browser"
  };
}

/* ---------- DNS & Domain Security Analyzer engine ----------------------
   Faithful port of dns_security.py's scoring over the same `records` /
   `statuses` shape. On GitHub Pages (no Python engine) records come from
   Google Public DNS (DNS-over-HTTPS) after the relay consent gate; with
   server.py / api/ reachable the Python engine is authoritative. */

const DNS_WEIGHTS = {
  "DMARC": 20, "SPF": 15, "DKIM": 10, "DNSSEC": 10, "Name servers": 10, "CAA": 5
};
const DNS_DKIM_SELECTORS = [
  "default", "google", "selector1", "selector2", "k1", "k2",
  "mail", "smtp", "dkim", "mandrill", "s1", "s2"
];

function dnsFinding(name, status, detail, evidence, deduction) {
  return { name: name, status: status, detail: detail, evidence: evidence || "", deduction: deduction || 0 };
}

function dnsStatusCodeName(code) {
  return ({ 0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED" }[code]) || ("RCODE" + code);
}

/* Mirror of _tag_starts_version() in dns_security.py: the version term needs a
   real boundary, otherwise "v=spf10 ..." would be accepted as SPF. RFC 7208 4.5:
   a record whose version is not spf1 is not an SPF record at all. */
function tagStartsVersion(text, version) {
  const lowered = String(text == null ? "" : text).trimStart().toLowerCase();
  if (lowered.indexOf(version) !== 0) return false;
  const rest = lowered.slice(version.length);
  return !rest.length || " \t\r\n;".indexOf(rest[0]) !== -1;
}

function dnsSpfRecords(records) {
  return (records.TXT || []).filter((t) => tagStartsVersion(t, "v=spf1"));
}

function dnsDmarcRecords(records) {
  return (records.DMARC || []).filter((t) => tagStartsVersion(t, "v=dmarc1"));
}

/* Mirror of dkim_selector_key() in dns_security.py. `v=DKIM1;` is optional
   (RFC 6376 3.6.1) and need not be the first tag; what makes a record usable
   is a non-empty `p=` — an empty one means the key is revoked. */
function dkimSelectorKey(value) {
  const tags = {};
  String(value || "").split(";").forEach((token) => {
    const trimmed = token.trim();
    const eq = trimmed.indexOf("=");
    if (eq === -1) return;
    const name = trimmed.slice(0, eq).trim().toLowerCase();
    // The first occurrence of a tag wins (RFC 6376).
    if (!Object.prototype.hasOwnProperty.call(tags, name)) tags[name] = trimmed.slice(eq + 1).trim();
  });
  if (Object.prototype.hasOwnProperty.call(tags, "v") && tags.v.toLowerCase() !== "dkim1") return null;
  return tags.p || null;
}

/* Returns [live keys, revoked selectors]. An empty p= is a revocation
   (RFC 6376 3.6.1), not an absent record — see _dkim_scan() in Python. */
function dnsDkimScan(records) {
  const found = [];
  const revoked = [];
  Object.keys(records || {}).forEach((key) => {
    if (key.indexOf("DKIM:") !== 0) return;
    const selector = key.slice(5);
    const values = records[key] || [];
    for (let i = 0; i < values.length; i++) {
      if (!dkimSelectorKey(values[i])) {
        if (revoked.indexOf(selector) === -1) revoked.push(selector);
        continue;
      }
      found.push([selector, values[i]]);
      break;
    }
  });
  return [found, revoked];
}


function dnsCaaProperties(records) {
  const parsed = [];
  (records.CAA || []).forEach((record) => {
    const match = String(record).trim().match(/^(\d+)\s+(\S+)\s+([\s\S]+)$/);
    if (!match) return;
    const flags = Number(match[1]);
    if (!Number.isInteger(flags) || flags < 0 || flags > 255) return;
    let value = match[3].trim();
    if (value.length >= 2 && value[0] === '"' && value[value.length - 1] === '"') {
      value = value.slice(1, -1);
    }
    parsed.push([flags, match[2].toLowerCase(), value]);
  });
  return parsed;
}

function dnsSpfQualifier(spf) {
  const terms = String(spf).toLowerCase().split(/\s+/);
  for (let i = terms.length - 1; i >= 0; i--) {
    if (["all", "+all", "-all", "~all", "?all"].indexOf(terms[i]) !== -1) return terms[i];
    if (/^[+~?-]all$/.test(terms[i])) return terms[i];
  }
  return "";
}

/* Mirror of _spf_redirect_target(): RFC 7208 6.1 hands the verdict to the
   target policy, so a redirect-only record needs no `all` of its own. */
function dnsSpfRedirectTarget(spf) {
  const terms = String(spf || "").toLowerCase().split(/\s+/);
  for (let i = 0; i < terms.length; i++) {
    if (terms[i].indexOf("redirect=") === 0) return terms[i].slice(9).trim();
  }
  return "";
}

function dnsSpfLookupCount(spf) {
  let count = 0;
  String(spf).toLowerCase().split(/\s+/).forEach((rawTerm) => {
    const term = rawTerm.replace(/^[+~?-]+/, "");
    if (term.indexOf("redirect=") === 0) {
      count++;
      return;
    }
    const mechanism = term.split(":", 1)[0].split("/", 1)[0];
    if (["a", "mx", "ptr"].indexOf(mechanism) !== -1) count++;
    else if (["include", "exists"].indexOf(mechanism) !== -1 && term.indexOf(":") !== -1) count++;
  });
  return count;
}

function dnsMxPairs(records) {
  return (records.MX || []).map((value) => {
    const parts = String(value).split(/\s+/);
    const pref = parseInt(parts[0], 10) || 0;
    const exchange = parts.slice(1).join(" ");
    return [pref, exchange];
  });
}

function dnsIsNullMx(pairs) {
  return !!pairs.length && pairs.every((p) => p[1] === "." || p[1] === "");
}

function gradeDnsFromRecords(domain, records, statuses, source) {
  records = records || {};
  statuses = statuses || {};
  const checks = [];
  const finish = (extra) => Object.assign({
    domain: domain, url: domain, status: "ok", records: records, statuses: statuses,
    checks: checks, score: 0, grade: "F", risk: "unknown", summary: "",
    _source: source || "browser"
  }, extra || {});

  if ((statuses.A || "NOERROR") === "NXDOMAIN") {
    const message = "NXDOMAIN — the domain does not exist. No security posture can be measured.";
    return finish({
      status: "error", grade: "—",
      checks: [dnsFinding("Domain resolution", "error", "NXDOMAIN — the domain does not exist in public DNS.", "DNS", 0)],
      risk: "unknown", summary: message, error: message
    });
  }

  const failedStatuses = Object.keys(statuses).filter((key) => {
    const value = String(statuses[key]).toUpperCase();
    return value !== "NOERROR" && value !== "NXDOMAIN";
  });
  if (failedStatuses.length) {
    const evidence = failedStatuses.sort().map((key) => key + ": " + statuses[key]).join("; ");
    const message = "DNS evidence is incomplete because one or more queries failed; no posture grade was assigned.";
    return finish({
      status: "error", grade: "—", risk: "unknown", summary: message, error: evidence,
      checks: [dnsFinding("DNS queries", "error", message, evidence, 0)]
    });
  }

  const hasWeb = !!(records.A && records.A.length) || !!(records.AAAA && records.AAAA.length) || !!(records.CNAME && records.CNAME.length);
  if (hasWeb) {
    const ips = ((records.A || []).slice(0, 4).concat((records.AAAA || []).slice(0, 4))).join(", ");
    checks.push(dnsFinding("Domain resolution", "ok", "The domain resolves to a web address (A/AAAA).", ips || "A/AAAA present", 0));
  } else {
    checks.push(dnsFinding("Domain resolution", "info", "No A/AAAA web address published — the domain may be mail-only or parked.", "DNS", 0));
  }

  const ns = records.NS || [];
  if (!ns.length) {
    checks.push(dnsFinding("Name servers", "missing", "No NS records returned — the domain has no published delegation.", "NS: (none)", DNS_WEIGHTS["Name servers"]));
  } else if (ns.length < 2) {
    checks.push(dnsFinding("Name servers", "weak", "A single authoritative name server — no redundancy if it fails.", "NS: " + ns.join(", "), 5));
  } else {
    checks.push(dnsFinding("Name servers", "ok", ns.length + " name servers published — delegation is redundant.", "NS: " + ns.slice(0, 6).join(", "), 0));
  }

  const ds = records.DS || [];
  const dnskey = records.DNSKEY || [];
  if (ds.length && dnskey.length) {
    checks.push(dnsFinding("DNSSEC", "ok", "DS is published at the parent and DNSKEY at the apex — delegation evidence for DNSSEC is present.", "DS: " + ds.slice(0, 3).join(", ") + "; DNSKEY: " + dnskey.slice(0, 3).join(", "), 0));
  } else if (ds.length) {
    checks.push(dnsFinding("DNSSEC", "weak", "DS is published at the parent, but no apex DNSKEY was returned — DNSSEC deployment evidence is incomplete.", "DS: " + ds.slice(0, 3).join(", "), DNS_WEIGHTS["DNSSEC"]));
  } else if (dnskey.length) {
    checks.push(dnsFinding("DNSSEC", "weak", "DNSKEY is published at the apex, but no parent DS was returned — the chain of trust is not established.", "DNSKEY: " + dnskey.slice(0, 3).join(", "), DNS_WEIGHTS["DNSSEC"]));
  } else {
    checks.push(dnsFinding("DNSSEC", "weak", "No DS or DNSKEY records — DNSSEC is not deployed for this zone.", "DNS", DNS_WEIGHTS["DNSSEC"]));
  }

  const mxPairs = dnsMxPairs(records);
  const nullMx = dnsIsNullMx(mxPairs);
  const receivesEmail = !!mxPairs.length && !nullMx;
  if (nullMx) {
    checks.push(dnsFinding("MX", "info", "Null MX (RFC 7505) — the domain explicitly does not accept email.", "MX: 0 .", 0));
  } else if (mxPairs.length) {
    checks.push(dnsFinding("MX", "ok", mxPairs.length + " mail exchanger(s) published — the domain receives email.", "MX: " + (records.MX || []).slice(0, 4).join(", "), 0));
  } else {
    checks.push(dnsFinding("MX", "info", "No MX records — the domain does not receive email, so the email checks below are informational only.", "MX: (none)", 0));
  }

  const spf = dnsSpfRecords(records);
  if (spf.length) {
    if (spf.length > 1) {
      checks.push(dnsFinding("SPF", "weak", "Multiple SPF records cause a PermError — publish exactly one SPF policy.", "SPF: " + spf.slice(0, 3).join(" | "), DNS_WEIGHTS["SPF"]));
    } else {
      const text = spf[0];
      const qualifier = dnsSpfQualifier(text);
      const lookups = dnsSpfLookupCount(text);
      if (qualifier === "+all") {
        checks.push(dnsFinding("SPF", "weak", "SPF ends in +all — any host is authorized to send as this domain.", text.slice(0, 180), DNS_WEIGHTS["SPF"]));
      } else if (lookups > 10) {
        checks.push(dnsFinding("SPF", "weak", "SPF exceeds the RFC 7208 limit of 10 DNS lookups (" + lookups + ") and can produce PermError.", text.slice(0, 180), DNS_WEIGHTS["SPF"]));
      } else if (qualifier === "?all") {
        checks.push(dnsFinding("SPF", "weak", "SPF ends in ?all (neutral) — permissive and easily spoofed; prefer -all.", text.slice(0, 180), 5));
      } else if (!qualifier) {
        const target = dnsSpfRedirectTarget(text);
        if (target) {
          // Same call as the Python engine: legal per RFC 7208 6.1, but the
          // redirect target is not followed, so it must not earn full credit.
          checks.push(dnsFinding("SPF", "weak", "SPF has no all mechanism of its own and delegates to redirect=" + target + " — the effective result comes from that policy, which this check does not follow. Confirm the target ends in -all.", text.slice(0, 180), 5));
        } else {
          checks.push(dnsFinding("SPF", "weak", "SPF has no all mechanism — unmatched senders receive a neutral result; prefer -all.", text.slice(0, 180), 5));
        }
      } else {
        checks.push(dnsFinding("SPF", "ok", "SPF present with a restrictive qualifier (" + qualifier + ").", text.slice(0, 180), 0));
      }
    }
  } else if (receivesEmail) {
    checks.push(dnsFinding("SPF", "missing", "Email is accepted (MX present) but no SPF record exists — the domain can be spoofed.", "SPF: (none)", DNS_WEIGHTS["SPF"]));
  } else {
    checks.push(dnsFinding("SPF", "info", "No SPF record — not required when the domain does not send or receive email.", "SPF: (none)", 0));
  }

  const dmarc = dnsDmarcRecords(records);
  if (dmarc.length) {
    if (dmarc.length > 1) {
      checks.push(dnsFinding("DMARC", "weak", "Multiple DMARC records are invalid — publish exactly one policy.", "DMARC: " + dmarc.slice(0, 2).join(" | "), DNS_WEIGHTS["DMARC"]));
    } else {
      const text = dmarc[0];
      const tags = {};
      const duplicateTags = [];
      String(text).toLowerCase().split(";").forEach((rawToken) => {
        const token = rawToken.trim();
        const split = token.indexOf("=");
        if (split === -1) return;
        const name = token.slice(0, split).trim();
        const value = token.slice(split + 1).trim();
        if (Object.prototype.hasOwnProperty.call(tags, name)) duplicateTags.push(name);
        tags[name] = value;
      });
      const policy = tags.p || "";
      const subdomainPolicy = tags.sp || "";
      const pctRaw = Object.prototype.hasOwnProperty.call(tags, "pct") ? tags.pct : "100";
      const pct = /^\d+$/.test(pctRaw) ? Number(pctRaw) : NaN;
      const pctValid = Number.isInteger(pct) && pct >= 0 && pct <= 100;
      if (duplicateTags.length) {
        checks.push(dnsFinding("DMARC", "weak", "DMARC repeats policy tags and may be rejected as invalid.", text.slice(0, 180), 10));
      } else if (policy === "none") {
        checks.push(dnsFinding("DMARC", "weak", "DMARC present but p=none (monitor only) — spoofed mail is delivered; move to quarantine or reject.", text.slice(0, 180), 10));
      } else if (policy !== "quarantine" && policy !== "reject") {
        checks.push(dnsFinding("DMARC", "weak", "DMARC record present but no clear enforcement policy (p=) was found.", text.slice(0, 180), 10));
      } else if (!pctValid) {
        checks.push(dnsFinding("DMARC", "weak", "DMARC has an invalid pct value, so enforcement coverage is unclear.", text.slice(0, 180), 10));
      } else if (pct < 100) {
        checks.push(dnsFinding("DMARC", "weak", "DMARC enforces p=" + policy + " for only pct=" + pct + "% of failing mail.", text.slice(0, 180), pct === 0 ? 10 : 5));
      } else if (subdomainPolicy === "none") {
        checks.push(dnsFinding("DMARC", "weak", "DMARC enforces the organizational domain but sp=none leaves subdomains in monitoring mode.", text.slice(0, 180), 5));
      } else {
        checks.push(dnsFinding("DMARC", "ok", "DMARC present with an enforcement policy (p=" + policy + ", pct=100).", text.slice(0, 180), 0));
      }
    }
  } else if (receivesEmail || spf.length) {
    checks.push(dnsFinding("DMARC", "missing", "No DMARC record — spoofed email is delivered without a reported policy.", "_dmarc TXT: (none)", DNS_WEIGHTS["DMARC"]));
  } else {
    checks.push(dnsFinding("DMARC", "info", "No DMARC record — not required when the domain does not handle email.", "_dmarc TXT: (none)", 0));
  }

  const dkimScan = dnsDkimScan(records);
  const dkim = dkimScan[0];
  const dkimRevoked = dkimScan[1];
  if (dkim.length) {
    const selectors = dkim.slice(0, 5).map((pair) => pair[0]).join(", ");
    checks.push(dnsFinding("DKIM", "ok", "DKIM keys published on " + dkim.length + " common selector(s).", "selectors: " + selectors, 0));
  } else if (dkimRevoked.length && (receivesEmail || spf.length || dmarc.length)) {
    checks.push(dnsFinding("DKIM", "weak", "DKIM key(s) on " + dkimRevoked.slice(0, 5).join(", ") + " are revoked (empty p=), so no active key is published on common selectors. This is not proof that no signing selector exists — check the selector your mail actually signs with.", "selectors: " + dkimRevoked.slice(0, 5).join(", "), 5));
  } else if (receivesEmail || spf.length || dmarc.length) {
    checks.push(dnsFinding("DKIM", "weak", "No DKIM key on common selectors. This is not proof of absence — a custom selector may still exist.", "common selectors: (none)", 5));
  } else {
    checks.push(dnsFinding("DKIM", "info", "No DKIM on common selectors — not required when the domain does not sign email.", "common selectors: (none)", 0));
  }

  const caa = records.CAA || [];
  const caaSource = (records.CAA_SOURCE || [domain])[0];
  const caaProperties = dnsCaaProperties(records);
  const issue = caaProperties.filter((property) => property[1] === "issue");
  const issuewild = caaProperties.filter((property) => property[1] === "issuewild");
  const inherited = String(caaSource).replace(/\.$/, "").toLowerCase() !== String(domain).replace(/\.$/, "").toLowerCase();
  const location = " at " + caaSource;
  if (issue.length) {
    const denyAll = issue.every((property) => !String(property[2]).split(";", 1)[0].trim());
    let detail = "CAA" + (inherited ? " inherited from " + caaSource : "") + " restricts certificate issuance";
    if (denyAll) detail += " (empty issue issuer — no CA may issue)";
    checks.push(dnsFinding("CAA", "ok", detail + ".", "CAA" + location + ": " + caa.slice(0, 3).join(", "), 0));
  } else if (issuewild.length) {
    checks.push(dnsFinding("CAA", "weak", "CAA" + (inherited ? " inherited from " + caaSource : "") + " restricts wildcard issuance only; ordinary certificate issuance remains unrestricted.", "CAA" + location + ": " + caa.slice(0, 3).join(", "), 3));
  } else if (caa.length) {
    checks.push(dnsFinding("CAA", "weak", "CAA records are present but contain no issue property, so ordinary certificate issuance is unrestricted.", "CAA" + location + ": " + caa.slice(0, 3).join(", "), DNS_WEIGHTS["CAA"]));
  } else {
    checks.push(dnsFinding("CAA", "weak", "No CAA record was found on the domain or its parent labels — any public CA may issue certificates for it.", "CAA tree: (none)", DNS_WEIGHTS["CAA"]));
  }

  const score = Math.max(0, 100 - checks.reduce((sum, c) => sum + (c.deduction || 0), 0));
  const grade = gradeLetter(score);
  const missing = checks.filter((c) => c.status === "missing").map((c) => c.name);
  let summary;
  const extra = missing.length && grade !== "A" ? " Missing: " + missing.slice(0, 4).join(", ") + (missing.length > 4 ? "…" : "") + "." : "";
  // Only claim the zone is signed when the DNSSEC row measured it: DNSSEC is
  // 10 points, so an otherwise perfect zone without it still scores 90 = A.
  const dnssecOk = checks.some((c) => c.name === "DNSSEC" && c.status === "ok");
  if (grade === "A") {
    summary = dnssecOk
      ? "Strong DNS posture — email-spoofing controls are enforced and the zone is signed."
      : "Strong email posture — spoofing controls are enforced — but DNSSEC is not deployed, so lookups are not cryptographically authenticated.";
  }
  else if (grade === "B") summary = "Good posture with a few gaps. Close the remaining DNS controls." + extra;
  else if (grade === "C") summary = "Notable gaps — attackers get signal here. Prioritize the missing records." + extra;
  else if (grade === "D") summary = "Weak DNS posture. Several anti-spoofing and integrity controls are missing." + extra;
  else summary = "Critical DNS posture. Key email and integrity controls are absent." + extra;
  const risk = grade === "A" || grade === "B" ? "low" : (grade === "C" || grade === "D" ? "medium" : "high");

  return finish({ checks: checks, score: score, grade: grade, risk: risk, summary: summary });
}

const DNS_DOH = "https://dns.google/resolve";
const DNS_DOH_TYPES = {
  "A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16,
  "AAAA": 28, "DS": 43, "DNSKEY": 48, "CAA": 257
};

function dnsDohTxtData(raw) {
  // dns.google returns TXT RDATA in DNS presentation form: one or more quoted
  // character-strings. Reassemble those strings just as the wire parser does.
  const text = String(raw).trim();
  let cursor = 0;
  let output = "";
  let sawChunk = false;
  while (cursor < text.length) {
    while (/\s/.test(text[cursor] || "")) cursor++;
    if (cursor >= text.length) break;
    if (text[cursor] !== '"') return text;
    sawChunk = true;
    cursor++;
    let closed = false;
    while (cursor < text.length) {
      const char = text[cursor++];
      if (char === '"') {
        closed = true;
        break;
      }
      if (char !== "\\") {
        output += char;
        continue;
      }
      const decimal = text.slice(cursor, cursor + 3);
      if (/^\d{3}$/.test(decimal)) {
        output += String.fromCharCode(Number(decimal));
        cursor += 3;
      } else if (cursor < text.length) {
        output += text[cursor++];
      } else {
        return text;
      }
    }
    if (!closed) return text;
  }
  return sawChunk ? output : text;
}

async function dohResolve(name, type) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(DNS_DOH + "?" + new URLSearchParams({ name: name, type: type }),
      { cache: "no-store", signal: ctrl.signal });
    if (!res.ok) return { status: "error", answers: [] };
    const data = await res.json();
    const expectedType = DNS_DOH_TYPES[type];
    const answers = Array.isArray(data.Answer) ? data.Answer
      .filter((answer) => Number(answer.type) === expectedType)
      .map((answer) => type === "TXT" ? dnsDohTxtData(answer.data) : String(answer.data)) : [];
    return {
      status: dnsStatusCodeName(Number(data.Status)),
      answers: answers
    };
  } catch (_) {
    return { status: "error", answers: [] };
  } finally {
    clearTimeout(timer);
  }
}

async function collectRelevantCaa(domain, records, statuses) {
  const labels = domain.split(".");
  for (let index = 0; index < labels.length; index++) {
    const owner = labels.slice(index).join(".");
    const key = index === 0 ? "CAA" : "CAA@" + owner;
    const result = await dohResolve(owner, "CAA");
    statuses[key] = result.status;
    if (result.answers.length) {
      records.CAA = result.answers;
      records.CAA_SOURCE = [owner];
      return;
    }
    if (result.status !== "NOERROR" && result.status !== "NXDOMAIN") return;
  }
}

async function collectDnsOverHttps(domain) {
  const records = {};
  const statuses = {};
  const apex = [["A", "A"], ["AAAA", "AAAA"], ["NS", "NS"], ["MX", "MX"],
    ["TXT", "TXT"], ["DS", "DS"], ["DNSKEY", "DNSKEY"]];
  const jobs = apex.map((pair) => dohResolve(domain, pair[1]).then((r) => {
    statuses[pair[0]] = r.status;
    if (r.answers.length) records[pair[0]] = r.answers;
  }));
  jobs.push(collectRelevantCaa(domain, records, statuses));
  jobs.push(dohResolve("_dmarc." + domain, "TXT").then((r) => {
    statuses.DMARC = r.status;
    if (r.answers.length) records.DMARC = r.answers;
  }));
  DNS_DKIM_SELECTORS.forEach((sel) => {
    jobs.push(dohResolve(sel + "._domainkey." + domain, "TXT").then((r) => {
      statuses["DKIM:" + sel] = r.status;
      if (r.answers.length) records["DKIM:" + sel] = r.answers;
    }));
  });
  await Promise.all(jobs);
  return { records: records, statuses: statuses };
}

async function gradeDnsLive(domain) {
  const collected = await collectDnsOverHttps(domain);
  return gradeDnsFromRecords(domain, collected.records, collected.statuses, "dns-relay");
}

async function apiDns(domain) {
  const local = await apiCall("/api/dns", domain, "domain");
  if (local && local.error && !local.checks) return local;
  if (local && Array.isArray(local.checks) && local.grade) {
    local._source = "python";
    return local;
  }
  return gradeDnsLive(domain);
}

/* ---------- Hub suite --------------------------------------------------- */

function suiteResults(suite) {
  return (suite.active || []).map((key) => ({ tool: key, report: suite[key] })).filter((item) => item.report);
}

function suiteExportEnvelope(suite) {
  return {
    schema: "cyberbuddy-suite-report/v1",
    generated_at: fmtStampUtc(),
    target: redactUrlCredentials(suite.url),
    tools: suiteResults(suite).map((item) => ({ tool: item.tool, report: reportExportEnvelope(item.report) }))
  };
}

function suiteMarkdown(suite) {
  return suiteResults(suite).map((item) => toMarkdown(item.report)).join("\n\n");
}

function suiteCsv(suite) {
  const rows = suiteResults(suite).map((item) => {
    const csv = toCsv(item.report).replace(/^\uFEFF/, "").split("\r\n");
    return csv.slice(1).map((line) => csvSafe(item.tool) + "," + line);
  }).flat();
  return "\uFEFF\"suite_tool\",\"record_type\",\"name\",\"status\",\"severity\",\"assessment\",\"evidence\",\"recommendation\"\r\n" + rows.join("\r\n");
}

function suiteStandaloneHtml(suite) {
  const reports = suiteResults(suite);
  if (!reports.length) return "";
  // Keep the individual export's hardened standalone shell, then append every
  // selected report as readable Markdown. The JSON remains the lossless form.
  const first = toStandaloneHtml(reports[0].report);
  const appendix = reports.slice(1).map((item) =>
    "<h2>" + esc(item.tool) + " report</h2><pre>" + esc(toMarkdown(item.report)) + "</pre>").join("");
  return first.replace("</body></html>", appendix + "</body></html>");
}

function initSuite() {
  const input = document.getElementById("suiteUrl");
  const go = document.getElementById("suiteGo");
  const out = document.getElementById("suiteResults");
  if (!input || !go || !out) return;
  initUrlInput(input);

  let lastSuite = null;
  const toolbar = document.getElementById("suiteToolbar");
  const copyBtn = document.getElementById("suiteCopy");
  const downloadMenu = document.getElementById("suiteDownloadMenu");
  const toolInputs = Array.from(document.querySelectorAll('input[name="suiteTool"]'));
  const pickerError = document.getElementById("suitePickerError");
  const selectAll = document.getElementById("suiteSelectAll");
  const selectedTools = () => toolInputs.filter((el) => el.checked).map((el) => el.value);
  const updatePicker = () => {
    const count = selectedTools().length;
    go.textContent = count ? "Run " + count + (count === 1 ? " tool" : " tools") : "Choose tools";
    go.disabled = count === 0;
    if (pickerError) pickerError.classList.toggle("hidden", count !== 0);
    if (pickerError) pickerError.textContent = count ? "" : "Select at least one assessment tool.";
    toolInputs.forEach((el) => {
      const label = el.closest("label");
      if (label) label.classList.toggle("is-selected", el.checked);
    });
    if (selectAll) selectAll.textContent = count === toolInputs.length ? "Clear all" : "Select all";
  };
  toolInputs.forEach((el) => el.addEventListener("change", updatePicker));
  if (selectAll) selectAll.addEventListener("click", () => {
    const check = selectedTools().length !== toolInputs.length;
    toolInputs.forEach((el) => { el.checked = check; });
    updatePicker();
  });

  async function run() {
    const active = selectedTools();
    if (!active.length) { updatePicker(); return; }
    const url = validateUrlField(input);
    if (!url) return;
    pushUrlParam(url);
    addRecentScan(url);
    renderRecentScans();
    setLoading(go, true);
    out.classList.remove("hidden");
    if (toolbar) toolbar.classList.add("hidden");

    out.innerHTML = pipelineHtml(url);
    const setStage = pipelineController(out.querySelector(".scan-pipeline"));
    setStage("normalize", "done");
    // Move straight to the results region: the pipeline animates there and
    // the report replaces it in place, so a cached instant answer and a
    // slow live scan both leave the analyst looking at the output. Without
    // this a fast CACHED demo run felt like the tools never ran.
    scrollResultsIntoView(out);

    // Engine detection ran at page load; surface its verdict as a stage so
    // the analyst sees WHICH engine will answer before the scan proceeds.
    let engineNote = "browser engine — hosted Pages mode";
    try {
      const eng = await Promise.resolve(window.__cbEngineReady);
      if (eng && eng.online) engineNote = "python engine online — same-origin scan";
    } catch (_) { /* keep default */ }
    setStage("engine", "done", engineNote);

    // Ask before anything can reach a third-party relay. Without this the
    // hub silently degraded to "no header data" for every target on the
    // hosted site, with no way for the analyst to opt in. Only the four HTTP
    // tools can ever reach that relay — a DNS-only run reads public resolvers
    // and passes through its own DoH consent gate below instead.
    const wants = (key) => active.includes(key);
    const relayWanted = ["clickjacking", "headers", "cors", "csp"].some(wants);
    const consent = relayWanted ? await ensureRelayConsent(url) : "skip";
    const relayDenied = consent === "deny";
    if (relayDenied && !wants("dns")) {
      setStage("consent", "failed", "declined — header grading skipped");
      out.insertAdjacentHTML("beforeend",
        '<div class="notice"><h3>Relay lookups declined</h3>' +
        "<p>Header grading needs either a local <code>server.py</code> or a " +
        "third-party relay. Run the Clickjacking tool for a frame-based visual " +
        "proof that needs neither, or start <code>python3 server.py</code> for " +
        "a direct scan with no third-party header relay.</p></div>");
      setLoading(go, false);
      return;
    }
    if (relayDenied) {
      // Declining the header relay skips only the HTTP tools. DNS never
      // touches that relay — it reads public resolvers behind its own
      // consent gate, so the run can still produce the DNS report.
      setStage("consent", "failed", "declined — HTTP tools skipped, DNS can still run");
      setLoading(go, true);
    } else {
      setStage("consent", consent === "skip" ? "skipped" : "done",
        consent === "skip"
          ? (relayWanted ? "not needed — engine-side fetch" : "not needed — DNS reads public resolvers")
          : "approved for this session");
    }

    const names = { clickjacking: "framing", headers: "headers", cors: "CORS", csp: "CSP", dns: "DNS" };
    const runTool = (key) => wants(key) && !(relayDenied && key !== "dns");
    const effective = relayDenied ? active.filter((key) => key === "dns") : active;
    setStage("collect", "active", effective.map((key) => names[key]).join(" · ") + " — non-destructive checks");
    // CSP and Security Headers consume the same response fields. When both
    // are selected, reuse one header read rather than contacting the target twice.
    const headersTask = runTool("headers") || runTool("csp")
      ? apiHeaders(url).catch(() => null) : Promise.resolve(null);
    const cspTask = runTool("csp") ? headersTask.then((headersResult) => {
      if (headersResult && headersResult.status_code != null && headersResult.headers) {
        const cspResult = gradeCspFromMap(
          url,
          headersResult.status_code,
          headersResult.final_url || url,
          headersResult.headers,
          headersResult._source || "live"
        );
        cspResult._cached_at = headersResult._cached_at || "";
        return cspResult;
      }
      if (headersResult && headersResult._unreachable) {
        return unreachableScanResult("csp", url, unreachableDetail(headersResult));
      }
      return apiCsp(url).catch(() => null);
    }) : Promise.resolve(null);
    // The DNS analyzer grades the hostname behind the suite URL — the same
    // domain you would paste into the standalone tool. IP literals and
    // localhost have no zone to grade, and lookups still ask DNS consent.
    const dnsHost = (() => {
      try {
        const h = new URL(url).hostname.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
        if (!h || h === "localhost" || h.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return null;
        return h;
      } catch (_) { return null; }
    })();
    const dnsTask = runTool("dns") ? (async () => {
      if (!dnsHost) {
        return {
          _unreachable: true,
          summary: "No DNS posture to grade — the URL points at an IP address or localhost, not a domain."
        };
      }
      const dnsConsent = await ensureDnsConsent(dnsHost);
      if (dnsConsent === "deny") {
        return {
          _unreachable: true,
          summary: "DNS lookups were declined — no records were queried. Re-run and approve, or use the standalone DNS tool with server.py."
        };
      }
      const res = await apiDns(dnsHost).catch(() => null);
      // A rate-limited or erroring engine answers {error} without checks —
      // surface it as a failed lookup instead of an empty card.
      if (res && res.error && !res.checks) {
        return { _unreachable: true, summary: "DNS lookup failed — " + res.error };
      }
      return res;
    })() : Promise.resolve(null);
    const [cj, headerRead, cr, cp, dn] = await Promise.all([
      runTool("clickjacking") ? apiScan(url).catch(() => null) : null,
      headersTask,
      runTool("cors") ? apiCors(url).catch(() => null) : null,
      cspTask,
      dnsTask
    ]);
    const hd = runTool("headers") ? headerRead : null;
    setStage("collect", "done");
    setStage("evaluate", "done", "OWASP-aligned checks applied");

    lastSuite = { url: url, active: effective, clickjacking: cj, headers: hd, cors: cr, csp: cp, dns: dn };
    const params = new URLSearchParams(window.location.search);
    params.set("url", url);
    params.set("tools", active.join(","));
    history.replaceState(null, "", window.location.pathname + "?" + params.toString() + window.location.hash);
    const base = appBase();
    const cards = [
      runTool("clickjacking") ? suiteCard("Clickjacking", cj, "findings", base + "/tools/clickjacking/?url=" + encodeURIComponent(url)) : "",
      runTool("headers") ? suiteCard("Headers", hd, "checks", base + "/tools/headers/?url=" + encodeURIComponent(url)) : "",
      runTool("cors") ? suiteCard("CORS", cr, "checks", base + "/tools/cors/?url=" + encodeURIComponent(url)) : "",
      runTool("csp") ? suiteCard("CSP", cp, "checks", base + "/tools/csp/?url=" + encodeURIComponent(url)) : "",
      runTool("dns") ? suiteCard("DNS & domain", dn, "checks", base + "/tools/dns/?domain=" + encodeURIComponent(dnsHost || "")) : ""
    ].join("");
    out.innerHTML = suiteSummaryHtml(lastSuite, engineNote) + '<div class="suite-grid">' + cards + "</div>";
    addRecentScan(url, recentScanSummary(lastSuite));
    renderRecentScans();
    if (toolbar) toolbar.classList.remove("hidden");
    setLoading(go, false);
  }

  go.addEventListener("click", run);
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      if (!lastSuite) return;
      const ok = await copyText(suiteMarkdown(lastSuite));
      flashBtn(copyBtn, ok, "Suite copied ✓");
    });
  }
  if (downloadMenu) {
    downloadMenu.querySelectorAll("[data-suite-export]").forEach((btn) => btn.addEventListener("click", () => {
      if (!lastSuite) { flashBtn(btn, false, "Run suite first"); return; }
      const kind = btn.getAttribute("data-suite-export");
      const exports = {
        md: [suiteMarkdown(lastSuite), "text/markdown;charset=utf-8", "md", "Suite Markdown saved ✓"],
        json: [JSON.stringify(suiteExportEnvelope(lastSuite), null, 2), "application/json;charset=utf-8", "json", "Suite JSON saved ✓"],
        csv: [suiteCsv(lastSuite), "text/csv;charset=utf-8", "csv", "Suite CSV saved ✓"],
        html: [suiteStandaloneHtml(lastSuite), "text/html;charset=utf-8", "html", "Suite HTML saved ✓"]
      }[kind];
      downloadTextReport(exports[0], exports[1], "cyberbuddy-suite", lastSuite, exports[2], btn, exports[3]);
      downloadMenu.removeAttribute("open");
    }));
  }
  initSuggestedTargets();
  const initialParams = new URLSearchParams(location.search);
  const requestedTools = (initialParams.get("tools") || "").split(",").filter(Boolean);
  if (requestedTools.length) {
    toolInputs.forEach((el) => { el.checked = requestedTools.includes(el.value); });
  }
  updatePicker();
  const initial = initialParams.get("url");
  if (initial) {
    input.value = initial;
    if (validateUrlField(input, false)) run();
  }
}

/* ---------- Scan pipeline ----------------------------------------------
   The hub renders the real stages a suite run passes through instead of a
   bare "Scanning…" spinner: normalize → engine → consent → collect →
   evaluate → report. Progress is stage-based (never a fake byte count). */

const PIPELINE_STAGES = [
  { id: "normalize", label: "Normalize URL" },
  { id: "engine", label: "Detect engine" },
  { id: "consent", label: "Relay consent" },
  { id: "collect", label: "Collect evidence" },
  { id: "evaluate", label: "Evaluate & score" },
  { id: "report", label: "Evidence report" }
];

function pipelineHtml(target) {
  return '<div class="scan-pipeline" role="status" aria-live="polite">' +
    '<div class="sp-head"><span class="sp-target">' + esc(target) + "</span>" +
    '<span class="sp-stage-num" data-role="count">stage 1 / ' + PIPELINE_STAGES.length + "</span></div>" +
    '<ol class="sp-stages">' +
    PIPELINE_STAGES.map((s) =>
      '<li class="sp-stage pending" data-stage="' + s.id + '">' +
      '<span class="sp-ico" aria-hidden="true">○</span>' +
      '<span class="sp-body"><span class="sp-label">' + s.label + '</span>' +
      '<span class="sp-note" data-role="note"></span></span></li>'
    ).join("") +
    "</ol>" +
    '<div class="sp-progress" aria-hidden="true"><span data-role="fill" style="width: 0%"></span></div>' +
    "</div>";
}

function pipelineController(root) {
  if (!root) return function () {};
  const order = PIPELINE_STAGES.map((s) => s.id);
  const state = {};
  const icons = { pending: "○", active: "●", done: "✓", skipped: "—", failed: "✕" };
  return function set(id, st, note) {
    state[id] = st;
    const li = root.querySelector('.sp-stage[data-stage="' + id + '"]');
    if (li) {
      li.classList.remove("pending", "active", "done", "skipped", "failed");
      li.classList.add(st);
      const ico = li.querySelector(".sp-ico");
      if (ico) ico.textContent = icons[st] || "○";
      const noteEl = li.querySelector(".sp-note");
      if (noteEl) noteEl.textContent = note ? "· " + note : "";
    }
    const done = order.filter((o) => state[o] === "done" || state[o] === "skipped").length;
    const fill = root.querySelector('[data-role="fill"]');
    if (fill) fill.style.width = Math.round(100 * done / order.length) + "%";
    const count = root.querySelector('[data-role="count"]');
    if (count) count.textContent = "stage " + Math.min(order.length, done + 1) + " / " + order.length;
  };
}

/* ---------- Suite summary ----------------------------------------------
   One honest headline per run: worst-case risk across the four scan tools
   (the CSRF PoC Generator is a generator, not a scanner, so it is not part
   of this suite), the headers score as the only numeric gauge, and per-tool
   chips. There is no invented aggregate score — clickjacking, CORS and CSP
   have no shared numeric scale, so they are shown as risks, never as a fake
   /100. */

const RISK_ORDER = { high: 3, medium: 2, low: 1, unknown: 0 };

function worstSuiteTool(s) {
  const ds = [
    ["Clickjacking", s.clickjacking],
    ["Security Headers", s.headers],
    ["CORS", s.cors],
    ["CSP", s.csp],
    ["DNS & domain", s.dns]
  ].filter((d) => d[1]);
  if (!ds.length) return null;
  return ds.reduce((w, d) =>
    (RISK_ORDER[d[1].risk] || 0) > (RISK_ORDER[w[1].risk] || 0) ? d : w);
}

/* Minimal digest stored next to the recent-scan URL (localStorage, 24h TTL,
   cleared by "Clear history") so chips can show the last grade without
   persisting full scan JSON. */
function recentScanSummary(s) {
  const out = {};
  ["clickjacking", "cors", "csp", "dns"].forEach((k) => {
    if (s[k] && s[k].risk) out[k] = { risk: s[k].risk };
  });
  // Only a measured letter is worth remembering: a 429 or an unreachable host
  // reports grade "—", and storing that would let a later chip advertise a
  // grade for a scan that was never completed.
  if (isGradedResult(s.headers)) {
    out.headers = { grade: String(s.headers.grade).toUpperCase(), score: s.headers.score };
  }
  return out;
}

function suiteToolChip(label, data, withScore) {
  if (!data) return '<span class="suite-tool-chip unknown">' + esc(label) + " —</span>";
  const risk = (data.risk || "unknown").toLowerCase();
  const isCorsPass = label === "CORS" && risk === "low";
  const displayRisk = isCorsPass ? "PASS" : (data.risk || "unknown").toUpperCase();
  let text = esc(label) + " · <b>" + esc(displayRisk) + "</b>";
  // A score is a measurement: only show it beside a real grade, so an
  // ungraded headers result cannot read "Headers · UNKNOWN · 0/100".
  if (withScore && isGradedResult(data)) text += " · <b>" + esc(String(data.score)) + "/100</b>";
  if (isGradedResult(data)) text += " · <b>" + esc(String(data.grade).toUpperCase()) + "</b>";
  return '<span class="suite-tool-chip ' + esc(risk) + '">' + text + "</span>";
}

function suiteSummaryHtml(s, engineNote) {
  const hd = s.headers;
  const worst = worstSuiteTool(s);
  const headersSelected = !s.active || s.active.includes("headers");
  const gauge = isGradedResult(hd)
    ? gaugeHtml(hd.score, hd.grade, true)
    : '<div class="score-gauge gauge-f"><svg viewBox="0 0 120 120" aria-hidden="true">' +
      '<circle class="gauge-track" cx="60" cy="60" r="52" pathLength="100"/>' +
      '<text class="gauge-num" x="60" y="58" style="font-size:15px">' + (headersSelected ? "no" : "not") + '</text>' +
      '<text class="gauge-num" x="60" y="76" style="font-size:15px">' + (headersSelected ? "data" : "run") + '</text>' +
      '</svg><span class="gauge-band">headers ' + (headersSelected ? "unavailable" : "not selected") + '</span></div>';
  const selectedCount = (s.active || []).length || [s.clickjacking, s.headers, s.cors, s.csp, s.dns].filter(Boolean).length;
  const verdict = worst
    ? '<span class="risk ' + esc(worst[1].risk || "unknown") + '">' +
      esc((worst[1].risk || "unknown").toUpperCase()) + "</span>" +
      '<span class="suite-summary-worst">worst-case risk across ' + selectedCount +
      (selectedCount === 1 ? " selected tool — " : " selected tools — ") + esc(worst[0]) + "</span>"
    : '<span class="risk unknown">UNKNOWN</span>' +
      '<span class="suite-summary-worst">no selected tool returned a result</span>';
  const active = s.active || ["clickjacking", "headers", "cors", "csp", "dns"];
  const chips =
    (active.includes("clickjacking") ? suiteToolChip("Clickjacking", s.clickjacking, false) : "") +
    (active.includes("headers") ? suiteToolChip("Headers", s.headers, true) : "") +
    (active.includes("cors") ? suiteToolChip("CORS", s.cors, false) : "") +
    (active.includes("csp") ? suiteToolChip("CSP", s.csp, false) : "") +
    (active.includes("dns") ? suiteToolChip("DNS", s.dns, true) : "");
  return '<div class="suite-summary">' +
    '<div class="suite-summary-gauge">' + gauge + "</div>" +
    '<div class="suite-summary-body">' +
    '<p class="card-title">Assessment of ' + esc(s.url) + "</p>" +
    '<div class="suite-summary-verdict">' + verdict + "</div>" +
    '<div class="suite-summary-tools">' + chips + "</div>" +
    '<p class="suite-src">' + esc(engineNote || "") + " · evidence-grade output · non-destructive checks</p>" +
    "</div></div>";
}

function suiteCard(title, data, listKey, href) {
  if (!data) {
    return '<article class="card suite-card"><p class="card-title">' + esc(title) +
      '</p><span class="risk unknown">UNAVAILABLE</span><p class="verdict-text">No result.</p></article>';
  }
  if (data._unreachable) {
    return '<article class="card suite-card">' +
      '<div class="suite-card-top"><p class="card-title">' + esc(title) + '</p>' +
      '<span class="suite-tags">' + scanTag(data) +
      '<span class="risk unreachable">UNREACHABLE</span></span></div>' +
      '<p class="verdict-text">Target did not respond — ' + esc(unreachableDetail(data)) + '</p>' +
      '<p class="suite-src" title="' + esc(sourceExplain(data)) + '">via ' + esc(sourceLabel(data)) + '</p>' +
      '<a class="tool-card-open" href="' + href + '">Open full report ' + ICONS.chevron + '</a></article>';
  }
  const risk = (data.risk || "unknown").toLowerCase();
  const isCorsPass = title === "CORS" && risk === "low";
  const displayRisk = isCorsPass ? "PASS" : (data.risk || "unknown").toUpperCase();
  const grade = isGradedResult(data)
    ? '<span class="grade ' + gradeFor(data.score) + '">' + esc(String(data.grade).toUpperCase()) + "</span>" : "";
  const items = (data[listKey] || []).slice(0, 3).map((c) =>
    '<li><span class="f-status ' + esc(c.status) + '">' + esc(c.status) + "</span> " + esc(c.name) + "</li>"
  ).join("");
  return '<article class="card suite-card">' +
    '<div class="suite-card-top"><p class="card-title">' + esc(title) + '</p>' +
    '<span class="suite-tags">' + scanTag(data) +
    '<span class="risk ' + esc(risk) + '">' + esc(displayRisk) + "</span></span></div>" +
    '<div class="suite-card-body">' + grade +
    '<p class="verdict-text">' + esc(data.summary || "") + "</p></div>" +
    (items ? "<ul class=\"suite-list\">" + items + "</ul>" : "") +
    '<p class="suite-src" title="' + esc(sourceExplain(data)) + '">via ' + esc(sourceLabel(data)) + "</p>" +
    '<a class="tool-card-open" href="' + href + '">Open full report ' + ICONS.chevron + "</a></article>";
}

/* ---------- Tool chrome ------------------------------------------------- */

const SOURCE_EXPLAIN = {
  python: "The Python engine answered — server-side scan with complete evidence.",
  cache: "Pre-scanned demo target served from the CI-built cache — not a fresh scan.",
  relay: "Header values proxied by a third-party relay — not independently verified.",
  "dns-relay": "DNS records fetched from Google Public DNS (dns.google) — not independently verified. Run server.py for a resolver-local scan.",
  browser: "Graded in this browser from a direct read of the target.",
  "cache-lookup": "Reused this browser's 10-minute header cache from an earlier scan.",
  "relay-cached": "Relayed header values reused from this browser's 10-minute cache — still not independently verified.",
  pasted: "Graded locally from a pasted header value — no target was contacted.",
  none: "No engine answered this scan."
};

function sourceExplain(data) {
  const s = data && data._source;
  return SOURCE_EXPLAIN[s] || "Where this result came from.";
}

function setSourceChip(data) {
  const el = document.getElementById("sourceChip");
  if (!el) return;
  el.textContent = "via " + sourceLabel(data);
  el.title = sourceExplain(data);
  el.classList.remove("hidden");
}

/* ---------- Relay consent gate -----------------------------------------
   Shown before the first scan that would need a public relay. Rendered
   into #relayGate on each tool page (and the hub). Resolves once the
   analyst chooses, so the scan can continue or abort. */

async function relayGateNeeded(url) {
  // Wait for engine detection to settle before deciding.
  try { await window.__cbEngineReady; } catch (_) { /* fall through */ }
  // Python engine present? Then relays are never reached.
  if (window.__cbEngine && window.__cbEngine.mode === "python") return false;
  // A fresh same-origin Pages report also answers without disclosing the
  // target to a relay. This keeps all cached demo tools usable immediately.
  if (url) {
    try {
      const cached = await cachedReportFor(url);
      if (cached) return false;
    } catch (_) { /* absent cache — consent may be needed */ }
  }
  return !relayConsent();
}

function renderRelayGate() {
  const wrap = document.getElementById("relayGate");
  if (!wrap) return Promise.resolve("skip");
  wrap.classList.remove("hidden");
  // Every option spells out what leaves the browser, what comes back, and
  // what it costs. Reviewers reported the old three-button row read as
  // "already answered" because one button was styled btn-primary — none of
  // them is preselected now, and each carries its own explanation rather
  // than a tooltip nobody hovers.
  const option = (mode, label, rec, what, sends, gets) =>
    '<button type="button" class="relay-option" data-consent="' + mode + '">' +
    '<span class="relay-option-head"><span class="relay-option-label">' + label + "</span>" +
    (rec ? '<span class="relay-option-rec">Recommended</span>' : "") + "</span>" +
    '<span class="relay-option-what">' + what + "</span>" +
    '<span class="relay-option-meta"><span><strong>Sends:</strong> ' + sends + "</span>" +
    '<span><strong>You get:</strong> ' + gets + "</span></span></button>";

  wrap.innerHTML =
    '<div class="relay-consent" role="alertdialog" aria-labelledby="relayGateTitle" aria-describedby="relayGateBody" tabindex="-1">' +
    '<div class="relay-consent-head">' +
    '<span class="relay-consent-badge">Action needed</span>' +
    '<h3 id="relayGateTitle">Choose how to read this target\u2019s headers</h3>' +
    "</div>" +
    '<div id="relayGateBody">' +
    '<p class="relay-consent-lead"><strong>The scan is paused until you pick one of the three options below.</strong> ' +
    "This hosted page has no local engine, so it cannot read cross-origin response " +
    "headers on its own.</p>" +
    "<p>To grade them it would proxy the request through public services, which " +
    "discloses what you are testing to operators outside your engagement " +
    "(<code>" + RELAY_HOSTS.join("</code>, <code>") + "</code>). They would see the " +
    "target and your IP address, and many assessment NDAs prohibit that. CyberBuddy " +
    "also asks Google Public DNS for A/AAAA records so it can identify nonexistent " +
    "domains instead of reporting a misleading scan. To avoid relay and Google DNS " +
    "disclosure, run <code>python3 server.py</code> locally; it contacts the target " +
    "directly and uses your configured resolver.</p>" +
    "</div>" +
    '<div class="relay-consent-actions" role="group" aria-label="Relay options">' +
    option("host", "Allow \u2014 hostname only", true,
      "Proxies <em>only</em> the hostname. Best balance of evidence and privacy, and enough for almost every header check \u2014 CSP, HSTS, X-Frame-Options and the cookie/isolation family are all set per origin.",
      "<code>example.com</code> to relays and public DNS", "A reachability check and full A\u2013F header grade, flagged <em>unverified</em>") +
    option("full", "Allow \u2014 full URL", false,
      "Also proxies the path and query string. Only needed when headers differ per path (a login route, a tenant-specific page). This is the option most likely to leak a token or customer ID from a URL.",
      "<code>example.com/admin?token=\u2026</code>", "Same grade, scoped to that exact URL") +
    option("deny", "No \u2014 do not use relays", false,
      "Nothing is sent to any third party. Header grading is skipped; the Clickjacking tool still gives a real frame-based visual proof, because that runs entirely in your browser.",
      "Nothing", "No header grade on this page") +
    "</div>" +
    '<p class="relay-consent-foot">Your choice applies to this browser tab only and is forgotten when you close it. ' +
    'Relayed values are always labelled <span class="unverified-flag">unverified</span>.</p>' +
    "</div>";

  const panel = wrap.querySelector(".relay-consent");
  // The gate can render below the fold on a phone (measured top: 681px in an
  // 844px viewport), where it reads as "the scan is just slow". Bring it into
  // view and move focus so keyboard and screen-reader users land on it too.
  // Align the TOP, not the centre: the panel is taller than a phone viewport
  // (~1100px at 390px wide), so centring pushes its heading off-screen.
  // Offset by the sticky header so the title is not hidden behind it.
  try {
    const header = document.querySelector(".site-header");
    const offset = (header && getComputedStyle(header).position === "sticky")
      ? header.getBoundingClientRect().height + 12 : 12;
    const top = panel.getBoundingClientRect().top + window.pageYOffset - offset;
    window.scrollTo({ top: Math.max(0, top), behavior: prefersReduced() ? "auto" : "smooth" });
  } catch (_) { panel.scrollIntoView(); }
  try { panel.focus({ preventScroll: true }); } catch (_) { /* older browsers */ }

  return new Promise((resolve) => {
    const choose = (mode) => {
      setRelayConsent(mode);
      wrap.classList.add("hidden");
      wrap.innerHTML = "";
      resolve(mode);
    };
    wrap.querySelectorAll("[data-consent]").forEach((btn) => {
      btn.addEventListener("click", () => choose(btn.getAttribute("data-consent")));
    });
    // Escape is the safe default: decline rather than silently relay.
    panel.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { e.stopPropagation(); choose("deny"); }
    });
  });
}

/* Call before any scan that may fall through to a relay.

   While the gate is open the scan is BLOCKED on a human decision, so any
   spinner started by the caller must stop: reviewers reported that a
   still-spinning Scan button made the gate read as "the scan is running,
   maybe stuck" rather than "you need to answer this". The button is parked
   in an explicit waiting state and restored once a choice is made. */
async function ensureRelayConsent(url) {
  const needed = await relayGateNeeded(url);
  if (!needed) return relayConsent() || "skip";

  const busy = [...document.querySelectorAll(".btn.is-loading")];
  const parked = busy.map((btn) => {
    const label = btn.textContent.trim();
    setLoading(btn, false);
    btn.disabled = true;
    btn.classList.add("is-waiting");
    btn.dataset.cbWaitLabel = label;
    btn.textContent = "Waiting for your choice\u2026";
    return btn;
  });

  const mode = await renderRelayGate();

  parked.forEach((btn) => {
    btn.classList.remove("is-waiting");
    if (btn.dataset.cbWaitLabel) btn.textContent = btn.dataset.cbWaitLabel;
    delete btn.dataset.cbWaitLabel;
    btn.disabled = false;
    // Declining ends the scan; the caller re-enables on any other path.
    if (mode !== "deny") setLoading(btn, true);
  });
  return mode;
}

/* DNS-over-HTTPS consent gate. The DNS tool never touches the target's own
   servers. It discloses the domain and the parent labels needed for RFC 8659
   CAA inheritance to Google Public DNS (dns.google) when the Python engine is
   offline. There is no "full URL" choice: paths and query strings are never
   sent. */
function renderDnsRelayGate(wrap) {
  wrap.classList.remove("hidden");
  const option = (mode, label, rec, what, sends, gets) =>
    '<button type="button" class="relay-option" data-consent="' + mode + '">' +
    '<span class="relay-option-head"><span class="relay-option-label">' + label + "</span>" +
    (rec ? '<span class="relay-option-rec">Recommended</span>' : "") + "</span>" +
    '<span class="relay-option-what">' + what + "</span>" +
    '<span class="relay-option-meta"><span><strong>Sends:</strong> ' + sends + "</span>" +
    '<span><strong>You get:</strong> ' + gets + "</span></span></button>";

  wrap.innerHTML =
    '<div class="relay-consent" role="alertdialog" aria-labelledby="relayGateTitle" aria-describedby="relayGateBody" tabindex="-1">' +
    '<div class="relay-consent-head">' +
    '<span class="relay-consent-badge">Action needed</span>' +
    '<h3 id="relayGateTitle">Choose how to resolve this domain</h3>' +
    "</div>" +
    '<div id="relayGateBody">' +
    '<p class="relay-consent-lead"><strong>The scan is paused until you pick an option below.</strong> ' +
    "This hosted page has no local engine, so it reads public DNS records through " +
    "<code>dns.google</code> (Google Public DNS). The domain's own servers are never " +
    "contacted — only its public DNS records are queried.</p>" +
    "<p>Google receives the domain name you enter, its parent labels queried for inherited CAA, and your IP address. To avoid this " +
    "Google lookup, stop and run <code>python3 server.py</code> locally instead — the " +
    "Python engine uses your configured system resolver, which may have its own operator.</p>" +
    "</div>" +
    '<div class="relay-consent-actions" role="group" aria-label="DNS resolution options">' +
    option("host", "Allow \u2014 resolve via public DNS", true,
      "Sends the domain and CAA parent-label queries to Google Public DNS to read public records (SPF, DMARC, DKIM, DNSSEC, CAA and name servers). Paths and query strings are never sent.",
      "<code>sub.example.com</code>, then CAA parents, to dns.google", "A full 0\u2013100 DNS grade, flagged <em>unverified</em>") +
    option("deny", "No \u2014 do not use public DNS", false,
      "Nothing is sent to any third party. DNS grading is skipped on this hosted page.",
      "Nothing", "No DNS grade here \u2014 run server.py locally") +
    "</div>" +
    '<p class="relay-consent-foot">Your choice applies to this browser tab only and is forgotten when you close it. ' +
    'Records fetched this way are always labelled <span class="unverified-flag">unverified</span>.</p>' +
    "</div>";

  const panel = wrap.querySelector(".relay-consent");
  try {
    const header = document.querySelector(".site-header");
    const offset = (header && getComputedStyle(header).position === "sticky")
      ? header.getBoundingClientRect().height + 12 : 12;
    const top = panel.getBoundingClientRect().top + window.pageYOffset - offset;
    window.scrollTo({ top: Math.max(0, top), behavior: prefersReduced() ? "auto" : "smooth" });
  } catch (_) { panel.scrollIntoView(); }
  try { panel.focus({ preventScroll: true }); } catch (_) { /* older browsers */ }

  return new Promise((resolve) => {
    const choose = (mode) => {
      setRelayConsent(mode);
      wrap.classList.add("hidden");
      wrap.innerHTML = "";
      resolve(mode);
    };
    wrap.querySelectorAll("[data-consent]").forEach((btn) => {
      btn.addEventListener("click", () => choose(btn.getAttribute("data-consent")));
    });
    panel.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { e.stopPropagation(); choose("deny"); }
    });
  });
}

async function ensureDnsConsent(domain) {
  try { await window.__cbEngineReady; } catch (_) { /* fall through */ }
  if (window.__cbEngine && window.__cbEngine.mode === "python") return "skip";
  if (relayConsent()) return relayConsent();
  const wrap = document.getElementById("relayGate");
  if (!wrap) return "skip";
  return renderDnsRelayGate(wrap);
}

function isUnverified(data) {
  const s = data && data._source;
  // `relay-cached` is a relayed read served again from the 10-minute local
  // cache — same provenance, so it keeps the same unverified flag.
  // `dns-relay` is DNS-over-HTTPS via Google Public DNS — also third-party.
  return s === "relay" || s === "relay-cached" || s === "dns-relay";
}

function unverifiedFlag(data) {
  return isUnverified(data)
    ? '<span class="unverified-flag" title="Header values were proxied by a third-party service and are not independently verified">relay data</span>'
    : "";
}

/* ==========================================================================
   Visual confirmation (clickjacking, no header data)
   --------------------------------------------------------------------------
   When neither the Python engine nor a relay can supply header values, the
   frame itself is still real evidence — but the tool must not silently
   report "FRAME ONLY" while the analyst is looking at a rendered target.
   Ask them what they see, then record it as ANALYST-ATTESTED (never as a
   measured header result).
   ========================================================================== */

/* Heuristic hint. A cross-origin frame that never fires load, or fires with
   a zero-height document, is usually blocked. Advisory only — it just
   pre-selects the likely answer. */
function frameLikelyBlocked(frame, loaded) {
  if (!loaded) return true;
  try {
    const doc = frame.contentDocument;
    if (doc && doc.body && doc.body.scrollHeight === 0) return true;
  } catch (_) {
    // Throwing means a real cross-origin document is present → it rendered.
    return false;
  }
  return false;
}

function renderConfirmPrompt(hostId, suggestion, onChoose) {
  const wrap = document.getElementById(hostId);
  if (!wrap) return;
  const sug = (v) => (v === suggestion ? " suggested" : "");
  wrap.classList.remove("hidden");
  wrap.innerHTML =
    '<div class="confirm-prompt" role="group" aria-label="Visual confirmation">' +
    "<p><strong>Look at the live frame below.</strong> " +
    "Header values are unavailable from this host — record whether the real " +
    "page rendered so this result can be updated.</p>" +
    '<div class="confirm-actions">' +
    '<button type="button" class="btn btn-ghost' + sug("framed") + '" data-verdict="framed">' +
    "Page rendered</button>" +
    '<button type="button" class="btn btn-ghost' + sug("blocked") + '" data-verdict="blocked">' +
    "Page not rendered</button>" +
    "</div>" +
    '<span class="confirm-hint">Recorded as <strong>analyst-attested</strong>, not as a ' +
    "measured header value. A rendered page means framing is allowed in this " +
    "browser; a blank pane usually means framing is blocked. A few sites look " +
    "blank because they need third-party cookies or run frame-busting scripts " +
    "— confirm manually if unsure." +
    (suggestion
      ? " Highlighted button is CyberBuddy's guess from the frame's load behaviour."
      : "") +
    "</span></div>";
  wrap.querySelectorAll("[data-verdict]").forEach((btn) => {
    btn.addEventListener("click", () => {
      wrap.classList.add("hidden");
      wrap.innerHTML = "";
      onChoose(btn.getAttribute("data-verdict"));
    });
  });
}

/* Build the attested result object for a chosen verdict. */
function attestedClickjacking(base, verdict) {
  const framed = verdict === "framed";
  const data = Object.assign({}, base || {});
  data.confirmation = "manual";
  data.risk = framed ? "high" : "low";
  data.summary = framed
    ? "Analyst confirmed the target rendered inside a cross-origin frame. " +
      "No effective framing protection — the page can be clickjacked in this browser."
    : "Analyst confirmed the target refused to render in a cross-origin frame. " +
      "Framing appears to be blocked, though the specific header could not be read.";
  data.findings = [{
    name: "Frame test",
    status: framed ? "missing" : "protected",
    detail: framed
      ? "Analyst-attested: the real site UI rendered inside a cross-origin iframe."
      : "Analyst-attested: the target did not render inside a cross-origin iframe.",
    evidence: "Visual confirmation at " + fmtStampUtc()
  }];
  return data;
}

/* ---------- Recent scans (hub page) ----------------------------------- */
/* Stores the last N scanned URLs in localStorage and renders them as
   quick-access chips on the hub. Each chip re-runs the suite. */

const RECENT_KEY = "cb-recent-scans";
const RECENT_MAX = 5;
// Client names age out on their own — a laptop left idle should not still
// be showing last month's engagement in the Recent chips.
const RECENT_TTL = 24 * 60 * 60 * 1000;

function getRecentScans() {
  try {
    const raw = localStorage.getItem(RECENT_KEY);
    if (!raw) return [];
    const arr = JSON.parse(raw);
    if (!Array.isArray(arr)) return [];
    const now = Date.now();
    // Entries are {url, at}; tolerate the older bare-string format.
    return arr
      .map((it) => (typeof it === "string" ? { url: it, at: now } : it))
      .filter((it) => it && it.url && (now - (it.at || 0)) < RECENT_TTL);
  } catch (_) { return []; }
}

function addRecentScan(url, summary) {
  if (!url) return;
  try {
    let items = getRecentScans().filter((it) => it.url !== url);
    const entry = { url: url, at: Date.now() };
    // summary is a small {headers:{grade,score}, clickjacking:{risk},
    // cors:{risk}, csp:{risk}} digest — never full scan JSON.
    if (summary) entry.summary = summary;
    items.unshift(entry);
    if (items.length > RECENT_MAX) items = items.slice(0, RECENT_MAX);
    localStorage.setItem(RECENT_KEY, JSON.stringify(items));
  } catch (_) { /* quota / private mode */ }
}

/* Clearing history must also drop the header-lookup cache — it holds the
   same target URLs PLUS their full response headers, i.e. strictly more
   sensitive than the recent list. Clearing only RECENT_KEY left that data
   readable for another 10 minutes. */
function clearRecentScans() {
  try {
    localStorage.removeItem(RECENT_KEY);
    localStorage.removeItem(HEADER_CACHE_KEY);
  } catch (_) { /* private mode */ }
}

function renderRecentScans() {
  const wrap = document.getElementById("recentScans");
  if (!wrap) return;
  const items = getRecentScans();
  if (!items.length) {
    wrap.classList.add("hidden");
    wrap.innerHTML = "";
    return;
  }
  wrap.classList.remove("hidden");
  const chips = items.map((it) => {
    let badge = "";
    const s = it.summary;
    if (s && s.headers && s.headers.grade && s.headers.score != null) {
      badge = '<span class="chip-grade grade-' + esc(String(s.headers.grade).toLowerCase()) + '">' +
        esc(String(s.headers.grade).toUpperCase()) + " " + esc(String(s.headers.score)) + "</span>";
    }
    return '<button type="button" class="recent-chip" data-url="' + esc(it.url) + '">' +
      esc(it.url) + badge + "</button>";
  }).join("");
  wrap.innerHTML = '<span class="recent-label">Recent:</span> ' + chips +
    '<button type="button" class="recent-clear" id="clearRecent" title="Clear recent scans and cached headers">Clear</button>' +
    '<p class="privacy-note"><strong>Stored only in this browser</strong> (localStorage, cleared after 24h). ' +
    "Your scan history is never uploaded and is not visible to anyone else. " +
    "Clear also wipes the cached response headers.</p>";
  wrap.querySelectorAll(".recent-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const url = chip.getAttribute("data-url");
      const input = document.getElementById("suiteUrl") || document.getElementById("url");
      if (input) {
        input.value = url;
        const go = document.getElementById("suiteGo") || document.getElementById("go");
        if (go) go.click();
      }
    });
  });
  const clear = document.getElementById("clearRecent");
  if (clear) {
    clear.addEventListener("click", () => {
      clearRecentScans();
      renderRecentScans();
    });
  }
}

function initSuggestedTargets() {
  const wrap = document.getElementById("suggestedTargets");
  if (!wrap) return;
  // Point the "this site" chip at wherever CyberBuddy is actually hosted
  // (GitHub Pages vs. a local server.py), not a hard-coded Pages URL.
  const selfChip = document.getElementById("chipThisSite");
  if (selfChip) selfChip.setAttribute("data-url", window.location.origin + appBase() + "/");
  wrap.querySelectorAll("[data-url]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const url = chip.getAttribute("data-url");
      const input = document.getElementById("suiteUrl") || document.getElementById("url");
      if (!input || !url) return;
      input.value = url;
      const go = document.getElementById("suiteGo") || document.getElementById("go");
      if (go) go.click();
    });
  });
}

/* ---------- Keyboard shortcuts ---------------------------------------- */

// Element that had focus before the dialog opened, so it can be restored.
let kbdHelpReturnFocus = null;

function hideHelp() {
  const el = document.getElementById("kbdHelp");
  if (!el || el.classList.contains("hidden")) return;
  el.classList.add("hidden");
  el.setAttribute("aria-hidden", "true");
  if (kbdHelpReturnFocus && typeof kbdHelpReturnFocus.focus === "function") {
    kbdHelpReturnFocus.focus();
  }
  kbdHelpReturnFocus = null;
}

function toggleHelp() {
  const el = document.getElementById("kbdHelp");
  if (!el) return;
  const open = el.classList.contains("hidden");
  if (!open) { hideHelp(); return; }
  kbdHelpReturnFocus = document.activeElement;
  el.classList.remove("hidden");
  el.setAttribute("aria-hidden", "false");
  const close = document.getElementById("kbdHelpClose");
  if (close) close.focus();
}

/* Keep Tab inside the dialog while it is open (aria-modal is a promise to
   assistive tech that the rest of the page is inert — honour it). */
function trapHelpFocus(e) {
  if (e.key !== "Tab") return;
  const el = document.getElementById("kbdHelp");
  if (!el || el.classList.contains("hidden")) return;
  const focusable = el.querySelectorAll(
    'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
  );
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
}

function initKeyboard() {
  if (document.getElementById("kbdHelp")) return;
  const shortcutBtn = document.getElementById("kbdShortcut");
  if (shortcutBtn) shortcutBtn.addEventListener("click", toggleHelp);
  const html =
    '<div id="kbdHelp" class="kbd-help hidden" role="dialog" aria-modal="true" aria-labelledby="kbdHelpTitle" aria-hidden="true">' +
    '<div class="kbd-help-panel">' +
    '<div class="kbd-help-head"><h2 id="kbdHelpTitle">Keyboard shortcuts</h2>' +
    '<button type="button" id="kbdHelpClose" class="btn btn-ghost btn-sm" aria-label="Close shortcuts">Close</button></div>' +
    "<dl>" +
    "<div><dt><kbd>/</kbd></dt><dd>Focus the target URL</dd></div>" +
    "<div><dt><kbd>t</kbd></dt><dd>Toggle light / dark theme</dd></div>" +
    "<div><dt><kbd>?</kbd></dt><dd>Show or hide this help</dd></div>" +
    "<div><dt><kbd>Esc</kbd></dt><dd>Close menus and this help</dd></div>" +
    "</dl>" +
    '<p class="form-hint">Authorized testing only. Network checks are non-destructive.</p>' +
    "</div></div>";
  document.body.insertAdjacentHTML("beforeend", html);
  const close = document.getElementById("kbdHelpClose");
  if (close) close.addEventListener("click", hideHelp);
  const overlay = document.getElementById("kbdHelp");
  if (overlay) {
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay) hideHelp();
    });
  }
  document.addEventListener("keydown", trapHelpFocus);
  document.addEventListener("keydown", (e) => {
    const tag = ((e.target && e.target.tagName) || "").toLowerCase();
    const typing = tag === "input" || tag === "textarea" || tag === "select" ||
      !!(e.target && e.target.isContentEditable);
    if (e.key === "Escape") {
      hideHelp();
      return;
    }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "?") {
      e.preventDefault();
      toggleHelp();
    } else if (e.key === "/") {
      const input = document.getElementById("suiteUrl") || document.getElementById("url");
      if (input) {
        e.preventDefault();
        input.focus();
        if (input.select) input.select();
      }
    } else if (e.key === "t" || e.key === "T") {
      const btn = document.getElementById("themeToggle");
      if (btn) {
        e.preventDefault();
        btn.click();
      }
    }
  });
}
