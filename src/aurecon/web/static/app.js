// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
// One interface for two homes: `aurecon serve` answers under /api, and an HTML
// report carries its scan in <script id="data">. Text that came from a target
// only ever becomes text nodes, never markup.
"use strict";
(() => {
  // The page brings the translations of the texts below in <script id="words">.
  const words = JSON.parse(document.getElementById("words")?.textContent || "{}");
  // {count} is the number itself, {count:page|pages} the word that goes with it.
  const tr = (en, values = {}) => (words.text?.[en] ?? en).replace(/\{(\w+)(?::([^{}|]*)\|([^{}|]*))?\}/g, (all, name, one, many) =>
    many === undefined ? values[name] ?? all : (words.one ?? ["1"]).includes(String(values[name])) ? one : many);
  const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, words.thousands ?? ",");
  const MARK = { critical: "◆", high: "▲", medium: "●", low: "○", info: "·" };
  const STATUS = { waiting: "·", running: "◐", done: "✓", failed: "✗", skipped: "↷", cancelled: "↷" };
  const app = document.getElementById("app");

  // ---- small tools --------------------------------------------------------

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k === "class") el.className = v;
      else if (k in el && typeof v !== "string") el[k] = v;
      else el.setAttribute(k, v === true ? "" : v);
    }
    el.append(...kids.flat(9).filter((x) => x !== null && x !== undefined && x !== false));
    return el;
  }
  const link = (url, text) => (/^https?:\/\//i.test(url) ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text || url) : h("span", {}, text || url));
  const sign = (level) => h("i", { class: level, "aria-hidden": "true" }, MARK[level] || "·");
  const sev = (level, label) => h("span", { class: "sev " + level }, sign(level), label);
  const later = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };

  const toasts = h("div", { class: "toast", role: "status", "aria-live": "polite" });
  function say(text, bad) {
    const p = h("p", { class: bad ? "bad" : "" }, String(text));
    toasts.append(p);
    setTimeout(() => p.remove(), bad ? 9000 : 5000);
  }
  const attempt = (fn) => async (...a) => { try { return await fn(...a); } catch (e) { say(e.message, true); } };

  async function api(path, method = "GET", body, raw) {
    let answer;
    try {
      answer = await fetch("/api/" + path, { method, headers: { "X-AuRecon": "1" }, body: raw || (body === undefined ? undefined : JSON.stringify(body)) });
    } catch {
      throw new Error(tr("AuRecon does not answer. Is `aurecon serve` still running?"));
    }
    const data = await answer.json().catch(() => null);
    if (answer.status === 401) { location.href = "/"; throw new Error(data?.error || "401"); }
    if (!answer.ok && answer.status !== 428) throw new Error(data?.error || `HTTP ${answer.status}`);
    return data;
  }

  function dialog(content, name = "") {
    const box = h("dialog", { class: name }, content);
    box.addEventListener("close", () => box.remove());
    box.addEventListener("click", (e) => { if (e.target === box) box.close(); });
    document.body.append(box);
    box.showModal();
    return box;
  }

  const question = (q) => new Promise((resolve) => {
    let yes = false;
    const box = dialog([
      h("h2", {}, q.title), h("p", {}, q.text),
      q.law !== undefined && h("p", { class: "muted" }, q.law, " ", h("a", { href: "/#/laws", target: "_blank" }, tr("Laws of all countries"))),
      h("div", { class: "row" }, h("button", { onclick: () => box.close(), autofocus: true }, q.no), h("button", { class: "main", onclick: () => { yes = true; box.close(); } }, q.yes)),
    ]);
    box.addEventListener("close", () => resolve(yes));
  });

  // ---- where the data comes from ------------------------------------------

  const server = (id) => ({
    scan: (from) => api(`scans/${id}?log=${from}`),
    tree: () => api(`scans/${id}/tree`),
    since: () => api(`scans/${id}/since`),
    assets: (kind, q, from, limit) => api(`scans/${id}/assets?${new URLSearchParams({ kind, q, from, limit })}`),
    asset: (key) => api(`scans/${id}/asset?${new URLSearchParams({ key })}`),
    shot: (key) => `/api/scans/${id}/shot?${new URLSearchParams({ key })}`,
  });
  const file = (d) => {
    const byKey = new Map(d.assets.map((a) => [a.key, a]));
    return {
      scan: async (from) => ({ ...d.scan, log: d.scan.log.slice(from) }),
      tree: async () => d.tree,
      since: async () => d.since,
      assets: async (kind, q, from, limit) => {
        const needle = q.trim().toLowerCase();
        const hits = d.assets.filter((a) => (!kind || a.kind === kind) && (!needle || a.value.toLowerCase().includes(needle) || a.note.toLowerCase().includes(needle)));
        return { total: hits.length, rows: hits.slice(from, from + limit) };
      },
      asset: async (key) => byKey.get(key),
      shot: (key) => d.shots[key],
    };
  };

  // ---- the structure as a tree --------------------------------------------

  const identity = (n) => n.key || `${n.kind}:${n.label}`;
  const size = (n) => (n.size ??= n.children ? n.children.reduce((s, c) => s + size(c), 0) || 1 : 1);

  function treeView(pick) {
    const list = h("ul", { class: "tree" });
    const open = new Set(), closed = new Set(), room = new Map();
    let root = null, quiet = true;

    function item(path) {
      const li = h("li", { "data-id": path.split("\n").pop() });
      li.path = path;
      li.twist = h("button", { class: "twist", onclick: () => toggle(li) });
      li.name = h("button", { class: "name", onclick: () => (li.node.key ? pick(li.node.key) : toggle(li)) });
      li.sign = h("span", {});
      li.note = h("span", { class: "note" });
      li.row = h("div", { class: "node" }, li.twist, li.sign, li.name, li.note);
      li.append(li.row);
      return li;
    }
    function toggle(li) {
      const show = !open.has(li.path);
      if (show) { open.add(li.path); closed.delete(li.path); } else { open.delete(li.path); closed.add(li.path); }
      update(li, li.node);
    }
    function update(li, n) {
      li.node = n;
      const kids = n.children || [];
      const folded = !open.has(li.path);
      li.row.className = `node k-${n.kind}`;
      if (li.name.textContent !== n.label) li.name.textContent = n.label;
      li.name.disabled = !n.key && !kids.length;
      li.note.textContent = n.note || "";
      li.note.title = n.note || "";
      li.sign.replaceChildren(...(n.severity && n.severity !== "info" ? [sign(n.severity), h("span", { class: "sr" }, n.severity)] : []));
      li.twist.classList.toggle("leaf", !kids.length);
      li.twist.tabIndex = kids.length ? 0 : -1;
      li.twist.setAttribute("aria-expanded", String(!folded));
      li.twist.setAttribute("aria-label", folded ? tr("Open {name}", { name: n.label }) : tr("Close {name}", { name: n.label }));
      if (folded || !kids.length) { li.kids?.remove(); li.kids = null; return; }
      if (!li.kids) li.append((li.kids = h("ul", {})));
      sync(li.kids, kids, li.path);
    }
    function sync(ul, nodes, path) {
      const limit = room.get(path) || 300;
      const have = new Map([...ul.children].filter((li) => li.path).map((li) => [li.dataset.id, li]));
      ul.querySelector(":scope > li.rest")?.remove();
      let here = ul.firstElementChild;
      for (const n of nodes.slice(0, limit)) {
        const id = identity(n);
        let li = have.get(id);
        if (li) have.delete(id);
        else { li = item(`${path}\n${id}`); if (!quiet) li.row.classList.add("fresh"); }
        if (li === here) here = here.nextElementSibling;
        else ul.insertBefore(li, here);
        const fresh = li.row.classList.contains("fresh");
        update(li, n);
        if (fresh) li.row.classList.add("fresh");
      }
      have.forEach((li) => li.remove());
      if (nodes.length > limit) {
        const more = nodes.length - limit;
        ul.append(h("li", { class: "rest" }, h("button", { class: "plain", onclick: () => { room.set(path, limit + 1000); sync(ul, nodes, path); } }, tr("… {count} more", { count: count(more) }))));
      }
    }
    // The first levels are open from the start, as long as they stay readable.
    function unfold(n, path, left) {
      const kids = n.children || [];
      if (!kids.length || closed.has(path)) return left;
      if (left - Math.min(kids.length, 300) < 0) return left;
      open.add(path);
      left -= kids.length;
      for (const c of kids) if (c.kind !== "group" || kids.length < 4) left = unfold(c, `${path}\n${identity(c)}`, left);
      return left;
    }
    const prune = (n, needle) => {
      if ((n.label + " " + (n.note || "")).toLowerCase().includes(needle)) return n;
      const kids = (n.children || []).map((c) => prune(c, needle)).filter(Boolean);
      return kids.length ? { ...n, children: kids } : null;
    };
    return {
      element: list,
      show(node, needle = "") {
        const first = !root;
        root = node;
        const shown = needle ? prune(node, needle) : node;
        quiet = first || Boolean(needle);
        if (!shown) { list.replaceChildren(h("li", { class: "empty" }, tr("Nothing matches."))); return; }
        list.querySelector(":scope > .empty")?.remove();
        if (first || needle) unfold(shown, "\n" + identity(shown), needle ? 600 : 60);
        else if (list.querySelectorAll(".node").length < 30) unfold(shown, "\n" + identity(shown), 40);
        sync(list, [shown], "");
        quiet = false;
      },
      all(show) {
        open.clear();
        if (show) { closed.clear(); unfold(root, "\n" + identity(root), 4000); } else { closed.clear(); open.add("\n" + identity(root)); }
        quiet = true; sync(list, [root], ""); quiet = false;
      },
    };
  }

  // ---- the structure as layers --------------------------------------------
  // Depth goes down like soil, width shows how much lies below a place.

  function layerView(pick) {
    const crumbs = h("div", { class: "crumbs" }), ground = h("div", { class: "layers" });
    const box = h("div", {}, h("p", { class: "muted" }, tr("Each layer is one level deeper; the wider a block, the more is below it. Click a block to dig there.")), crumbs, ground);
    const ROW = 40, DEEP = 14;
    let trail = [];
    function draw() {
      const top = trail.at(-1);
      if (!top) return;
      const wide = ground.clientWidth || 900;
      const cells = [];
      let rows = 1;
      const put = (n, x, w, row) => {
        rows = Math.max(rows, row + 1);
        const px = w * wide;
        const label = px > 26 ? [n.severity && n.severity !== "info" ? sign(n.severity) : null, n.label] : [];
        const cell = h("button", { class: `cell k-${n.kind}`, title: [n.label, n.note, size(n) > 1 ? tr("{count} below", { count: count(size(n)) }) : ""].filter(Boolean).join("\n"), onclick: () => (n.children && n !== top ? dig(n) : n.key && pick(n.key)) }, label);
        if (px <= 26 && n.severity && n.severity !== "info") cell.style.borderBottom = `4px solid var(--${n.severity})`;
        cell.style.left = `${x * 100}%`; cell.style.width = `${w * 100}%`; cell.style.top = `${row * ROW}px`;
        if (px <= 26) cell.style.padding = "0";
        cells.push(cell);
        if (row + 1 >= DEEP) return;
        let at = x, rest = 0, hidden = 0;
        for (const c of n.children || []) {
          const share = (w * size(c)) / size(n);
          if (share * wide < 5) { rest += share; hidden++; continue; }
          put(c, at, share, row + 1);
          at += share;
        }
        if (hidden && rest * wide > 1) {
          rows = Math.max(rows, row + 2);
          const more = h("button", { class: "cell rest", title: tr("{count} smaller", { count: count(hidden) }), onclick: () => dig(n) }, rest * wide > 40 ? `+${count(hidden)}` : "");
          more.style.left = `${at * 100}%`; more.style.width = `${rest * 100}%`; more.style.top = `${(row + 1) * ROW}px`;
          cells.push(more);
        }
      };
      put(top, 0, 1, 0);
      ground.style.height = `${rows * ROW}px`;
      ground.replaceChildren(...cells);
      crumbs.replaceChildren(...trail.map((n, i) => h("button", { class: "plain", disabled: i === trail.length - 1, onclick: () => { trail = trail.slice(0, i + 1); draw(); } }, (i ? "› " : "") + n.label)));
    }
    function dig(n) {
      const way = [];
      const find = (from) => { if (from === n) return true; for (const c of from.children || []) if (find(c)) { way.unshift(c); return true; } return false; };
      if (n === trail.at(-1) || !find(trail.at(-1))) return;
      trail.push(...way);
      draw();
    }
    new ResizeObserver(later(draw, 120)).observe(ground);
    return {
      element: box,
      show(root) {
        const next = [root];
        for (const old of trail.slice(1)) { const c = (next.at(-1).children || []).find((x) => identity(x) === identity(old)); if (!c) break; next.push(c); }
        trail = next;
        draw();
      },
    };
  }

  // ---- one scan -----------------------------------------------------------

  function scanPage(data, { offline = false, first = "" } = {}) {
    let scan = null, timer = 0, gone = false, logged = 0, tree = null, treeAt = -2, treeTook = 0, treeTime = 0, wanted = "", assetsAt = -2, had = "";
    const pick = attempt(async (key) => {
      const a = await data.asset(key);
      if (!a) return;
      const picture = a.shot ? data.shot(key) : "";
      const box = dialog([
        h("button", { class: "plain close", onclick: () => box.close(), "aria-label": tr("Close") }, "✕"),
        h("p", { class: "muted" }, a.name), h("h2", {}, a.value.startsWith("http") ? link(a.value) : a.value),
        picture && h("img", { src: picture, alt: tr("Screenshot") }),
        a.findings.map((f) => h("p", {}, sev(f.severity, f.label), " ", f.title)),
        h("dl", {}, a.facts.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]), h("dt", {}, tr("seen by")), h("dd", {}, a.sources.join(", "))),
        h("div", { class: "row" }, h("button", { onclick: () => copy(a.value) }, tr("Copy"))),
      ], "drawer");
    });
    const copy = attempt(async (text) => { await navigator.clipboard.writeText(text); say(tr("Copied")); });

    // head
    const tile = h("div", { class: "element" });
    const title = h("h1", {}), meta = h("p", { class: "meta" }), actions = h("div", { class: "do" });
    const levels = h("div", { class: "levels" }), kinds = h("div", { class: "kinds" }), since = h("div", {});

    // findings
    let level = "";
    const foundList = h("div", {}), foundSearch = h("input", { type: "search", placeholder: tr("Search findings"), "aria-label": tr("Search findings"), oninput: later(() => drawFindings(true), 120) });
    const levelChoice = h("select", { "aria-label": tr("Severity"), onchange: () => { level = levelChoice.value; drawFindings(true); } });
    const findings = panel("findings", tr("Findings"), h("div", { class: "tools" }, levelChoice, foundSearch), foundList);

    // structure
    const branches = treeView(pick), layers = layerView(pick);
    layers.element.hidden = true;
    const treeSearch = h("input", { type: "search", placeholder: tr("Search the structure"), "aria-label": tr("Search the structure"), oninput: later(() => tree && branches.show(tree, treeSearch.value.trim().toLowerCase()), 200) });
    const asTree = h("button", { "aria-pressed": "true", onclick: () => shape(false) }, tr("Tree")), asLayers = h("button", { "aria-pressed": "false", onclick: () => shape(true) }, tr("Layers"));
    const treeOnly = [treeSearch, h("button", { onclick: () => tree && branches.all(true) }, tr("Open all")), h("button", { onclick: () => tree && branches.all(false) }, tr("Close all"))];
    function shape(cut) {
      asTree.setAttribute("aria-pressed", String(!cut)); asLayers.setAttribute("aria-pressed", String(cut));
      branches.element.hidden = cut; layers.element.hidden = !cut; treeOnly.forEach((x) => (x.hidden = cut));
      if (cut && tree) layers.show(tree);
    }
    const structure = panel("structure", tr("Structure"), h("div", { class: "tools" }, h("div", { class: "seg" }, asTree, asLayers), treeOnly), branches.element, layers.element);

    // assets
    let shown = 0;
    const kindChoice = h("select", { "aria-label": tr("Kind"), onchange: () => drawAssets(true) });
    const assetSearch = h("input", { type: "search", placeholder: tr("Search assets"), "aria-label": tr("Search assets"), oninput: later(() => drawAssets(true), 180) });
    const rows = h("tbody", {}), more = h("button", { onclick: () => drawAssets(false) }), total = h("span", { class: "muted" });
    const copyAll = h("button", { onclick: attempt(async () => { const all = await data.assets(kindChoice.value, assetSearch.value, 0, 100000); await copy(all.rows.map((a) => a.value).join("\n")); }) }, tr("Copy list"));
    const assets = panel("assets", tr("Assets"), h("div", { class: "tools" }, kindChoice, assetSearch, copyAll, total),
      h("div", { class: "wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, tr("Kind")), h("th", {}, tr("Asset")), h("th", { class: "optional" }, tr("What it is")))), rows)), more);

    // modules and log
    const moduleRows = h("tbody", {}), log = h("div", { class: "log", tabindex: "0" });
    const work = panel("modules", tr("Modules"), h("div", { class: "wrap" }, h("table", { class: "modules" }, moduleRows)), h("h2", { class: "section" }, tr("Log")), log);

    const panels = [findings, structure, assets, work];
    const tabs = h("div", { class: "tabs", role: "tablist" }, panels.map((p) => p.tab));
    function panel(name, text, ...content) {
      const badge = h("span", { class: "muted" });
      const p = { name, badge, body: h("section", { class: "panel", role: "tabpanel", "data-title": text, hidden: true }, content) };
      p.tab = h("button", { role: "tab", onclick: () => go(name) }, text, " ", badge);
      return p;
    }
    function go(name) {
      wanted = name;
      for (const p of panels) { const on = p.name === name; p.body.hidden = !on; p.tab.setAttribute("aria-selected", String(on)); }
      if (scan) draw();
    }

    // ---- drawing
    function drawHead() {
      const s = scan;
      const done = s.modules.filter((m) => !["waiting", "running"].includes(m.status)).length;
      if (s.running) tile.replaceChildren(h("small", {}, `${done}/${s.modules.length}`), h("b", { class: "long" }, `${Math.round((100 * done) / Math.max(1, s.modules.length))}%`), h("small", {}, tr("modules")));
      else if (s.points !== null) tile.replaceChildren(h("small", {}, `${s.points}/100`), h("b", { class: s.grade.length > 1 ? "long" : "" }, s.grade), h("small", {}, tr("score")));
      else tile.replaceChildren(h("small", {}, "79"), h("b", {}, "Au"), h("small", {}, "196.97"));
      title.textContent = s.target;
      meta.replaceChildren(s.kind_name, " ", s.karat ? h("span", { class: "stamp" }, `${s.karat}K`) : "", s.depth, " · ", h("bdi", { dir: "ltr" }, s.started), " · ", h("bdi", { dir: "ltr" }, s.elapsed), " · ", s.status_name);
      levels.replaceChildren(...s.levels.map((l) => h("button", { class: l.name, "data-count": String(l.count), onclick: () => { level = l.name; go("findings"); drawFindings(true); } }, sign(l.name), h("b", {}, count(l.count)), l.label)));
      kinds.replaceChildren(...s.counts.filter((k) => !["domain", "host"].includes(k.kind)).map((k) => h("button", { class: "plain", onclick: () => { go("assets"); kindChoice.value = k.kind; drawAssets(true); } }, h("b", {}, count(k.count)), " ", k.name)));
      if (!offline) actions.replaceChildren(...(s.running
        ? [h("button", { onclick: attempt(async () => { await api(`scans/${s.id}/stop`, "POST"); }) }, tr("Stop"))]
        : [h("button", { class: "main", onclick: () => reports(s) }, tr("Report")),
           s.kind !== "file" && h("button", { onclick: () => begin({ target: s.url, profile: s.profile, kind: ["wifi", "lan"].includes(s.kind) ? s.kind : "" }) }, tr("Scan again")),
           h("button", { onclick: attempt(async () => {
             if (await question({ title: tr("Delete this scan?"), text: `${s.target}, ${s.started}`, yes: tr("Delete"), no: tr("Keep") })) { await api(`scans/${s.id}`, "DELETE"); location.hash = "#/"; }
           }) }, tr("Delete"))]).filter(Boolean));
      document.title = `${s.running ? "◐ " : ""}${s.target} · AuRecon`;
    }
    function drawFindings(force) {
      const key = JSON.stringify(scan.findings.map((f) => [f.id, f.severity, f.places.length]));
      if (!force && key === had) return;
      had = key;
      const places = scan.findings.reduce((n, f) => n + f.places.length, 0);
      findings.badge.textContent = places ? count(places) : "";
      const options = scan.levels.filter((l) => l.count);
      levelChoice.replaceChildren(h("option", { value: "" }, tr("All severities")), ...options.map((l) => h("option", { value: l.name }, `${l.label} (${l.count})`)));
      if (!options.some((l) => l.name === level)) level = level && force ? "" : level;
      levelChoice.value = options.some((l) => l.name === level) ? level : "";
      const needle = foundSearch.value.trim().toLowerCase();
      const opened = new Set([...foundList.querySelectorAll("details[open]")].map((d) => d.dataset.id));
      const label = Object.fromEntries(scan.levels.map((l) => [l.name, l.label]));
      const hits = scan.findings.filter((f) => (!level || f.severity === level) && (!needle || JSON.stringify([f.title, f.about, f.places]).toLowerCase().includes(needle)));
      foundList.replaceChildren(...hits.map((f) => {
        const id = `${f.id}/${f.title}`;
        return h("details", { class: "finding " + f.severity, "data-id": id, open: opened.has(id) },
          h("summary", {}, sev(f.severity, label[f.severity]), h("strong", {}, f.title), h("span", { class: "mono" }, f.places.length > 1 ? tr("{count} places", { count: f.places.length }) : f.places[0].where)),
          h("div", { class: "body" }, h("p", {}, f.about),
            h("dl", {}, h("dt", {}, tr("Fix")), h("dd", {}, f.fix),
              h("dt", {}, tr("Certainty")), h("dd", {}, f.confidence),
              (f.cwe || f.ref) && [h("dt", {}, tr("More")), h("dd", {}, f.cwe && link(`https://cwe.mitre.org/data/definitions/${f.cwe}.html`, `CWE-${f.cwe}`), f.cwe && f.ref ? " · " : "", f.ref && link(f.ref))]),
            h("ul", { class: "places" }, f.places.slice(0, 200).map((p) => h("li", {}, h("button", { class: "plain mono", onclick: () => pick(p.asset) }, p.where), p.evidence && p.evidence !== p.where && h("span", {}, " " + (p.evidence.startsWith(p.where) ? p.evidence.slice(p.where.length) : p.evidence)))))));
      }));
      if (!hits.length) foundList.replaceChildren(h("p", { class: "empty" }, scan.findings.length ? tr("Nothing matches.") : scan.running ? tr("Nothing yet.") : tr("Nothing to report.")));
    }
    async function drawTree(force) {
      const fresh = scan.changes !== treeAt;
      if (!force && (!fresh || performance.now() - treeTime < Math.max(1500, treeTook * 12))) return;
      const start = performance.now();
      treeAt = scan.changes;
      tree = await data.tree();
      if (gone) return;
      branches.show(tree, treeSearch.value.trim().toLowerCase());
      if (!layers.element.hidden) layers.show(tree);
      treeTime = performance.now(); treeTook = treeTime - start;
    }
    async function drawAssets(restart) {
      const chosen = kindChoice.value;
      kindChoice.replaceChildren(h("option", { value: "" }, tr("All kinds")), ...scan.counts.map((k) => h("option", { value: k.kind }, `${k.name} (${count(k.count)})`)));
      kindChoice.value = scan.counts.some((k) => k.kind === chosen) ? chosen : "";
      const from = restart ? 0 : shown;
      const page = await data.assets(kindChoice.value, assetSearch.value, from, restart ? Math.max(200, 0) : 500);
      if (gone) return;
      const made = page.rows.map((a) => h("tr", { class: "click", onclick: () => pick(a.key) }, h("td", { class: "muted" }, a.name), h("td", { class: "value" }, h("button", { class: "plain mono", onclick: (e) => { e.stopPropagation(); pick(a.key); } }, a.value)), h("td", { class: "optional muted" }, a.note)));
      if (restart) rows.replaceChildren(...made); else rows.append(...made);
      shown = from + page.rows.length;
      total.textContent = `${count(shown)} / ${count(page.total)}`;
      more.hidden = shown >= page.total;
      more.textContent = tr("Show more ({count})", { count: count(page.total - shown) });
      assetsAt = scan.changes;
    }
    function drawWork() {
      const have = new Map([...moduleRows.children].map((x) => [x.dataset.name, x]));
      for (const m of scan.modules) {
        const key = JSON.stringify([m, scan.running]);
        const old = have.get(m.name);
        if (old?.key === key) continue;
        const cells = h("tr", { class: m.status, "data-name": m.name },
          h("td", { title: m.status_name }, h("span", { "aria-hidden": "true" }, STATUS[m.status] || "·"), h("span", { class: "sr" }, m.status_name)),
          h("td", {}, m.title, " ", h("span", { class: "muted mono" }, m.name)),
          h("td", { class: "muted" }, m.status === "running" && m.total ? [h("progress", { max: m.total, value: m.done, "aria-label": m.title }), ` ${count(m.done)}/${count(m.total)} `] : null, m.note),
          h("td", { class: "end num optional" }, m.elapsed),
          h("td", { class: "end" }, scan.running && m.status === "running" && !offline ? h("button", { class: "plain", onclick: attempt(() => api(`scans/${scan.id}/skip/${m.name}`, "POST")) }, tr("Skip")) : null));
        cells.key = key;
        if (old) old.replaceWith(cells); else moduleRows.append(cells);
      }
      const busy = scan.modules.filter((m) => m.status === "running").length;
      work.badge.textContent = scan.running && busy ? count(busy) : "";
    }
    function drawLog(lines) {
      const low = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
      log.append(...lines.map((l) => h("div", { class: l.level }, `${l.time} `, h("b", {}, l.module), ` ${l.text}`)));
      if (low) log.scrollTop = log.scrollHeight;
      if (!log.children.length) log.append(h("span", { class: "muted" }, tr("Nothing noted.")));
      else if (lines.length) log.querySelector(":scope > .muted")?.remove();
    }
    function draw() {
      if (wanted === "structure") attempt(drawTree)(false);
      if (wanted === "assets" && assetsAt !== scan.changes && (assetsAt === -2 || (scan.changes === -1 || shown <= 200))) attempt(drawAssets)(true);
    }
    async function drawSince() {
      const d = await data.since();
      if (!d || gone) return;
      const part = (items, text, line) => (items.length ? [h("p", {}, `${text}: `, h("b", {}, count(items.length))), h("ul", {}, items.slice(0, 12).map((x) => h("li", {}, line(x))), items.length > 12 && h("li", { class: "muted" }, `… ${count(items.length - 12)}`))] : []);
      const f = (x) => [sev(x.severity, x.label), " ", x.title, h("span", { class: "muted mono" }, " " + x.where)], a = (x) => [h("span", { class: "muted" }, x.name + " "), h("span", { class: "mono" }, x.value)];
      const parts = [part(d.new_findings, tr("New findings"), f), part(d.fixed_findings, tr("Findings gone"), f), part(d.added, tr("New assets"), a), part(d.removed, tr("Assets gone"), a)].flat();
      const n = [d.new_findings, d.fixed_findings, d.added, d.removed].map((x) => x.length);
      since.replaceChildren(h("details", { class: "since" }, h("summary", {}, tr("Since {when}: ", { when: d.when }), parts.length ? tr("findings: {new} new, {gone} gone; assets: {assets} new, {lost} gone", { new: n[0], gone: n[1], assets: n[2], lost: n[3] }) : tr("nothing changed")), parts));
    }

    const refresh = async () => {
      let next;
      try { next = await data.scan(logged); } catch (e) { if (!gone) { say(e.message, true); timer = setTimeout(refresh, 5000); } return; }
      if (gone) return;
      const before = scan;
      scan = next;
      logged = next.log_end;
      if (!before) go(first || (offline && next.findings.length ? "findings" : "structure"));
      drawHead(); drawFindings(false); drawWork(); drawLog(next.log); draw();
      if (next.running) timer = setTimeout(refresh, 1000);
      else {
        if (before?.running) {
          treeAt = assetsAt = -2; draw();
          const worst = next.levels.filter((l) => ["critical", "high"].includes(l.name)).reduce((n, l) => n + l.count, 0);
          say(tr("Finished. Serious findings: {count}", { count: worst }));
        }
        attempt(drawSince)();
      }
    };
    refresh();
    addEventListener("beforeprint", () => { if (tree) branches.all(true); foundList.querySelectorAll("details").forEach((d) => (d.open = true)); });
    if (offline) data.tree().then((t) => { tree = t; branches.show(t); });
    return {
      element: h("main", {}, h("div", { class: "head" }, tile, h("div", { class: "what" }, title, meta), levels, kinds, actions), since, tabs, panels.map((p) => p.body)),
      leave() { gone = true; clearTimeout(timer); },
    };
  }

  function reports(s) {
    const about = { html: tr("one page with everything, opens in any browser"), md: "Markdown", json: tr("complete data"), jsonl: tr("one record per line"), csv: tr("for spreadsheets"), sarif: tr("for code-scanning dashboards"), txt: tr("plain text") };
    dialog([h("h2", {}, tr("Download the report")), h("div", { class: "formats" }, Object.entries(about).map(([k, v]) => h("a", { href: `/api/scans/${s.id}/report.${k}`, download: "" }, h("b", {}, k), v)))]);
  }

  // ---- starting a scan ----------------------------------------------------

  const begin = attempt(async (wish) => {
    for (;;) {
      const answer = await api("scans", "POST", wish);
      if (answer.id) { location.hash = `#/scan/${answer.id}`; return; }
      const yes = await question(answer);
      if (answer.ask === "agreed") { if (!yes) return; wish.agreed = true; } else wish.permission = yes ? "yes" : "no";
    }
  });
  const upload = attempt(async (chosen) => {
    let agreed = "";
    for (;;) {
      const answer = await api(`file?${new URLSearchParams({ name: chosen.name, agreed })}`, "POST", undefined, chosen);
      if (answer.id) { location.hash = `#/scan/${answer.id}`; return; }
      if (!(await question(answer))) return;
      agreed = "1";
    }
  });

  // ---- pages --------------------------------------------------------------

  async function homePage() {
    const state = await api("state");
    let depth = state.profile;
    const hint = h("p", { class: "hint", role: "status" }, tr("The type of target is recognised by itself."));
    const target = h("input", { name: "target", required: true, autofocus: true, autocomplete: "off", autocapitalize: "none", spellcheck: "false", placeholder: tr("example.com, 8.8.8.8, +62812…, name@mail.com, @username"), "aria-label": tr("Target"), dir: "auto", oninput: later(() => look(), 250) });
    const look = attempt(async () => {
      hint.classList.remove("wrong");
      const text = target.value.trim();
      if (!text) { hint.textContent = tr("The type of target is recognised by itself."); return; }
      const d = await api(`detect?${new URLSearchParams({ target: text, profile: depth })}`);
      if (target.value.trim() !== text) return;
      hint.classList.toggle("wrong", Boolean(d.error));
      hint.textContent = d.error || `${d.kind} · ${tr("{count} modules", { count: d.modules })}${d.asks ? " · " + tr("will ask for your permission") : ""}`;
    });
    const extra = {};
    const field = (name, text, place, area) => { extra[name] = h(area ? "textarea" : "input", { placeholder: place, rows: area ? "2" : undefined, spellcheck: "false" }); return h("label", {}, text, extra[name]); };
    const options = () => Object.fromEntries(Object.entries(extra).map(([k, el]) => [k, el.value.trim()]).filter(([, v]) => v));
    const go = (wish) => begin({ profile: depth, ...options(), ...wish });
    const picker = h("input", { type: "file", hidden: true, onchange: () => picker.files[0] && upload(picker.files[0]) });
    const form = h("form", { class: "ask", onsubmit: (e) => { e.preventDefault(); go({ target: target.value }); } },
      h("div", { class: "line" }, target, h("button", { class: "main" }, tr("Scan"))), hint,
      h("fieldset", { class: "depths" }, h("legend", { class: "sr" }, tr("Depth")), state.profiles.map((p) => h("label", {}, h("input", { type: "radio", name: "depth", value: p.name, checked: p.name === depth, onchange: () => { depth = p.name; look(); } }), h("b", {}, `${p.karat}K`), p.title, h("span", {}, p.about)))),
      h("details", { class: "more" }, h("summary", {}, tr("More options")), h("div", { class: "fields" },
        field("header", tr("Extra headers, one per line"), "Cookie: session=…", true),
        field("exclude", tr("Never touch: hosts or paths, one per line"), "/logout\nstaging.example.com", true),
        field("include", tr("Also in scope, one host per line"), "example.net", true),
        field("skip", tr("Leave out these modules"), "udp, shots"),
        field("ports", tr("Ports"), "80,443,8000-9000 / top100 / all"),
        field("rps", tr("Most requests per second"), "20"))),
      h("div", { class: "quick" },
        h("button", { type: "button", onclick: () => go({ target: "wifi", kind: "wifi" }) }, "WiFi"),
        h("button", { type: "button", onclick: () => go({ target: "lan", kind: "lan" }) }, tr("My network")),
        h("button", { type: "button", onclick: () => picker.click() }, tr("Check a file")), picker,
        h("button", { type: "button", onclick: attempt(async () => go(await api("practice", "POST"))) }, tr("Practice site"))));
    const recent = h("tbody", {}, state.recent.map((r) => h("tr", { class: "click", onclick: () => (location.hash = `#/scan/${r.id}`) },
      h("td", { class: "muted num optional" }, r.when), h("td", { class: "value" }, h("a", { href: `#/scan/${r.id}` }, r.target)), h("td", { class: "optional" }, r.depth), h("td", { class: "num" }, r.score ?? "-"),
      h("td", {}, r.levels.map((l) => [sign(l.name), h("span", { class: "sr" }, l.name), `${l.count} `])))));
    return { element: h("main", { class: "home" },
      h("div", { class: "hero" }, h("div", { class: "element", "aria-hidden": "true" }, h("small", {}, "79"), h("b", {}, "Au"), h("small", {}, "196.97")), h("div", {}, h("h1", {}, tr("What do you want to look into?")), h("p", { class: "muted" }, tr("Web sites, networks, WiFi, phone numbers, emails, usernames and files.")))),
      form,
      state.running.length ? h("section", {}, h("h2", {}, tr("Running")), h("ul", {}, state.running.map((r) => h("li", {}, h("a", { href: `#/scan/${r.id}`, class: "mono" }, r.target))))) : null,
      h("section", {}, h("h2", {}, tr("Recent scans")), state.recent.length
        ? h("div", { class: "wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", { class: "optional" }, tr("When")), h("th", {}, tr("Target")), h("th", { class: "optional" }, tr("Depth")), h("th", {}, tr("Score")), h("th", {}, tr("Findings")))), recent))
        : h("p", { class: "empty" }, tr("None yet. The practice site is a good start.")))) };
  }

  async function guidePage(name) {
    const topics = await api("guide");
    const here = topics.some((t) => t.name === name) ? name : topics[0]?.name;
    const page = await api(`guide/${here}`);
    const text = h("article", {});
    text.innerHTML = page.html; // the manual that ships with AuRecon, raw HTML is off in its renderer
    text.querySelectorAll("a[href^=http]").forEach((a) => { a.target = "_blank"; a.rel = "noopener noreferrer"; });
    return { element: h("main", { class: "guide" }, h("nav", { "aria-label": tr("Topics") }, topics.map((t) => h("a", { href: `#/guide/${t.name}`, "aria-current": t.name === here ? "page" : undefined }, t.title))), text) };
  }

  async function settingsPage() {
    const all = await api("settings");
    const names = { general: tr("General"), scan: tr("Scanning"), network: tr("Network"), keys: tr("API keys (optional, for more sources)") };
    const fields = new Map();
    const form = h("form", { onsubmit: attempt(async (e) => {
      e.preventDefault();
      const change = {};
      for (const [name, [el, before]] of fields) { const now = el.type === "checkbox" ? el.checked : el.value; if (now !== before) change[name] = now; }
      if (Object.keys(change).length) { await api("settings", "PUT", change); location.reload(); } else say(tr("Nothing changed."));
    }) });
    let group = "";
    for (const s of all) {
      const part = s.name.split(".")[0];
      if (part !== group) { group = part; form.append(h("h2", { class: "section" }, names[part] || part)); }
      let el;
      if (s.type === "choice") { el = h("select", {}, s.choices.map(([value, text]) => h("option", { value }, text))); el.value = s.value; }
      else if (s.type === "switch") el = h("input", { type: "checkbox", checked: s.value });
      else if (s.type === "key") el = h("input", { type: "password", autocomplete: "off", placeholder: s.set ? tr("stored; type to replace, or a space to remove") : "" });
      else el = h("input", { type: s.type === "number" ? "number" : "text", value: String(s.value), min: "0" });
      fields.set(s.name, [el, s.type === "switch" ? s.value : s.type === "key" ? "" : String(s.value)]);
      form.append(h("label", { class: "setting" }, h("span", {}, s.about, h("br", {}), h("code", { class: "muted" }, s.name)), el));
    }
    form.append(h("p", { class: "section" }, h("button", { class: "main" }, tr("Save"))));
    const state = h("div", {}, h("p", { class: "muted" }, tr("Checking …")));
    attempt(async () => {
      const marks = { good: "✓", hint: "!", bad: "✗" };
      state.replaceChildren(...(await api("doctor")).map((c) => h("div", { class: "check" }, h("span", { class: c.state }, marks[c.state]), h("b", {}, c.name), h("p", {}, c.text, c.advice && [h("br", {}), h("span", { class: "muted" }, c.advice)]))));
    })();
    return { element: h("main", {}, h("h1", {}, tr("Settings")), form, h("h2", { class: "section" }, tr("This installation")), state) };
  }

  async function lawsPage() {
    const list = h("div", {}), about = h("p", { class: "muted" });
    const search = h("input", { type: "search", placeholder: tr("Country, continent, topic or any word"), "aria-label": tr("Country, continent, topic or any word"), oninput: later(() => draw(), 200) });
    const one = (x) => h("div", {},
      h("p", {}, link(x.url, x.name)), x.other && h("p", { class: "muted" }, h("bdi", {}, x.other)),
      h("p", { class: "refs" }, x.refs.map(([topic, ref]) => h("span", {}, h("b", {}, topic), ref && [" ", h("bdi", {}, ref)]))), x.note && h("p", { class: "refs" }, x.note));
    const draw = attempt(async () => {
      const text = search.value.trim();
      const found = await api(`laws?${new URLSearchParams({ q: text })}`);
      if (search.value.trim() !== text) return;
      about.textContent = found.about;
      list.replaceChildren(...found.groups.map((g) => h("section", {}, h("h2", { class: "section" }, g.name), g.places.map((p) => h("div", { class: "law" }, h("h3", {}, p.name), h("div", {}, p.laws.map(one)))))));
      if (!found.groups.length) list.replaceChildren(h("p", { class: "empty" }, found.missing));
    });
    await draw();
    return { element: h("main", {}, h("h1", {}, tr("Laws")), h("p", {}, tr("Which law and which article forbids unauthorised access, and what else a tester has to know.")), about, h("div", { class: "tools" }, search), list) };
  }

  // ---- frame --------------------------------------------------------------

  const speak = () => h("select", { "aria-label": tr("Language"), onchange: attempt(async (e) => { await api("settings", "PUT", { "general.language": e.target.value }); location.reload(); }) },
    words.languages.map(([code, name]) => h("option", { value: code, lang: code, selected: code === words.language }, name)));
  const frame = (page, home) => app.replaceChildren(
    h("header", { class: "bar" }, h("a", { class: "brand", href: home ? "#/" : undefined }, h("span", { class: "mark", "aria-hidden": "true" }, "Au"), "AuRecon"),
      home && h("nav", {}, [["#/", tr("Scans")], ["#/guide/", tr("Guide")], ["#/laws", tr("Laws")], ["#/settings", tr("Settings")]].map(([to, text]) => h("a", { href: to, "aria-current": (to === "#/" ? !/^#\/(guide|laws|settings)/.test(location.hash) : location.hash.startsWith(to)) ? "page" : undefined }, text))),
      home && speak()),
    page);

  const embedded = document.getElementById("data");
  document.body.append(toasts);
  if (embedded) {
    const d = JSON.parse(embedded.textContent);
    frame(scanPage(file(d), { offline: true }).element, false);
    app.append(h("footer", {}, `AuRecon ${d.scan.version} · `, link(d.home)));
    return;
  }
  let current = null;
  async function route() {
    current?.leave?.();
    const [, page, name] = location.hash.split("/");
    try {
      current = page === "scan" ? scanPage(server(name)) : page === "guide" ? await guidePage(name) : page === "laws" ? await lawsPage() : page === "settings" ? await settingsPage() : await homePage();
      if (page !== "scan") document.title = "AuRecon";
    } catch (e) {
      current = { element: h("main", {}, h("p", { class: "empty" }, e.message)) };
    }
    frame(current.element, true);
    scrollTo(0, 0);
  }
  addEventListener("hashchange", route);
  route();
})();
