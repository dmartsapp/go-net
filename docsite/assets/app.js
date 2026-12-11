// Search, theme, copy buttons and the menu. No framework: the pages are
// complete without this; it only adds to them.
(() => {
  const root = document.currentScript.dataset.root || "";
  const $ = (s) => document.querySelector(s);

  // Theme: the system's, unless chosen.
  $(".theme").addEventListener("click", () => {
    const dark = matchMedia("(prefers-color-scheme: dark)").matches;
    const now = document.documentElement.dataset.theme || (dark ? "dark" : "light");
    const next = now === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("theme", next);
  });

  // Menu, on narrow screens.
  const side = $("#side");
  $(".menu").addEventListener("click", () => side.classList.toggle("open"));
  side.addEventListener("click", (e) => { if (e.target.closest("a")) side.classList.remove("open"); });

  // Copy an example.
  document.addEventListener("click", (e) => {
    const b = e.target.closest(".copy");
    if (!b) return;
    navigator.clipboard.writeText(b.parentElement.querySelector("pre").innerText).then(() => {
      b.textContent = "Copied";
      setTimeout(() => (b.textContent = "Copy"), 1200);
    });
  });

  // Search: search.json is fetched the first time the box is used.
  const q = $("#q"), list = $("#results");
  let index = null, shown = [], sel = -1;
  const load = () => index || (index = fetch(root + "search.json").then((r) => r.json()));
  const score = (e, t) => {
    const n = e.n.toLowerCase(), short = n.slice(n.indexOf(".") + 1);
    if (n === t || short === t) return 0;
    if (short.startsWith(t)) return 1;
    if (n.startsWith(t)) return 2;
    if (short.includes(t)) return 3;
    if (n.includes(t)) return 4;
    if (e.s && e.s.toLowerCase().includes(t)) return 6;
    return -1;
  };
  const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
  const render = () => {
    list.innerHTML = shown.map((e, i) =>
      `<li role="option" aria-selected="${i === sel}"><a href="${root}${e.u}"><span class="kind">${e.k}</span><span class="nm">${esc(e.n)}</span><span class="sy">${esc(e.s || "")}</span></a></li>`).join("");
    list.hidden = shown.length === 0;
  };
  q.addEventListener("focus", load);
  q.addEventListener("input", async () => {
    const t = q.value.trim().toLowerCase();
    if (!t) { shown = []; render(); return; }
    const all = await load();
    shown = all.map((e) => [score(e, t), e]).filter(([s]) => s >= 0)
      .sort((a, b) => a[0] - b[0] || a[1].n.length - b[1].n.length).slice(0, 25).map(([, e]) => e);
    sel = shown.length ? 0 : -1;
    render();
  });
  q.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!shown.length) return;
      sel = (sel + (e.key === "ArrowDown" ? 1 : shown.length - 1)) % shown.length;
      render();
      list.children[sel]?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && sel >= 0) {
      location.href = root + shown[sel].u;
      list.hidden = true;
    } else if (e.key === "Escape") {
      q.blur(); list.hidden = true;
    }
  });
  document.addEventListener("click", (e) => { if (!e.target.closest(".search")) list.hidden = true; });
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && document.activeElement !== q && !e.target.closest("input,textarea")) {
      e.preventDefault(); q.focus();
    }
  });
})();
