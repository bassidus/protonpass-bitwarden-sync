"use strict";

const SERVICES = {
  bitwarden: {
    name: "Bitwarden", short: "Bw",
    export: [
      "Open the Bitwarden web vault or desktop app and sign in.",
      "Find “Export vault” (in the web vault it is under Tools).",
      "Choose the file format “.json”. Don't choose “.json (Encrypted)”.",
      "Confirm with your master password and save the file.",
    ],
    import: [
      "Open the Bitwarden web vault and go to Tools, then “Import data”.",
      "Choose “Bitwarden (json)” as the file format.",
      "Select the file you just saved and start the import.",
    ],
  },
  protonpass: {
    name: "Proton Pass", short: "Pp",
    export: [
      "Open Proton Pass in your browser or the desktop app and sign in.",
      "Go to Settings, then “Export”.",
      "Choose the file format JSON. Don't choose the PGP-encrypted one.",
      "Save the zip file. You don't need to unpack it.",
    ],
    import: [
      "Open Proton Pass and go to Settings, then “Import”.",
      "Choose “{from}” as the service you are importing from.",
      "Select the file you just saved and start the import.",
    ],
  },
};

const TASKS = {
  "bitwarden-to-protonpass": {
    title: "Copy missing logins to Proton Pass",
    text: "Compares both vaults and makes a file with only what Proton Pass doesn't have yet.",
    needs: ["bitwarden", "protonpass"], target: "protonpass", from: "Bitwarden",
  },
  "protonpass-to-bitwarden": {
    title: "Copy missing logins to Bitwarden",
    text: "Compares both vaults and makes a file with only what Bitwarden doesn't have yet.",
    needs: ["protonpass", "bitwarden"], target: "bitwarden",
  },
  "dedupe-bitwarden": {
    title: "Remove duplicates in Bitwarden",
    text: "Finds logins saved more than once and makes a clean copy of your vault.",
    needs: ["bitwarden"], target: "bitwarden", dedupe: true,
  },
  "dedupe-protonpass": {
    title: "Remove duplicates in Proton Pass",
    text: "Finds logins saved more than once and makes a clean copy of your vault.",
    needs: ["protonpass"], target: "protonpass", from: "Proton Pass", dedupe: true,
  },
};

const STEPS = ["Add files", "Review", "Save and import"];
const PAGE = 200; // lines shown before "Show all"

const main = document.getElementById("main");
const picker = document.getElementById("picker");
const drop = document.getElementById("drop");

let token = "";
let closed = false;
let task = null; // key in TASKS
let step = 0; // 0 choose a task, 1-3 as in STEPS
let files = {}; // service -> {name, blob, summary}
let errors = [];
let busy = "";
let result = null;
let saved = false;

// Text from vaults only ever goes through here, as text and never as HTML.
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "class") node.className = v;
    else if (v === true) node.setAttribute(k, "");
    else if (v !== false && v != null) node.setAttribute(k, v);
  }
  node.append(...children.flat().filter((c) => c != null && c !== false));
  return node;
}

const plural = (n, one, many = one + "s") => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
const say = (text) => { document.getElementById("status").textContent = text; };

async function api(path, body) {
  let res;
  try {
    res = await fetch("/api/" + path, { method: "POST", body, headers: { "X-Session": token } });
  } catch {
    showClosed();
    throw new Error("The app has been closed.");
  }
  const data = res.status === 204 ? null : await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}

/* Moving between steps. Each step is a history entry, so Back works. */

function go(next) {
  step = next;
  history.pushState({ step }, "");
  render(true);
}

addEventListener("popstate", (e) => {
  if (closed) return;
  const wanted = e.state?.step ?? 0;
  step = !task ? 0 : result ? wanted : Math.min(wanted, 1);
  if (step === 3 && !result.changed) step = 2;
  render(true);
});

function choose(key) {
  task = key;
  errors = [];
  result = null;
  saved = false;
  go(1);
}

function startOver() {
  files = {};
  task = null;
  result = null;
  errors = [];
  go(0);
}

/* Files */

const missing = () => TASKS[task].needs.filter((k) => !files[k]);

async function addFiles(list) {
  if (busy || !list.length) return;
  busy = "Reading…";
  errors = [];
  render();
  for (const file of list) {
    try {
      // Keep the content, so that a file moved or changed later can't matter.
      let blob;
      try {
        blob = new Blob([await file.arrayBuffer()]);
      } catch {
        throw new Error("This can't be opened. Add the exported file itself, not a folder.");
      }
      const summary = await api("inspect", blob);
      const service = SERVICES[summary.kind].name;
      if (!TASKS[task].needs.includes(summary.kind)) {
        throw new Error(`This is a ${service} export, but this task only needs ${SERVICES[TASKS[task].needs[0]].name}.`);
      }
      files[summary.kind] = { name: file.name, blob, summary };
      result = null;
      saved = false;
      say(`${service} export added.`);
    } catch (e) {
      errors.push({ name: file.name, text: e.message });
    }
  }
  busy = "";
  if (closed) return;
  render();
}

async function review() {
  busy = "Comparing…";
  errors = [];
  render();
  try {
    const form = new FormData();
    for (const k of TASKS[task].needs) form.append("file", files[k].blob, k);
    result = await api("run?task=" + task, form);
    saved = false;
    busy = "";
    go(2);
  } catch (e) {
    busy = "";
    errors = [{ name: "The files couldn't be processed", text: e.message }];
    if (!closed) render();
  }
}

function save() {
  const bytes = Uint8Array.from(atob(result.data), (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: result.mime }));
  el("a", { href: url, download: result.filename }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
  saved = true;
  render();
  document.getElementById("save").focus();
  say("File saved.");
}

/* Views */

function picture(key) {
  // Two vaults with rows of logins; the drawing says what the task does.
  const t = TASKS[key];
  const colour = (s) => (s === "bitwarden" ? "bw" : "pp");
  const vault = (x, s, rows) => `
    <rect class="fill-bg" x="${x}" y="34" width="150" height="126" rx="12"/>
    <text class="fill-${colour(s)}" x="${x + 16}" y="60">${SERVICES[s].name}</text>
    ${rows.map((cls, i) => `<g class="fill-${colour(s)} ${cls}"><circle cx="${x + 24}" cy="${84 + i * 26}" r="8"/><rect x="${x + 42}" y="${79 + i * 26}" width="${[88, 66, 78][i]}" height="10" rx="5"/></g>`).join("")}`;
  let art;
  if (t.dedupe) {
    const s = t.target, c = colour(s);
    art = `<rect class="ground-${c}" width="480" height="194"/>
      <rect class="fill-bg half" x="60" y="20" width="150" height="126" rx="12"/>${vault(76, s, ["", "", ""])}
      <path class="arrow" d="M246 97h34M268 84l13 13-13 13"/>${vault(300, s, ["", "", ""])}`;
  } else {
    const [a, b] = t.needs;
    art = `<rect class="ground-${colour(a)}" width="240" height="194"/><rect class="ground-${colour(b)}" x="240" width="240" height="194"/>
      ${vault(50, a, ["", "", ""])}${vault(280, b, ["", "", "fade"])}
      <circle class="arrow-bg" cx="240" cy="97" r="30"/><path class="arrow" d="M224 97h31M243 84l13 13-13 13"/>`;
  }
  const holder = document.createElement("template");
  holder.innerHTML = `<svg viewBox="0 0 480 194" aria-hidden="true">${art}</svg>`;
  return holder.content;
}

const heading = (text) => el("h1", { tabindex: "-1" }, text);
const badge = (s) => el("i", { class: "badge " + s, "aria-hidden": "true" }, SERVICES[s].short);
const list = (items) => el("ol", { class: "how" }, items.map((t) => el("li", null, t)));

function note(kind, title, ...text) {
  return el("div", { class: "note " + kind }, el("p", null, el("strong", null, title)), text.map((t) => el("p", null, t)));
}

function stepper() {
  return el("ol", { class: "steps", "aria-label": "Steps" }, STEPS.map((name, i) =>
    el("li", { class: i + 1 < step ? "done" : "", "aria-current": i + 1 === step && "step" }, el("b", null, String(i + 1)), name)));
}

function chooseView() {
  return [
    heading("What do you want to do?"),
    el("p", { class: "lead" }, "You export your vault to a file, this app checks it, and you import the result. Your vaults aren't touched until you import something yourself."),
    el("div", { class: "tasks" }, Object.entries(TASKS).map(([key, t]) =>
      el("button", { type: "button", class: "task", id: key, onclick: () => choose(key) },
        picture(key), el("span", null, el("strong", null, t.title), el("small", null, t.text))))),
  ];
}

function slot(kind) {
  const f = files[kind];
  const s = SERVICES[kind].name;
  return el("div", { class: "slot" }, badge(kind),
    el("div", null, el("strong", null, `${s} export`),
      f ? [el("span", null, f.name), el("span", { class: "ready" }, `Ready: ${plural(f.summary.logins, "login")}, ${plural(f.summary.others, "other item")}`)]
        : el("span", null, "Not added yet")),
    f && el("button", { type: "button", class: "quiet", "aria-label": `Remove the ${s} file`, disabled: !!busy, onclick: () => { delete files[kind]; result = null; render(); } }, "Remove"));
}

function filesView() {
  const t = TASKS[task];
  const both = t.needs.length > 1;
  return [
    stepper(),
    heading(t.title),
    el("p", { class: "lead" }, both
      ? "Export both vaults, then add the two files here. The order doesn't matter: each file is recognized automatically."
      : `Export your ${SERVICES[t.needs[0]].name} vault, then add the file here.`),
    el("div", { class: "files" },
      el("div", null, t.needs.map((k) => el("section", { class: "guide" },
        el("h2", null, badge(k), `Export from ${SERVICES[k].name}`), list(SERVICES[k].export)))),
      el("div", { class: "left" },
        el("div", { class: "zone" },
          el("strong", null, both ? "Drag and drop your files here" : "Drag and drop your file here"),
          el("p", null, "or pick from your computer"),
          el("button", { type: "button", class: missing().length ? "primary" : "plain", id: "choose", disabled: !!busy, onclick: () => picker.click() },
            busy === "Reading…" ? busy : both ? "Choose files" : "Choose file")),
        t.needs.map(slot),
        el("div", { role: "alert" }, errors.map((e) => note("bad", e.name, e.text))))),
    el("div", { class: "actions" },
      el("button", { type: "button", class: "primary", id: "review", disabled: !!busy || missing().length > 0, onclick: review },
        busy === "Comparing…" ? busy : "Review changes"),
      el("button", { type: "button", class: "plain", onclick: startOver }, "Back")),
  ];
}

function numbers(items) {
  return el("dl", { class: "numbers" }, items.filter(Boolean).map(([n, label, tone]) =>
    el("div", { class: n && tone ? tone : "" }, el("dt", null, label), el("dd", null, n.toLocaleString("en")))));
}

function sectionView(s) {
  const line = (e) => el("li", { class: e.warn ? "warn" : "" }, e.name, e.detail && el("span", null, e.detail));
  const ul = el("ul", null, s.entries.slice(0, PAGE).map(line));
  const more = s.entries.length > PAGE && el("button", { type: "button", class: "plain", onclick: (ev) => {
    ul.append(...s.entries.slice(PAGE).map(line));
    ev.target.remove();
  } }, `Show all ${s.entries.length.toLocaleString("en")}`);
  return el("details", { class: s.tone === "plain" ? "" : s.tone, open: s.tone === "warn" && s.entries.length <= 12 },
    el("summary", null, s.title, el("i", null, s.entries.length.toLocaleString("en"))),
    el("p", null, s.help), ul, more);
}

function reviewView() {
  const t = TASKS[task], c = result.counts, target = SERVICES[t.target].name;
  const title = t.dedupe
    ? result.changed ? `${plural(c.removed, "duplicate")} to remove` : "No duplicates found"
    : result.changed ? `${plural(c.kept, "item")} to copy to ${target}` : `Nothing to copy to ${target}`;
  return [
    stepper(),
    heading(title),
    el("p", { class: "lead" }, result.changed
      ? "This is only a preview. Look through the lists before you save the file. Passwords are never shown."
      : "There is nothing to import. When you're done here, delete the files you exported: they contain your passwords in plain text."),
    t.dedupe
      ? numbers([[c.kept, "items kept"], [c.removed, "duplicates removed"], [c.flagged, "marked for you to check", "warn"], c.trashed && [c.trashed, "in the trash, left out"]])
      : numbers([[c.kept, "items to copy"], [c.identical + c.nonLoginExists, `already in ${target}`], [c.targetNewer, `newer in ${target}, skipped`, "warn"],
        c.trashOnly && [c.trashOnly, `in the ${target} trash, skipped`, "warn"], c.trashed && [c.trashed, "in the trash, left out"]]),
    result.sections.map(sectionView),
    el("div", { class: "actions" },
      result.changed && el("button", { type: "button", class: "primary", id: "next", onclick: () => go(3) }, "Continue"),
      result.changed && el("button", { type: "button", class: "plain", onclick: () => go(1) }, "Back to files"),
      !result.changed && el("button", { type: "button", class: "primary", onclick: startOver }, "Do something else")),
  ];
}

function saveView() {
  const t = TASKS[task], c = result.counts, target = SERVICES[t.target].name;
  const importing = SERVICES[t.target].import.map((s) => s.replace("{from}", t.from));
  const steps = t.dedupe
    ? [
      "Keep the file you exported as a backup until everything below is done.",
      `Write down what the file can't bring back (see “Not included”).`,
      `Delete the items in your ${target} vault. Otherwise the import adds a second copy of everything.`,
      ...importing,
      "Check that your logins are there and that a few of them work.",
    ]
    : [...importing, `Check that the new items are in ${target}.`];
  if (c.flagged) steps.push("Search for “DUPLICATE?” and sort out the logins with different passwords.");
  if (c.conflicts) {
    steps.push("Search for “CONFLICT” and delete the entry with the outdated password.");
  }
  return [
    stepper(),
    heading("Save the file and import it"),
    el("div", { class: "save" },
      el("div", null, el("strong", null, result.filename), el("span", null, saved ? "Saved. Look in your Downloads folder, unless your browser asked where to put it." : `${plural(c.kept, "item")}, ready for ${target}`)),
      el("button", { type: "button", class: saved ? "plain" : "primary", id: "save", onclick: save }, saved ? "Save again" : "Save file")),
    el("div", { class: "two" },
      el("section", null, el("h2", null, "Then do this"), list(steps)),
      el("div", null,
        note("warn", "Not included", "Passkeys and file attachments are never part of the file. " + (t.dedupe
          ? "Set up passkeys again and download attachments before you delete anything."
          : "Set up passkeys again and move attachments by hand."),
        task === "dedupe-protonpass" && "All your Proton Pass vaults are combined into one, called Personal."),
        note("bad", "Delete the files when you're done", "The exports and the new file contain all your passwords in plain text. Delete them and empty the trash once you've checked the import."))),
    el("div", { class: "actions" },
      el("button", { type: "button", class: "plain", onclick: () => go(2) }, "Back to review"),
      el("button", { type: "button", class: "plain", onclick: startOver }, "Do something else")),
  ];
}

function render(moved) {
  if (closed) return;
  const focused = document.activeElement?.id;
  main.replaceChildren(...[chooseView, filesView, reviewView, saveView][step]().flat().filter(Boolean));
  if (moved) {
    scrollTo(0, 0);
    main.querySelector("h1").focus();
  } else if (focused) {
    document.getElementById(focused)?.focus();
  }
}

function message(title, text) {
  closed = true;
  files = {};
  result = null;
  document.getElementById("quit").hidden = true;
  main.replaceChildren(el("div", { class: "narrow" }, heading(title), el("p", { class: "lead" }, text)));
  main.querySelector("h1").focus();
}

const showClosed = () => closed || message("The app is closed", "You can close this tab. Start the app again to continue. Remember to delete exported files that you no longer need.");

/* Events that belong to the whole page */

document.getElementById("home").addEventListener("click", (e) => {
  e.preventDefault();
  if (!closed && step) startOver();
});
document.getElementById("quit").addEventListener("click", async () => {
  await api("quit").catch(() => {});
  showClosed();
});
picker.addEventListener("change", () => {
  const chosen = [...picker.files];
  picker.value = ""; // so that the same file can be picked again
  addFiles(chosen);
});

// The whole window takes drops: a near miss must not make the browser open
// the export file, which would show every password.
let depth = 0;
const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes("Files");
addEventListener("dragenter", (e) => {
  if (!hasFiles(e)) return;
  e.preventDefault();
  depth++;
  drop.hidden = closed || step !== 1;
});
addEventListener("dragleave", (e) => {
  if (hasFiles(e) && --depth <= 0) { depth = 0; drop.hidden = true; }
});
addEventListener("dragover", (e) => {
  if (!hasFiles(e)) return;
  e.preventDefault();
  e.dataTransfer.dropEffect = !closed && step === 1 ? "copy" : "none";
});
addEventListener("drop", (e) => {
  e.preventDefault();
  depth = 0;
  drop.hidden = true;
  if (!closed && step === 1) addFiles([...e.dataTransfer.files]);
});

/* Start */

// An open request tells the app that this tab is still here.
async function stayConnected() {
  try {
    const res = await fetch("/api/alive", { headers: { "X-Session": token } });
    if (!res.ok) throw new Error();
    const reader = res.body.getReader();
    while (!(await reader.read()).done);
  } catch { /* closed either way */ }
  showClosed();
}

async function start() {
  const code = location.hash.slice(1);
  history.replaceState({ step: 0 }, "", "/");
  try {
    if (code) {
      token = (await api("session", code)).token;
      sessionStorage.setItem("token", token);
    } else {
      token = sessionStorage.getItem("token") || "";
      if (!token) throw new Error("This page isn't connected to the app. Start the app again.");
    }
  } catch (e) {
    if (!closed) message("Start the app again", e.message);
    return;
  }
  stayConnected();
  render();
}
start();
