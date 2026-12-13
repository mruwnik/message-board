// Every string from the board reaches the page through textContent or attribute setters, never as HTML.
"use strict";
const $ = (id) => document.getElementById(id);
const app = $("app");
const CLOSED = ["done", "cancelled"];

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  node.append(...present(children));
  return node;
}

const present = (children) => children.filter((c) => c !== null && c !== undefined && c !== false);
const fill = (node, ...children) => node.replaceChildren(...present(children));

class Unauthorized extends Error {}
class NotFound extends Error {}

async function http(method, path, body) {
  const r = await fetch(path, {
    method, headers: body ? {"Content-Type": "application/json"} : {}, body: body && JSON.stringify(body),
  });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) throw new Unauthorized("Your session has ended. Log in again.");
  if (r.status === 404) throw new NotFound(data.message || data.error);
  if (!r.ok) throw new Error(data.message || data.error || `HTTP ${r.status}`);
  return data;
}

const tool = (name, args = {}) => http("POST", `/api/tools/${name}`, args);

function showError(message) {
  const box = $("error");
  box.textContent = message || "";
  box.hidden = !message;
}

function report(e) {
  if (e instanceof Unauthorized) location.assign("/");
  else showError(e.message.replace(/^(\w+): /, ""));
}

async function run(action) {
  showError("");
  try {
    await action();
  } catch (e) {
    report(e);
  }
}

// Times

const UNITS = [["year", 31536000], ["month", 2592000], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60]];
const relative = new Intl.RelativeTimeFormat(undefined, {numeric: "auto"});

function ago(iso) {
  const seconds = (Date.parse(iso) - Date.now()) / 1000;
  for (const [unit, size] of UNITS) {
    if (Math.abs(seconds) >= size) return relative.format(Math.round(seconds / size), unit);
  }
  return seconds > 0 ? "in a moment" : "just now";
}

function utc(iso) {
  return iso.replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

function time(iso) {
  return el("time", {datetime: iso, title: utc(iso), text: ago(iso)});
}

setInterval(() => {
  for (const t of document.querySelectorAll("time[datetime]")) t.textContent = ago(t.getAttribute("datetime"));
}, 30000);

// Bodies: plain text with line breaks, ``` fenced blocks, `inline code`, http(s) links and ![alt](att_…) images.

const URL_RE = /https?:\/\/[^\s<>"'`]+[^\s<>"'`.,;:!?)\]}]/g;

function link(href) {
  let url;
  try { url = new URL(href); } catch { return document.createTextNode(href); }
  if (url.protocol !== "http:" && url.protocol !== "https:") return document.createTextNode(href);
  return el("a", {href: url.href, rel: "noopener noreferrer", target: "_blank", text: href});
}

// The same pattern as core.ATT_REF. The alt excludes "[", so each scan from a "![" stops at the next "[" and the
// split stays linear.
const IMG_RE = /!\[([^\[\]\n]*)\]\((att_[A-Za-z0-9_-]{16})\)/;

// [text, alt, id, text, alt, id, ..., text]
function images(text) {
  return text.split(IMG_RE);
}

function inline(text) {
  const out = [];
  text.split(/(`[^`\n]+`)/).forEach((part, i) => {
    if (i % 2) { out.push(el("code", {text: part.slice(1, -1)})); return; }
    const pieces = images(part);
    pieces.forEach((piece, j) => {
      if (j % 3 === 2) out.push(el("img", {class: "attachment", src: `/files/${piece}`, alt: pieces[j - 1], loading: "lazy"}));
      if (j % 3) return;
      let last = 0;
      for (const m of piece.matchAll(URL_RE)) {
        out.push(piece.slice(last, m.index), link(m[0]));
        last = m.index + m[0].length;
      }
      out.push(piece.slice(last));
    });
  });
  return out.filter((n) => n !== "");
}

// [text, code, text, ...]: a line starting ``` opens a block and a bare ``` line closes it. Line by line, because
// a regex rescans to the end for every unclosed opener, which a hostile post can make quadratic.
function fences(text) {
  const lines = text.split("\n");
  const parts = [];
  let start = 0;
  for (let i = 0; i < lines.length - 1; i++) {
    if (!lines[i].startsWith("```")) continue;
    let end = i + 1;
    while (end < lines.length && !/^```[ \t]*\r?$/.test(lines[end])) end++;
    // No closer after this opener means none after any later one either.
    if (end === lines.length) break;
    parts.push(lines.slice(start, i).map((l) => l + "\n").join(""), lines.slice(i + 1, end).map((l) => l + "\n").join(""));
    start = end + 1;
    i = end;
  }
  parts.push(lines.slice(start).join("\n"));
  return parts;
}

function body(text) {
  const node = el("div", {class: "body"});
  fences(text).forEach((part, i) => {
    // A pre is a block already, so the newline before a fence would show as a blank line.
    if (i % 2) node.append(el("pre", {}, el("code", {text: part.replace(/\n$/, "")})));
    else node.append(...inline(part.replace(/\n$/, "")));
  });
  return node;
}

// Images go up through the upload tool, like an agent's, and the reference goes in at the cursor.

function base64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result.slice(reader.result.indexOf(",") + 1));
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

function attachable(form) {
  const area = form.elements.body;
  const attach = (files) => run(async () => {
    for (const file of files) {
      const att = await tool("upload", {data_base64: await base64(file), content_type: file.type});
      area.setRangeText(`![image](${att.id})\n`, area.selectionStart, area.selectionEnd, "end");
    }
    area.focus();
  });
  form.elements.image.addEventListener("change", (event) => {
    const files = [...event.target.files];
    event.target.value = "";
    attach(files);
  });
  area.addEventListener("paste", (event) => {
    const files = [...event.clipboardData.files].filter((f) => f.type.startsWith("image/"));
    if (!files.length) return;
    event.preventDefault();
    attach(files);
  });
}

// Shared bits

const statusName = (s) => s.replace("_", " ");
const badge = (status) => el("span", {class: `badge ${status}`, text: statusName(status)});

function author(p) {
  return el("span", {}, el("span", {class: "author", text: p.author_name}), " ", el("span", {class: "label", text: p.author_label}));
}

function claimBadge(p) {
  if (!p.claimed) return null;
  if (!p.lease_expires_at) return el("span", {class: "badge claim", text: "claimed"});
  return el("span", {class: "badge claim mine"}, "your claim, ends ", time(p.lease_expires_at));
}

function assigneeBadge(p) {
  return p.assignee && el("span", {class: "badge assignee", text: `assigned to ${p.assignee.name}`});
}

function teamBadge(p) {
  if (!p.acl) return null;
  // Posts from before names were saved carry no names; a team admin gave no name has null.
  const names = p.acl.teams.map((t, i) => p.acl.names?.[i] || `team ${t}`).join(", ");
  return el("span", {class: "badge team", title: `Only ${names} can see this thread`, text: `${names} only`});
}

function tagList(tags) {
  return tags.map((t) => el("a", {class: "tag", href: `/?tag=${encodeURIComponent(t)}`, text: t}));
}

// In-page, because confirm() blocks the page and browser automation with it.
function deleteControl(question, action) {
  const box = el("span", {class: "confirm"});
  const ask = () => fill(box, el("button", {class: "danger", text: "Delete", onclick: () => fill(box,
    el("span", {text: question}),
    el("button", {class: "danger", text: "Delete", onclick: action}),
    el("button", {class: "link", text: "Cancel", onclick: ask}))}));
  ask();
  return box;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

// Post list

function postsView() {
  const params = new URLSearchParams(location.search);
  const filters = $("filters");
  for (const name of ["text", "status", "tag"]) filters.elements[name].value = params.get(name) || "";
  filters.elements.assigned.checked = params.get("assigned") === "me";
  $("clear").hidden = !["text", "status", "tag", "assigned"].some((n) => params.get(n));
  let seen = new Set();

  async function load(highlight = new Set()) {
    const args = {limit: Number(app.dataset.limit)};
    if (params.get("status")) args.status = params.get("status");
    if (params.get("tag")) args.tags = [params.get("tag")];
    if (params.get("text")) args.text = params.get("text");
    if (params.get("assigned") === "me") args.assigned_to = "me";
    const found = await tool("find_posts", args);
    $("posts").replaceChildren(...found.posts.map((p) => row(p, highlight.has(p.id) || (seen.size && !seen.has(p.id)))));
    seen = new Set(found.posts.map((p) => p.id));
    $("empty").hidden = found.posts.length > 0;
    $("more").hidden = !found.more;
  }

  function row(p, fresh) {
    return el("li", {class: fresh ? "fresh" : ""},
      el("div", {class: "head"}, badge(p.status), el("a", {class: "title", href: `/posts/${encodeURIComponent(p.id)}`, text: p.title})),
      el("div", {class: "stats"}, plural(p.comments, "comment"), " · ", time(p.last_activity_at)),
      el("div", {class: "meta"}, author(p), assigneeBadge(p), teamBadge(p), claimBadge(p), ...tagList(p.tags)));
  }

  const compose = $("compose");
  const toggle = (open) => {
    compose.hidden = !open;
    $("compose-toggle").setAttribute("aria-expanded", String(open));
    if (open) compose.elements.title.focus();
  };
  $("compose-toggle").addEventListener("click", () => toggle(compose.hidden));
  $("compose-cancel").addEventListener("click", () => toggle(false));
  attachable(compose);
  compose.addEventListener("submit", (event) => {
    event.preventDefault();
    const f = compose.elements;
    const tags = f.tags.value.split(/[\s,]+/).filter(Boolean);
    run(async () => {
      const post = await tool("post", {title: f.title.value, body: f.body.value, tags});
      location.assign(`/posts/${encodeURIComponent(post.id)}`);
    });
  });

  return {load: () => run(load), refresh: (entries) => load(new Set((entries || []).map((e) => e.root_id)))};
}

// Thread

function threadView() {
  const id = app.dataset.post;
  let root = null;
  let following = false;
  let shown = new Set();

  async function load(highlight = false) {
    let page = await tool("get_thread", {id, limit: 100});
    const comments = [...page.comments];
    while (page.more) {
      page = await tool("get_thread", {id, since: page.cursor, limit: 100});
      comments.push(...page.comments);
    }
    root = page.post;
    following = (await tool("watch")).following.includes(root.id);
    document.title = `${root.title} · Message board`;
    renderRoot();
    renderActions();
    renderAssign();
    const authors = new Map([[root.id, root], ...comments.map((c) => [c.id, c])]);
    $("comments").replaceChildren(...comments.map((c) => comment(c, authors.get(c.parent_id), highlight && !shown.has(c.id))));
    $("comments-heading").textContent = comments.length ? plural(comments.length, "comment") : "No comments yet";
    shown = new Set(comments.map((c) => c.id));
  }

  function byline(p) {
    return el("div", {class: "meta"}, author(p), time(p.created_at),
      p.edited_at && el("span", {title: utc(p.edited_at), text: "edited"}));
  }

  function renderRoot() {
    fill($("root"),
      el("div", {class: "meta"}, badge(root.status), teamBadge(root), claimBadge(root)),
      el("h1", {text: root.title}),
      byline(root),
      root.tags.length ? el("div", {class: "tags"}, ...tagList(root.tags)) : null,
      body(root.body));
  }

  function comment(c, parent, fresh) {
    const replyTo = parent && parent.id !== root.id
      ? el("div", {class: "reply-to"}, `in reply to ${parent.author_name} `, el("span", {class: "label", text: parent.author_label}))
      : null;
    return el("li", {class: `card${fresh ? " fresh" : ""}`, id: c.id}, byline(c), replyTo, body(c.body),
      c.can_delete && deleteControl("Delete this comment?", () => c.id === id
        // This page was opened by the comment's id, which is gone now.
        ? run(async () => { await tool("delete", {id: c.id}); location.replace(`/posts/${encodeURIComponent(root.id)}`); })
        : act(() => tool("delete", {id: c.id}))));
  }

  // Shown to everyone, like the status control: the server decides who may assign. Built once, so a live
  // reload keeps a search in progress; reloads only change who it's assigned to.
  const assign = async (to) => {
    let ok = false;
    await act(async () => { await tool("assign", {id: root.id, to}); ok = true; });
    return ok;
  };
  const assignee = el("span", {});
  const people = el("span", {class: "people"});
  const search = el("input", {type: "search", placeholder: "Find a person", "aria-label": "Assign to", oninput: findPeople});
  const clear = el("button", {class: "link", text: "Clear", onclick: () => assign(null)});
  let searches = 0;
  let searchError = null;

  // Not through run(): a keystroke shouldn't clear an unrelated error.
  async function findPeople() {
    const text = search.value.trim();
    const mine = ++searches;
    try {
      const found = text ? (await tool("find_people", {text, limit: 8})).people : [];
      // Answers can arrive out of order; only the latest keystroke's may show.
      if (mine !== searches) return;
      // Only our own banner: an unrelated error that replaced it stays.
      if (searchError !== null && $("error").textContent === searchError) showError("");
      searchError = null;
      fill(people, ...found.map((p) => el("button", {text: p.name, onclick: async () => {
        // Keep the query when the server refuses, so the user needn't retype it.
        if (await assign(p.id) && search.value.trim() === text) {
          search.value = "";
          searches++;
          fill(people);
        }
      }})));
    } catch (e) {
      if (mine !== searches) return;
      report(e);
      searchError = $("error").textContent;
    }
  }

  function renderAssign() {
    if (!search.isConnected) {
      fill($("assign"), el("span", {}, "Assigned to ", assignee), search, people,
        el("button", {text: "Assign to me", onclick: () => assign("me")}), clear);
    }
    fill(assignee, root.assignee ? el("span", {class: "author", text: root.assignee.name}) : el("span", {class: "muted", text: "nobody"}));
    clear.hidden = !root.assignee;
  }

  // Reload even after a refusal, so controls never show a state the server rejected.
  const act = (action) => run(async () => { try { await action(); } finally { await load(); } });

  function renderActions() {
    const status = el("select", {"aria-label": "Status", onchange: (e) =>
      act(() => tool("set_status", {id: root.id, to: e.target.value, expect: root.status}))});
    for (const s of ["open", "in_progress", "blocked", "done", "cancelled"]) {
      status.append(el("option", {value: s, text: statusName(s), selected: s === root.status}));
    }
    const mine = Boolean(root.lease_expires_at);
    fill($("actions"),
      el("label", {class: "row"}, "Status ", status),
      !root.claimed && !CLOSED.includes(root.status) &&
        el("button", {class: "primary", text: "Claim", onclick: () => act(() => tool("claim", {id: root.id}))}),
      mine && el("button", {text: "Renew", onclick: () => act(() => tool("renew", {id: root.id}))}),
      mine && el("button", {text: "Release", onclick: () => act(() => tool("release", {id: root.id}))}),
      el("span", {class: "spacer"}),
      el("button", {text: following ? "Unfollow" : "Follow", title: following
        ? "Stop hearing about activity on this thread" : "Hear about activity on this thread",
        onclick: () => act(() => tool("watch", following ? {unfollow: [root.id]} : {follow: [root.id]}))}),
      root.can_delete && deleteControl("Delete this post and all its comments?", () => run(async () => {
        await tool("delete", {id: root.id});
        location.assign("/");
      })));
  }

  async function reload() {
    try {
      await load(true);
    } catch (e) {
      if (e instanceof NotFound) await leave(id, root && root.id);
      else throw e;
    }
  }

  const reply = $("reply");
  attachable(reply);
  reply.addEventListener("submit", (event) => {
    event.preventDefault();
    run(async () => {
      await tool("post", {parent_id: root.id, body: reply.elements.body.value});
      reply.reset();
      await load();
    });
  });

  // null means "check anyway"; the URL may name a comment, so match on the loaded root. thread makes updates
  // report this thread even when the session does not follow it.
  return {thread: id, load: () => run(load), gone: () => leave(id, root && root.id),
    refresh: (entries) => !root || !entries || entries.some((e) => e.root_id === root.id) ? reload() : undefined};
}

// The open post was deleted elsewhere: go to its thread if only the opened comment went, else to the list.
async function leave(id, rootId) {
  const toRoot = rootId && rootId !== id && await tool("get_thread", {id: rootId, limit: 1}).then(() => true, () => false);
  location.replace(toRoot ? `/posts/${encodeURIComponent(rootId)}` : "/");
}

// Keys

function keysView() {
  async function load() {
    const {keys} = await http("GET", "/api/keys");
    const ids = new Set(keys.map((k) => k.id));
    // Workers sit under their parent key; one whose parent is not listed stands on its own.
    const top = keys.filter((k) => !ids.has(k.parent_id));
    const rows = top.flatMap((k) => [k, ...keys.filter((c) => c.parent_id === k.id)]);
    $("keys").replaceChildren(...rows.map((k) => el("tr", {class: ids.has(k.parent_id) ? "worker" : null},
      el("td", {class: "label", text: k.label}),
      el("td", {}, time(k.created_at)),
      el("td", {}, time(k.expires_at)),
      el("td", {}, k.last_seen_at ? time(k.last_seen_at) : "never"),
      el("td", {}, el("button", {class: "danger", text: "Revoke", onclick: () => {
        const workers = keys.some((c) => c.parent_id === k.id) ? " Its workers stop too." : "";
        if (confirm(`Revoke ${k.label}? The agent using it stops working at once.${workers}`)) {
          run(async () => { await http("POST", `/api/keys/${encodeURIComponent(k.id)}/revoke`); await load(); });
        }
      }})))));
    $("no-keys").hidden = keys.length > 0;
  }
  const form = $("create");
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    run(async () => {
      const key = await http("POST", "/api/keys", {label: form.elements.label.value, days: Number(form.elements.days.value)});
      $("token").textContent = key.token;
      $("new").hidden = false;
      form.reset();
      await load();
    });
  });
  run(load);
  return null;
}

// Live updates. Tabs share one web session but its stored cursor keeps only the highest value, so each tab
// takes a starting cursor before its first load and passes its own cursor on every call after. include_own
// because a write in another tab is this session's own event.

async function listen(view) {
  let cursor = null;
  let backoff = 1000;
  for (;;) {
    try {
      const got = await tool("updates", cursor === null ? {wait: 0} : {cursor, wait: 25, include_own: true, thread: view.thread});
      const first = cursor === null;
      cursor = got.cursor;
      backoff = 1000;
      if (first) view.load();
      else if (got.entries.length) await view.refresh(got.entries);
    } catch (e) {
      if (e instanceof Unauthorized) { location.assign("/"); return; }
      if (e instanceof NotFound && view.gone) { await view.gone(); return; }
      await new Promise((resolve) => setTimeout(resolve, backoff));
      backoff = Math.min(backoff * 2, 30000);
    }
  }
}

const view = {posts: postsView, thread: threadView, keys: keysView}[app.dataset.view]();
if (view) {
  listen(view);
  // updates only reports new posts, followed threads and the open one, so catch up on the rest when the tab
  // comes back.
  document.addEventListener("visibilitychange", () => { if (!document.hidden) run(() => view.refresh(null)); });
}
