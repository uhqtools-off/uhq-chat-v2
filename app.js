const $ = s => document.querySelector(s), app = $('#app');
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = d => new Date(d).toLocaleString('fr-FR');
let me = null, warns = [];
async function api(u, m = 'GET', b) {
  const r = await fetch(u, { method: m, headers: b ? { 'Content-Type': 'application/json' } : {}, body: b ? JSON.stringify(b) : undefined });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || 'Erreur');
  return d;
}
const isMod = u => u && (u.role === 'admin' || u.role === 'owner');
const badge = r => r === 'owner' ? '<span class="b">Super-admin</span>' : r === 'admin' ? '<span class="b a">Admin</span>' : '';
const av = u => u.avatar ? `<img class="av" src="${esc(u.avatar)}" alt="">` : `<span class="av">${esc(u.username[0].toUpperCase())}</span>`;

async function boot() { const d = await api('/api/me'); me = d.user; warns = d.warnings || []; route(); }
function header() {
  $('#nav').innerHTML = me ? `${av(me)}<b>${esc(me.username)}</b>${badge(me.role)}${me.role === 'owner' ? '<a href="#/admin">IP bannies</a>' : ''}<button data-act="logout">Déconnexion</button>` : '<a class="btn" href="#/login">Connexion</a>';
}
async function route() {
  header();
  const h = location.hash.slice(1) || '/';
  if (me?.banned) return (app.innerHTML = `<div class="card warn"><h2>Compte banni</h2><p>${esc(me.ban_reason || '')}</p></div>`);
  const w = warns.length ? `<div class="card warn"><b>Avertissement de la modération</b>${warns.map(x => `<p>${esc(x.reason)}</p>`).join('')}<button data-act="ack">J'ai compris</button></div>` : '';
  try {
    if (h === '/login') app.innerHTML = loginView();
    else if (h === '/admin' && me?.role === 'owner') app.innerHTML = await adminView();
    else if (h.startsWith('/t/')) app.innerHTML = w + await threadView(h.slice(3));
    else app.innerHTML = w + await listView();
  } catch (e) { app.innerHTML = `<div class="card">${esc(e.message)}</div>`; }
}
const loginView = () => `<div class="card"><a class="btn" href="/auth/discord">Se connecter avec Discord</a></div>
<form class="card" data-form="login"><h3>Connexion</h3><input name="username" placeholder="Pseudo" required><input name="password" type="password" placeholder="Mot de passe" required><button>Connexion</button></form>
<form class="card" data-form="register"><h3>Créer un compte</h3><input name="username" placeholder="Pseudo (3-20)" required><input name="password" type="password" placeholder="Mot de passe (8+)" required><button>Créer</button></form>`;

async function listView() {
  const t = await api('/api/threads');
  return (me ? '<form class="card" data-form="thread"><h3>Nouveau sujet</h3><input name="title" placeholder="Titre" required maxlength="120"><textarea name="content" placeholder="Message" required maxlength="5000"></textarea><button>Publier</button></form>' : '<div class="card">Connecte-toi pour poster.</div>')
    + t.map(x => `<a class="card row" href="#/t/${x.id}"><b>${esc(x.title)}</b><small>${esc(x.username)} · ${x.posts} msg · ${fmt(x.last_post_at)}</small></a>`).join('');
}
async function threadView(id) {
  const { thread, posts } = await api('/api/threads/' + encodeURIComponent(id));
  const can = p => isMod(me) && p.user_id !== me.id && p.role !== 'owner' && (p.role !== 'admin' || me.role === 'owner');
  const tools = p => !can(p) ? '' : `<div class="tools">${p.deleted ? '' : `<button data-act="del-post" data-id="${p.id}">Supprimer</button>`}
    <button data-act="warn" data-id="${p.user_id}">Avertir</button><button data-act="${p.banned ? 'unban' : 'ban'}" data-id="${p.user_id}">${p.banned ? 'Débannir' : 'Bannir'}</button>
    ${me.role === 'owner' ? `<button data-act="ban-ip" data-id="${p.user_id}">Bannir IP</button><button data-act="role" data-id="${p.user_id}" data-role="${p.role === 'admin' ? 'user' : 'admin'}">${p.role === 'admin' ? 'Retirer admin' : 'Nommer admin'}</button>` : ''}</div>`;
  return `<h2>${esc(thread.title)}</h2>${isMod(me) ? `<button data-act="del-thread" data-id="${thread.id}">Supprimer le sujet</button>` : ''}`
    + posts.map(p => `<div class="card post">${av(p)}<div><b>${esc(p.username)}</b> ${badge(p.role)}${p.banned ? ' <span class="b x">banni</span>' : ''} <small>${fmt(p.created_at)}</small>
      <p>${p.deleted ? '<i>Message supprimé par la modération</i>' : esc(p.content)}</p>${tools(p)}</div></div>`).join('')
    + (me ? `<form class="card" data-form="reply" data-id="${thread.id}"><textarea name="content" placeholder="Répondre…" required maxlength="5000"></textarea><button>Envoyer</button></form>` : '');
}
async function adminView() {
  const l = await api('/api/ip-bans');
  return '<h2>IP bannies</h2>' + (l.map(x => `<div class="card row"><span>${esc(x.ip)} — ${esc(x.reason || '')}</span><button data-act="unban-ip" data-id="${esc(x.ip)}">Débannir</button></div>`).join('') || '<p>Aucune.</p>');
}

document.addEventListener('click', async e => {
  const b = e.target.closest('[data-act]'); if (!b) return;
  const { act, id, role } = b.dataset;
  try {
    if (act === 'logout') { await api('/auth/logout', 'POST'); me = null; warns = []; location.hash = '/'; }
    else if (act === 'ack') { await api('/api/warnings/ack', 'POST'); warns = []; }
    else if (act === 'del-post') { if (!confirm('Supprimer ce message ?')) return; await api('/api/posts/' + id, 'DELETE'); }
    else if (act === 'del-thread') { if (!confirm('Supprimer le sujet ?')) return; await api('/api/threads/' + id, 'DELETE'); location.hash = '/'; }
    else if (['warn', 'ban', 'ban-ip'].includes(act)) { const reason = prompt('Raison ?'); if (!reason) return; await api(`/api/users/${id}/${act}`, 'POST', { reason }); }
    else if (act === 'unban') await api(`/api/users/${id}/unban`, 'POST');
    else if (act === 'role') await api(`/api/users/${id}/role`, 'POST', { role });
    else if (act === 'unban-ip') await api('/api/ip-bans/' + encodeURIComponent(id), 'DELETE');
    route();
  } catch (err) { alert(err.message); }
});
document.addEventListener('submit', async e => {
  const f = e.target.dataset.form; if (!f) return;
  e.preventDefault();
  const d = Object.fromEntries(new FormData(e.target));
  try {
    if (f === 'login' || f === 'register') { await api('/auth/' + f, 'POST', d); await boot(); location.hash = '/'; }
    else if (f === 'thread') { const r = await api('/api/threads', 'POST', d); location.hash = '/t/' + r.id; }
    else if (f === 'reply') { await api(`/api/threads/${e.target.dataset.id}/posts`, 'POST', d); route(); }
  } catch (err) { alert(err.message); }
});
window.addEventListener('hashchange', route);
boot();
