// PK95 AD: what only AD does, in plain JS on top of pk95-ui.js (PK95 Design), which brings dialogs, confirm,
// toast, tables, dropdowns, date and number fields and the connection notice. The pages are static HTML in
// PK95 Design (web/pages); this file fills them from the app's own JSON API (session cookie + CSRF token)
// and sends changes there. Passwords are read once when a form is sent and cleared afterwards; they never go
// into a list, a log or a message. The settings of a policy are static/ad-gpo.js, which uses window.pk95ad.
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const ui = () => window.pk95ui;
    const toast = (kind, text) => ui().toast(kind, text);

    // ------------------------------------------------------------------ formatting

    const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
    // names break after dots, dashes, slashes and the like; IPv4 addresses, times and durations never get this
    const brk = (v) => esc(v).replace(/([.\\/_@,-])/g, '$1<wbr>');
    const sprite = () => ($('svg.pk-icon use')?.getAttribute('href') || '/ui/icons.svg').split('#')[0];
    const icon = (name) => `<svg class="pk-icon" aria-hidden="true"><use href="${sprite()}#${name}"/></svg>`;
    const pad = (n) => String(n).padStart(2, '0');
    /** Unix milliseconds → "14.11.2026, 08:14", "–" for 0 */
    const when = (ms) => {
        if (!ms) return '–';
        const d = new Date(ms);
        return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}, ${pad(d.getHours())}:${pad(d.getMinutes())}`;
    };
    const day = (ms) => { const d = new Date(ms); return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}`; };
    const isoDay = (ms) => { const d = new Date(ms); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };
    const fixed = (n, digits) => Number(n).toLocaleString('de-DE', { minimumFractionDigits: digits, maximumFractionDigits: digits });
    const num = (n) => Number(n || 0).toLocaleString('de-DE');
    const bytes = (n) => {
        n = Number(n || 0);
        if (n < 1024) return `${n} B`;
        if (n < 1024 * 1024) return `${fixed(n / 1024, 1)} KB`;
        return `${fixed(n / 1024 / 1024, 1)} MB`;
    };
    const limit = (s, n) => (s.length > n ? s.slice(0, n) + '…' : s);
    const enc = encodeURIComponent;
    const clone = (v) => JSON.parse(JSON.stringify(v));
    const norm = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v ?? ''));
    const sameSet = (a, b) => JSON.stringify([...a].map(String).sort()) === JSON.stringify([...b].map(String).sort());
    const int = (v) => { v = String(v ?? '').trim(); return /^-?\d+$/.test(v) ? parseInt(v, 10) : v; };
    const query = (params) => {
        const q = new URLSearchParams();
        for (const [k, v] of Object.entries(params)) if (v !== '' && v !== null && v !== undefined && v !== false) q.set(k, v);
        const s = q.toString();
        return s ? '?' + s : '';
    };
    const tag = (text, tip) => `<span class="pk-tag"${tip ? ` data-pk-tip="${esc(tip)}"` : ''}>${esc(text)}</span>`;
    const badge = (text, tone) => `<span class="pk-badge${tone ? ' pk-badge--' + tone : ''}">${esc(text)}</span>`;
    const iconButton = (act, id, label, tip, name, red = false, extra = '') =>
        `<button type="button" class="pk-iconbtn${red ? ' pk-iconbtn--red' : ''}" data-act="${act}" data-id="${esc(id)}" aria-label="${esc(label)}" data-pk-tip="${esc(tip)}"${extra}>${icon(name)}</button>`;
    // mono values: names (DNS, DN, SID) break at dots, commas and dashes; 'ip' never breaks
    const kv = (rows) => rows.map(([k, v, mono]) => `<div><dt>${esc(k)}</dt><dd${mono === 'ip' ? ' class="pk-mono pk-nowrap"' : (mono ? ' class="pk-mono pk-break"' : '')}>${v === '' || v === null || v === undefined ? '<span class="pk-muted">–</span>' : (mono && mono !== 'ip' ? brk(v) : esc(v))}</dd></div>`).join('');

    /** the list filters in the address */
    const fromUrl = (names) => { const p = new URLSearchParams(location.search); return Object.fromEntries(names.map((n) => [n, p.get(n) || ''])); };
    const toUrl = (values) => {
        const p = new URLSearchParams(location.search);
        for (const [k, v] of Object.entries(values)) { if (v) p.set(k, v); else p.delete(k); }
        const s = p.toString();
        history.replaceState(null, '', location.pathname + (s ? '?' + s : ''));
    };

    // ------------------------------------------------------------------ the API

    class ApiError extends Error {
        constructor(status, message, data) {
            super(message);
            this.status = status;
            this.data = data;
        }
    }

    const csrf = () => $('meta[name="csrf-token"]')?.content || $('input[name="csrf_token"]')?.value || '';

    // api: JSON in and out. Without a connection the design's notice appears; an expired session (401) goes to
    // the login, or with unsaved input shows a notice (loggedOut). Signed in again in another tab, a refused
    // write fetches the new CSRF token and is sent once more.
    async function api(path, { method = 'GET', body, again = false } = {}) {
        const headers = { Accept: 'application/json', 'X-CSRF-Token': csrf() };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        let res;
        try {
            res = await fetch(path, { method, credentials: 'same-origin', headers, body: body === undefined ? undefined : JSON.stringify(body) });
        } catch {
            ui().checkConnection();
            throw new ApiError(0, 'PK95 AD ist gerade nicht erreichbar. Deine Eingaben bleiben stehen.');
        }
        const text = await res.text();
        let data = null;
        try { data = text ? JSON.parse(text) : null; } catch { data = text; }
        if (res.status === 401 && !path.startsWith('/login')) loggedOut();
        if (res.status === 403 && !again && !path.startsWith('/login') && data && data.error === 'Ungültiges CSRF-Token.' && await freshToken()) {
            return api(path, { method, body, again: true });
        }
        if (res.status >= 502) ui().checkConnection();
        if (res.ok) $('[data-logged-out]')?.remove();
        if (!res.ok) throw new ApiError(res.status, (data && typeof data === 'object' && (data.error || data.message)) || 'Fehler ' + res.status + '.', data);
        return data;
    }

    // ------------------------------------------------------------------ unsaved input

    for (const name of ['input', 'change']) {
        document.addEventListener(name, (e) => {
            const form = e.target.closest?.('form[data-track]');
            if (form) form.dataset.dirty = '1';
        });
    }
    document.addEventListener('reset', (e) => { if (e.target.dataset) delete e.target.dataset.dirty; });
    const editorDirty = () => !!window.pk95ad?.editorDirty?.();
    const unsaved = () => !!document.querySelector('form[data-track][data-dirty], dialog[open][data-dirty]') || editorDirty();

    // loggedOut: the session is gone (a restart, idle too long). With unsaved input the page stays and says so,
    // the login opens beside it; otherwise straight to the login.
    function loggedOut() {
        if (!unsaved()) {
            location.href = '/login';
            return;
        }
        if ($('[data-logged-out]')) return;
        const note = document.createElement('div');
        note.className = 'pk-note pk-note--red';
        note.setAttribute('role', 'alert');
        note.dataset.loggedOut = '';
        note.innerHTML = '<div><b>Du bist abgemeldet</b>Kopiere deine Eingaben und melde dich neu an.</div>' +
            '<a class="pk-btn pk-btn--plain pk-btn--small" href="/login" target="_blank" rel="noopener">Neu anmelden</a>';
        ($('dialog[open] .pk-dialog__body') || $('[data-page]'))?.prepend(note);
    }

    // freshToken: the CSRF token of the current session (after signing in again in another tab); true when it changed
    async function freshToken() {
        try {
            const res = await fetch(location.pathname, { credentials: 'same-origin', headers: { Accept: 'text/html' } });
            if (!res.ok || res.redirected) return false;
            const token = new DOMParser().parseFromString(await res.text(), 'text/html').querySelector('meta[name="csrf-token"]')?.content;
            const meta = $('meta[name="csrf-token"]');
            if (!token || !meta || token === meta.content) return false;
            meta.content = token;
            $$('input[name="csrf_token"]').forEach((i) => { i.value = token; });
            return true;
        } catch {
            return false;
        }
    }

    // pageBusy: a dialog, unsaved input, a hidden tab or a focused field: the page is not refreshed by itself now
    function pageBusy() {
        if (document.hidden || document.querySelector('dialog[open]') || unsaved()) return true;
        const a = document.activeElement;
        return !!(a && a.closest('[data-page]') && a.matches('input, select, textarea, .pk-combo *'));
    }

    // busy: the button turns busy while fn runs (site/bausteine/knoepfe.html → Beschäftigt)
    async function busy(button, fn) {
        if (button?.disabled) return undefined;
        button?.setAttribute('aria-busy', 'true');
        if (button) button.disabled = true;
        try {
            return await fn();
        } finally {
            button?.removeAttribute('aria-busy');
            if (button) button.disabled = false;
        }
    }

    // ------------------------------------------------------------------ field errors

    // The server's message stands under its field: setCustomValidity, then pk95-ui shows it like its own check.
    // Any input in the form clears all of the server's messages there: one answer refused the whole form, and a
    // field nobody touches must not keep blocking it. This listener runs before pk95-ui's; for the other fields a
    // change event that does not bubble lets pk95-ui take their message away too.
    let clearing = false;
    for (const name of ['input', 'change']) {
        window.addEventListener(name, (e) => {
            const form = e.target?.form;
            if (clearing || !form) return;
            $$('[data-error-for]', form).forEach((slot) => { slot.hidden = true; });
            const stale = [...form.elements].filter((el) => el.dataset.serverError !== undefined);
            if (!stale.length) return;
            clearing = true;
            try {
                for (const el of stale) {
                    el.setCustomValidity('');
                    delete el.dataset.serverError;
                    if (el !== e.target) el.dispatchEvent(new Event('change'));
                }
            } finally {
                clearing = false;
            }
        }, true);
    }

    function clearErrors(form) {
        if (!form) return;
        for (const el of form.elements) if (el.dataset.serverError !== undefined) { el.setCustomValidity(''); delete el.dataset.serverError; }
        $$('[data-error-for]', form).forEach((slot) => { slot.hidden = true; slot.textContent = ''; });
    }

    /** the message at the field named key (or a [data-error-for] slot); false when the form has neither */
    function fieldError(form, key, msg) {
        let el = form.elements.namedItem(key);
        if (el && !el.setCustomValidity && el.length) el = el[0];
        if (el && el.setCustomValidity && !el.disabled && el.type !== 'hidden') {
            el.setCustomValidity(msg);
            el.dataset.serverError = '';
            el.closest('details:not([open])')?.setAttribute('open', '');
            return true;
        }
        const slot = form.querySelector(`[data-error-for="${CSS.escape(key)}"]`);
        if (slot) { slot.textContent = msg; slot.hidden = false; return true; }
        return false;
    }

    // fail: field errors of a 422 at their fields, everything else as a message (an expired session says so itself)
    function fail(e, form, map = (k) => k) {
        const fields = e?.status === 422 && e.data && typeof e.data === 'object' ? e.data.fields : null;
        if (form && fields && Object.keys(fields).length) {
            let shown = false;
            for (const [k, v] of Object.entries(fields)) shown = fieldError(form, map(k), v) || shown;
            if (shown) { form.reportValidity(); return; }
        }
        if (e?.status === 401) return;
        toast('error', fields ? Object.values(fields)[0] : (e?.message || 'PK95 AD antwortet nicht.'));
    }

    // ------------------------------------------------------------------ forms and dialogs

    function setValues(form, values) {
        for (const [k, v] of Object.entries(values)) {
            const el = form.elements.namedItem(k);
            if (!el) continue;
            if (el.type === 'checkbox') el.checked = !!v;
            else if (el.multiple) { const want = new Set((v || []).map(String)); for (const o of el.options) o.selected = want.has(o.value); el.dispatchEvent(new Event('pk-sync')); }
            else el.value = v ?? '';
        }
    }
    const checked = (form, name) => !!form.elements.namedItem(name)?.checked;
    const value = (form, name) => String(form.elements.namedItem(name)?.value ?? '');
    const chosen = (form, name) => [...(form.elements.namedItem(name)?.selectedOptions || [])].map((o) => o.value).filter((v) => v !== '');
    /** a password, read when the form is sent; clearSecrets empties the field right after */
    const secret = (form, name) => String(form.elements.namedItem(name)?.value ?? '');
    const clearSecrets = (form) => $$('input[type="password"]', form).forEach((el) => { el.value = ''; });

    function openDialog(dialog) {
        $$('form', dialog).forEach(clearErrors);
        $('[data-logged-out]', dialog)?.remove();
        delete dialog.dataset.dirty;
        dialog.showModal();
        // long content (scripts) starts at its first line and column, not where setting the value left the caret
        const top = () => $$('textarea', dialog).forEach((t) => {
            if (!t.disabled) t.setSelectionRange(0, 0);
            t.scrollTop = 0;
            t.scrollLeft = 0;
        });
        top();
        const first = $('.pk-dialog__body input:not([type="hidden"]):not([disabled]):not([type="checkbox"]), .pk-dialog__body textarea:not([disabled])', dialog);
        if (first && !first.closest('[hidden], details:not([open])')) setTimeout(() => { first.focus(); top(); });
    }
    const closeDialog = (dialog) => { delete dialog.dataset.dirty; dialog.close(); };

    /** <option> lines; items {value, label, hint, group} keep their order, groups become optgroups */
    function optionsHtml(items) {
        let html = '';
        let group = null;
        for (const o of items) {
            if ((o.group || null) !== group) {
                if (group !== null) html += '</optgroup>';
                group = o.group || null;
                if (group !== null) html += `<optgroup label="${esc(group)}">`;
            }
            html += `<option value="${esc(o.value)}"${o.hint ? ` data-hint="${esc(o.hint)}"` : ''}${o.disabled ? ' disabled' : ''}>${esc(o.label)}</option>`;
        }
        if (group !== null) html += '</optgroup>';
        return html;
    }
    /** replaces the options of a select, keeping its first ("all") option when keepFirst */
    function fillSelect(select, items, keepFirst = false) {
        const first = keepFirst && select.options[0] && select.options[0].value === '' ? select.options[0].outerHTML : '';
        const keep = select.multiple ? [] : select.value;
        select.innerHTML = first + optionsHtml(items);
        if (!select.multiple) select.value = [...select.options].some((o) => o.value === keep) ? keep : (select.options[0]?.value ?? '');
        select.dispatchEvent(new Event('pk-sync'));
    }

    // ------------------------------------------------------------------ the OU tree

    function flattenOus(root) {
        const out = [];
        const walk = (node, depth, parent) => {
            out.push({
                id: String(node.id ?? ''), name: String(node.name ?? ''), path: String(node.path ?? ''), type: String(node.type ?? 'ou'),
                depth, protected: !!node.protected, block_inheritance: !!node.block_inheritance,
                description: String(node.description ?? ''), parent_id: parent,
            });
            for (const child of node.children || []) if (child && typeof child === 'object') walk(child, depth + 1, String(node.id ?? ''));
        };
        if (root && typeof root === 'object') walk(root, 0, '');
        return out;
    }
    /** a container selection: the domain root, OUs and containers (not Builtin); linkTargets: domain and OUs */
    const ouOptions = (ous, linkTargets = false) => ous.filter((o) => o.type !== 'builtin' && (!linkTargets || ['domain', 'ou'].includes(o.type)))
        .map((o) => ({ value: o.id, label: o.path === '' ? `${o.name} (Domäne)` : o.path }));

    // ------------------------------------------------------------------ what every page shares

    /** the notice when the domain is not set up yet (409) or PK95 AD does not answer */
    function showState(root, kind, message = '') {
        const box = $('[data-state]', root);
        if (!box) return;
        if (kind === 'not-ready') {
            box.innerHTML = '<div class="pk-note" data-ad-not-ready><div><b>Die Domäne ist noch nicht eingerichtet</b>Benutzer, Gruppen, Computer, Gruppenrichtlinien, DNS und Skripte gibt es erst, wenn PK95 AD als Domänencontroller eingerichtet ist.</div><a class="pk-btn pk-btn--plain pk-btn--small" href="/domain">Zum Einrichtungsassistenten</a></div>';
        } else if (kind === 'error') {
            box.innerHTML = `<div class="pk-note pk-note--yellow" role="alert"><div><b>PK95 AD antwortet nicht</b>${esc(message)}</div><button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-act="retry">Erneut versuchen</button></div>`;
        } else {
            box.innerHTML = '';
        }
    }

    /** sorted tables keep their order after new rows (pk95-ui sorts by data-value or the text of a cell) */
    function keepSort(table) {
        const th = table?.tHead?.querySelector('th[aria-sort]');
        if (th && table.tBodies[0].rows.length > 1) ui().sort(table, th.cellIndex, th.getAttribute('aria-sort'));
    }

    /**
     * A list page: filters in the address, a table that is filled anew, an empty state, a skeleton while loading.
     * o: { filters, sticky, url(filters), row(item), empty(filtered) → html, after(list) }
     */
    function listPage(root, o) {
        const st = { filters: fromUrl(o.filters), rows: [], total: 0, loaded: false };
        const area = $('[data-rows]', root);
        const wrap = $('[data-table]', root);
        const table = $('table', wrap);
        const more = $('[data-more]', root);
        const reset = $('[data-act="reset"]', root);
        for (const f of o.filters) { const el = $(`[data-filter="${f}"]`, root); if (el) el.value = st.filters[f]; }
        const filtered = () => o.filters.some((f) => st.filters[f] !== '' && !(o.sticky || []).includes(f));

        function render() {
            const rows = st.rows;
            table.tBodies[0].innerHTML = rows.map(o.row).join('');
            keepSort(table);
            wrap.hidden = rows.length === 0;
            area.innerHTML = rows.length === 0 ? o.empty(filtered()) : '';
            area.hidden = rows.length > 0;
            if (more) {
                more.hidden = !(st.total > rows.length);
                more.textContent = `${num(rows.length)} von ${num(st.total)} angezeigt. Grenze die Suche ein.`;
            }
            if (reset) reset.hidden = !filtered();
        }
        async function load() {
            area.setAttribute('aria-busy', 'true');
            wrap.setAttribute('aria-busy', 'true');
            try {
                const list = await api(o.url(st.filters));
                st.rows = Array.isArray(list) ? list : (list?.items || []);
                st.total = Array.isArray(list) ? st.rows.length : (list?.total ?? st.rows.length);
                st.loaded = true;
                showState(root, '');
                $('[data-list]', root).hidden = false;
                o.after?.(list);
                render();
                return true;
            } catch (e) {
                if (e.status === 409) { showState(root, 'not-ready'); $('[data-list]', root).hidden = true; } else if (e.status !== 401) showState(root, 'error', e.message);
                return false;
            } finally {
                area.removeAttribute('aria-busy');
                wrap.removeAttribute('aria-busy');
            }
        }
        let timer = null;
        const changed = () => {
            for (const f of o.filters) { const el = $(`[data-filter="${f}"]`, root); if (el) st.filters[f] = el.value.trim(); }
            toUrl(st.filters);
            load();
        };
        root.addEventListener('input', (e) => {
            if (e.target.matches?.('input[data-filter]')) { clearTimeout(timer); timer = setTimeout(changed, 300); }
        });
        root.addEventListener('change', (e) => { if (e.target.matches?.('select[data-filter]')) changed(); });
        root.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && e.target.matches?.('input[data-filter]') && e.target.value !== '') { e.target.value = ''; changed(); }
        });
        reset?.addEventListener('click', () => {
            for (const f of o.filters) { if ((o.sticky || []).includes(f)) continue; const el = $(`[data-filter="${f}"]`, root); if (el) el.value = ''; }
            changed();
        });
        return { st, load, render, filtered };
    }

    /** the OUs for the filters and dialogs of a page; null when the domain is not set up or AD does not answer */
    async function loadOus(root) {
        try {
            const ous = flattenOus(await api('/api/ous'));
            const options = ouOptions(ous);
            $$('[data-ou-filter]', root).forEach((s) => fillSelect(s, options, true));
            $$('[data-ou-select]', root).forEach((s) => fillSelect(s, options, s.options[0]?.value === ''));
            return ous;
        } catch (e) {
            if (e.status === 409) showState(root, 'not-ready');
            else if (e.status !== 401) showState(root, 'error', e.message);
            return null;
        }
    }

    // ==== Benutzer ================================================================================================

    const USER_FIELDS = ['username', 'given_name', 'surname', 'display_name', 'upn', 'email', 'description', 'enabled',
        'must_change_password', 'password_never_expires', 'profile_path', 'home_directory', 'home_drive', 'script_path'];
    const USER_FLAGS = ['enabled', 'must_change_password', 'password_never_expires'];

    function usersPage(root) {
        const dialog = $('[data-user-dialog]', root);
        const form = $('[data-user-form]', dialog);
        const pwDialog = $('[data-password-dialog]', root);
        const pwForm = $('[data-password-form]', pwDialog);
        let editing = null;
        let original = {};
        let details = {};
        let passwordFor = null;

        const isAdmin = (u) => u.builtin && u.username === 'Administrator';
        const expired = (u) => (u.expires_at || 0) > 0 && u.expires_at < Date.now();
        const nameOf = (u) => u.display_name || u.username;
        const tags = (u) => [
            u.builtin ? tag('Built-in') : '', !u.enabled ? badge('Deaktiviert') : '', u.locked ? badge('Gesperrt', 'red') : '',
            expired(u) ? badge('Abgelaufen', 'red') : '', !expired(u) && (u.expires_at || 0) > 0 ? badge('Läuft ab ' + day(u.expires_at), 'yellow') : '',
            u.must_change_password ? tag('Kennwort ändern') : '',
        ].join('');

        const list = listPage(root, {
            filters: ['q', 'ou'],
            url: (f) => '/api/users' + query({ search: f.q, ou_id: f.ou, recursive: f.ou ? 1 : '' }),
            empty: (filtered) => filtered
                ? `<div class="pk-empty">${icon('search')}<div><b>Keine passenden Benutzer</b><p>Ändere die Suche oder setze die Filter zurück.</p></div></div>`
                : `<div class="pk-empty">${icon('user')}<div><b>Noch keine Benutzer</b><p>Lege das erste Konto an.</p></div><button type="button" class="pk-btn" data-act="create">${icon('plus')} Benutzer anlegen</button></div>`,
            row: (u) => `<tr${u.enabled ? '' : ' class="pk-table__off"'}>
                <td class="pk-table__switch">${isAdmin(u) ? tag('immer', 'Der Administrator lässt sich nicht deaktivieren')
                    : `<button type="button" class="pk-switch" role="switch" aria-checked="${u.enabled ? 'true' : 'false'}" aria-label="${esc(u.username)} aktiv" data-pk-remote data-act="toggle" data-id="${esc(u.id)}"></button>`}</td>
                <td data-value="${esc(nameOf(u))}"><button type="button" class="pk-link pk-break" data-act="edit" data-id="${esc(u.id)}">${brk(nameOf(u))}</button>
                    <small class="pk-mono pk-break">${brk(u.username)}${u.email ? ' · ' + brk(u.email) : ''}</small>
                    ${tags(u) ? `<span class="pk-actions">${tags(u)}</span>` : ''}
                    <small class="pk-alt-1280 pk-break">${brk(u.ou_path)}</small></td>
                <td data-label="Organisationseinheit" class="pk-col-1280 pk-break">${brk(u.ou_path)}</td>
                <td data-label="Letzte Anmeldung" class="pk-col-1440 pk-nowrap" data-value="${u.last_logon || 0}">${when(u.last_logon)}</td>
                <td class="pk-table__act">${u.locked ? `<button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-act="unlock" data-id="${esc(u.id)}">Entsperren</button>` : ''}
                    ${iconButton('password', u.id, 'Kennwort für ' + u.username + ' setzen', 'Kennwort setzen', 'key')}
                    ${iconButton('edit', u.id, u.username + ' bearbeiten', 'Bearbeiten', 'pencil')}
                    ${u.protected ? '' : iconButton('delete', u.id, u.username + ' löschen', 'Löschen', 'trash', true)}</td>
            </tr>`,
        });
        const row = (id) => list.st.rows.find((u) => String(u.id) === String(id));

        async function groups() {
            const g = await api('/api/groups');
            fillSelect($('[data-group-select]', form), (g?.items || []).map((x) => ({ value: String(x.id), label: String(x.name), hint: String(x.ou_path || '') })));
        }

        function show(isNew, u = {}) {
            const locked = !!u.protected;
            $('#user-dialog-title').textContent = isNew ? 'Benutzer anlegen' : (u.display_name || 'Benutzer bearbeiten');
            $('[data-submit]', form).textContent = isNew ? 'Anlegen' : 'Speichern';
            const note = $('[data-protected-note]', form);
            note.hidden = !locked;
            note.textContent = 'Ein eingebautes Konto: Name, Ort und Anmeldename bleiben, wie sie sind' + (u.username === 'Administrator' ? ', und es lässt sich nicht deaktivieren' : '') + '.';
            for (const n of ['display_name', 'username', 'upn']) form.elements[n].disabled = locked;
            const ou = form.elements.ou_id;
            ou.disabled = locked;
            ou.hidden = locked;
            const path = $('[data-ou-path]', form);
            path.hidden = !locked;
            path.textContent = u.ou_path || '';
            ou.options[0].hidden = !isNew;
            form.elements.enabled.disabled = u.username === 'Administrator';
            $$('[data-new-only]', form).forEach((el) => { el.hidden = !isNew; $$('input', el).forEach((i) => { i.disabled = !isNew; }); });
            $('[data-profile]', form).open = !!(u.profile_path || u.home_directory || u.script_path);
            const box = $('[data-user-details]', form);
            box.hidden = isNew;
            box.innerHTML = isNew ? '' : kv([
                ['Primäre Gruppe', (u.primary_group || {}).name || ''], ['Letzte Anmeldung', when(u.last_logon || 0)],
                ['Kennwort gesetzt', when(u.password_last_set || 0)], ['Fehlversuche', String(u.bad_password_count || 0)],
                ['Angelegt', when(u.created_at || 0)], ['SID', u.sid, true], ['DN', u.dn, true],
            ]);
            openDialog(dialog);
        }

        async function create() {
            try { await groups(); } catch (e) { fail(e); return; }
            form.reset();
            editing = 'new';
            original = {};
            details = {};
            setValues(form, { ...Object.fromEntries(USER_FIELDS.map((k) => [k, ''])), ou_id: list.st.filters.ou, expires: '', group_ids: [],
                enabled: true, must_change_password: true, password_never_expires: false });
            show(true);
        }
        async function edit(id) {
            let u;
            try { [u] = await Promise.all([api('/api/users/' + enc(id)), groups()]); } catch (e) { fail(e); return; }
            form.reset();
            const values = {};
            for (const k of USER_FIELDS) values[k] = typeof u[k] === 'boolean' ? u[k] : String(u[k] ?? '');
            values.ou_id = String(u.ou_id || '');
            values.expires = u.expires_at ? isoDay(u.expires_at) : '';
            values.group_ids = (u.groups || []).map((g) => String(g.id));
            editing = id;
            original = clone(values);
            details = u;
            setValues(form, values);
            show(false, u);
        }
        const read = () => {
            const v = {};
            for (const k of USER_FIELDS) v[k] = USER_FLAGS.includes(k) ? checked(form, k) : value(form, k);
            v.ou_id = value(form, 'ou_id');
            v.expires = value(form, 'expires');
            v.group_ids = chosen(form, 'group_ids');
            return v;
        };
        /** the account's last day as the end of that day in ms, 0 = never */
        const expiresMs = (v) => {
            const m = String(v || '').match(/^(\d{4})-(\d{2})-(\d{2})$/);
            return v === '' ? 0 : (m ? new Date(+m[1], +m[2] - 1, +m[3], 23, 59, 59, 999).getTime() : -1);
        };
        const mapField = (f) => (f === 'expires_at' ? 'expires' : (f === 'target_id' || f.startsWith('ids') ? 'ou_id' : (f.startsWith('group_ids') ? 'group_ids' : f)));

        async function save(button) {
            clearErrors(form);
            const v = read();
            if (v.display_name.length > 64 || /[/\\]/.test(v.display_name)) {
                fieldError(form, 'display_name', 'Der Anzeigename hat höchstens 64 Zeichen und enthält kein / oder \\.');
                form.reportValidity();
                return;
            }
            await busy(button, async () => {
                try {
                    if (editing === 'new') {
                        const body = Object.fromEntries(USER_FIELDS.map((k) => [k, v[k]]));
                        Object.assign(body, { password: secret(form, 'password'), expires_at: expiresMs(v.expires), group_ids: v.group_ids });
                        if (v.ou_id !== '') body.ou_id = v.ou_id;
                        const answer = await api('/api/users', { method: 'POST', body });
                        clearSecrets(form);
                        closeDialog(dialog);
                        toast('success', `Benutzer ${answer?.username || v.username} angelegt.`);
                        await list.load();
                        return;
                    }
                    const id = editing;
                    const body = {};
                    for (const k of USER_FIELDS) if (v[k] !== original[k] && !form.elements[k]?.disabled) body[k] = v[k];
                    if (v.expires !== original.expires) body.expires_at = expiresMs(v.expires);
                    if (Object.keys(body).length) {
                        await api('/api/users/' + enc(id), { method: 'PUT', body });
                        for (const k of Object.keys(body)) if (k in v) original[k] = v[k];
                        original.expires = v.expires;
                    }
                    if (!details.protected && v.ou_id !== original.ou_id) {
                        await api('/api/move', { method: 'POST', body: { ids: [id], target_id: v.ou_id } });
                        original.ou_id = v.ou_id;
                    }
                    if (!sameSet(v.group_ids, original.group_ids)) {
                        await api(`/api/users/${enc(id)}/groups`, { method: 'PUT', body: { group_ids: v.group_ids } });
                        original.group_ids = v.group_ids;
                    }
                    closeDialog(dialog);
                    toast('success', 'Benutzer gespeichert.');
                    await list.load();
                } catch (e) {
                    if (editing === 'new') clearSecrets(form);
                    fail(e, form, mapField);
                }
            });
        }

        async function toggle(sw) {
            const u = row(sw.dataset.id);
            if (!u) return;
            await busy(sw, async () => {
                try {
                    await api('/api/users/' + enc(u.id), { method: 'PUT', body: { enabled: !u.enabled } });
                    toast('success', u.enabled ? `${u.username} deaktiviert.` : `${u.username} aktiviert.`);
                    await list.load();
                } catch (e) { fail(e); }
            });
        }
        async function unlock(button) {
            const u = row(button.dataset.id);
            await busy(button, async () => {
                try {
                    await api(`/api/users/${enc(u.id)}/unlock`, { method: 'POST' });
                    toast('success', `Konto ${u.username} entsperrt.`);
                    await list.load();
                } catch (e) { fail(e); }
            });
        }
        async function remove(button) {
            const u = row(button.dataset.id);
            const yes = await ui().confirm({ title: `Benutzer „${nameOf(u)}“ löschen?`, button: 'Löschen',
                text: `${nameOf(u)} (${u.username}) wird gelöscht. Das lässt sich nicht rückgängig machen; ein neues Konto mit demselben Namen bekommt eine neue SID.` });
            if (!yes) return;
            try {
                await api('/api/users/' + enc(u.id), { method: 'DELETE' });
                toast('success', `Benutzer ${u.username} gelöscht.`);
                await list.load();
            } catch (e) { fail(e); }
        }
        function password(button) {
            const u = row(button.dataset.id);
            passwordFor = u.id;
            pwForm.reset();
            $('#password-dialog-title').textContent = 'Kennwort für ' + u.username;
            openDialog(pwDialog);
        }
        async function savePassword(button) {
            clearErrors(pwForm);
            await busy(button, async () => {
                try {
                    await api(`/api/users/${enc(passwordFor)}/password`, { method: 'POST', body: { password: secret(pwForm, 'password'), must_change_password: checked(pwForm, 'must_change_password') } });
                    clearSecrets(pwForm);
                    closeDialog(pwDialog);
                    toast('success', 'Kennwort gesetzt.');
                } catch (e) {
                    clearSecrets(pwForm);
                    fail(e, pwForm);
                }
            });
        }

        root.addEventListener('click', (e) => {
            const b = e.target.closest('[data-act]');
            if (!b || !root.contains(b)) return;
            const act = b.dataset.act;
            if (act === 'create') create();
            else if (act === 'edit') edit(b.dataset.id);
            else if (act === 'toggle') toggle(b);
            else if (act === 'unlock') unlock(b);
            else if (act === 'delete') remove(b);
            else if (act === 'password') password(b);
            else if (act === 'retry') start();
        });
        form.addEventListener('submit', (e) => { e.preventDefault(); save(e.submitter); });
        pwForm.addEventListener('submit', (e) => { e.preventDefault(); savePassword(e.submitter); });
        async function start() {
            if (!await loadOus(root)) return;
            if (await list.load()) $('[data-act="create"]', root).hidden = false;
        }
        start();
    }

    // ==== Gruppen =================================================================================================

    const GROUP_TYPES = { security: 'Sicherheitsgruppe', distribution: 'Verteilergruppe' };
    const GROUP_SCOPES = { global: 'Global', domain_local: 'Lokal (in Domäne)', universal: 'Universal', builtin_local: 'Lokal (Builtin)' };
    const GROUP_FIELDS = ['name', 'description', 'email', 'type', 'scope'];

    function groupsPage(root) {
        const dialog = $('[data-group-dialog]', root);
        const form = $('[data-group-form]', dialog);
        let editing = null;
        let original = {};
        let details = {};

        const list = listPage(root, {
            filters: ['q', 'ou', 'type', 'scope'],
            url: (f) => '/api/groups' + query({ search: f.q, ou_id: f.ou, recursive: f.ou ? 1 : '', type: f.type, scope: f.scope }),
            empty: (filtered) => filtered
                ? `<div class="pk-empty">${icon('search')}<div><b>Keine passenden Gruppen</b><p>Ändere die Suche oder setze die Filter zurück.</p></div></div>`
                : `<div class="pk-empty">${icon('apps')}<div><b>Noch keine Gruppen</b><p>Lege die erste Gruppe an.</p></div><button type="button" class="pk-btn" data-act="create">${icon('plus')} Gruppe anlegen</button></div>`,
            row: (g) => {
                const kind = `${GROUP_TYPES[g.type] || g.type}, ${GROUP_SCOPES[g.scope] || g.scope}`;
                return `<tr>
                <td data-value="${esc(g.name)}"><button type="button" class="pk-link pk-break" data-act="edit" data-id="${esc(g.id)}">${brk(g.name)}</button>
                    ${g.builtin ? `<span class="pk-actions">${tag('Built-in')}</span>` : ''}
                    ${g.description ? `<small class="pk-break">${esc(g.description)}</small>` : ''}
                    <small class="pk-alt-800">${esc(kind)}</small>
                    <small class="pk-alt-1280 pk-break">${brk(g.ou_path)}</small></td>
                <td data-label="Art" class="pk-col-800">${esc(GROUP_TYPES[g.type] || g.type)}<small>${esc(GROUP_SCOPES[g.scope] || g.scope)}</small></td>
                <td data-label="Organisationseinheit" class="pk-col-1280 pk-break">${brk(g.ou_path)}</td>
                <td data-label="Mitglieder" class="pk-table__num">${num(g.member_count)}</td>
                <td class="pk-table__act">${iconButton('edit', g.id, g.name + ' bearbeiten', 'Bearbeiten', 'pencil')}
                    ${g.protected ? '' : iconButton('delete', g.id, g.name + ' löschen', 'Löschen', 'trash', true)}</td>
            </tr>`;
            },
        });
        const row = (id) => list.st.rows.find((g) => String(g.id) === String(id));
        const primaryMembers = () => (details.members || []).filter((m) => m.primary);

        /** users, groups and computers (grouped); members the lists lack stay selectable under "Andere" */
        async function members() {
            const primary = new Set(primaryMembers().map((m) => String(m.id)));
            const seen = new Set(primary);
            const options = [];
            const lists = await Promise.all(['/api/users', '/api/groups', '/api/computers'].map((p) => api(p)));
            ['Benutzer', 'Gruppen', 'Computer'].forEach((group, i) => {
                for (const item of lists[i]?.items || []) {
                    const id = String(item.id);
                    if (id === String(editing) || primary.has(id)) continue;
                    const label = String(item.display_name || item.name || item.username || id);
                    const hint = String(item.username || item.ou_path || '');
                    options.push({ value: id, label, hint: hint !== label ? hint : '', group });
                    seen.add(id);
                }
            });
            for (const m of (details.members || []).filter((x) => !x.primary)) {
                if (!seen.has(String(m.id))) options.push({ value: String(m.id), label: String(m.name), hint: String(m.username || ''), group: 'Andere' });
            }
            fillSelect($('[data-member-select]', form), options);
        }

        function show(isNew, g = {}) {
            const builtin = !!g.builtin;
            $('#group-dialog-title').textContent = isNew ? 'Gruppe anlegen' : (g.name || 'Gruppe bearbeiten');
            $('[data-submit]', form).textContent = isNew ? 'Anlegen' : 'Speichern';
            $('[data-builtin-note]', form).hidden = !builtin;
            for (const n of ['name', 'type', 'scope']) form.elements[n].disabled = builtin;
            form.elements.scope.querySelector('option[value="builtin_local"]').hidden = g.scope !== 'builtin_local';
            const ou = form.elements.ou_id;
            ou.disabled = builtin;
            ou.hidden = builtin;
            const path = $('[data-ou-path]', form);
            path.hidden = !builtin;
            path.textContent = g.ou_path || '';
            ou.options[0].hidden = !isNew;
            const primary = primaryMembers();
            const box = $('[data-primary-members]', form);
            box.hidden = primary.length === 0;
            $('[data-primary-text]', box).textContent = ` Für diese Konten ist ${g.name || 'die Gruppe'} die primäre Gruppe. Sie bleiben Mitglied und lassen sich hier nicht entfernen; das geht nur, indem man ihnen eine andere primäre Gruppe gibt.`;
            $('[data-primary-list]', box).innerHTML = primary.map((m) => `<li>${esc(m.name)}${m.username && m.username !== m.name ? ` <span class="pk-muted pk-mono">${esc(m.username)}</span>` : ''} (primäre Gruppe, nicht entfernbar)</li>`).join('');
            const info = $('[data-group-details]', form);
            info.hidden = isNew;
            info.innerHTML = isNew ? '' : kv([
                ['Mitglied von', (g.member_of || []).map((m) => m.name).join(', ')],
                ['Benutzer insgesamt', (g.effective_users || []).length + ' (auch über verschachtelte Gruppen)'],
                ['SID', g.sid, true], ['DN', g.dn, true],
            ]);
            openDialog(dialog);
        }
        async function create() {
            editing = 'new';
            details = {};
            original = {};
            try { await members(); } catch (e) { fail(e); return; }
            form.reset();
            setValues(form, { name: '', description: '', email: '', type: 'security', scope: 'global', ou_id: list.st.filters.ou, member_ids: [] });
            show(true);
        }
        async function edit(id) {
            let g;
            try { g = await api('/api/groups/' + enc(id)); } catch (e) { fail(e); return; }
            editing = id;
            details = g;
            try { await members(); } catch (e) { fail(e); return; }
            form.reset();
            const values = {};
            for (const k of GROUP_FIELDS) values[k] = String(g[k] ?? '');
            values.ou_id = String(g.ou_id || '');
            values.member_ids = (g.members || []).filter((m) => !m.primary).map((m) => String(m.id));
            original = clone(values);
            setValues(form, values);
            show(false, g);
        }
        const mapField = (f) => (f === 'target_id' || f.startsWith('ids') ? 'ou_id' : (f.startsWith('member_ids') ? 'member_ids' : f));
        async function save(button) {
            clearErrors(form);
            const v = {};
            for (const k of GROUP_FIELDS) v[k] = value(form, k);
            v.ou_id = value(form, 'ou_id');
            v.member_ids = chosen(form, 'member_ids');
            await busy(button, async () => {
                try {
                    if (editing === 'new') {
                        const body = Object.fromEntries(GROUP_FIELDS.map((k) => [k, v[k]]));
                        body.member_ids = v.member_ids;
                        if (v.ou_id !== '') body.ou_id = v.ou_id;
                        await api('/api/groups', { method: 'POST', body });
                        closeDialog(dialog);
                        toast('success', `Gruppe ${v.name} angelegt.`);
                        await list.load();
                        return;
                    }
                    const id = editing;
                    const body = {};
                    for (const k of GROUP_FIELDS) if (v[k] !== original[k] && !form.elements[k].disabled) body[k] = v[k];
                    if (Object.keys(body).length) {
                        await api('/api/groups/' + enc(id), { method: 'PUT', body });
                        Object.assign(original, body);
                    }
                    if (!details.builtin && v.ou_id !== original.ou_id) {
                        await api('/api/move', { method: 'POST', body: { ids: [id], target_id: v.ou_id } });
                        original.ou_id = v.ou_id;
                    }
                    if (!sameSet(v.member_ids, original.member_ids)) {
                        await api(`/api/groups/${enc(id)}/members`, { method: 'PUT', body: { member_ids: v.member_ids } });
                        original.member_ids = v.member_ids;
                    }
                    closeDialog(dialog);
                    toast('success', 'Gruppe gespeichert.');
                    await list.load();
                } catch (e) { fail(e, form, mapField); }
            });
        }
        async function remove(button) {
            const g = row(button.dataset.id);
            const yes = await ui().confirm({ title: `Gruppe „${g.name}“ löschen?`, button: 'Löschen',
                text: `Die Gruppe ${g.name} wird gelöscht. Ihre Mitglieder bleiben, verlieren aber die Rechte, die über die Gruppe vergeben sind.` });
            if (!yes) return;
            try {
                await api('/api/groups/' + enc(g.id), { method: 'DELETE' });
                toast('success', `Gruppe ${g.name} gelöscht.`);
                await list.load();
            } catch (e) { fail(e); }
        }
        root.addEventListener('click', (e) => {
            const b = e.target.closest('[data-act]');
            if (!b || !root.contains(b)) return;
            const act = b.dataset.act;
            if (act === 'create') create();
            else if (act === 'edit') edit(b.dataset.id);
            else if (act === 'delete') remove(b);
            else if (act === 'retry') start();
        });
        form.addEventListener('submit', (e) => { e.preventDefault(); save(e.submitter); });
        async function start() {
            if (!await loadOus(root)) return;
            if (await list.load()) $('[data-act="create"]', root).hidden = false;
        }
        start();
    }

    // ==== Computer ================================================================================================

    function computersPage(root) {
        const dialog = $('[data-computer-dialog]', root);
        const form = $('[data-computer-form]', dialog);
        let details = {};

        const list = listPage(root, {
            filters: ['q', 'ou'],
            url: (f) => '/api/computers' + query({ search: f.q, ou_id: f.ou, recursive: f.ou ? 1 : '' }),
            empty: (filtered) => filtered
                ? `<div class="pk-empty">${icon('search')}<div><b>Keine passenden Computer</b><p>Ändere die Suche oder setze die Filter zurück.</p></div></div>`
                : `<div class="pk-empty">${icon('cpu')}<div><b>Noch kein Computer ist der Domäne beigetreten</b><p>Ein Rechner tritt selbst bei: Systemsteuerung → Domäne, mit einem Domänenkonto.</p></div></div>`,
            row: (c) => `<tr${c.enabled === false ? ' class="pk-table__off"' : ''}>
                <td class="pk-table__switch">${c.is_dc ? tag('DC', 'Domänencontroller bleiben aktiv')
                    : `<button type="button" class="pk-switch" role="switch" aria-checked="${c.enabled ? 'true' : 'false'}" aria-label="${esc(c.name)} aktiv" data-pk-remote data-act="toggle" data-id="${esc(c.id)}"></button>`}</td>
                <td data-value="${esc(c.name)}"><button type="button" class="pk-link pk-break" data-act="edit" data-id="${esc(c.id)}">${brk(c.name)}</button>
                    <small class="pk-mono pk-break">${brk(c.dns_hostname)}</small>
                    ${c.description ? `<small class="pk-break">${esc(c.description)}</small>` : ''}
                    ${c.is_dc ? `<span class="pk-actions">${tag('Domänencontroller')}</span>` : ''}
                    <small class="pk-alt-800">${esc(c.os || '')}</small>
                    <small class="pk-alt-1280 pk-break">${brk(c.ou_path)}</small></td>
                <td data-label="Betriebssystem" class="pk-col-800">${esc(c.os || '–')}${c.os_version ? `<small>${esc(c.os_version)}</small>` : ''}</td>
                <td data-label="Organisationseinheit" class="pk-col-1280 pk-break">${brk(c.ou_path)}</td>
                <td data-label="Letzte Anmeldung" class="pk-col-1440 pk-nowrap" data-value="${c.last_logon || 0}">${when(c.last_logon)}</td>
                <td class="pk-table__act">${iconButton('edit', c.id, c.name + ' bearbeiten', 'Bearbeiten', 'pencil')}
                    ${c.is_dc ? '' : iconButton('delete', c.id, c.name + ' entfernen', 'Entfernen', 'trash', true)}</td>
            </tr>`,
        });
        const row = (id) => list.st.rows.find((c) => String(c.id) === String(id));

        async function edit(id) {
            let c;
            try { c = await api('/api/computers/' + enc(id)); } catch (e) { fail(e); return; }
            details = c;
            form.reset();
            setValues(form, { description: String(c.description || ''), enabled: c.enabled !== false, ou_id: String(c.ou_id || '') });
            const dc = !!c.is_dc;
            $('#computer-dialog-title').textContent = c.name || 'Computer';
            $('[data-dc-note]', form).hidden = !dc;
            $$('[data-not-dc]', form).forEach((el) => { el.hidden = dc; $$('input, select', el).forEach((i) => { i.disabled = dc; }); });
            $('[data-computer-details]', form).innerHTML = kv([
                ['DNS-Name', c.dns_hostname, true], ['Betriebssystem', `${c.os || ''} ${c.os_version || ''}`.trim()],
                ['Letzte Anmeldung', when(c.last_logon || 0)], ['Beigetreten', when(c.created_at || 0)],
                ['Gruppen', (c.groups || []).map((g) => g.name).join(', ')], ['SID', c.sid, true], ['DN', c.dn, true],
            ]);
            openDialog(dialog);
        }
        const mapField = (f) => (f === 'target_id' || f.startsWith('ids') ? 'ou_id' : f);
        async function save(button) {
            clearErrors(form);
            const id = details.id;
            const body = {};
            const description = value(form, 'description');
            if (description !== String(details.description || '')) body.description = description;
            if (!details.is_dc && checked(form, 'enabled') !== (details.enabled !== false)) body.enabled = checked(form, 'enabled');
            await busy(button, async () => {
                try {
                    if (Object.keys(body).length) {
                        await api('/api/computers/' + enc(id), { method: 'PUT', body });
                        Object.assign(details, body);
                    }
                    if (!details.is_dc && value(form, 'ou_id') !== String(details.ou_id || '')) {
                        await api('/api/move', { method: 'POST', body: { ids: [id], target_id: value(form, 'ou_id') } });
                        details.ou_id = value(form, 'ou_id');
                    }
                    closeDialog(dialog);
                    toast('success', `Computer ${details.name} gespeichert.`);
                    await list.load();
                } catch (e) { fail(e, form, mapField); }
            });
        }
        async function toggle(sw) {
            const c = row(sw.dataset.id);
            await busy(sw, async () => {
                try {
                    await api('/api/computers/' + enc(c.id), { method: 'PUT', body: { enabled: !c.enabled } });
                    toast('success', c.enabled ? `${c.name} deaktiviert.` : `${c.name} aktiviert.`);
                    await list.load();
                } catch (e) { fail(e); }
            });
        }
        async function remove(button) {
            const c = row(button.dataset.id);
            const yes = await ui().confirm({ title: `Computer „${c.name}“ entfernen?`, button: 'Entfernen',
                text: `${c.name} wird aus der Domäne entfernt. Danach kann sich dort niemand mehr mit einem Domänenkonto anmelden, bis der Rechner erneut beitritt.` });
            if (!yes) return;
            try {
                await api('/api/computers/' + enc(c.id), { method: 'DELETE' });
                toast('success', `Computer ${c.name} entfernt.`);
                await list.load();
            } catch (e) { fail(e); }
        }
        root.addEventListener('click', (e) => {
            const b = e.target.closest('[data-act]');
            if (!b || !root.contains(b)) return;
            const act = b.dataset.act;
            if (act === 'edit') edit(b.dataset.id);
            else if (act === 'toggle') toggle(b);
            else if (act === 'delete') remove(b);
            else if (act === 'retry') start();
        });
        form.addEventListener('submit', (e) => { e.preventDefault(); save(e.submitter); });
        async function start() {
            if (!await loadOus(root)) return;
            await list.load();
        }
        start();
    }

    // ==== Organisationseinheiten ==================================================================================

    const OU_TYPES = { domain: 'Domäne', container: 'Container', builtin: 'Builtin' };

    /** the policies that apply to a container, numbered (also in ad-gpo.js) */
    function inheritanceList(data) {
        const items = (data || {}).items || [];
        if (!items.length) return '<p class="pk-muted" data-inheritance-empty>Hier gilt keine Gruppenrichtlinie.</p>';
        return '<ol class="pk-order" data-inheritance>' + items.map((item) => `<li><span><span class="pk-order__pos">${esc(item.precedence)}.</span><span class="pk-break">${brk(item.name)} <small class="pk-muted">verknüpft mit ${esc(item.from_name)}</small></span></span>${item.enforced ? badge('Erzwungen', 'blue') : ''}</li>`).join('') + '</ol>';
    }

    function ousPage(root) {
        const dialog = $('[data-ou-dialog]', root);
        const form = $('[data-ou-form]', dialog);
        const delDialog = $('[data-ou-delete]', root);
        const delForm = $('[data-ou-delete-form]', delDialog);
        const inhDialog = $('[data-ou-inheritance]', root);
        const table = $('#ous', root);
        let ous = [];
        let editing = null;
        let node = {};
        let deleting = null;

        const byId = (id) => ous.find((o) => o.id === id) || { name: '', path: '', type: '' };
        const iconOf = (o) => (o.type === 'domain' ? 'globe' : (o.type === 'ou' ? 'box' : 'list'));
        function render() {
            table.tBodies[0].innerHTML = ous.map((o) => `<tr>
                <td><div class="ad-tree ad-depth-${Math.min(o.depth, 8)}">${icon(iconOf(o))}<div>
                    ${o.type === 'builtin' ? `<span class="pk-break">${brk(o.name)}</span>` : `<button type="button" class="pk-link pk-break" data-act="edit" data-id="${esc(o.id)}">${brk(o.name)}</button>`}
                    ${OU_TYPES[o.type] || o.block_inheritance ? `<span class="pk-actions">${OU_TYPES[o.type] ? tag(OU_TYPES[o.type]) : ''}${o.block_inheritance ? tag('Vererbung blockiert') : ''}</span>` : ''}
                    ${o.description ? `<small class="pk-alt-1280 pk-break">${esc(o.description)}</small>` : ''}</div></div></td>
                <td data-label="Beschreibung" class="pk-col-1280 pk-break">${o.description ? esc(o.description) : '<span class="pk-muted">–</span>'}</td>
                <td class="pk-table__act">${o.type === 'domain' || o.type === 'ou' ? iconButton('create', o.id, 'OU in ' + (o.path || o.name) + ' anlegen', 'OU darin anlegen', 'plus') : ''}
                    ${o.type !== 'builtin' ? iconButton('inheritance', o.id, 'Geltende Gruppenrichtlinien für ' + (o.path || o.name), 'Geltende Gruppenrichtlinien', 'shield') : ''}
                    ${o.type !== 'builtin' ? iconButton('edit', o.id, (o.path || o.name) + ' bearbeiten', 'Bearbeiten', 'pencil') : ''}
                    ${o.protected ? '' : iconButton('delete', o.id, (o.path || o.name) + ' löschen', 'Löschen', 'trash', true)}</td>
            </tr>`).join('');
            $('[data-rows]', root).hidden = true;
            $('[data-table]', root).hidden = false;
        }
        async function load() {
            try {
                ous = flattenOus(await api('/api/ous'));
                showState(root, '');
                $('[data-list]', root).hidden = false;
                $('[data-act="create"]', root).hidden = ous.length === 0;
                render();
                return true;
            } catch (e) {
                if (e.status === 409) showState(root, 'not-ready'); else if (e.status !== 401) showState(root, 'error', e.message);
                return false;
            }
        }
        /** where an OU can go: the domain, OUs and containers, not into itself or below itself */
        const parents = (self) => ouOptions(ous).filter((o) => !self || (o.value !== self.id && !(byId(o.value).path + '/').startsWith(self.path + '/')));
        function show(isNew) {
            const locked = !!node.protected;
            $('#ou-dialog-title').textContent = isNew ? 'Organisationseinheit anlegen' : (node.name || 'Organisationseinheit');
            $('[data-submit]', form).textContent = isNew ? 'Anlegen' : 'Speichern';
            const note = $('[data-protected-note]', form);
            note.hidden = !locked;
            note.textContent = (OU_TYPES[node.type] || 'Eingebaut') + ': Name und Ort bleiben, nur die Beschreibung lässt sich ändern.';
            form.elements.name.disabled = locked;
            $('[data-parent-field]', form).hidden = locked;
            form.elements.parent_id.disabled = locked;
            const block = $('[data-block-field]', form);
            block.hidden = isNew || node.type !== 'ou';
            form.elements.block_inheritance.disabled = block.hidden;
            openDialog(dialog);
        }
        function create(parentId) {
            editing = 'new';
            node = {};
            form.reset();
            fillSelect(form.elements.parent_id, parents(null));
            setValues(form, { name: '', description: '', parent_id: parentId || (ous[0] || {}).id || '', block_inheritance: false });
            show(true);
        }
        async function edit(id) {
            await load();
            const n = ous.find((o) => o.id === id);
            if (!n) { toast('error', 'Die Organisationseinheit gibt es nicht mehr.'); return; }
            editing = id;
            node = { ...n };
            form.reset();
            fillSelect(form.elements.parent_id, parents(n));
            setValues(form, { name: n.name, description: n.description, parent_id: n.parent_id, block_inheritance: n.block_inheritance });
            show(false);
        }
        const mapField = (f) => (f === 'target_id' || f.startsWith('ids') ? 'parent_id' : f);
        async function save(button) {
            clearErrors(form);
            const name = value(form, 'name').trim();
            await busy(button, async () => {
                try {
                    if (editing === 'new') {
                        await api('/api/ous', { method: 'POST', body: { name, parent_id: value(form, 'parent_id'), description: value(form, 'description') } });
                        closeDialog(dialog);
                        toast('success', `Organisationseinheit ${name} angelegt.`);
                        await load();
                        return;
                    }
                    const body = {};
                    if (!node.protected && name !== node.name) body.name = name;
                    if (value(form, 'description') !== node.description) body.description = value(form, 'description');
                    if (node.type === 'ou' && checked(form, 'block_inheritance') !== node.block_inheritance) body.block_inheritance = checked(form, 'block_inheritance');
                    if (Object.keys(body).length) {
                        await api('/api/ous/' + enc(editing), { method: 'PUT', body });
                        Object.assign(node, body);
                    }
                    if (!node.protected && value(form, 'parent_id') !== node.parent_id) {
                        await api('/api/move', { method: 'POST', body: { ids: [editing], target_id: value(form, 'parent_id') } });
                        node.parent_id = value(form, 'parent_id');
                    }
                    closeDialog(dialog);
                    toast('success', `Organisationseinheit ${node.name} gespeichert.`);
                    await load();
                } catch (e) { fail(e, form, mapField); }
            });
        }
        function confirmDelete(id) {
            deleting = id;
            const o = byId(id);
            delForm.reset();
            $('#ou-delete-title').textContent = `Organisationseinheit „${o.path || o.name}“ löschen?`;
            $('[data-delete-text]', delForm).textContent = (o.path || o.name) + ' wird gelöscht. Verknüpfungen von Gruppenrichtlinien mit dieser OU fallen weg.';
            $('[data-delete-error]', delForm).hidden = true;
            delete delDialog.dataset.dirty;
            delDialog.showModal();
            $('[data-cancel]', delForm).focus();
        }
        async function remove(button) {
            const recursive = checked(delForm, 'recursive');
            const err = $('[data-delete-error]', delForm);
            err.hidden = true;
            const o = byId(deleting);
            await busy(button, async () => {
                try {
                    await api('/api/ous/' + enc(deleting) + (recursive ? '?recursive=1' : ''), { method: 'DELETE' });
                    closeDialog(delDialog);
                    toast('success', `Organisationseinheit ${o.path || o.name} gelöscht.`);
                    await load();
                } catch (e) {
                    if (e.status === 409 && !recursive) { err.textContent = e.message || 'Die Organisationseinheit ist nicht leer.'; err.hidden = false; } else fail(e);
                }
            });
        }
        async function inheritance(id) {
            const o = byId(id);
            let data;
            try { data = await api(`/api/ous/${enc(id)}/gpo-inheritance`); } catch (e) { fail(e); return; }
            $('#ou-inheritance-title').textContent = 'Gruppenrichtlinien für ' + (o.path || o.name);
            $('[data-inheritance-body]', inhDialog).innerHTML = '<p class="pk-muted">Was für Benutzer und Computer hier gilt, in dieser Reihenfolge: Nummer 1 setzt sich bei widersprüchlichen Einstellungen durch.</p>' +
                (data?.block_inheritance ? '<div class="pk-note"><div><b>Vererbung blockiert</b>Von oben gelten nur erzwungene Gruppenrichtlinien.</div></div>' : '') +
                inheritanceList(data);
            inhDialog.showModal();
        }
        root.addEventListener('click', (e) => {
            const b = e.target.closest('[data-act]');
            if (!b || !root.contains(b)) return;
            const act = b.dataset.act;
            if (act === 'create') create(b.dataset.id);
            else if (act === 'edit') edit(b.dataset.id);
            else if (act === 'delete') confirmDelete(b.dataset.id);
            else if (act === 'inheritance') inheritance(b.dataset.id);
            else if (act === 'retry') load();
        });
        form.addEventListener('submit', (e) => { e.preventDefault(); save(e.submitter); });
        delForm.addEventListener('submit', (e) => { e.preventDefault(); remove(e.submitter); });
        load();
    }

    // ==== DNS =====================================================================================================

    const DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'PTR'];
    const DNS_TYPE_LABELS = {
        A: 'A – IPv4-Adresse', AAAA: 'AAAA – IPv6-Adresse', CNAME: 'CNAME – Alias auf einen anderen Namen', MX: 'MX – Mailserver',
        TXT: 'TXT – Text', SRV: 'SRV – Dienst mit Port', PTR: 'PTR – Rückwärtsauflösung',
    };
    const DNS_VALUE_HELP = {
        A: 'IPv4-Adresse, etwa 192.0.2.20.', AAAA: 'IPv6-Adresse.', CNAME: 'Der Name, auf den dieser Name zeigt.',
        MX: 'Hostname des Mailservers (keine IP-Adresse).', TXT: 'Beliebiger Text.', SRV: 'Hostname des Servers, der den Dienst anbietet.',
        PTR: 'Der Hostname, den die Rückwärtsauflösung liefern soll.',
    };

    function dnsPage(root) {
        const dialog = $('[data-record-dialog]', root);
        const form = $('[data-record-form]', dialog);
        const zoneSelect = $('[data-zone-filter]', root);
        let zones = [];
        let editing = null;

        const readOnly = (r) => r.system || ['NS', 'SOA'].includes(r.type);
        const chips = (r) => (r.type === 'MX' ? ['Priorität ' + r.priority] : (r.type === 'SRV' ? ['Priorität ' + r.priority, 'Gewicht ' + r.weight, 'Port ' + r.port] : []));
        const plainValue = (r) => ['A', 'AAAA'].includes(r.type);
        const list = listPage(root, {
            filters: ['zone', 'type', 'q'],
            sticky: ['zone'],
            url: (f) => `/api/dns/zones/${enc(f.zone)}/records` + query({ type: f.type, q: f.q }),
            empty: (filtered) => filtered
                ? `<div class="pk-empty">${icon('search')}<div><b>Keine passenden Einträge</b><p>Ändere die Suche oder setze die Filter zurück.</p></div></div>`
                : `<div class="pk-empty">${icon('globe')}<div><b>Die Zone ist leer</b><p>Füge den ersten Eintrag hinzu.</p></div></div>`,
            row: (r) => `<tr${readOnly(r) ? ' data-read-only' : ''}>
                <td data-value="${esc(r.name)}"><span class="pk-mono pk-break">${brk(r.name)}</span>
                    ${r.system || r.dynamic ? `<span class="pk-actions">${r.system ? tag('System', 'Braucht der Domänencontroller, schreibgeschützt') : ''}${r.dynamic ? tag('dynamisch', 'Vom Rechner selbst angemeldet') : ''}</span>` : ''}</td>
                <td data-label="Typ">${tag(r.type)}</td>
                <td data-label="Wert"><span class="pk-mono ${r.type === 'TXT' ? 'pk-break--any' : (plainValue(r) ? 'pk-nowrap' : 'pk-break')}">${r.type === 'TXT' || plainValue(r) ? esc(r.value) : brk(r.value)}</span>
                    ${chips(r).length ? `<span class="pk-actions">${chips(r).map((c) => tag(c)).join('')}</span>` : ''}
                    <small class="pk-alt-1280">TTL ${num(r.ttl)}</small></td>
                <td data-label="TTL" class="pk-table__num pk-col-1280">${num(r.ttl)}</td>
                <td class="pk-table__act">${readOnly(r) ? '' : iconButton('edit', r.id, r.name + ' ' + r.type + ' bearbeiten', 'Bearbeiten', 'pencil') + iconButton('delete', r.id, r.name + ' ' + r.type + ' löschen', 'Löschen', 'trash', true)}</td>
            </tr>`,
            after: () => {
                const z = current();
                const note = $('[data-system-zone]', root);
                note.hidden = !(z && z.system);
                $('[data-system-text]', note).textContent = ` ${z ? z.name : ''} enthält nur Einträge, die Active Directory selbst verwaltet. Sie lassen sich hier ansehen, aber nicht ändern.`;
                $('[data-act="create"]', root).hidden = !(z && !z.system);
            },
        });
        const current = () => zones.find((z) => z.name === list.st.filters.zone) || null;
        const row = (id) => list.st.rows.find((r) => String(r.id) === String(id));

        function layout() {
            const t = form.elements.type.value;
            $$('[data-for]', form).forEach((el) => {
                const on = el.dataset.for.split(' ').includes(t);
                el.hidden = !on;
                $$('input', el).forEach((i) => { i.disabled = !on; });
            });
            const txt = t === 'TXT';
            const input = $('[data-value-input]', form);
            const area = $('[data-value-text]', form);
            const keep = (txt ? input.value : area.value) || '';
            input.hidden = txt; input.disabled = txt; input.required = !txt; input.name = txt ? 'value_input' : 'value';
            area.hidden = !txt; area.disabled = !txt; area.required = txt; area.name = txt ? 'value' : 'value_text';
            if (keep && !(txt ? area.value : input.value)) (txt ? area : input).value = keep;
            const label = $('[data-value-label]', form);
            label.textContent = txt ? 'Text' : (t === 'A' || t === 'AAAA' ? 'Adresse' : 'Ziel');
            label.htmlFor = txt ? 'ar-value-text' : 'ar-value';
            $('[data-value-help]', form).textContent = DNS_VALUE_HELP[t] || '';
            form.elements.port.required = t === 'SRV';
        }
        function show(isNew, r = {}) {
            const z = current();
            const types = DNS_TYPES.filter((t) => t !== 'PTR' || (z && z.reverse));
            fillSelect(form.elements.type, types.map((t) => ({ value: t, label: DNS_TYPE_LABELS[t] })));
            $('#record-dialog-title').textContent = isNew ? 'Eintrag hinzufügen' : `Eintrag ${r.name} bearbeiten`;
            form.elements.name.placeholder = 'nas.' + (z ? z.name : '');
            $('[data-name-help]', form).textContent = `Voller Hostname in der Zone, etwa nas.${z ? z.name : ''}. Der Zonenname selbst steht für die Domäne.`;
            $('[data-dynamic-note]', form).hidden = !r.dynamic;
            $('[data-value-input]', form).value = '';
            $('[data-value-text]', form).value = '';
            form.elements.type.value = isNew ? 'A' : r.type;
            layout();
            setValues(form, isNew
                ? { name: '', ttl: '900', priority: '10', weight: '0', port: '', value: '' }
                : { name: r.name, ttl: String(r.ttl), priority: String(r.priority ?? 0), weight: String(r.weight ?? 0), port: String(r.port ?? 0), value: r.value });
            openDialog(dialog);
        }
        function create() { editing = 'new'; form.reset(); show(true); }
        function edit(id) { const r = row(id); if (!r) return; editing = id; form.reset(); show(false, r); }
        async function save(button) {
            clearErrors(form);
            const t = form.elements.type.value;
            const body = { name: value(form, 'name').trim(), type: t, value: value(form, 'value').trim(), ttl: int(value(form, 'ttl')) };
            if (t === 'MX' || t === 'SRV') body.priority = int(value(form, 'priority'));
            if (t === 'SRV') { body.weight = int(value(form, 'weight')); body.port = int(value(form, 'port')); }
            const path = `/api/dns/zones/${enc(list.st.filters.zone)}/records`;
            await busy(button, async () => {
                try {
                    if (editing === 'new') await api(path, { method: 'POST', body }); else await api(path + '/' + enc(editing), { method: 'PUT', body });
                    closeDialog(dialog);
                    toast('success', editing === 'new' ? `Eintrag ${body.name} angelegt.` : `Eintrag ${body.name} gespeichert.`);
                    await list.load();
                } catch (e) { fail(e, form); }
            });
        }
        async function remove(button) {
            const r = row(button.dataset.id);
            const yes = await ui().confirm({ title: `Eintrag ${r.name} (${r.type}) löschen?`, button: 'Löschen', text: `${r.name} (${r.type} → ${limit(String(r.value), 60)}) wird gelöscht.` });
            if (!yes) return;
            try {
                await api(`/api/dns/zones/${enc(list.st.filters.zone)}/records/${enc(r.id)}`, { method: 'DELETE' });
                toast('success', `Eintrag ${r.name} gelöscht.`);
                await list.load();
            } catch (e) { fail(e); }
        }
        root.addEventListener('click', (e) => {
            const b = e.target.closest('[data-act]');
            if (!b || !root.contains(b)) return;
            const act = b.dataset.act;
            if (act === 'create') create();
            else if (act === 'edit') edit(b.dataset.id);
            else if (act === 'delete') remove(b);
            else if (act === 'retry') start();
        });
        form.elements.type.addEventListener('change', layout);
        form.addEventListener('submit', (e) => { e.preventDefault(); save(e.submitter); });
        async function start() {
            try {
                const z = await api('/api/dns/zones');
                zones = Array.isArray(z) ? z : [];
            } catch (e) {
                if (e.status === 409) showState(root, 'not-ready'); else if (e.status !== 401) showState(root, 'error', e.message);
                return;
            }
            fillSelect(zoneSelect, zones.map((z) => ({ value: String(z.name), label: String(z.name), hint: num(z.record_count) })));
            if (!zones.some((z) => z.name === list.st.filters.zone)) {
                // default: the realm's forward zone (not _msdcs, not reverse)
                const first = zones.find((z) => !z.system && !z.reverse) || zones[0];
                list.st.filters.zone = first ? String(first.name) : '';
            }
            zoneSelect.value = list.st.filters.zone;
            if (list.st.filters.zone === '') { showState(root, ''); return; }
            await list.load();
        }
        start();
    }

    // ==== Skripte =================================================================================================

    function scriptsPage(root) {
        const dialog = $('[data-script-dialog]', root);
        const form = $('[data-script-form]', dialog);
        let share = 'NETLOGON';
        let editing = null;
        const list = listPage(root, {
            filters: [],
            url: () => '/api/scripts',
            empty: () => `<div class="pk-empty">${icon('terminal')}<div><b>Noch keine Skripte in NETLOGON</b><p>Lege das erste Anmeldeskript an, etwa logon.bat.</p></div><button type="button" class="pk-btn" data-act="create">${icon('plus')} Skript anlegen</button></div>`,
            row: (s) => `<tr>
                <td data-value="${esc(s.name)}"><button type="button" class="pk-link pk-break" data-act="edit" data-id="${esc(s.name)}">${brk(s.name)}</button><small class="pk-mono pk-break">${brk(share + '\\' + s.name)}</small><small class="pk-alt-800 pk-nowrap">${when(s.changed_at)}</small></td>
                <td data-label="Größe" class="pk-table__num pk-nowrap" data-value="${s.size || 0}">${bytes(s.size)}</td>
                <td data-label="Geändert" class="pk-col-800 pk-nowrap" data-value="${s.changed_at || 0}">${when(s.changed_at)}</td>
                <td class="pk-table__act">${iconButton('edit', s.name, s.name + ' bearbeiten', 'Bearbeiten', 'pencil')}${iconButton('delete', s.name, s.name + ' löschen', 'Löschen', 'trash', true)}</td>
            </tr>`,
        });
        async function edit(name) {
            let s;
            try { s = await api('/api/scripts/' + enc(name)); } catch (e) { fail(e); return; }
            editing = name;
            form.reset();
            $('#script-dialog-title').textContent = name;
            $$('[data-new-only]', form).forEach((el) => { el.hidden = true; $$('input', el).forEach((i) => { i.disabled = true; }); });
            setValues(form, { content: String(s.content || '') });
            openDialog(dialog);
        }
        function create() {
            editing = 'new';
            form.reset();
            $('#script-dialog-title').textContent = 'Skript anlegen';
            $$('[data-new-only]', form).forEach((el) => { el.hidden = false; $$('input', el).forEach((i) => { i.disabled = false; }); });
            setValues(form, { name: '', content: '' });
            openDialog(dialog);
        }
        async function save(button) {
            clearErrors(form);
            const name = editing === 'new' ? value(form, 'name').trim() : editing;
            await busy(button, async () => {
                try {
                    await api('/api/scripts/' + enc(name), { method: 'PUT', body: { content: value(form, 'content') } });
                    closeDialog(dialog);
                    toast('success', name + ' gespeichert.');
                    await list.load();
                } catch (e) { fail(e, form); }
            });
        }
        async function remove(button) {
            const name = button.dataset.id;
            const yes = await ui().confirm({ title: `Skript „${name}“ löschen?`, button: 'Löschen',
                text: `${name} wird aus NETLOGON gelöscht. Benutzer oder Gruppenrichtlinien, die es aufrufen, finden es dann nicht mehr.` });
            if (!yes) return;
            try {
                await api('/api/scripts/' + enc(name), { method: 'DELETE' });
                toast('success', name + ' gelöscht.');
                await list.load();
            } catch (e) { fail(e); }
        }
        root.addEventListener('click', (e) => {
            const b = e.target.closest('[data-act]');
            if (!b || !root.contains(b)) return;
            const act = b.dataset.act;
            if (act === 'create') create();
            else if (act === 'edit') edit(b.dataset.id);
            else if (act === 'delete') remove(b);
            else if (act === 'retry') start();
        });
        form.addEventListener('submit', (e) => { e.preventDefault(); save(e.submitter); });
        async function start() {
            if (!await list.load()) return;
            $('[data-act="create"]', root).hidden = false;
            try {
                const d = await api('/api/domain');
                if (d?.realm) {
                    share = `\\\\${d.realm}\\NETLOGON`;
                    $('[data-share-text]', root).textContent = `Dateien in der Freigabe ${share}: Anmeldeskripte für Benutzer und Skripte für Gruppenrichtlinien. Erlaubt sind .bat, .cmd, .ps1, .vbs und .kix.`;
                    list.render();
                }
            } catch { /* the share name stays NETLOGON */ }
        }
        start();
    }

    // ==== Domäne ==================================================================================================

    const SAMBA_STATES = {
        running: ['Läuft', 'green'], starting: ['Startet', 'blue'], restarting: ['Startet neu', 'blue'],
        backup: ['Angehalten (Sicherung)', ''], stopped: ['Gestoppt', ''],
    };
    const MAX_SERVERS = 5;
    const POLICY_KEYS = ['min_length', 'history_length', 'max_age_days', 'min_age_days', 'lockout_threshold', 'lockout_duration_minutes', 'lockout_window_minutes'];
    const timeOffset = (ms) => {
        const abs = Math.abs(ms);
        if (abs < 1) return fixed(abs, 1) + ' ms';
        if (abs < 1000) return fixed(abs, 0) + ' ms';
        if (abs < 60000) return fixed(abs / 1000, 1) + ' s';
        const s = Math.round(abs / 1000);
        return Math.floor(s / 60) + ' min ' + (s % 60) + ' s';
    };
    const signed = (ms) => (ms >= 0 ? '+' : '−') + timeOffset(ms);
    const ago = (s) => (s < 120 ? s + ' s' : (s < 7200 ? Math.floor(s / 60) + ' min' : Math.floor(s / 3600) + ' h'));
    const TIME_TONE = { ok: 'green', warn: 'yellow', error: 'red' };

    function domainPage(root) {
        const setupBox = $('[data-setup]', root);
        const setupForm = $('[data-setup-form]', setupBox);
        const ready = $('[data-ready]', root);
        const serversForm = $('[data-time-servers]', root);
        const policyForm = $('[data-policy-form]', root);
        const fwdForm = $('[data-forwarder-form]', root);
        for (const f of [serversForm, policyForm, fwdForm, setupForm]) f.dataset.track = '';
        let state = '';
        let first = true;
        let skew = 0;
        let timer = null;

        const setSub = (text) => { $('[data-sub]', root).textContent = text; };

        function renderSetup(setup) {
            setupBox.hidden = false;
            ready.hidden = true;
            setSub(state === 'provisioning' ? 'Wird eingerichtet …' : 'Noch nicht eingerichtet');
            if (first) {
                const d = setup.defaults || {};
                fillSelect($('[data-host-ips]', setupForm), (d.host_ips || []).map((ip) => ({ value: ip, label: ip })));
                setValues(setupForm, { hostname: String(d.hostname || 'dc1'), dns_forwarder: String(d.dns_forwarder || '127.0.0.1') });
                first = false;
            }
            $('[data-setup-running]', setupBox).hidden = state !== 'provisioning';
            const existing = !!setup.existing_domain;
            $('[data-setup-existing]', setupBox).hidden = !existing;
            $('[data-existing-text]', setupBox).textContent = ' ' + (setup.error || '');
            $('[data-setup-failed]', setupBox).hidden = !(state === 'failed' && !existing);
            $('[data-failed-text]', setupBox).textContent = ' ' + (setup.error || 'Ohne Fehlermeldung.');
            setupForm.hidden = state === 'provisioning' || existing;
            $('[data-setup-submit]', setupForm).textContent = state === 'failed' ? 'Erneut einrichten' : 'Domäne einrichten';
            const log = setup.log || [];
            const logBox = $('[data-setup-log-box]', setupBox);
            logBox.hidden = log.length === 0;
            if (state === 'provisioning') logBox.open = true;
            $('[data-setup-log]', setupBox).textContent = log.join('\n');
        }

        function renderReady(domain, status, dbcheck, time, policy) {
            setupBox.hidden = true;
            ready.hidden = false;
            $('[data-act="refresh"]', root).hidden = false;
            const dc = domain.dc || {};
            setSub(`${domain.realm} · ${dc.fqdn || ''}`);
            const ntp = domain.ntp || (status && status.ntp) || {};
            const samba = (status || {}).samba || {};
            const idmap = domain.idmap && typeof domain.idmap === 'object' ? domain.idmap : null;
            // problems on top, each with the way to the fix where there is one
            const problems = [];
            // stopped on purpose is no failure (badges.html: Gestoppt grey); the backup stop needs no notice at all
            if (samba.state === 'stopped') {
                problems.push(`<div class="pk-note pk-note--yellow"><div><b>Samba ist gestoppt</b>${samba.last_exit ? 'Zuletzt beendet: ' + esc(samba.last_exit) + '. ' : ''}Solange Samba steht, meldet sich kein Rechner an.</div></div>`);
            }
            if (ntp.available === false) {
                problems.push(`<div class="pk-note pk-note--yellow" data-ntp-warning><div><b>Zeitdienst (NTP) nicht verfügbar</b>${esc(ntp.message || 'PK95 AD kann die Zeit nicht an die Domänenmitglieder verteilen.')} Windows-Rechner der Domäne holen ihre Zeit vom Domänencontroller; ohne NTP laufen ihre Uhren auseinander und die Anmeldung (Kerberos) scheitert ab fünf Minuten Abweichung.</div><a class="pk-btn pk-btn--plain pk-btn--small" href="#uhrzeit">Zur Uhrzeit</a></div>`);
            }
            if (time && !time.failed && (time.status === 'warn' || time.status === 'error')) {
                problems.push(`<div class="pk-note pk-note--${time.status === 'error' ? 'red' : 'yellow'}"><div><b>Die Uhr des Domänencontrollers weicht ab</b>${esc(time.message || '')}</div><a class="pk-btn pk-btn--plain pk-btn--small" href="#uhrzeit">Zeitserver prüfen</a></div>`);
            }
            if (idmap && idmap.ok === false) {
                const range = (idmap.xid_range || []).length === 2 ? ` Bereich ${num(idmap.xid_range[0])} bis ${num(idmap.xid_range[1])}, vergeben ${num(idmap.allocated)}, nächste ID ${num(idmap.next_xid)}.` : '';
                problems.push(`<div class="pk-note pk-note--yellow" data-idmap-warning><div><b>Unix-IDs der Domäne</b>${esc(idmap.message || 'Samba vergibt Unix-IDs außerhalb des Bereichs, den der LXC kennt.')}${esc(range)}</div></div>`);
            }
            if (dbcheck && dbcheck.ok === false && !dbcheck.running) {
                problems.push(`<div class="pk-note pk-note--yellow"><div><b>Die Datenbankprüfung hat ${num(dbcheck.errors)} Fehler gefunden</b>Zuletzt ${when(dbcheck.finished_at || 0)}. Prüfen und reparieren behebt die meisten.</div><a class="pk-btn pk-btn--plain pk-btn--small" href="#datenbank">Zur Datenbankprüfung</a></div>`);
            }
            $('[data-problems]', root).innerHTML = problems.join('');
            // key figures, each a way to its page
            const c = domain.counts || {};
            $('[data-figures]', root).innerHTML = [['users', 'Benutzer', 'user', c.users], ['groups', 'Gruppen', 'apps', c.groups], ['computers', 'Computer', 'cpu', c.computers],
                ['ous', 'OUs', 'box', c.ous], ['gpo', 'Gruppenrichtlinien', 'lock', c.gpos]]
                .map(([href, label, ic, n]) => `<a class="pk-tile" href="/${href}"><span class="pk-tile__icon">${icon(ic)}</span><span><b>${num(n)}</b><small>${esc(label)}</small></span></a>`).join('');
            const fsmo = [...new Set(Object.values(domain.fsmo || {}))];
            $('[data-domain-kv]', root).innerHTML = kv([
                ['Domäne', domain.realm, true], ['Kerberos', domain.kerberos_realm, true], ['NetBIOS', domain.netbios_domain, true],
                ['Domänencontroller', dc.fqdn, true], ['IP-Adresse', dc.ip, 'ip'], ['Samba', domain.samba_version],
                ['Funktionsebene', `Domäne ${domain.domain_level || '–'} · Gesamtstruktur ${domain.forest_level || '–'}`],
                ['FSMO-Rollen', fsmo.length ? 'Alle bei ' + fsmo.join(', ') : ''],
            ]);
            // services: a word beside every dot
            const st = SAMBA_STATES[samba.state] || [samba.state || 'Unbekannt', ''];
            $('[data-samba-state]', root).innerHTML = badge('Samba: ' + st[0], st[1]);
            const services = samba.services || {};
            const svc = [['ldap', 'LDAP'], ['kerberos', 'Kerberos'], ['smb', 'SMB'], ['dns', 'DNS']]
                .map(([k, n]) => `<li><span class="pk-state pk-state--${services[k] ? 'green' : 'red'}">${esc(n)}: ${services[k] ? 'Erreichbar' : 'Nicht erreichbar'}</span></li>`);
            const tone = TIME_TONE[(time || {}).status] || 'green';
            const ntpText = ntp.available === false ? 'Nicht verfügbar' : (ntp.running ? 'Läuft' : 'Gestoppt');
            const ntpTone = ntp.running ? tone : (ntp.available === false ? 'yellow' : 'red');
            svc.push(`<li><span class="pk-state pk-state--${ntpTone}"${ntp.message ? ` data-pk-tip="${esc(ntp.message)}"` : ''}>Zeit (NTP): ${esc(ntpText)}</span></li>`);
            $('[data-services]', root).innerHTML = svc.join('');
            const lastExit = $('[data-last-exit]', root);
            lastExit.hidden = !samba.last_exit;
            lastExit.textContent = 'Zuletzt beendet: ' + (samba.last_exit || '');
            renderTime(time);
            // forms are refreshed only while nobody is typing in them
            if (!fwdForm.dataset.dirty) setValues(fwdForm, { dns_forwarder: String(domain.dns_forwarder || '') });
            if (policy && !policyForm.dataset.dirty) setValues(policyForm, policy);
            // database check
            const d = dbcheck || {};
            $('[data-dbcheck-text]', root).innerHTML = d.running ? badge('Wird ausgeführt', 'blue')
                : (d.ok === null || d.ok === undefined ? 'Noch nicht gelaufen. Täglich um 03:30 prüft PK95 AD selbst.'
                    : `${d.ok ? badge('Erfolgreich', 'green') : badge(num(d.errors) + ' Fehler', 'red')} ${esc(when(d.finished_at || 0))}${d.fix ? ' (mit Reparatur)' : ''}`);
            $$('[data-act^="dbcheck"]', root).forEach((b) => { b.disabled = !!d.running; });
            const out = $('[data-dbcheck-output-box]', root);
            out.hidden = !(d.output || '');
            $('[data-dbcheck-output]', root).textContent = d.output || '';
        }

        function renderTime(t) {
            const err = $('[data-time-error]', root);
            const box = $('[data-time]', root);
            if (!t) { box.hidden = true; return; }
            if (t.failed) { err.hidden = false; err.textContent = t.error; box.hidden = true; return; }
            err.hidden = true;
            box.hidden = false;
            skew = Date.parse(t.now) - Date.now() || 0;
            tick();
            const tone = TIME_TONE[t.status] || '';
            let line;
            if (t.source) {
                line = (t.synchronized ? 'synchron mit ' : 'Referenz ') + t.source;
                if (typeof t.offset_ms === 'number') {
                    line += ' · Abweichung ' + timeOffset(t.offset_ms);
                    if (Math.abs(t.offset_ms) >= 1000) line += t.offset_ms > 0 ? ' (Uhr geht vor)' : ' (Uhr geht nach)';
                }
            } else if (t.status === 'unknown') line = (t.servers || []).length === 0 ? 'keine Referenz' : 'wird geprüft';
            else line = 'keine Referenz erreichbar';
            $('[data-time-line]', root).innerHTML = `<span class="pk-state${tone ? ' pk-state--' + tone : ''}" data-time-status="${esc(t.status)}">${esc(line)}</span>`;
            const msg = $('[data-time-message]', root);
            msg.hidden = !t.message;
            msg.textContent = t.message || '';
            const serving = t.serving || {};
            const members = serving.available === false ? 'nicht verfügbar' + (serving.message ? ` (${serving.message})` : '') : (serving.running ? 'wird verteilt' : 'aus');
            $('[data-time-details]', root).textContent = `Abweichung ${typeof t.offset_ms === 'number' ? signed(t.offset_ms) : 'unbekannt'} · Zeit für die Domänenmitglieder: ${members}`;
            const sources = t.sources || [];
            $('[data-time-sources-box]', root).hidden = sources.length === 0;
            $('[data-time-sources] tbody', root).innerHTML = sources.map((s) => `<tr>
                <td><span class="pk-break">${brk(s.name || s.address || '–')}</span>${s.selected ? ` ${badge('Ausgewählt', 'blue')}` : ''}${s.name && s.address && s.name !== s.address ? `<small class="pk-mono pk-nowrap">${esc(s.address)}</small>` : ''}</td>
                <td data-label="Stratum" class="pk-table__num">${esc(s.stratum ?? '–')}</td>
                <td data-label="Erreichbar"><span class="pk-state pk-state--${s.reachable ? 'green' : 'red'}">${s.reachable ? 'ja' : 'nein'}</span></td>
                <td data-label="Abweichung" class="pk-table__num pk-nowrap">${typeof s.offset_ms === 'number' ? signed(s.offset_ms) : '–'}</td>
                <td data-label="Letzte Antwort" class="pk-table__num pk-nowrap pk-col-800">${typeof s.last_rx_s === 'number' ? 'vor ' + ago(s.last_rx_s) : '–'}</td>
            </tr>`).join('');
            if (!serversForm.dataset.dirty) renderServers((t.servers || []).map(String));
        }

        function renderServers(list) {
            $('[data-server-rows]', serversForm).innerHTML = list.map((s, i) => `<div class="pk-field" data-server-row><div class="pk-inputrow">
                <input class="pk-input pk-mono" name="servers.${i}" value="${esc(s)}" placeholder="de.pool.ntp.org" aria-label="Zeitserver ${i + 1}" autocomplete="off">
                <button type="button" class="pk-iconbtn pk-iconbtn--red" data-act="remove-server" aria-label="Zeitserver ${i + 1} entfernen" data-pk-tip="Entfernen">${icon('trash')}</button></div></div>`).join('');
            $('[data-no-servers]', serversForm).hidden = list.length > 0;
            $('[data-act="add-server"]', serversForm).disabled = list.length >= MAX_SERVERS;
        }
        const servers = () => $$('[data-server-row] input', serversForm).map((i) => i.value);

        function tick() {
            const clock = $('[data-ad-clock]', root);
            if (clock) clock.textContent = new Date(Date.now() + skew).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
        }

        async function load() {
            let setup;
            try {
                setup = await api('/api/setup');
            } catch (e) {
                $('[data-loading]', root).hidden = true;
                if (e.status !== 401) showState(root, 'error', e.message);
                return;
            }
            showState(root, '');
            $('[data-loading]', root).hidden = true;
            state = String(setup.state || '');
            if (state !== 'ready') { renderSetup(setup); return; }
            const safe = (p) => api(p).catch((e) => (e.status === 401 ? null : { error: e.message, failed: true }));
            const [domain, status, dbcheck, time, policy] = await Promise.all([
                api('/api/domain').catch(() => null), safe('/api/status'), safe('/api/domain/dbcheck'), safe('/api/time'),
                policyForm.dataset.dirty ? Promise.resolve(null) : safe('/api/domain/password-policy'),
            ]);
            if (!domain) { showState(root, 'error', 'Die Angaben zur Domäne fehlen.'); return; }
            renderReady(domain, status?.failed ? null : status, dbcheck?.failed ? null : dbcheck, time, policy?.failed ? null : policy);
        }
        // poll while the domain is being set up (progress and log), otherwise every 30 s, never while someone types
        function schedule() {
            clearTimeout(timer);
            timer = setTimeout(async () => { if (state === 'provisioning' || !pageBusy()) await load(); schedule(); }, state === 'provisioning' ? 2000 : 30000);
        }
        document.addEventListener('pk-online', () => { if (!pageBusy()) load(); });

        async function startSetup(button) {
            clearErrors(setupForm);
            const body = {
                realm: value(setupForm, 'realm').trim().toLowerCase(), netbios_domain: value(setupForm, 'netbios_domain').trim().toUpperCase(),
                hostname: value(setupForm, 'hostname').trim().toLowerCase(), host_ip: value(setupForm, 'host_ip'),
                dns_forwarder: value(setupForm, 'dns_forwarder').trim(), admin_password: secret(setupForm, 'admin_password'),
            };
            await busy(button, async () => {
                try {
                    await api('/api/setup', { method: 'POST', body });
                    clearSecrets(setupForm);
                    delete setupForm.dataset.dirty;
                    toast('success', 'Die Domäne wird eingerichtet. Das dauert etwa eine Minute.');
                    await load();
                    schedule();
                } catch (e) {
                    clearSecrets(setupForm);
                    fail(e, setupForm);
                }
            });
        }
        async function saveServers(button) {
            clearErrors(serversForm);
            const list = servers().map((s) => s.trim()).filter((s) => s !== '');
            await busy(button, async () => {
                try {
                    const answer = await api('/api/time', { method: 'PUT', body: { servers: list } });
                    delete serversForm.dataset.dirty;
                    renderServers((answer.servers || []).map(String));
                    toast('success', list.length === 0 ? 'Gespeichert: keine Referenz für die Uhr.' : 'Zeitserver gespeichert.');
                    await load();
                } catch (e) { fail(e, serversForm); }
            });
        }
        async function saveForwarder(button) {
            clearErrors(fwdForm);
            await busy(button, async () => {
                try {
                    await api('/api/domain/settings', { method: 'PUT', body: { dns_forwarder: value(fwdForm, 'dns_forwarder').trim() } });
                    delete fwdForm.dataset.dirty;
                    toast('success', 'Gespeichert. Samba startet kurz neu.');
                    await load();
                } catch (e) { fail(e, fwdForm); }
            });
        }
        async function savePolicy(button) {
            clearErrors(policyForm);
            const body = {};
            for (const key of POLICY_KEYS) body[key] = int(value(policyForm, key) || '0');
            body.complexity = checked(policyForm, 'complexity');
            await busy(button, async () => {
                try {
                    const answer = await api('/api/domain/password-policy', { method: 'PUT', body });
                    delete policyForm.dataset.dirty;
                    setValues(policyForm, answer || body);
                    toast('success', 'Kennwortrichtlinie gespeichert.');
                } catch (e) { fail(e, policyForm); }
            });
        }
        async function dbcheck(button, fix) {
            await busy(button, async () => {
                try {
                    await api('/api/domain/dbcheck', { method: 'POST', body: { fix } });
                    toast('success', fix ? 'Datenbankprüfung mit Reparatur läuft.' : 'Datenbankprüfung läuft.');
                    await load();
                } catch (e) { fail(e); }
            });
        }

        setupForm.addEventListener('focusout', (e) => {
            if (e.target.name !== 'realm') return;
            const realm = e.target.value.trim().toLowerCase();
            e.target.value = realm;
            const nb = setupForm.elements.netbios_domain;
            if (nb.value === '' && realm) nb.value = realm.split('.')[0].slice(0, 15).toUpperCase();
        });
        setupForm.addEventListener('submit', (e) => { e.preventDefault(); startSetup(e.submitter); });
        serversForm.addEventListener('submit', (e) => { e.preventDefault(); saveServers(e.submitter); });
        fwdForm.addEventListener('submit', (e) => { e.preventDefault(); saveForwarder(e.submitter); });
        policyForm.addEventListener('submit', (e) => { e.preventDefault(); savePolicy(e.submitter); });
        root.addEventListener('click', (e) => {
            const b = e.target.closest('[data-act]');
            if (!b || !root.contains(b)) return;
            const act = b.dataset.act;
            if (act === 'refresh') busy(b, load);
            else if (act === 'retry') load();
            else if (act === 'dbcheck') dbcheck(b, false);
            else if (act === 'dbcheck-fix') dbcheck(b, true);
            else if (act === 'add-server') {
                const list = servers();
                if (list.length >= MAX_SERVERS) return;
                serversForm.dataset.dirty = '1';
                renderServers([...list, '']);
                $$('[data-server-row] input', serversForm).at(-1)?.focus();
            } else if (act === 'remove-server') {
                const rows = $$('[data-server-row]', serversForm);
                const list = servers();
                list.splice(rows.indexOf(b.closest('[data-server-row]')), 1);
                serversForm.dataset.dirty = '1';
                clearErrors(serversForm);
                renderServers(list);
            }
        });
        setInterval(tick, 1000);
        load().then(schedule);
    }

    // ==== Passkeys (ui.py, passkeys.py) ===========================================================================

    const b64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0)).buffer;
    const b64enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    const webauthn = () => window.isSecureContext && typeof window.PublicKeyCredential === 'function';
    const aborted = (e) => ['NotAllowedError', 'AbortError'].includes(e?.name);

    async function createCredential(o) {
        const c = await navigator.credentials.create({ publicKey: { ...o, challenge: b64(o.challenge), user: { ...o.user, id: b64(o.user.id) },
            excludeCredentials: (o.excludeCredentials || []).map((x) => ({ ...x, id: b64(x.id) })) } });
        return { id: c.id, rawId: b64enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { attestationObject: b64enc(c.response.attestationObject), clientDataJSON: b64enc(c.response.clientDataJSON),
                transports: c.response.getTransports ? c.response.getTransports() : undefined } };
    }
    async function getCredential(o) {
        const allow = (o.allowCredentials || []).map((x) => ({ ...x, id: b64(x.id) }));
        const c = await navigator.credentials.get({ publicKey: { ...o, challenge: b64(o.challenge), allowCredentials: allow.length ? allow : undefined } });
        return { id: c.id, rawId: b64enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { authenticatorData: b64enc(c.response.authenticatorData), clientDataJSON: b64enc(c.response.clientDataJSON),
                signature: b64enc(c.response.signature), userHandle: c.response.userHandle ? b64enc(c.response.userHandle) : undefined } };
    }
    function explain(e, fallback) {
        if (e?.name === 'InvalidStateError') return 'Auf diesem Gerät gibt es schon einen Passkey für dein Konto.';
        if (e instanceof ApiError) {
            if (e.status === 403 && e.message) return e.message;
            if (e.status === 401) return 'Die Sitzung ist abgelaufen. Bitte lade die Seite neu.';
            if (e.status === 429) return e.message || 'Zu viele Versuche. Bitte warte einen Moment.';
            if (e.status === 422) return e.message || fallback;
            if (e.status === 0) return e.message;
            return 'PK95 AD hat nicht richtig geantwortet. Bitte versuche es noch einmal.';
        }
        return 'Das hat nicht geklappt. Bitte versuche es noch einmal.';
    }
    const showError = (el, text) => { el.textContent = text; el.hidden = !text; };

    // the login page: "Mit Passkey anmelden" only when PK95 AD offers passkeys
    async function passkeyLogin(box) {
        if (!webauthn() || $('[data-demo-login]')) return; // the demo has no passkeys
        try { await api('/login/passkey/options'); } catch { return; }
        box.hidden = false;
        const err = $('[data-passkey-error]', box);
        $('[data-passkey-signin]', box).addEventListener('click', (e) => busy(e.currentTarget, async () => {
            showError(err, '');
            try {
                const { options } = await api('/login/passkey/options');
                const credential = await getCredential(options);
                const { redirect } = await api('/login/passkey', { method: 'POST', body: { credential, remember: !!$('#remember_me')?.checked } });
                location.assign(redirect || '/');
            } catch (x) {
                if (!aborted(x)) showError(err, explain(x, 'Dieser Passkey gilt hier nicht (mehr). Melde dich mit deinem Passwort an und lege ihn neu an.'));
            }
        }));
    }

    const unixWhen = (s) => (s ? new Date(s * 1000).toLocaleString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');

    // the passkeys page: list, add (after the password when PK95 AD asks for it), remove
    function passkeyPage(root) {
        const box = $('[data-passkeys]', root);
        const list = $('[data-passkey-list]', box);
        const body = $('[data-passkeys-body]', box);
        const err = $('[data-passkey-error]', box);
        const add = $('[data-passkey-add]', box);
        const confirmForm = $('[data-passkey-confirm]', box);
        const hint = $('[data-passkey-hint]', box);
        add.dataset.track = '';
        let reason = !window.isSecureContext ? 'Passkeys brauchen eine Adresse mit HTTPS. Öffne PK95 AD über seine Domain.'
            : !webauthn() ? 'Dieser Browser unterstützt keine Passkeys.' : '';
        let available = true;
        let pending = null;
        let items = [];

        const render = (next) => {
            items = next;
            $('[data-passkeys-loading]', box).hidden = true;
            list.innerHTML = items.map((p) => `<li data-passkey="${esc(p.id)}">${icon('key')}<div><b>${esc(p.name)}</b><small>${esc([p.authenticator,
                p.created_at ? 'angelegt ' + unixWhen(p.created_at) : '', p.last_used_at ? 'zuletzt benutzt ' + unixWhen(p.last_used_at) : 'noch nicht benutzt'].filter(Boolean).join(' · '))}</small></div>
                <button type="button" class="pk-iconbtn pk-iconbtn--red" data-pk-tip="Entfernen" aria-label="Passkey ${esc(p.name)} entfernen" data-passkey-remove="${esc(p.id)}">${icon('trash')}</button></li>`).join('');
            list.hidden = items.length === 0;
            body.hidden = false;
            $('[data-passkey-empty]', box).hidden = items.length > 0 || !available || !!reason;
            hint.hidden = !reason;
            hint.firstElementChild.textContent = reason;
            add.hidden = !available || !!reason || !!pending;
        };
        const load = async () => {
            try {
                render(await api('/account/passkeys'));
            } catch (e) {
                if (e instanceof ApiError && e.status === 404) {
                    available = false;
                    reason = e.message || 'Passkeys sind hier nicht eingerichtet: PK95 AD braucht dafür seine Adresse mit HTTPS (PK95_UI_URL).';
                } else showError(err, explain(e, ''));
                render([]);
            }
        };
        const run = async (fn, button) => busy(button, async () => {
            showError(err, '');
            try {
                const text = await fn();
                await load();
                toast('success', text);
            } catch (e) {
                if (e instanceof ApiError && e.status === 423) {
                    pending = fn;
                    add.hidden = true;
                    confirmForm.hidden = false;
                    confirmForm.elements.password.focus();
                } else if (!aborted(e)) showError(err, explain(e, 'Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal.'));
            }
        });
        list.addEventListener('click', async (e) => {
            const button = e.target.closest('[data-passkey-remove]');
            if (!button) return;
            const p = items.find((x) => x.id === button.dataset.passkeyRemove);
            if (!p) return;
            const yes = await ui().confirm({ title: `Passkey „${p.name}“ entfernen?`, button: 'Entfernen',
                text: `Mit „${p.name}“ kannst du dich danach nicht mehr anmelden. Den Eintrag auf deinem Gerät löschst du dort selbst.` });
            if (yes) run(async () => { await api('/account/passkeys/' + enc(p.id), { method: 'DELETE' }); return 'Passkey entfernt.'; }, button);
        });
        add.addEventListener('submit', (e) => {
            e.preventDefault();
            const name = add.elements.name.value.trim();
            if (name === '') { showError(err, 'Bitte gib dem Passkey einen Namen.'); return; }
            run(async () => {
                const { options } = await api('/account/passkeys/options');
                const credential = await createCredential(options);
                await api('/account/passkeys', { method: 'POST', body: { name, credential } });
                add.reset();
                return 'Passkey hinzugefügt. Du kannst dich ab jetzt damit anmelden.';
            }, e.submitter);
        });
        const closeConfirm = () => {
            confirmForm.reset();
            confirmForm.hidden = true;
            pending = null;
            add.hidden = !available || !!reason;
        };
        confirmForm.addEventListener('submit', (e) => {
            e.preventDefault();
            busy(e.submitter, async () => {
                showError(err, '');
                try {
                    await api('/account/confirm', { method: 'POST', body: { password: confirmForm.elements.password.value } });
                } catch (x) { confirmForm.elements.password.value = ''; showError(err, explain(x, 'Das Passwort ist falsch.')); return; }
                const fn = pending;
                closeConfirm();
                await run(fn, null);
            });
        });
        $('[data-passkey-cancel]', box).addEventListener('click', () => { closeConfirm(); showError(err, ''); });
        load();
    }

    // ------------------------------------------------------------------ start

    const PAGES = {
        domain: domainPage, users: usersPage, groups: groupsPage, computers: computersPage, ous: ousPage,
        dns: dnsPage, scripts: scriptsPage, account: passkeyPage,
    };

    // what ad-gpo.js needs from here; it sets editorDirty
    window.pk95ad = {
        $, $$, esc, brk, icon, when, num, limit, enc, clone, norm, query, tag, badge, iconButton, api, ApiError, fail, fieldError,
        clearErrors, busy, setValues, value, checked, chosen, openDialog, closeDialog, optionsHtml, fillSelect, flattenOus,
        ouOptions, showState, keepSort, inheritanceList, pageBusy, toast, fromUrl, toUrl,
    };

    // leaving a page with unsaved input asks first (also the policy editor)
    window.addEventListener('beforeunload', (e) => { if (unsaved()) { e.preventDefault(); e.returnValue = ''; } });

    const box = $('[data-passkey-login]');
    if (box) passkeyLogin(box);
    // ad-gpo.js starts the policy page itself, after this file (both defer, in this order)
    const root = $('[data-page]');
    if (root && PAGES[root.dataset.page]) PAGES[root.dataset.page](root);
})();
