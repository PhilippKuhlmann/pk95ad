// PK95 AD, page Gruppenrichtlinien (web/pages/gpo.html): the list, name and status, links, inheritance and the
// settings of one policy. The settings are their own view on this page (/gpo?einstellungen=<id>): the catalog
// of the app by tab (Computer, Benutzer) and group, then the four preferences lists (local groups, drives,
// printers, shortcuts). Every value is sent back exactly as the API gave it unless it was changed here.
// Uses window.pk95ad from static/ad.js.
(() => {
    'use strict';

    const A = window.pk95ad;
    const root = document.querySelector('[data-page="gpo"]');
    if (!A || !root) return;
    const { $, $$, esc, brk, icon, when, num, limit, enc, clone, norm, tag, badge, iconButton, api, fail, fieldError, clearErrors,
        busy, setValues, value, checked, chosen, openDialog, closeDialog, fillSelect, flattenOus, ouOptions, showState, keepSort,
        inheritanceList, toast } = A;
    const ui = () => window.pk95ui;

    // ------------------------------------------------------------------ words

    const GPO_STATUS = { enabled: 'Aktiv', user_disabled: 'Benutzerkonfiguration aus', computer_disabled: 'Computerkonfiguration aus', disabled: 'Aus' };
    const EDITIONS = { home: 'Home', pro: 'Pro', enterprise: 'Enterprise', education: 'Education' };
    const ACTIONS = { update: 'Aktualisieren', create: 'Erstellen', replace: 'Ersetzen', delete: 'Löschen' };
    const LOCAL_GROUPS = {
        administrators: 'Administratoren', remote_desktop_users: 'Remotedesktopbenutzer', users: 'Benutzer',
        remote_management_users: 'Remoteverwaltungsbenutzer', backup_operators: 'Sicherungs-Operatoren',
        event_log_readers: 'Ereignisprotokollleser', network_configuration_operators: 'Netzwerkkonfigurations-Operatoren',
    };
    const VISIBILITY = { unchanged: 'Unverändert', hide: 'Ausblenden', show: 'Anzeigen' };
    const LOCATIONS = { desktop: 'Desktop', start_menu: 'Startmenü', programs: 'Startmenü → Programme' };
    const TARGET_TYPES = { url: 'Webadresse (URL)', file: 'Datei oder Programm (UNC-Pfad)' };
    const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');
    const options = (map, chosenValue) => Object.entries(map).map(([v, l]) => `<option value="${esc(v)}"${v === chosenValue ? ' selected' : ''}>${esc(l)}</option>`).join('');

    /** "ab Pro" or "nur Enterprise/Education"; null for every edition */
    function editionsLabel(editions) {
        const names = Object.keys(EDITIONS).filter((k) => (editions || []).map(String).includes(k));
        if (!names.length || names.length === Object.keys(EDITIONS).length) return null;
        return names.join(',') === 'pro,enterprise,education' ? 'ab Pro' : 'nur ' + names.map((k) => EDITIONS[k]).join('/');
    }

    // ------------------------------------------------------------------ the four preferences lists

    const kind = (k) => ({
        max: 50, hint: null, moveLabels: ['früher anwenden', 'später anwenden'], actionHelp: {}, check: () => ({}),
        everyone: k.scope === 'computer' ? 'Alle Computer' : 'Alle Benutzer', listCount: (n) => k.count(n),
        editorTitle: (row) => k.rowLabel(row), errorField: (rest) => rest, ...k,
    });
    const KINDS = [
        kind({
            key: 'local_groups', endpoint: 'local-groups', scope: 'computer', title: 'Lokale Gruppen', area: 'Lokale Benutzer und Gruppen',
            count: (n) => (n === 1 ? '1 Gruppe' : n + ' Gruppen'), listCount: (n) => (n === 1 ? '1 lokale Gruppe' : n + ' lokale Gruppen'),
            since: '1.3.0', max: Object.keys(LOCAL_GROUPS).length, maxText: 'Jede lokale Gruppe kommt je Gruppenrichtlinie höchstens einmal vor.',
            intro: 'Ändert auf den Computern die Mitglieder lokaler Gruppen, etwa wer Administrator ist oder sich per Remotedesktop anmelden darf.',
            hint: 'Mitglieder sind Benutzer und Sicherheitsgruppen der Domäne; lokale Konten der Rechner lassen sich hier nicht wählen. Entfernt eine Zeile bei den Administratoren alle anderen Mitglieder, nimmt PK95 AD Domain Admins immer auf.',
            searchWords: 'lokale gruppen benutzer administratoren remotedesktop mitglieder einstellungen',
            addLabel: 'Lokale Gruppe hinzufügen', emptyText: 'Noch keine lokalen Gruppen.', newTitle: 'Neue lokale Gruppe',
            rowLabel: (row) => LOCAL_GROUPS[row.local_group] || row.local_group,
            editorTitle: (row) => 'Lokale Gruppe ' + (LOCAL_GROUPS[row.local_group] || row.local_group),
            gets: 'bekommen diese Änderung',
            check(row) {
                if (row.add_ids.some((id) => row.remove_ids.includes(id))) return { remove_ids: 'Ein Konto kann nicht zugleich hinzugefügt und entfernt werden.' };
                if (row.add_ids.length + row.remove_ids.length > 100) return { add_ids: 'Höchstens 100 Mitglieder je lokaler Gruppe.' };
                return {};
            },
            blank(rows) {
                const used = rows.map((r) => r.local_group);
                return { group: Object.keys(LOCAL_GROUPS).find((g) => !used.includes(g)) || 'administrators' };
            },
            fromApi(item) {
                const add = [];
                const remove = [];
                const names = {};
                for (const m of item.members || []) {
                    const id = String(m.id ?? '');
                    ((m.action || 'add') === 'remove' ? remove : add).push(id);
                    names[id] = String(m.name ?? '');
                }
                return { local_group: String(item.group || 'administrators'), add_ids: add, remove_ids: remove,
                    remove_other_users: !!item.remove_other_users, remove_other_groups: !!item.remove_other_groups, names };
            },
            toApi(row) {
                const members = [...row.add_ids.map((id) => ({ id: String(id), action: 'add' })), ...row.remove_ids.map((id) => ({ id: String(id), action: 'remove' }))];
                return { group: row.local_group, members, remove_other_users: !!row.remove_other_users, remove_other_groups: !!row.remove_other_groups };
            },
            searchText: (row) => `${LOCAL_GROUPS[row.local_group] || ''} ${row.local_group} ${Object.values(row.names).join(' ')}`,
            errorField: (rest) => rest.replace(/^(\d+)\.members(\..*)?$/, '$1.add_ids').replace(/^(\d+)\.group$/, '$1.local_group'),
        }),
        kind({
            key: 'drives', endpoint: 'drives', scope: 'user', title: 'Netzlaufwerke', area: 'Laufwerkszuordnungen',
            count: (n) => (n === 1 ? '1 Laufwerk' : n + ' Laufwerke'), listCount: (n) => (n === 1 ? '1 Netzlaufwerk' : n + ' Netzlaufwerke'),
            since: '1.1.0', intro: 'Verbindet bei der Anmeldung Laufwerke, von oben nach unten.',
            hint: 'Die Freigaben liegen auf einem Fileserver oder NAS; die Benutzer brauchen dort Rechte mit ihrem Domänenkonto. Kennwörter für Laufwerke speichert PK95 AD bewusst nicht (unsicher, MS14-025).',
            searchWords: 'netzlaufwerke laufwerkszuordnungen laufwerke einstellungen',
            addLabel: 'Netzlaufwerk hinzufügen', emptyText: 'Noch keine Netzlaufwerke.', newTitle: 'Neues Netzlaufwerk',
            rowLabel: (row) => row.letter + ':' + (row.path !== '' ? ' ' + row.path : ''), editorTitle: (row) => `Netzlaufwerk ${row.letter}:`,
            gets: 'bekommen dieses Laufwerk', moveLabels: ['früher verbinden', 'später verbinden'],
            actionHelp: {
                update: 'Verbindet das Laufwerk oder ändert eine bestehende Verbindung (üblich).', create: 'Verbindet nur, wenn der Buchstabe noch frei ist.',
                replace: 'Trennt das Laufwerk und verbindet es neu.', delete: 'Trennt das Laufwerk.',
            },
            blank(rows) {
                const used = rows.filter((d) => !d.first_available).map((d) => d.letter);
                return { letter: [...'HIJKLMNOPQRSTUVWXYZ', ...'DEFG'].find((l) => !used.includes(l)) || 'Z' };
            },
            fromApi: (item) => ({
                letter: String(item.letter || 'H').toUpperCase(), first_available: !!item.first_available, path: String(item.path ?? ''),
                label: String(item.label ?? ''), action: String(item.action || 'update'), reconnect: item.reconnect !== false,
                visibility: String(item.visibility || 'unchanged'),
            }),
            toApi: (row) => ({
                letter: String(row.letter).trim().toUpperCase(), first_available: !!row.first_available, path: String(row.path).trim(),
                label: String(row.label).trim(), action: row.action, reconnect: !!row.reconnect, visibility: row.visibility,
            }),
            searchText: (row) => `${row.letter}: ${row.path} ${row.label}`,
        }),
        kind({
            key: 'printers', endpoint: 'printers', scope: 'user', title: 'Drucker', area: 'Drucker', count: (n) => n + ' Drucker', since: '1.3.0',
            intro: 'Verbindet bei der Anmeldung freigegebene Drucker, von oben nach unten.',
            hint: 'Nur freigegebene Drucker eines Druckservers (\\\\server\\drucker), keine TCP/IP-Drucker. Seit den PrintNightmare-Updates installieren normale Benutzer keine Treiber vom Druckserver: Der Druckertreiber muss auf dem Rechner vorinstalliert sein.',
            searchWords: 'drucker druckserver standarddrucker einstellungen',
            addLabel: 'Drucker hinzufügen', emptyText: 'Noch keine Drucker.', newTitle: 'Neuer Drucker',
            rowLabel: (row) => (row.path !== '' ? row.path : 'Drucker'), editorTitle: (row) => 'Drucker ' + row.path,
            gets: 'bekommen diesen Drucker', moveLabels: ['früher verbinden', 'später verbinden'],
            actionHelp: {
                update: 'Verbindet den Drucker oder ändert eine bestehende Verbindung (üblich).', create: 'Verbindet nur, wenn der Drucker noch nicht verbunden ist.',
                replace: 'Trennt den Drucker und verbindet ihn neu.', delete: 'Trennt den Drucker.',
            },
            blank: () => ({}),
            fromApi: (item) => ({ path: String(item.path ?? ''), action: String(item.action || 'update'), default: !!item.default }),
            toApi: (row) => ({ path: String(row.path).trim(), action: row.action, default: !!row.default }),
            searchText: (row) => row.path + (row.default ? ' standarddrucker' : ''),
        }),
        kind({
            key: 'shortcuts', endpoint: 'shortcuts', scope: 'user', title: 'Verknüpfungen', area: 'Verknüpfungen',
            count: (n) => (n === 1 ? '1 Verknüpfung' : n + ' Verknüpfungen'), since: '1.3.0',
            intro: 'Legt bei der Anmeldung Verknüpfungen auf dem Desktop oder im Startmenü an, etwa zum Intranet oder zu einem Programm auf einer Freigabe.',
            searchWords: 'verknüpfungen verknüpfung desktop startmenü links einstellungen',
            addLabel: 'Verknüpfung hinzufügen', emptyText: 'Noch keine Verknüpfungen.', newTitle: 'Neue Verknüpfung',
            rowLabel: (row) => (row.name !== '' ? row.name : 'Verknüpfung'), editorTitle: (row) => 'Verknüpfung ' + row.name,
            gets: 'bekommen diese Verknüpfung', moveLabels: ['früher anlegen', 'später anlegen'],
            actionHelp: {
                update: 'Legt die Verknüpfung an oder ändert sie (üblich).', create: 'Legt sie nur an, wenn es sie noch nicht gibt.',
                replace: 'Löscht sie und legt sie neu an.', delete: 'Löscht die Verknüpfung.',
            },
            check(row) {
                const index = String(row.icon_index ?? '').trim();
                return index !== '' && (!/^\d+$/.test(index) || parseInt(index, 10) > 255) ? { icon_index: 'Der Index ist eine Zahl von 0 bis 255.' } : {};
            },
            blank: () => ({ target_type: 'url', location: 'desktop' }),
            fromApi: (item) => ({
                name: String(item.name ?? ''), target_type: String(item.target_type || 'url'), target_path: String(item.target_path ?? ''),
                location: String(item.location || 'desktop'), arguments: String(item.arguments ?? ''), icon_path: String(item.icon_path ?? ''),
                icon_index: String(item.icon_index ?? 0), action: String(item.action || 'update'),
            }),
            toApi(row) {
                const index = String(row.icon_index ?? '').trim();
                return {
                    name: String(row.name).trim(), target_type: row.target_type, target_path: String(row.target_path).trim(), location: row.location,
                    arguments: row.target_type === 'file' ? String(row.arguments).trim() : '', icon_path: String(row.icon_path).trim(),
                    icon_index: /^\d+$/.test(index) ? parseInt(index, 10) : (index === '' ? 0 : index), action: row.action,
                };
            },
            searchText: (row) => `${row.name} ${row.target_path} ${LOCATIONS[row.location] || ''}`,
        }),
    ];
    const KIND = Object.fromEntries(KINDS.map((k) => [k.key, k]));
    const CONDITIONS = (k) => ({ all: k.everyone, member: 'Nur Mitglieder der Gruppe', not_member: 'Alle außer Mitgliedern der Gruppe' });

    /** API item → row: kind fields plus uid, condition, group, changed_at, read-only flag and warning */
    function toRow(k, item) {
        const audience = item.target && typeof item.target === 'object' ? item.target : null;
        const readonly = !!item.readonly;
        return {
            uid: String(item.uid ?? ''), ...k.fromApi(item),
            condition: audience === null ? 'all' : (audience.not ? 'not_member' : 'member'),
            group: String((audience || {}).group_id ?? ''), group_name: String((audience || {}).group_name ?? ''),
            changed_at: Number(item.changed_at || 0), readonly, warning: String(item.warning ?? ''), raw: readonly ? item : null,
        };
    }
    /** row → API item: new items without uid; read-only items exactly as they came */
    function toItem(k, row) {
        if (row.readonly && row.raw) return row.raw;
        const item = { ...k.toApi(row), target: row.condition !== 'all' && row.group !== '' ? { group_id: String(row.group), not: row.condition === 'not_member' } : null };
        return row.uid !== '' ? { uid: row.uid, ...item } : item;
    }

    // ------------------------------------------------------------------ the list

    const listView = $('[data-gpo-list-view]', root);
    const table = $('#gpos', root);
    const gpoDialog = $('[data-gpo-dialog]', root);
    const gpoForm = $('[data-gpo-form]', gpoDialog);
    const linksDialog = $('[data-links-dialog]', root);
    const linkForm = $('[data-link-form]', linksDialog);
    const inheritance = $('[data-gpo-inheritance]', root);
    const targetSelect = $('[data-target-select]', root);
    let gpos = [];
    let ous = [];
    let target = A.fromUrl(['target']).target;
    let editing = null;
    let linksFor = null;

    const byId = (id) => gpos.find((g) => g.id === id) || null;
    const where = (link) => (link.target_path !== '' ? link.target_path : link.target_name + ' (Domäne)');
    const linkCounts = () => {
        const counts = {};
        for (const g of gpos) for (const l of g.links || []) counts[l.target_id] = (counts[l.target_id] || 0) + 1;
        return counts;
    };
    const prefCounts = (g) => KINDS.map((k) => ({ k, n: Number(((g.preference_counts || {})[k.key]) ?? (k.key === 'drives' ? g.drive_count || 0 : 0)) || 0 }))
        .filter((x) => x.n > 0).map((x) => tag(x.k.listCount(x.n)));

    function renderList() {
        const links = (g) => ((g.links || []).length
            ? (g.links || []).map((l) => `<span class="pk-break">${brk(l.target_path !== '' ? l.target_path : l.target_name)}${l.enforced ? ' ' + badge('Erzwungen', 'blue') : ''}${!l.enabled ? ' ' + badge('Deaktiviert') : ''}</span>`).join('<br>')
            : '<span class="pk-muted">nicht verknüpft</span>');
        table.tBodies[0].innerHTML = gpos.map((g) => {
            const tags = [g.builtin ? tag('Built-in') : '', ...prefCounts(g), g.status !== 'enabled' ? badge(GPO_STATUS[g.status] || g.status) : '',
                g.sysvol_ok === false ? '<span class="pk-badge pk-badge--yellow" data-pk-tip="Der Ordner in SYSVOL fehlt oder hat eine andere Version als das Verzeichnis. Die Datenbankprüfung auf der Seite Domäne hilft.">SYSVOL prüfen</span>' : ''].join('');
            return `<tr>
                <td data-value="${esc(g.name)}"><button type="button" class="pk-link pk-break" data-act="settings" data-id="${esc(g.id)}">${brk(g.name)}</button>
                    ${tags ? `<span class="pk-actions">${tags}</span>` : ''}
                    <small class="pk-mono pk-break--any">${esc(g.guid)}</small>
                    <small class="pk-alt-1280">${links(g)}</small>
                    <small class="pk-alt-1440 pk-nowrap">Geändert ${when(g.changed_at)}</small></td>
                <td data-label="Verknüpft mit" class="pk-col-1280">${links(g)}</td>
                <td data-label="Geändert" class="pk-col-1440 pk-nowrap" data-value="${g.changed_at || 0}">${when(g.changed_at)}</td>
                <td class="pk-table__act">${iconButton('settings', g.id, 'Einstellungen von ' + g.name, 'Einstellungen', 'cog')}
                    ${iconButton('links', g.id, 'Verknüpfungen von ' + g.name, 'Verknüpfungen', 'link')}
                    ${iconButton('edit', g.id, 'Name und Status von ' + g.name, 'Name und Status', 'pencil')}
                    ${g.builtin ? '' : iconButton('delete', g.id, g.name + ' löschen', 'Löschen', 'trash', true)}</td>
            </tr>`;
        }).join('');
        keepSort(table);
        const rows = $('[data-rows]', root);
        rows.hidden = gpos.length > 0;
        rows.innerHTML = gpos.length ? '' : `<div class="pk-empty">${icon('lock')}<div><b>Noch keine Gruppenrichtlinien</b><p>Lege die erste an und verknüpfe sie mit der Domäne oder einer OU.</p></div><button type="button" class="pk-btn" data-act="create">${icon('plus')} Gruppenrichtlinie anlegen</button></div>`;
        $('[data-table]', root).hidden = gpos.length === 0;
        if (linksFor !== null && linksDialog.open) renderLinks();
    }

    async function load() {
        try {
            ous = flattenOus(await api('/api/ous'));
            const list = await api('/api/gpos');
            gpos = Array.isArray(list) ? list : [];
        } catch (e) {
            if (e.status === 409) showState(root, 'not-ready'); else if (e.status !== 401) showState(root, 'error', e.message);
            return false;
        }
        showState(root, '');
        $('[data-list]', root).hidden = false;
        $('[data-act="create"]', root).hidden = false;
        renderList();
        const targets = ouOptions(ous, true);
        inheritance.hidden = targets.length === 0;
        fillSelect(targetSelect, targets);
        if (!targets.some((o) => o.value === target)) target = targets[0]?.value || '';
        targetSelect.value = target;
        await loadInheritance();
        return true;
    }

    async function loadInheritance() {
        const node = ous.find((o) => o.id === target) || null;
        $('[data-block-setting]', inheritance).hidden = !(node && node.type === 'ou');
        $('[data-block-switch]', inheritance).setAttribute('aria-checked', node && node.block_inheritance ? 'true' : 'false');
        let data = null;
        try { data = target ? await api(`/api/ous/${enc(target)}/gpo-inheritance`) : null; } catch (e) { fail(e); }
        $('[data-inheritance-list]', inheritance).innerHTML = inheritanceList(data);
    }

    function create() {
        editing = 'new';
        gpoForm.reset();
        $('#gpo-dialog-title').textContent = 'Gruppenrichtlinie anlegen';
        $('[data-submit]', gpoForm).textContent = 'Anlegen';
        $('[data-status-field]', gpoForm).hidden = true;
        gpoForm.elements.status.disabled = true;
        gpoForm.elements.name.disabled = false;
        $('[data-name-help]', gpoForm).textContent = 'Bis 200 Zeichen, eindeutig.';
        openDialog(gpoDialog);
    }
    async function edit(id) {
        let g;
        try { g = await api('/api/gpos/' + enc(id)); } catch (e) { fail(e); return; }
        editing = id;
        gpoForm.reset();
        $('#gpo-dialog-title').textContent = g.name || 'Gruppenrichtlinie';
        $('[data-submit]', gpoForm).textContent = 'Speichern';
        $('[data-status-field]', gpoForm).hidden = false;
        gpoForm.elements.status.disabled = false;
        gpoForm.elements.name.disabled = !!g.builtin;
        $('[data-name-help]', gpoForm).textContent = g.builtin ? 'Eingebaute Gruppenrichtlinien behalten ihren Namen.' : 'Bis 200 Zeichen, eindeutig.';
        setValues(gpoForm, { name: String(g.name), status: String(g.status) });
        openDialog(gpoDialog);
    }
    async function saveGpo(button) {
        clearErrors(gpoForm);
        const name = value(gpoForm, 'name').trim();
        await busy(button, async () => {
            try {
                if (editing === 'new') {
                    await api('/api/gpos', { method: 'POST', body: { name } });
                    closeDialog(gpoDialog);
                    toast('success', `Gruppenrichtlinie ${name} angelegt. Verknüpfe sie mit der Domäne oder einer OU, damit sie gilt.`);
                    await load();
                    return;
                }
                const g = await api('/api/gpos/' + enc(editing));
                const body = {};
                if (!g.builtin && name !== g.name) body.name = name;
                if (value(gpoForm, 'status') !== g.status) body.status = value(gpoForm, 'status');
                if (Object.keys(body).length) await api('/api/gpos/' + enc(editing), { method: 'PUT', body });
                closeDialog(gpoDialog);
                toast('success', `Gruppenrichtlinie ${g.builtin ? g.name : name} gespeichert.`);
                await load();
            } catch (e) { fail(e, gpoForm); }
        });
    }
    async function remove(button) {
        const g = byId(button.dataset.id);
        const yes = await ui().confirm({ title: `Gruppenrichtlinie „${g.name}“ löschen?`, button: 'Löschen', text: `${g.name} wird mit allen Verknüpfungen und dem Ordner in SYSVOL gelöscht.` });
        if (!yes) return;
        try {
            await api('/api/gpos/' + enc(g.id), { method: 'DELETE' });
            toast('success', `Gruppenrichtlinie ${g.name} gelöscht.`);
            await load();
        } catch (e) { fail(e); }
    }

    // links
    function renderLinks() {
        const g = byId(linksFor);
        if (!g) return;
        const counts = linkCounts();
        $('#links-dialog-title').textContent = 'Verknüpfungen von ' + g.name;
        const links = g.links || [];
        $('[data-links-list]', linksDialog).innerHTML = links.length ? '<ul class="pk-list" data-gpo-links>' + links.map((l) => {
            const n = counts[l.target_id] || 1;
            const id = esc(l.target_id);
            return `<li><div><b class="pk-break">${brk(where(l))}</b><small>Reihenfolge ${num(l.order)} von ${num(n)} an diesem Container</small></div>
                <span class="pk-actions">
                    <button type="button" class="pk-switch" role="switch" aria-checked="${l.enabled ? 'true' : 'false'}" aria-label="Verknüpfung mit ${esc(where(l))} aktiv" data-pk-remote data-act="link-enabled" data-id="${id}"></button><span>Aktiv</span>
                    <button type="button" class="pk-switch" role="switch" aria-checked="${l.enforced ? 'true' : 'false'}" aria-label="Verknüpfung mit ${esc(where(l))} erzwungen" data-pk-remote data-act="link-enforced" data-id="${id}"></button><span>Erzwungen</span>
                    ${iconButton('link-up', l.target_id, 'Vorrang der Verknüpfung mit ' + where(l) + ' erhöhen', 'Vorrang erhöhen', 'chevron-up', false, l.order <= 1 ? ' disabled' : '')}
                    ${iconButton('link-down', l.target_id, 'Vorrang der Verknüpfung mit ' + where(l) + ' senken', 'Vorrang senken', 'chevron-down', false, l.order >= n ? ' disabled' : '')}
                    ${iconButton('link-remove', l.target_id, 'Verknüpfung mit ' + where(l) + ' entfernen', 'Entfernen', 'trash', true)}
                </span></li>`;
        }).join('') + '</ul>' : '<p class="pk-muted">Noch nicht verknüpft: Die Gruppenrichtlinie gilt nirgends.</p>';
        const linked = links.map((l) => l.target_id);
        const free = ouOptions(ous, true).filter((o) => !linked.includes(o.value));
        linkForm.hidden = free.length === 0;
        fillSelect(linkForm.elements.target_id, free, true);
    }
    function openLinks(id) {
        linksFor = id;
        linkForm.reset();
        clearErrors(linkForm);
        delete linksDialog.dataset.dirty;
        linksDialog.showModal();
        renderLinks();
    }
    async function addLink(button) {
        clearErrors(linkForm);
        const targetId = value(linkForm, 'target_id');
        await busy(button, async () => {
            try {
                await api(`/api/gpos/${enc(linksFor)}/links`, { method: 'POST', body: { target_id: targetId, enabled: true, enforced: false } });
                delete linksDialog.dataset.dirty;
                toast('success', `Verknüpft mit ${(ouOptions(ous, true).find((o) => o.value === targetId) || {}).label || 'dem Container'}.`);
                await load();
            } catch (e) { fail(e, linkForm, () => 'target_id'); }
        });
    }
    async function updateLink(button, field) {
        const g = byId(linksFor);
        const l = (g.links || []).find((x) => x.target_id === button.dataset.id);
        const body = field === 'enabled' ? { enabled: !l.enabled } : (field === 'enforced' ? { enforced: !l.enforced } : { order: l.order + (field === 'up' ? -1 : 1) });
        await busy(button, async () => {
            try {
                await api(`/api/gpos/${enc(linksFor)}/links/${enc(l.target_id)}`, { method: 'PUT', body });
                toast('success', field === 'enabled' ? (body.enabled ? 'Verknüpfung aktiviert.' : 'Verknüpfung deaktiviert.')
                    : (field === 'enforced' ? (body.enforced ? 'Verknüpfung erzwungen.' : 'Nicht mehr erzwungen.') : 'Reihenfolge geändert.'));
                await load();
            } catch (e) { fail(e); }
        });
    }
    async function removeLink(button) {
        const g = byId(linksFor);
        const l = (g.links || []).find((x) => x.target_id === button.dataset.id);
        const yes = await ui().confirm({ title: `Verknüpfung mit ${where(l)} entfernen?`, button: 'Entfernen', text: `${g.name} gilt danach nicht mehr für ${where(l)}. Die Gruppenrichtlinie selbst bleibt.` });
        if (!yes) return;
        try {
            await api(`/api/gpos/${enc(linksFor)}/links/${enc(l.target_id)}`, { method: 'DELETE' });
            toast('success', 'Verknüpfung entfernt.');
            await load();
        } catch (e) { fail(e); }
    }
    async function blockInheritance(button) {
        const node = ous.find((o) => o.id === target);
        if (!node) return;
        await busy(button, async () => {
            try {
                await api('/api/ous/' + enc(node.id), { method: 'PUT', body: { block_inheritance: !node.block_inheritance } });
                toast('success', node.block_inheritance ? 'Vererbung wieder zugelassen.' : 'Vererbung blockiert.');
                await load();
            } catch (e) { fail(e); }
        });
    }

    // ------------------------------------------------------------------ the settings of one policy

    const editor = $('[data-gpo-editor]', root);
    const gppDialog = $('[data-gpp-dialog]', root);
    const gppForm = $('[data-gpp-form]', gppDialog);
    const search = $('[data-settings-search]', editor);
    const onlyConfigured = $('[data-only-configured]', editor);
    let ed = null; // the open policy: { id, gpo, settings, original, other, gpp, gppOriginal, supported, errors, tab, groupOptions, memberOptions }
    let catalog = [];
    let rowEdit = null; // the row in the dialog: { k, index (-1: new), row }

    A.editorDirty = () => !!ed && changes() > 0;

    const toForm = (item, v) => {
        if (item.type === 'bool') return v === null || v === undefined ? '' : (v ? '1' : '0');
        if (item.type === 'scripts') return (v || []).map((s) => ({ path: String(s.path ?? ''), parameters: String(s.parameters ?? '') }));
        return v === null || v === undefined ? '' : String(v);
    };
    const toApi = (item, v) => {
        switch (item.type) {
            case 'bool': return v === '' || v === null || v === undefined ? null : v === '1';
            case 'int': { const s = String(v ?? '').trim(); return s === '' ? null : (/^-?\d+$/.test(s) ? parseInt(s, 10) : s); }
            case 'enum': { const o = (item.options || []).find((x) => String(x.value) === String(v)); return o ? o.value : null; }
            case 'scripts': {
                const list = (v || []).filter((s) => String(s.path ?? '').trim() !== '');
                return list.length ? list.map((s) => ({ path: String(s.path).trim(), parameters: String(s.parameters ?? '') })) : null;
            }
            default: return String(v ?? '').trim() === '' ? null : String(v);
        }
    };
    /** [word, kind] of a setting: kind 'on' (Aktiviert), 'off' (Deaktiviert), 'value' or '' (not configured) */
    function status(item) {
        const v = ed.settings[item.key];
        if (item.type === 'bool') return v === '1' ? ['Aktiviert', 'on'] : (v === '0' ? ['Deaktiviert', 'off'] : ['Nicht konfiguriert', '']);
        if (item.type === 'scripts') {
            const n = (v || []).filter((s) => String(s.path ?? '').trim() !== '').length;
            return n === 0 ? ['Nicht konfiguriert', ''] : [n === 1 ? '1 Skript' : n + ' Skripte', 'value'];
        }
        const text = String(v ?? '').trim();
        if (text === '') return ['Nicht konfiguriert', ''];
        if (item.type === 'int') return [text + (item.unit ? ' ' + item.unit : ''), 'value'];
        if (item.type === 'enum') { const o = (item.options || []).find((x) => String(x.value) === text); return [o ? String(o.label) : text, 'value']; }
        return [limit(text.replace(/\s+/g, ' '), 40), 'value'];
    }
    const configured = (item) => status(item)[1] !== '';
    const changed = (item) => norm(ed.settings[item.key]) !== norm(ed.original[item.key]);
    const settingErrors = (item) => Object.entries(ed.errors).filter(([k]) => k === 'settings.' + item.key || k.startsWith('settings.' + item.key + '.'));
    const needle = () => search.value.trim().toLowerCase();
    const filtering = () => needle() !== '' || onlyConfigured.checked;

    function gppChanges(key) {
        if (!ed.supported[key]) return [[], 0];
        const rows = ed.gpp[key] || [];
        const original = ed.gppOriginal[key] || [];
        const before = Object.fromEntries(original.map((r) => [r.uid, r]));
        const changedRows = [];
        rows.forEach((r, i) => { if (r.uid === '' || norm(before[r.uid]) !== norm(r)) changedRows.push(i); });
        const uids = rows.map((r) => r.uid);
        let count = changedRows.length + original.filter((r) => !uids.includes(r.uid)).length;
        if (count === 0 && norm(uids) !== norm(original.map((r) => r.uid))) count = 1;
        return [changedRows, count];
    }
    const gppChanged = (key) => !!ed.supported[key] && norm(ed.gpp[key] || []) !== norm(ed.gppOriginal[key] || []);
    const changes = () => catalog.filter((i) => changed(i)).length + KINDS.reduce((n, k) => n + gppChanges(k.key)[1], 0);
    const gppRowCount = (scope) => KINDS.filter((k) => k.scope === scope).reduce((n, k) => n + (ed.supported[k.key] ? (ed.gpp[k.key] || []).length : 0), 0);
    const tabCount = (scope) => catalog.filter((i) => i.scope === scope && configured(i)).length + gppRowCount(scope);

    const groupName = (id) => (ed.groupOptions.find((x) => x.value === id) || {}).label || null;
    function audience(k, row) {
        if (row.condition === 'all' || row.group === '') return k.everyone;
        const name = groupName(row.group) || row.group_name || row.group;
        return row.condition === 'not_member' ? 'Alle außer Mitgliedern von ' + name : 'Mitglieder von ' + name;
    }
    const memberNames = (row, field) => {
        const names = Object.fromEntries(ed.memberOptions.map((o) => [o.value, o.label]));
        return row[field].map((id) => names[id] || row.names[id] || id).join(', ');
    };
    const removesOthers = (row) => (row.remove_other_users && row.remove_other_groups ? 'Benutzer und Gruppen' : (row.remove_other_users ? 'Benutzer' : (row.remove_other_groups ? 'Gruppen' : '')));
    const removeWarning = (row) => {
        const warn = removesOthers(row);
        return `<b>Achtung: alle anderen ${esc(warn)} werden entfernt</b>Auf jedem Rechner, für den diese Gruppenrichtlinie gilt, verlieren alle ${esc(warn)} der lokalen Gruppe ${esc(LOCAL_GROUPS[row.local_group] || row.local_group)} ihre Mitgliedschaft, die hier nicht unter „Hinzufügen“ stehen, auch lokale Konten und Gruppen der Rechner.${row.local_group === 'administrators' ? ' Domain Admins nimmt PK95 AD dabei immer auf.' : ''}`;
    };

    // --- rendering

    function settingControl(item) {
        const name = 's:' + item.key;
        const v = ed.settings[item.key];
        const id = 's-' + item.key;
        const range = item.min !== undefined && item.max !== undefined && item.min !== null && item.max !== null ? `${item.min} bis ${item.max}${item.unit ? ' ' + item.unit : ''}.` : '';
        const help = [item.help || '', range].filter(Boolean).join(' ');
        let control;
        if (item.type === 'bool') {
            control = `<div class="pk-actions" role="radiogroup" aria-label="${esc(item.label)}">${[['', 'Nicht konfiguriert'], ['1', 'Aktiviert'], ['0', 'Deaktiviert']]
                .map(([val, label]) => `<label class="pk-check"><input type="radio" name="${esc(name)}" value="${val}"${v === val ? ' checked' : ''} data-setting="${esc(item.key)}"><span>${label}</span></label>`).join('')}</div>`;
        } else if (item.type === 'enum') {
            const picked = (item.options || []).find((o) => v !== '' && String(o.value) === String(v));
            const only = picked ? editionsLabel(picked.editions) : null;
            control = `<select class="pk-input" id="${esc(id)}" name="${esc(name)}" aria-label="${esc(item.label)}" data-setting="${esc(item.key)}"><option value="">Nicht konfiguriert</option>${(item.options || []).map((o) => {
                const label = String(o.label);
                const e = editionsLabel(o.editions);
                return `<option value="${esc(String(o.value))}"${String(o.value) === String(v) ? ' selected' : ''}>${esc(e === null || label.includes(e) ? label : `${label} (${e})`)}</option>`;
            }).join('')}</select>${only ? `<span class="pk-help" data-option-editions>Dieser Wert wirkt nicht auf allen Windows-Editionen (${esc(only)}); die anderen übergehen ihn.</span>` : ''}`;
        } else if (item.type === 'int') {
            control = `<div class="pk-inputrow"><input class="pk-input" type="number" id="${esc(id)}" name="${esc(name)}" value="${esc(v)}" placeholder="Nicht konfiguriert" aria-label="${esc(item.label)}"${item.min !== undefined && item.min !== null ? ` min="${esc(item.min)}"` : ''}${item.max !== undefined && item.max !== null ? ` max="${esc(item.max)}"` : ''} step="1" data-setting="${esc(item.key)}">${item.unit ? `<span class="pk-muted">${esc(item.unit)}</span>` : ''}</div>`;
        } else if (item.type === 'text') {
            control = `<textarea class="pk-input" id="${esc(id)}" name="${esc(name)}" rows="4" placeholder="Nicht konfiguriert" aria-label="${esc(item.label)}"${item.max ? ` maxlength="${esc(item.max)}"` : ''} data-setting="${esc(item.key)}">${esc(v)}</textarea>`;
        } else if (item.type === 'scripts') {
            control = `<div class="pk-stack" data-scripts="${esc(item.key)}">${(v || []).map((s, i) => `<div class="pk-fieldrow">
                    <div class="pk-field"><label class="pk-label" for="${esc(id)}-${i}-path">Skript ${i + 1}</label><input class="pk-input pk-mono" id="${esc(id)}-${i}-path" name="${esc(name)}.${i}.path" value="${esc(s.path)}" placeholder="logon.bat" data-setting="${esc(item.key)}" data-script="${i}" data-part="path"></div>
                    <div class="pk-field"><label class="pk-label" for="${esc(id)}-${i}-par">Parameter</label><input class="pk-input pk-mono" id="${esc(id)}-${i}-par" name="${esc(name)}.${i}.parameters" value="${esc(s.parameters)}" maxlength="260" data-setting="${esc(item.key)}" data-script="${i}" data-part="parameters"></div>
                    <button type="button" class="pk-iconbtn pk-iconbtn--red" data-act="script-remove" data-key="${esc(item.key)}" data-index="${i}" aria-label="Skript ${i + 1} von ${esc(item.label)} entfernen" data-pk-tip="Entfernen">${icon('trash')}</button>
                </div>`).join('')}<div><button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-act="script-add" data-key="${esc(item.key)}">${icon('plus')} Skript hinzufügen</button></div></div>`;
        } else {
            control = `<input class="pk-input" id="${esc(id)}" name="${esc(name)}" value="${esc(v)}" placeholder="Nicht konfiguriert" aria-label="${esc(item.label)}"${item.max ? ` maxlength="${esc(item.max)}"` : ''} data-setting="${esc(item.key)}">`;
        }
        return { control, help };
    }

    function settingHead(item) {
        const [word, kindOf] = status(item);
        const e = editionsLabel(item.editions);
        const state = kindOf === 'on' ? badge(word, 'green') : (kindOf === 'off' ? badge(word) : (kindOf === 'value' ? tag(word) : `<span class="pk-muted">${esc(word)}</span>`));
        return `<div class="pk-actions ad-split" data-setting-head><span class="pk-label">${esc(item.label)}</span><span class="pk-actions">${e ? tag(e, 'Wirkt nur auf diesen Windows-Editionen, andere übergehen die Einstellung.') : ''}${changed(item) ? tag('geändert') : ''}${settingErrors(item).length ? badge('Fehler', 'red') : ''}${state}</span></div>`;
    }
    function settingHtml(item) {
        const { control, help } = settingControl(item);
        return `<div class="pk-field" data-setting-row="${esc(item.key)}"${changed(item) ? ' data-changed' : ''}>
            ${settingHead(item)}
            ${help ? `<span class="pk-help">${esc(help)}</span>` : ''}
            ${control}
            <div data-setting-errors>${settingErrors(item).map(([, m]) => `<span class="pk-error">${icon('warn')} ${esc(m)}</span>`).join('')}</div>
        </div>`;
    }

    function rowCells(k, row, i) {
        const changedRow = gppChanges(k.key)[0].includes(i);
        const msgs = Object.entries(ed.errors).filter(([e]) => e.startsWith(`gpp.${k.key}.${i}.`)).map(([, m]) => m);
        const notes = `${changedRow ? ' ' + tag(row.uid === '' ? 'neu' : 'geändert') : ''}${msgs.length ? ' ' + badge('Fehler', 'red') : ''}
            ${row.readonly ? `<small>${icon('lock')} ${esc(row.warning || 'Mit der GPMC angelegt; hier nicht bearbeitbar.')}</small>` : ''}
            ${msgs.map((m) => `<span class="pk-error">${icon('warn')} ${esc(m)}</span>`).join('')}`;
        const who = `${row.condition !== 'all' ? icon('shield') + ' ' : ''}${esc(audience(k, row))}`;
        const last = (ed.gpp[k.key] || []).length - 1;
        const acts = `<td class="pk-table__act">
            ${iconButton('gpp-up', i, k.rowLabel(row) + ' ' + k.moveLabels[0], 'Nach oben', 'chevron-up', false, ` data-kind="${k.key}"${i === 0 ? ' disabled' : ''}`)}
            ${iconButton('gpp-down', i, k.rowLabel(row) + ' ' + k.moveLabels[1], 'Nach unten', 'chevron-down', false, ` data-kind="${k.key}"${i === last ? ' disabled' : ''}`)}
            ${row.readonly ? '' : iconButton('gpp-edit', i, k.rowLabel(row) + ' bearbeiten', 'Bearbeiten', 'pencil', false, ` data-kind="${k.key}"`)}
            ${iconButton('gpp-remove', i, k.rowLabel(row) + ' entfernen', 'Entfernen', 'trash', true, ` data-kind="${k.key}"`)}</td>`;
        const action = esc(ACTIONS[row.action] || row.action);
        if (k.key === 'local_groups') {
            const members = `${row.add_ids.length ? `<span>+ ${esc(memberNames(row, 'add_ids'))}</span>` : ''}${row.remove_ids.length ? `<span> − ${esc(memberNames(row, 'remove_ids'))}</span>` : ''}${!row.add_ids.length && !row.remove_ids.length ? '–' : ''}${removesOthers(row) ? `<br><span class="pk-state pk-state--yellow" data-remove-others>Alle anderen ${esc(removesOthers(row))} werden entfernt</span>` : ''}`;
            return `<td><span class="pk-break">${esc(k.rowLabel(row))}</span>${notes}<small class="pk-alt-800 pk-break">${members}</small><small class="pk-alt-1280">${who}</small></td>
                <td data-label="Mitglieder" class="pk-col-800 pk-break">${members}</td><td data-label="Gilt für" class="pk-col-1280 pk-break">${who}</td>${acts}`;
        }
        if (k.key === 'drives') {
            const vis = row.visibility !== 'unchanged' ? esc(VISIBILITY[row.visibility] || row.visibility) : '';
            return `<td><b class="pk-nowrap">${esc(row.letter)}:</b>${row.first_available ? `<small>erster freier ab ${esc(row.letter)}</small>` : ''}${notes}</td>
                <td data-label="Pfad"><span class="pk-mono pk-break">${row.path !== '' ? brk(row.path) : '–'}</span>${row.label !== '' ? `<small class="pk-alt-1440">${esc(row.label)}</small>` : ''}<small class="pk-alt-1280">${who} · ${action}${vis ? ', ' + vis : ''}</small></td>
                <td data-label="Bezeichnung" class="pk-col-1440 pk-break">${row.label !== '' ? esc(row.label) : '–'}</td>
                <td data-label="Gilt für" class="pk-col-1280 pk-break">${who}</td>
                <td data-label="Aktion" class="pk-col-1280">${action}${vis ? `<small>${vis}</small>` : ''}</td>${acts}`;
        }
        if (k.key === 'printers') {
            return `<td><span class="pk-mono pk-break">${row.path !== '' ? brk(row.path) : '–'}</span>${row.default ? ' ' + tag('Standard') : ''}${notes}<small class="pk-alt-1280">${who}</small><small class="pk-alt-800">${action}</small></td>
                <td data-label="Gilt für" class="pk-col-1280 pk-break">${who}</td><td data-label="Aktion" class="pk-col-800">${action}</td>${acts}`;
        }
        return `<td><span class="pk-break">${row.name !== '' ? esc(row.name) : '–'}</span>${notes}<small class="pk-alt-1280 pk-mono pk-break">${brk(row.target_path)}</small><small class="pk-alt-1440">${esc(LOCATIONS[row.location] || row.location)} · ${action}</small><small class="pk-alt-1280">${who}</small></td>
            <td data-label="Ziel" class="pk-col-1280"><span class="pk-mono pk-break">${row.target_path !== '' ? brk(row.target_path) : '–'}</span>${row.target_type === 'file' && row.arguments !== '' ? `<small class="pk-mono pk-break">${esc(row.arguments)}</small>` : ''}</td>
            <td data-label="Ort" class="pk-col-1440">${esc(LOCATIONS[row.location] || row.location)}</td>
            <td data-label="Gilt für" class="pk-col-1280 pk-break">${who}</td>
            <td data-label="Aktion" class="pk-col-1440">${action}</td>${acts}`;
    }
    const HEADS = {
        local_groups: '<th>Lokale Gruppe</th><th class="pk-col-800">Mitglieder</th><th class="pk-col-1280">Gilt für</th>',
        drives: '<th>Laufwerk</th><th>Pfad</th><th class="pk-col-1440">Bezeichnung</th><th class="pk-col-1280">Gilt für</th><th class="pk-col-1280">Aktion</th>',
        printers: '<th>Drucker</th><th class="pk-col-1280">Gilt für</th><th class="pk-col-800">Aktion</th>',
        shortcuts: '<th>Name</th><th class="pk-col-1280">Ziel</th><th class="pk-col-1440">Ort</th><th class="pk-col-1280">Gilt für</th><th class="pk-col-1440">Aktion</th>',
    };

    function kindHtml(k, wasOpen) {
        const rows = ed.gpp[k.key] || [];
        const supported = ed.supported[k.key];
        const sectionErr = ed.errors['gpp.' + k.key];
        const open = wasOpen ?? ((supported && rows.length > 0) || Object.keys(ed.errors).some((e) => e.startsWith('gpp.' + k.key)) || gppChanges(k.key)[1] > 0 || filtering());
        const body = !supported ? `<p class="pk-muted" data-gpp-unsupported>${esc(k.title)} per Gruppenrichtlinie gibt es ab PK95 AD ${esc(k.since)}.</p>`
            : `<div class="pk-actions ad-split"><p>${esc(k.intro)}${k.hint ? ` <button type="button" class="pk-iconbtn" aria-label="${esc(k.hint)}" data-pk-tip="${esc(k.hint)}" data-gpp-hint>${icon('info')}</button>` : ''}</p><span class="pk-muted">${rows.length} von ${k.max}</span></div>
               ${sectionErr ? `<span class="pk-error">${icon('warn')} ${esc(sectionErr)}</span>` : ''}
               ${rows.length ? `<div class="pk-tablewrap"><table class="pk-table pk-table--stack" data-gpp-table="${k.key}"><thead><tr>${HEADS[k.key]}<th><span class="pk-sr">Reihenfolge und Bearbeiten</span></th></tr></thead><tbody>${rows.map((r, i) => `<tr data-gpp-row>${rowCells(k, r, i)}</tr>`).join('')}</tbody></table></div>`
                : `<p class="pk-muted">${esc(k.emptyText)}</p>`}
               <div><button type="button" class="pk-btn pk-btn--plain pk-btn--small" data-act="gpp-add" data-kind="${k.key}"${rows.length >= k.max ? ' disabled' : ''}>${icon('plus')} ${esc(k.addLabel)}</button></div>`;
        return `<details class="pk-more" data-gpp-section="${k.key}"${open ? ' open' : ''}><summary>${icon('chevron-down')}<span>${esc(k.title)}</span><span class="pk-muted" data-group-count>${esc(supported ? k.count(rows.length) : 'ab PK95 AD ' + k.since)}</span></summary><div class="pk-stack" data-gpp="${k.key}">${body}</div></details>`;
    }

    function renderEditor(keepOpen = true) {
        if (!ed) return;
        const n = needle();
        const g = ed.gpo;
        $('[data-editor-title]', editor).textContent = 'Einstellungen von ' + g.name;
        $('[data-editor-sub]', editor).textContent = `Status: ${GPO_STATUS[g.status] || g.status}. Windows-Rechner übernehmen gespeicherte Einstellungen bei der nächsten Aktualisierung (etwa alle 90 Minuten oder mit gpupdate).`;
        for (const scope of ['computer', 'user']) {
            showTabCount(scope);
            const panel = $(`[data-panel="${scope}"]`, editor);
            const was = keepOpen ? Object.fromEntries($$('details[data-gpo-group], details[data-gpp-section]', panel).map((d) => [d.dataset.gpoGroup || 'gpp:' + d.dataset.gppSection, d.open])) : {};
            const groups = [];
            for (const item of catalog.filter((i) => i.scope === scope)) {
                const name = item.group || 'Allgemein';
                let grp = groups.find((x) => x.name === name);
                if (!grp) groups.push(grp = { name, items: [] });
                grp.items.push(item);
            }
            let shown = 0;
            const html = [];
            const otherCount = Number(ed.other.computer || 0) + Number(ed.other.user || 0);
            const ext = ed.other.extensions || [];
            if (Number(ed.other[scope] || 0) > 0 || (otherCount === 0 && ext.length > 0 && scope === 'computer')) {
                html.push(`<div class="pk-note" data-other-settings><div><b>Weitere Einstellungen</b>Diese Gruppenrichtlinie enthält ${num(otherCount)} weitere Einträge${ext.length ? ' (' + esc(ext.join(', ')) + ')' : ''}, die nur mit den Windows-Werkzeugen (GPMC) bearbeitet werden können. Sie bleiben unverändert.</div></div>`);
            }
            for (const grp of groups) {
                const visible = grp.items.filter((i) => (!onlyConfigured.checked || configured(i)) && (n === '' || `${i.label || ''} ${i.help || ''}`.toLowerCase().includes(n)));
                if (!visible.length) continue;
                shown += visible.length;
                const count = grp.items.filter(configured).length;
                const errors = grp.items.some((i) => settingErrors(i).length);
                const open = errors || filtering() || (grp.name in was ? was[grp.name] : (count > 0 || grp.items.some((i) => changed(i))));
                html.push(`<details class="pk-more" data-gpo-group="${esc(grp.name)}"${open ? ' open' : ''}><summary>${icon('chevron-down')}<span>${esc(grp.name)}</span><span class="pk-muted" data-group-count>${count} von ${grp.items.length} konfiguriert</span></summary><div class="pk-stack">${visible.map(settingHtml).join('')}</div></details>`);
            }
            const kinds = KINDS.filter((k) => k.scope === scope).filter((k) => {
                const rows = ed.gpp[k.key] || [];
                const match = n === '' || k.searchWords.includes(n) || rows.some((r) => `${k.searchText(r)} ${r.group_name}`.toLowerCase().includes(n));
                return match && (!onlyConfigured.checked || (ed.supported[k.key] && rows.length > 0));
            });
            if (kinds.length) {
                html.push(`<h2 class="pk-panel__title" data-gpp-heading>Einstellungen (${esc(kinds.map((k) => k.area).join(', '))})</h2>`);
                for (const k of kinds) {
                    const errs = Object.keys(ed.errors).some((e) => e.startsWith('gpp.' + k.key));
                    html.push(kindHtml(k, errs || filtering() ? true : was['gpp:' + k.key]));
                }
            }
            shown += kinds.length;
            if (catalog.length === 0 && scope !== 'user') html.push('<p class="pk-muted">PK95 AD hat keinen Einstellungskatalog geliefert.</p>');
            else if (shown === 0) html.push(`<div class="pk-empty" data-settings-empty>${icon('search')}<div><b>${filtering() ? 'Keine Einstellung passt zum Filter' : 'In diesem Bereich gibt es keine Einstellungen'}</b><p>${filtering() ? 'Ändere die Suche oder zeige auch nicht konfigurierte Einstellungen.' : 'Wechsle in den anderen Bereich.'}</p></div></div>`);
            panel.innerHTML = html.join('');
        }
        updateCount();
    }
    /** the count on a tab; on a phone only the number, so both tabs fit beside each other */
    function showTabCount(scope) {
        const n = tabCount(scope);
        $(`[data-tab-count="${scope}"]`, editor).innerHTML = `${n}<span class="pk-only-large"> konfiguriert</span>`;
        $(`[data-tab="${scope}"]`, editor).setAttribute('aria-label', `${scope === 'user' ? 'Benutzer' : 'Computer'}, ${n} konfiguriert`);
    }
    function updateCount() {
        const c = changes();
        $('[data-change-count]', editor).textContent = c === 0 ? 'Keine Änderungen' : (c === 1 ? '1 Änderung' : c + ' Änderungen');
        $('[data-act="discard"]', editor).hidden = c === 0;
        for (const scope of ['computer', 'user']) showTabCount(scope);
    }
    function selectTab(scope) {
        ed.tab = scope;
        for (const s of ['computer', 'user']) {
            const t = $(`[data-tab="${s}"]`, editor);
            t.setAttribute('aria-selected', String(s === scope));
            t.tabIndex = s === scope ? 0 : -1;
            $(`[data-panel="${s}"]`, editor).hidden = s !== scope;
        }
    }

    // --- open, change, save

    /** the four lists of a policy into st (the state being loaded, not yet the open one) */
    async function loadPreferences(st, id) {
        await Promise.all(KINDS.map(async (k) => {
            st.gpp[k.key] = [];
            st.supported[k.key] = false;
            try {
                const answer = await api(`/api/gpos/${enc(id)}/${k.endpoint}`);
                st.supported[k.key] = true;
                st.gpp[k.key] = (answer.items || []).map((item) => toRow(k, item));
            } catch (e) { if (e.status !== 404) throw e; /* a list this PK95 AD does not have stays unsupported */ }
        }));
        st.gppOriginal = clone(st.gpp);
    }
    /** security groups for the conditions; members for local groups (users and security groups) */
    async function loadOptions(st) {
        const [groups, users] = await Promise.all([api('/api/groups?type=security'), api('/api/users')]);
        const opts = {};
        for (const g of groups?.items || []) opts[g.id] = { value: String(g.id), label: String(g.name), hint: String(g.ou_path || '') };
        for (const rows of Object.values(st.gpp)) for (const r of rows) if (r.group !== '' && !opts[r.group]) opts[r.group] = { value: r.group, label: r.group_name || r.group };
        st.groupOptions = Object.values(opts);
        const members = {};
        for (const u of users?.items || []) members[u.id] = { value: String(u.id), label: String(u.display_name || u.username || ''), hint: String(u.username || ''), group: 'Benutzer' };
        for (const g of groups?.items || []) members[g.id] = { value: String(g.id), label: String(g.name), hint: String(g.ou_path || ''), group: 'Gruppen' };
        for (const r of st.gpp.local_groups || []) for (const [id, name] of Object.entries(r.names)) if (!members[id]) members[id] = { value: id, label: name || id, group: 'Andere' };
        st.memberOptions = Object.values(members);
    }

    /** loads everything of a policy first; only then it becomes the open one. False when something failed: the
     *  open policy (if any) stays as it is, with what was saved marked as saved. */
    async function openSettings(id, push = true) {
        let fresh;
        try {
            const g = await api('/api/gpos/' + enc(id));
            if (!catalog.length) {
                const c = await api('/api/gpos/catalog');
                catalog = (Array.isArray(c) ? c : []).filter((i) => i && i.key && i.type);
            }
            const settings = {};
            for (const item of catalog) settings[item.key] = toForm(item, (g.settings || {})[item.key]);
            fresh = { id, gpo: g, settings, original: clone(settings), other: g.other_settings || {}, errors: {}, tab: 'computer', gpp: {}, gppOriginal: {}, supported: {}, groupOptions: [], memberOptions: [] };
            await loadPreferences(fresh, id);
            await loadOptions(fresh);
        } catch (e) { fail(e); return false; }
        const g = fresh.gpo;
        const reopen = ed && ed.id === id;
        const tab = reopen ? ed.tab : null;
        ed = fresh;
        if (!reopen) {
            search.value = '';
            onlyConfigured.checked = false;
            $$('[data-panel]', editor).forEach((p) => { p.innerHTML = ''; });
        }
        // start where something is configured: computer, else user
        selectTab(tab || (tabCount('computer') === 0 && tabCount('user') > 0 ? 'user' : 'computer'));
        renderEditor(reopen);
        listView.hidden = true;
        editor.hidden = false;
        document.title = 'Einstellungen von ' + g.name + ' · PK95 AD';
        if (push) history.pushState({ settings: id }, '', '/gpo?einstellungen=' + enc(id));
        if (!reopen) window.scrollTo(0, 0);
        return true;
    }
    async function closeSettings(push = true) {
        if (ed && changes() > 0) {
            const yes = await ui().confirm({ title: 'Änderungen verwerfen?', text: 'Deine Änderungen an den Einstellungen sind noch nicht gespeichert.', button: 'Verwerfen' });
            if (!yes) return false;
        }
        ed = null;
        editor.hidden = true;
        listView.hidden = false;
        document.title = 'Gruppenrichtlinien · PK95 AD';
        if (push) history.pushState(null, '', '/gpo' + (target ? '?target=' + enc(target) : ''));
        await load();
        return true;
    }

    /** a value of the catalog changed in the page: into ed.settings, then the counts and the head of that setting */
    function settingInput(el) {
        const key = el.dataset.setting;
        const item = catalog.find((i) => i.key === key);
        if (!item) return;
        if (item.type === 'scripts') (ed.settings[key] || [])[Number(el.dataset.script)][el.dataset.part] = el.value;
        else if (item.type === 'bool') ed.settings[key] = $$(`input[name="${CSS.escape('s:' + key)}"]`, editor).find((r) => r.checked)?.value ?? '';
        else ed.settings[key] = el.value;
        for (const k of Object.keys(ed.errors)) if (k === 'settings.' + key || k.startsWith('settings.' + key + '.')) delete ed.errors[k];
        refreshHead(item);
    }
    /** the head line, changed flag, errors and the counts of one setting; the field keeps its focus and caret */
    function refreshHead(item) {
        const row = $(`[data-setting-row="${CSS.escape(item.key)}"]`, editor);
        if (row) {
            const head = document.createElement('div');
            head.innerHTML = settingHead(item);
            row.querySelector('[data-setting-head]').replaceWith(head.firstElementChild);
            row.toggleAttribute('data-changed', changed(item));
            row.querySelector('[data-setting-errors]').innerHTML = settingErrors(item).map(([, m]) => `<span class="pk-error">${icon('warn')} ${esc(m)}</span>`).join('');
            const grp = row.closest('details[data-gpo-group]');
            if (grp) {
                const items = catalog.filter((i) => (i.group || 'Allgemein') === grp.dataset.gpoGroup && i.scope === item.scope);
                grp.querySelector('[data-group-count]').textContent = `${items.filter(configured).length} von ${items.length} konfiguriert`;
            }
        }
        updateCount();
    }
    function redrawSetting(item) {
        const row = $(`[data-setting-row="${CSS.escape(item.key)}"]`, editor);
        if (row) row.outerHTML = settingHtml(item);
        refreshHead(item);
    }

    function discard() {
        ed.settings = clone(ed.original);
        ed.gpp = clone(ed.gppOriginal);
        ed.errors = {};
        renderEditor();
    }

    function checkPreferences() {
        for (const k of KINDS) {
            if (!gppChanged(k.key)) continue;
            ed.gpp[k.key].forEach((row, i) => {
                if (row.readonly) return;
                if (row.condition !== 'all' && row.group === '') ed.errors[`gpp.${k.key}.${i}.group`] = 'Wähle die Sicherheitsgruppe für die Bedingung.';
                for (const [field, message] of Object.entries(k.check(row))) ed.errors[`gpp.${k.key}.${i}.${field}`] = message;
            });
        }
    }
    /** the tab of the first error, its group or list opened and in sight; true when there is one */
    function showFirstError() {
        for (const key of Object.keys(ed.errors)) {
            const m = key.match(/^gpp\.(\w+)/);
            if (m && KIND[m[1]]) {
                selectTab(KIND[m[1]].scope);
                search.value = '';
                onlyConfigured.checked = false;
                renderEditor();
                $(`[data-gpp-section="${m[1]}"]`, editor)?.scrollIntoView({ block: 'center' });
                return true;
            }
            const s = key.match(/^settings\.([\w-]+)/);
            const item = s && catalog.find((i) => i.key === s[1]);
            if (item) {
                selectTab(item.scope === 'user' ? 'user' : 'computer');
                search.value = '';
                onlyConfigured.checked = false;
                renderEditor();
                const row = $(`[data-setting-row="${CSS.escape(item.key)}"]`, editor);
                row?.scrollIntoView({ block: 'center' });
                row?.querySelector('input, select, textarea')?.focus();
                return true;
            }
        }
        return false;
    }
    const fieldsOf = (e) => (e?.status === 422 && e.data && typeof e.data === 'object' ? e.data.fields : null);

    async function saveSettings(button) {
        ed.errors = {};
        const body = {};
        for (const item of catalog) if (changed(item)) body[item.key] = toApi(item, ed.settings[item.key]);
        if (!Object.keys(body).length && KINDS.every((k) => !gppChanged(k.key))) { toast('success', 'Keine Änderungen zu speichern.'); return; }
        checkPreferences();
        if (Object.keys(ed.errors).length) { renderEditor(); showFirstError(); return; }
        await busy(button, async () => {
            const id = ed.id;
            if (Object.keys(body).length) {
                try {
                    await api(`/api/gpos/${enc(id)}/settings`, { method: 'PUT', body: { settings: body } });
                    for (const key of Object.keys(body)) ed.original[key] = clone(ed.settings[key]);
                } catch (e) {
                    const fields = fieldsOf(e);
                    if (fields) {
                        for (const [k, v] of Object.entries(fields)) ed.errors[k.startsWith('settings.') ? k : 'settings.' + k] = v;
                        renderEditor();
                        if (!showFirstError()) toast('error', e.message);
                    } else fail(e);
                    return;
                }
            }
            for (const k of KINDS) {
                if (!gppChanged(k.key)) continue;
                const items = ed.gpp[k.key].map((row) => toItem(k, row));
                try {
                    const answer = await api(`/api/gpos/${enc(id)}/${k.endpoint}`, { method: 'PUT', body: { items } });
                    ed.gpp[k.key] = (answer.items || []).map((item) => toRow(k, item));
                    ed.gppOriginal[k.key] = clone(ed.gpp[k.key]);
                } catch (e) {
                    const fields = fieldsOf(e);
                    if (fields) {
                        // "items.2.target.group_id" → "gpp.drives.2.group"
                        for (const [f, v] of Object.entries(fields)) {
                            const rest = f === 'items' ? '' : (f.startsWith('items.') ? f.slice('items.'.length) : f);
                            ed.errors['gpp.' + k.key + (rest === '' ? '' : '.' + k.errorField(rest).replace(/\.target(\.group_id)?$/, '.group'))] = v;
                        }
                        renderEditor();
                        showFirstError();
                    } else fail(e);
                    return;
                }
            }
            toast('success', 'Einstellungen gespeichert. Windows-Rechner übernehmen sie bei der nächsten Aktualisierung (etwa alle 90 Minuten oder mit gpupdate).');
            // read everything back, so the page shows what the policy now holds; if that fails, the page keeps what
            // was entered, now marked as saved (the originals above), and the message says why it could not reload
            if (!await openSettings(id, false)) renderEditor();
        });
    }

    // --- one row of a preferences list (dialog)

    function conditionHtml(k, row) {
        const chosenName = row.group !== '' ? (groupName(row.group) || row.group_name || null) : null;
        const summary = row.condition !== 'all' ? (chosenName ? `${audience(k, row)} ${k.gets}.` : 'Wähle die Sicherheitsgruppe.') : `${k.everyone}, für die diese Gruppenrichtlinie gilt, ${k.gets}.`;
        const groups = ed.groupOptions.map((o) => `<option value="${esc(o.value)}"${o.hint ? ` data-hint="${esc(o.hint)}"` : ''}${o.value === row.group ? ' selected' : ''}>${esc(o.label)}</option>`).join('');
        return `<fieldset class="pk-group" data-gpp-condition><legend>Bedingung</legend><div class="pk-form">
            <div class="pk-field"><label class="pk-label" for="gpp-cond">Gilt für</label><select class="pk-input" id="gpp-cond" name="condition">${options(CONDITIONS(k), row.condition)}</select></div>
            <div class="pk-field" data-group-field${row.condition === 'all' ? ' hidden' : ''}><label class="pk-label pk-label--required" for="gpp-group">Sicherheitsgruppe</label><select class="pk-input" id="gpp-group" name="group"${row.condition === 'all' ? ' disabled' : ' required'} data-pk-error="Wähle die Sicherheitsgruppe für die Bedingung."><option value="">Gruppe wählen</option>${groups}</select><span class="pk-help">Sicherheitsgruppen aus „Gruppen“.</span><a class="pk-link" href="/groups?q=${enc(chosenName || '')}" target="_blank" rel="noopener" data-group-link${chosenName ? '' : ' hidden'}>Gruppe ${esc(chosenName || '')} öffnen ${icon('external')}</a></div>
        </div><p class="pk-muted" data-condition-summary>${esc(summary)}</p></fieldset>`;
    }
    const actionField = (k, row) => `<div class="pk-field"><label class="pk-label" for="gpp-action">Aktion</label><select class="pk-input" id="gpp-action" name="action">${options(ACTIONS, row.action)}</select><span class="pk-help" data-action-help>${esc(k.actionHelp[row.action] || '')}</span></div>`;
    function memberOptions(selected) {
        const want = new Set(selected);
        let html = '';
        let group = null;
        for (const o of ed.memberOptions) {
            if (o.group !== group) { if (group !== null) html += '</optgroup>'; group = o.group; html += `<optgroup label="${esc(group)}">`; }
            html += `<option value="${esc(o.value)}"${o.hint ? ` data-hint="${esc(o.hint)}"` : ''}${want.has(o.value) ? ' selected' : ''}>${esc(o.label)}</option>`;
        }
        return html + (group !== null ? '</optgroup>' : '');
    }
    function gppFields(k, row) {
        if (k.key === 'drives') {
            return `<div class="pk-form">
                <div class="pk-field"><label class="pk-label" for="gpp-letter">Buchstabe</label><select class="pk-input" id="gpp-letter" name="letter">${LETTERS.map((l) => `<option value="${l}"${l === row.letter ? ' selected' : ''}>${l}:</option>`).join('')}</select></div>
                <div class="pk-field"><label class="pk-label pk-label--required" for="gpp-path">Pfad</label><input class="pk-input pk-mono" id="gpp-path" name="path" value="${esc(row.path)}" maxlength="260" placeholder="\\\\nas\\freigabe" required><span class="pk-help">UNC-Pfad der Freigabe, bis 260 Zeichen.</span></div>
                <div class="pk-field pk-form__wide"><label class="pk-label" for="gpp-label">Bezeichnung</label><input class="pk-input" id="gpp-label" name="label" value="${esc(row.label)}" maxlength="128"><span class="pk-help">Name im Explorer, leer: der Freigabename.</span></div>
                </div>${conditionHtml(k, row)}<div class="pk-form">${actionField(k, row)}
                <div class="pk-field"><label class="pk-label" for="gpp-vis">Im Explorer</label><select class="pk-input" id="gpp-vis" name="visibility">${options(VISIBILITY, row.visibility)}</select></div></div>
                <div class="pk-stack"><label class="pk-check"><input type="checkbox" name="first_available"${row.first_available ? ' checked' : ''}><span>Ersten freien Buchstaben ab diesem nehmen<small>Sonst muss der Buchstabe in dieser Gruppenrichtlinie eindeutig sein.</small></span></label>
                <label class="pk-check"><input type="checkbox" name="reconnect"${row.reconnect ? ' checked' : ''}><span>Wieder verbinden<small>Das Laufwerk bleibt nach Abmelden und Neustart verbunden.</small></span></label></div>`;
        }
        if (k.key === 'local_groups') {
            const used = (v) => (ed.gpp.local_groups || []).some((x, i) => i !== rowEdit.index && x.local_group === v);
            const warn = removesOthers(row);
            return `<div class="pk-field"><label class="pk-label" for="gpp-lg">Lokale Gruppe</label><select class="pk-input" id="gpp-lg" name="local_group">${Object.entries(LOCAL_GROUPS).map(([v, l]) => `<option value="${v}"${v === row.local_group ? ' selected' : ''}${used(v) ? ' disabled' : ''}>${esc(l + (used(v) ? ' (schon in dieser Gruppenrichtlinie)' : ''))}</option>`).join('')}</select><span class="pk-help">Jede lokale Gruppe kommt je Gruppenrichtlinie höchstens einmal vor.</span></div>
                <div class="pk-form">
                    <div class="pk-field"><label class="pk-label" for="gpp-add">Hinzufügen</label><select class="pk-input" id="gpp-add" name="add_ids" multiple data-many="Konten" data-placeholder="Niemand">${memberOptions(row.add_ids)}</select><span class="pk-help">Benutzer und Gruppen der Domäne, die Mitglied werden.</span></div>
                    <div class="pk-field"><label class="pk-label" for="gpp-remove">Entfernen</label><select class="pk-input" id="gpp-remove" name="remove_ids" multiple data-many="Konten" data-placeholder="Niemand">${memberOptions(row.remove_ids)}</select><span class="pk-help">Benutzer und Gruppen der Domäne, die nicht Mitglied sein sollen.</span></div>
                </div>
                <div class="pk-stack"><label class="pk-check"><input type="checkbox" name="remove_other_users"${row.remove_other_users ? ' checked' : ''}><span>Alle anderen Benutzer entfernen<small>Benutzer, die nicht unter „Hinzufügen“ stehen, verlieren die Mitgliedschaft.</small></span></label>
                <label class="pk-check"><input type="checkbox" name="remove_other_groups"${row.remove_other_groups ? ' checked' : ''}><span>Alle anderen Gruppen entfernen<small>Gruppen, die nicht unter „Hinzufügen“ stehen, verlieren die Mitgliedschaft.</small></span></label></div>
                <div class="pk-note pk-note--yellow" data-remove-others-warning${warn ? '' : ' hidden'}><div>${warn ? removeWarning(row) : ''}</div></div>
                <p class="pk-muted" data-domain-admins-hint${!warn && row.local_group === 'administrators' ? '' : ' hidden'}>Domain Admins lässt sich aus den Administratoren nicht entfernen.</p>
                ${conditionHtml(k, row)}`;
        }
        if (k.key === 'printers') {
            return `<div class="pk-field"><label class="pk-label pk-label--required" for="gpp-printer">Drucker</label><input class="pk-input pk-mono" id="gpp-printer" name="path" value="${esc(row.path)}" maxlength="260" placeholder="\\\\druckserver\\buero" required><span class="pk-help">Freigegebener Drucker eines Druckservers als UNC-Pfad, keine TCP/IP-Drucker.</span></div>
                <label class="pk-check"><input type="checkbox" name="default"${row.default ? ' checked' : ''}><span>Als Standarddrucker festlegen</span></label>
                ${conditionHtml(k, row)}<div class="pk-form">${actionField(k, row)}</div>`;
        }
        const file = row.target_type === 'file';
        return `<div class="pk-form">
            <div class="pk-field"><label class="pk-label pk-label--required" for="gpp-name">Name</label><input class="pk-input" id="gpp-name" name="name" value="${esc(row.name)}" maxlength="100" required><span class="pk-help">So heißt die Verknüpfung, bis 100 Zeichen, ohne \\ / : * ? " &lt; &gt; |.</span></div>
            <div class="pk-field"><label class="pk-label" for="gpp-loc">Ort</label><select class="pk-input" id="gpp-loc" name="location">${options(LOCATIONS, row.location)}</select></div>
            <div class="pk-field"><label class="pk-label" for="gpp-ttype">Ziel</label><select class="pk-input" id="gpp-ttype" name="target_type">${options(TARGET_TYPES, row.target_type)}</select></div>
            <div class="pk-field"><label class="pk-label pk-label--required" for="gpp-target" data-target-label>${file ? 'Pfad' : 'Adresse'}</label><input class="pk-input pk-mono" id="gpp-target" name="target_path" value="${esc(row.target_path)}" required placeholder="${file ? '\\\\server\\programme\\app.exe' : 'https://intranet.example.com'}"><span class="pk-help" data-target-help>${file ? 'UNC-Pfad, etwa einer Datei oder eines Programms auf einer Freigabe.' : 'Beginnt mit http:// oder https://.'}</span></div>
            <div class="pk-field pk-form__wide" data-args${file ? '' : ' hidden'}><label class="pk-label" for="gpp-args">Argumente</label><input class="pk-input pk-mono" id="gpp-args" name="arguments" value="${esc(row.arguments)}" maxlength="260"${file ? '' : ' disabled'}><span class="pk-help">Optional, bis 260 Zeichen.</span></div>
            </div>
            <details class="pk-more"${row.icon_path !== '' ? ' open' : ''}><summary>${icon('chevron-down')}Symbol</summary><div class="pk-form">
                <div class="pk-field"><label class="pk-label" for="gpp-icon">Symboldatei</label><input class="pk-input pk-mono" id="gpp-icon" name="icon_path" value="${esc(row.icon_path)}" maxlength="260"><span class="pk-help">Optional, etwa eine .ico- oder .exe-Datei; leer: das Symbol des Ziels.</span></div>
                <div class="pk-field"><label class="pk-label" for="gpp-index">Index</label><input class="pk-input" id="gpp-index" name="icon_index" type="number" min="0" max="255" step="1" value="${esc(row.icon_index)}"><span class="pk-help">0 bis 255.</span></div>
            </div></details>
            ${conditionHtml(k, row)}<div class="pk-form">${actionField(k, row)}</div>`;
    }
    /** the row as the dialog shows it now; fields the dialog does not have keep their value */
    function readRow() {
        const { k, row } = rowEdit;
        const f = gppForm;
        const r = clone(row);
        const take = (n) => { const el = f.elements.namedItem(n); if (el && !el.disabled) r[n] = value(f, n); };
        const flag = (n) => { if (f.elements.namedItem(n)) r[n] = checked(f, n); };
        ['letter', 'path', 'label', 'action', 'visibility', 'local_group', 'name', 'location', 'target_type', 'target_path', 'arguments', 'icon_path', 'icon_index', 'condition'].forEach(take);
        ['first_available', 'reconnect', 'remove_other_users', 'remove_other_groups', 'default'].forEach(flag);
        if (k.key === 'local_groups') { r.add_ids = chosen(f, 'add_ids'); r.remove_ids = chosen(f, 'remove_ids'); }
        r.group = r.condition === 'all' ? '' : value(f, 'group');
        if (r.condition === 'all') r.group_name = '';
        return r;
    }
    function openRow(k, index) {
        const rows = ed.gpp[k.key];
        if (index === -1 && rows.length >= k.max) { toast('error', k.maxText || `Höchstens ${k.max} ${k.title} je Gruppenrichtlinie.`); return; }
        const row = index === -1 ? toRow(k, k.blank(rows)) : clone(rows[index]);
        if (row.readonly) return;
        rowEdit = { k, index, row };
        $('#gpp-dialog-title').textContent = index === -1 ? k.newTitle : k.editorTitle(row);
        $('[data-gpp-fields]', gppForm).innerHTML = gppFields(k, row);
        openDialog(gppDialog);
        // errors from the last save stand at their fields
        let shown = false;
        for (const [key, msg] of Object.entries(ed.errors)) {
            const m = key.match(new RegExp(`^gpp\\.${k.key}\\.${index}\\.(.+)$`));
            if (m) shown = fieldError(gppForm, m[1] === 'members' ? 'add_ids' : m[1], msg) || shown;
        }
        if (shown) gppForm.reportValidity();
    }
    function rowChanged(e) {
        if (!rowEdit) return;
        const { k } = rowEdit;
        const r = readRow();
        const name = e.target.name;
        if (name === 'condition') {
            $('[data-group-field]', gppForm).hidden = r.condition === 'all';
            gppForm.elements.group.disabled = r.condition === 'all';
            gppForm.elements.group.required = r.condition !== 'all';
        }
        if (['condition', 'group'].includes(name)) {
            const chosenName = r.group !== '' ? groupName(r.group) : null;
            $('[data-condition-summary]', gppForm).textContent = r.condition !== 'all' ? (chosenName ? `${audience(k, r)} ${k.gets}.` : 'Wähle die Sicherheitsgruppe.') : `${k.everyone}, für die diese Gruppenrichtlinie gilt, ${k.gets}.`;
            const link = $('[data-group-link]', gppForm);
            link.hidden = !chosenName;
            link.href = '/groups?q=' + enc(chosenName || '');
            link.firstChild.textContent = `Gruppe ${chosenName || ''} öffnen `;
        }
        if (name === 'action') $('[data-action-help]', gppForm).textContent = k.actionHelp[r.action] || '';
        if (name === 'target_type') {
            const file = r.target_type === 'file';
            $('[data-target-label]', gppForm).textContent = file ? 'Pfad' : 'Adresse';
            $('[data-target-help]', gppForm).textContent = file ? 'UNC-Pfad, etwa einer Datei oder eines Programms auf einer Freigabe.' : 'Beginnt mit http:// oder https://.';
            gppForm.elements.target_path.placeholder = file ? '\\\\server\\programme\\app.exe' : 'https://intranet.example.com';
            $('[data-args]', gppForm).hidden = !file;
            gppForm.elements.arguments.disabled = !file;
        }
        if (['remove_other_users', 'remove_other_groups', 'local_group'].includes(name)) {
            const warn = removesOthers(r);
            const box = $('[data-remove-others-warning]', gppForm);
            box.hidden = !warn;
            box.firstElementChild.innerHTML = warn ? removeWarning(r) : '';
            $('[data-domain-admins-hint]', gppForm).hidden = !(!warn && r.local_group === 'administrators');
        }
    }
    function applyRow() {
        const { k, index } = rowEdit;
        clearErrors(gppForm);
        const r = readRow();
        let bad = false;
        if (r.condition !== 'all' && r.group === '') bad = fieldError(gppForm, 'group', 'Wähle die Sicherheitsgruppe für die Bedingung.') || bad;
        for (const [field, message] of Object.entries(k.check(r))) bad = fieldError(gppForm, field, message) || bad;
        if (bad || !gppForm.checkValidity()) { gppForm.reportValidity(); return; }
        if (k.key === 'local_groups') for (const id of [...r.add_ids, ...r.remove_ids]) if (!r.names[id]) r.names[id] = (ed.memberOptions.find((o) => o.value === id) || {}).label || id;
        if (r.group !== '') r.group_name = groupName(r.group) || r.group_name;
        const rows = ed.gpp[k.key];
        const at = index === -1 ? rows.length : index;
        if (index === -1) rows.push(r); else rows[index] = r;
        for (const key of Object.keys(ed.errors)) if (key.startsWith(`gpp.${k.key}.${at}.`) || key === 'gpp.' + k.key) delete ed.errors[key];
        closeDialog(gppDialog);
        rowEdit = null;
        renderEditor();
    }
    function moveRow(k, i, offset) {
        const rows = ed.gpp[k.key];
        const to = i + offset;
        if (!rows[i] || !rows[to]) return;
        [rows[i], rows[to]] = [rows[to], rows[i]];
        renderEditor();
        $(`[data-gpp-table="${k.key}"] tbody tr:nth-child(${to + 1}) [data-act="${offset < 0 ? 'gpp-up' : 'gpp-down'}"]:not([disabled])`, editor)?.focus();
    }
    async function removeRow(k, i) {
        const row = ed.gpp[k.key][i];
        const yes = await ui().confirm({ title: `${k.rowLabel(row)} entfernen?`, button: 'Entfernen', text: 'Die Zeile verschwindet beim Speichern aus der Gruppenrichtlinie.' });
        if (!yes) return;
        ed.gpp[k.key].splice(i, 1);
        for (const key of Object.keys(ed.errors)) if (key.startsWith(`gpp.${k.key}.`)) delete ed.errors[key];
        renderEditor();
    }

    // ------------------------------------------------------------------ events

    root.addEventListener('click', (e) => {
        const b = e.target.closest('[data-act]');
        if (!b || !root.contains(b)) return;
        const act = b.dataset.act;
        const k = KIND[b.dataset.kind];
        if (act === 'create') create();
        else if (act === 'edit') edit(b.dataset.id);
        else if (act === 'delete') remove(b);
        else if (act === 'settings') openSettings(b.dataset.id);
        else if (act === 'links') openLinks(b.dataset.id);
        else if (act === 'link-enabled') updateLink(b, 'enabled');
        else if (act === 'link-enforced') updateLink(b, 'enforced');
        else if (act === 'link-up') updateLink(b, 'up');
        else if (act === 'link-down') updateLink(b, 'down');
        else if (act === 'link-remove') removeLink(b);
        else if (act === 'retry') load();
        else if (act === 'editor-back') { e.preventDefault(); closeSettings(); }
        else if (act === 'discard') discard();
        else if (act === 'save-settings') saveSettings(b);
        else if (act === 'script-add') {
            const item = catalog.find((i) => i.key === b.dataset.key);
            ed.settings[item.key] = [...(ed.settings[item.key] || []), { path: '', parameters: '' }];
            redrawSetting(item);
            $$(`[data-scripts="${CSS.escape(item.key)}"] input[data-part="path"]`, editor).at(-1)?.focus();
        } else if (act === 'script-remove') {
            const item = catalog.find((i) => i.key === b.dataset.key);
            const list = [...(ed.settings[item.key] || [])];
            list.splice(Number(b.dataset.index), 1);
            ed.settings[item.key] = list;
            redrawSetting(item);
        } else if (act === 'gpp-add') openRow(k, -1);
        else if (act === 'gpp-edit') openRow(k, Number(b.dataset.id));
        else if (act === 'gpp-up') moveRow(k, Number(b.dataset.id), -1);
        else if (act === 'gpp-down') moveRow(k, Number(b.dataset.id), 1);
        else if (act === 'gpp-remove') removeRow(k, Number(b.dataset.id));
    });
    $$('[data-tab]', editor).forEach((t) => t.addEventListener('click', () => selectTab(t.dataset.tab)));
    editor.addEventListener('input', (e) => { if (e.target.dataset?.setting !== undefined && e.target.type !== 'radio' && e.target.tagName !== 'SELECT') settingInput(e.target); });
    editor.addEventListener('change', (e) => { if (e.target.dataset?.setting !== undefined && (e.target.type === 'radio' || e.target.tagName === 'SELECT')) settingInput(e.target); });
    let searchTimer = null;
    search.addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => renderEditor(), 300); });
    search.addEventListener('keydown', (e) => { if (e.key === 'Escape' && search.value !== '') { search.value = ''; renderEditor(); } });
    onlyConfigured.addEventListener('change', () => renderEditor());
    gppForm.addEventListener('change', rowChanged);
    gppForm.addEventListener('submit', (e) => { e.preventDefault(); applyRow(); });
    gpoForm.addEventListener('submit', (e) => { e.preventDefault(); saveGpo(e.submitter); });
    linkForm.addEventListener('submit', (e) => { e.preventDefault(); addLink(e.submitter); });
    targetSelect.addEventListener('change', () => { target = targetSelect.value; A.toUrl({ target }); loadInheritance(); });
    $('[data-block-switch]', inheritance).addEventListener('click', (e) => blockInheritance(e.currentTarget));
    window.addEventListener('popstate', async () => {
        const id = new URLSearchParams(location.search).get('einstellungen');
        if (id && (!ed || ed.id !== id)) { await openSettings(id, false); return; }
        if (!id && ed) {
            const open = ed.id;
            if (!await closeSettings(false)) history.pushState({ settings: open }, '', '/gpo?einstellungen=' + enc(open));
        }
    });

    (async () => {
        if (!await load()) return;
        const id = new URLSearchParams(location.search).get('einstellungen');
        if (id) await openSettings(id, false);
    })();
})();
