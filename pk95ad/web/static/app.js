/*
 * PK95 AD web interface: the Alpine components of the pages in web/pages (loaded before /ui/pk95.js).
 * They are the AD pages of PK95 Core (app/Modules/Ad, resources/views/modules/ad) in the browser: same texts,
 * columns and order. Data comes from the app's own JSON API through pk95.api() (session cookie + CSRF token).
 * Passwords are write-only: inputs with data-secret, read once by secrets() when the form is sent, then cleared.
 */
(() => {
    'use strict';

    // ---- formatting -------------------------------------------------------------------------------------------
    const pad = (n) => String(n).padStart(2, '0');
    /** Unix milliseconds → "14.11.2026, 08:14", "–" for 0 */
    const when = (ms) => {
        if (!ms) return '–';
        const d = new Date(ms);
        return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}, ${pad(d.getHours())}:${pad(d.getMinutes())}`;
    };
    const day = (ms) => {
        const d = new Date(ms);
        return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}`;
    };
    const fixed = (n, digits) => Number(n).toLocaleString('de-DE', { minimumFractionDigits: digits, maximumFractionDigits: digits });
    const num = (n) => Number(n || 0).toLocaleString('de-DE');
    const bytes = (n) => {
        n = Number(n || 0);
        if (n < 1024) return `${n} B`;
        if (n < 1024 * 1024) return `${fixed(n / 1024, 1)} KB`;
        return `${fixed(n / 1024 / 1024, 1)} MB`;
    };
    /** soft breaks after dots and dashes, so long DNS names wrap (Fmt::breakable) */
    const breakable = (s) => String(s ?? '').replace(/([._\-:/])/g, '$1​');
    const limit = (s, n) => (s.length > n ? s.slice(0, n) + '...' : s);
    const query = (params) => {
        const q = new URLSearchParams();
        for (const [k, v] of Object.entries(params)) if (v !== '' && v !== null && v !== undefined && v !== false) q.set(k, v);
        const s = q.toString();
        return s ? '?' + s : '';
    };
    const enc = encodeURIComponent;
    const clone = (v) => JSON.parse(JSON.stringify(v));
    const norm = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v ?? ''));
    const sameSet = (a, b) => JSON.stringify([...a].map(String).sort()) === JSON.stringify([...b].map(String).sort());
    const clearSecrets = () => document.querySelectorAll('[data-secret]').forEach((el) => { el.value = ''; });

    // ---- demo mode (PK95_DEMO=1, the page shows the demo banner) ---------------------------------------------
    // The passkey component of the kit reads every 403 as an expired session. In the demo the passkey paths
    // answer 403 "In der Demo nicht möglich.": that becomes a toast, and the component gets an AbortError,
    // which it ignores. The API pages show a 403 as a toast anyway (send below).
    if (document.querySelector('[data-demo-banner]')) {
        const DEMO_LOCKED = 'In der Demo nicht möglich.';
        const fetch0 = window.fetch.bind(window);
        window.fetch = async (input, init) => {
            const res = await fetch0(input, init);
            const url = new URL(typeof input === 'string' ? input : input.url, location.href);
            if (res.status === 403 && url.origin === location.origin && url.pathname.startsWith('/account/')) {
                const body = await res.clone().json().catch(() => null);
                if (body && body.error === DEMO_LOCKED) {
                    window.pk95?.notice('error', DEMO_LOCKED);
                    throw new DOMException(DEMO_LOCKED, 'AbortError');
                }
            }
            return res;
        };
    }

    /** the list filters in the address (Core's #[Url]) */
    const fromUrl = (names) => {
        const p = new URLSearchParams(location.search);
        return Object.fromEntries(names.map((n) => [n, p.get(n) || '']));
    };
    const toUrl = (values) => {
        const p = new URLSearchParams(location.search);
        for (const [k, v] of Object.entries(values)) { if (v) p.set(k, v); else p.delete(k); }
        const s = p.toString();
        history.replaceState(null, '', location.pathname + (s ? '?' + s : ''));
    };

    // ---- the OU tree (Concerns\AdPage) -------------------------------------------------------------------------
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
    function ouOptions(ous, linkTargets = false) {
        return ous.filter((o) => o.type !== 'builtin' && (!linkTargets || ['domain', 'ou'].includes(o.type)))
            .map((o) => ({ value: o.id, label: o.path === '' ? `${o.name} (Domäne)` : o.path }));
    }

    // ---- what every page shares --------------------------------------------------------------------------------
    const page = () => ({
        notReady: false,
        loadError: null,
        loaded: false,
        busy: false,
        saving: false,
        errors: {},
        when, day, num, bytes, breakable,

        /** GET for the page: the answer, or null (409 = the domain is not set up yet, else loadError) */
        async get(path) {
            try {
                return await pk95.api(path);
            } catch (e) {
                if (e.status === 409) this.notReady = true;
                else if (e.status !== 401) this.loadError = e.message;
                return null;
            }
        },
        /**
         * A write (TalksToApp): the answer (true for 204), or false. 422 field errors go to errors under
         * prefix + map(field) (prefix null: as a toast); every other error (403 built-ins, 409 …) is a toast.
         */
        async send(method, path, body, prefix = 'form.', map = (f) => f) {
            try {
                const answer = await pk95.api(path, body === undefined ? { method } : { method, body });
                return answer ?? true;
            } catch (e) {
                const fields = e.data && typeof e.data === 'object' ? e.data.fields : null;
                if (e.status === 422 && fields && prefix !== null) {
                    for (const [k, v] of Object.entries(fields)) this.errors[prefix + map(k)] = v;
                } else if (e.status !== 401) {
                    pk95.notice('error', fields ? Object.values(fields)[0] : e.message);
                }
                return false;
            }
        },
        done(text) {
            pk95.notice('success', text);
        },
    });

    // ---- the clock of the DC (AdTime) --------------------------------------------------------------------------
    const AdTime = {
        HELP: 'Die Uhr stellt der Proxmox-Host. PK95 AD vergleicht sie mit diesen Servern und warnt bei Abweichung. Ab 5 Minuten scheitern Windows-Anmeldungen.',
        offset(ms) {
            const abs = Math.abs(ms);
            if (abs < 1) return fixed(abs, 1) + ' ms';
            if (abs < 1000) return fixed(abs, 0) + ' ms';
            if (abs < 60000) return fixed(abs / 1000, 1) + ' s';
            const s = Math.round(abs / 1000);
            return Math.floor(s / 60) + ' min ' + (s % 60) + ' s';
        },
        signed(ms) {
            return (ms >= 0 ? '+' : '−') + AdTime.offset(ms);
        },
        line(t, servers) {
            if (t.source) {
                let line = (t.synchronized ? 'synchron mit ' : 'Referenz ') + t.source;
                if (typeof t.offset_ms === 'number') {
                    line += ' · Abweichung ' + AdTime.offset(t.offset_ms);
                    if (Math.abs(t.offset_ms) >= 1000) line += t.offset_ms > 0 ? ' (Uhr geht vor)' : ' (Uhr geht nach)';
                }
                return line;
            }
            if (t.status === 'unknown') return servers && servers.length === 0 ? 'keine Referenz' : 'wird geprüft';
            return 'keine Referenz erreichbar';
        },
        ago(s) {
            if (s < 120) return s + ' s';
            if (s < 7200) return Math.floor(s / 60) + ' min';
            return Math.floor(s / 3600) + ' h';
        },
        tone(status) {
            return { ok: 'ok', warn: 'warn', error: 'bad' }[status] || 'muted';
        },
    };

    // ==== Domäne ===================================================================================================
    const POLICY = [
        ['min_length', 'Mindestlänge', 'Zeichen, 0 bis 255'],
        ['history_length', 'Kennwortchronik', 'gemerkte Kennwörter, 0 bis 24'],
        ['max_age_days', 'Höchstalter', 'Tage, 0 = läuft nie ab'],
        ['min_age_days', 'Mindestalter', 'Tage'],
        ['lockout_threshold', 'Kontosperre nach', 'Fehlversuchen, 0 = nie sperren'],
        ['lockout_duration_minutes', 'Sperrdauer', 'Minuten, 0 = bis ein Admin entsperrt'],
        ['lockout_window_minutes', 'Zähler zurücksetzen nach', 'Minuten'],
    ];
    const SAMBA_STATES = { running: 'läuft', starting: 'startet', restarting: 'startet neu', backup: 'angehalten (Sicherung)', stopped: 'gestoppt' };

    const domainPage = () => ({
        ...page(),
        POLICY,
        MAX_SERVERS: 5,
        AdTime,
        setup: null,
        state: '',
        domain: null,
        status: null,
        dbcheck: null,
        time: null,
        timeError: null,
        setupForm: { realm: '', netbios_domain: '', hostname: '', host_ip: '', dns_forwarder: '127.0.0.1' },
        forwarder: '',
        servers: [],
        serversLoaded: false,
        policy: {},
        policyLoaded: false,
        skew: 0,
        clock: '',
        timer: null,
        poller: null,

        async init() {
            await this.load();
            this.timer = setInterval(() => this.tick(), 1000);
            this.schedule();
        },
        destroy() {
            clearInterval(this.timer);
            clearTimeout(this.poller);
        },
        /** poll while the domain is being set up (progress and log), otherwise every 30 s */
        schedule() {
            clearTimeout(this.poller);
            this.poller = setTimeout(async () => { await this.load(); this.schedule(); }, this.state === 'provisioning' ? 2000 : 30000);
        },
        tick() {
            this.clock = new Date(Date.now() + this.skew).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
        },
        async load() {
            this.loadError = null;
            const setup = await this.get('/api/setup');
            if (!setup) { this.loaded = true; return; }
            const first = this.setup === null;
            this.setup = setup;
            this.state = String(setup.state || '');
            if (this.state !== 'ready') {
                if (first) {
                    const d = setup.defaults || {};
                    this.setupForm.hostname = String(d.hostname || 'dc1');
                    this.setupForm.host_ip = String((d.host_ips || [])[0] || '');
                    this.setupForm.dns_forwarder = String(d.dns_forwarder || '127.0.0.1');
                }
                this.loaded = true;
                return;
            }
            const [domain, status, dbcheck] = await Promise.all([
                this.get('/api/domain'), this.get('/api/status'), this.get('/api/domain/dbcheck'), this.loadTime(),
            ]);
            this.domain = domain;
            this.status = status;
            this.dbcheck = dbcheck;
            if (!this.policyLoaded) {
                const policy = await this.get('/api/domain/password-policy');
                this.policy = policy && typeof policy === 'object' ? policy : {};
                this.policyLoaded = true;
            }
            if (domain && this.forwarder === '') this.forwarder = String(domain.dns_forwarder || '');
            this.loaded = true;
        },
        async loadTime() {
            try {
                this.time = await pk95.api('/api/time');
                this.timeError = null;
                this.skew = Date.parse(this.time.now) - Date.now() || 0;
                this.tick();
                if (!this.serversLoaded) {
                    this.servers = (this.time.servers || []).map(String);
                    this.serversLoaded = true;
                }
            } catch (e) {
                this.time = null;
                this.timeError = e.message;
            }
        },
        get sub() {
            if (this.domain) return `${this.domain.realm} · ${(this.domain.dc || {}).fqdn || ''}`;
            return this.state === 'provisioning' ? 'Wird eingerichtet …' : (this.state ? 'Noch nicht eingerichtet' : '');
        },

        // setup wizard
        realmChanged() {
            this.setupForm.realm = this.setupForm.realm.trim().toLowerCase();
            if (this.setupForm.netbios_domain === '') {
                this.setupForm.netbios_domain = this.setupForm.realm.split('.')[0].slice(0, 15).toUpperCase();
            }
        },
        async startSetup(secrets) {
            this.errors = {};
            const body = {
                ...this.setupForm,
                realm: this.setupForm.realm.trim().toLowerCase(),
                netbios_domain: this.setupForm.netbios_domain.trim().toUpperCase(),
                hostname: this.setupForm.hostname.trim().toLowerCase(),
                admin_password: secrets.admin_password || '',
            };
            this.saving = true;
            const ok = await this.send('POST', '/api/setup', body, 'setupForm.');
            this.saving = false;
            clearSecrets();
            if (ok) {
                this.done('Die Domäne wird eingerichtet. Das dauert etwa eine Minute.');
                await this.load();
                this.schedule();
            }
        },

        // overview
        get ntp() {
            return (this.domain && this.domain.ntp) || (this.status && this.status.ntp) || {};
        },
        get idmap() {
            return this.domain && this.domain.idmap && typeof this.domain.idmap === 'object' ? this.domain.idmap : null;
        },
        get sambaState() {
            const s = ((this.status || {}).samba || {}).state || '';
            return SAMBA_STATES[s] || s || '–';
        },
        service(key) {
            return !!(((this.status || {}).samba || {}).services || {})[key];
        },
        get clockTone() {
            return AdTime.tone((this.time || {}).status || 'ok');
        },
        get ntpDot() {
            const running = !!this.ntp.running;
            const off = this.ntp.available === false;
            const tone = this.clockTone;
            if (running) return tone === 'bad' ? 'bg-rose-500' : (tone === 'warn' ? 'bg-amber-500' : 'bg-green-500');
            return off ? 'bg-amber-500' : 'bg-rose-500';
        },
        get ntpTip() {
            if (this.ntp.available === false) return this.ntp.message || '';
            return ['warn', 'bad'].includes(this.clockTone) ? ((this.time || {}).message || '') : '';
        },
        get timeTone() {
            return AdTime.tone((this.time || {}).status || 'unknown');
        },
        get timeToneText() {
            return { ok: 'text-green-700 dark:text-green-300', warn: 'text-amber-800 dark:text-amber-300', bad: 'text-rose-700 dark:text-rose-300', muted: 'text-gray-600 dark:text-gray-300' }[this.timeTone];
        },
        get timeDot() {
            return { ok: 'bg-green-500', warn: 'bg-amber-500', bad: 'bg-rose-500', muted: 'bg-gray-400' }[this.timeTone];
        },
        get timeLine() {
            return this.time ? AdTime.line(this.time, this.time.servers || []) : '';
        },
        get timeDetails() {
            const t = this.time || {};
            const serving = t.serving || {};
            const off = typeof t.offset_ms === 'number' ? AdTime.signed(t.offset_ms) : 'unbekannt';
            const members = serving.available === false
                ? 'nicht verfügbar' + (serving.message ? ` (${serving.message})` : '')
                : (serving.running ? 'wird verteilt' : 'aus');
            return `Abweichung ${off} · Zeit für die Domänenmitglieder: ${members}`;
        },
        get fsmo() {
            const names = [...new Set(Object.values((this.domain || {}).fsmo || {}))];
            return names.length ? names.join(', ') : '–';
        },
        get dbcheckText() {
            const d = this.dbcheck || {};
            if (d.running) return 'Läuft …';
            if (d.ok === null || d.ok === undefined) return 'Noch nicht gelaufen. Täglich um 03:30 prüft PK95 AD selbst.';
            return `${d.ok ? 'Ohne Fehler' : d.errors + ' Fehler'}, ${when(d.finished_at || 0)}${d.fix ? ' (mit Reparatur)' : ''}`;
        },

        // time servers
        addServer() {
            if (this.servers.length < this.MAX_SERVERS) this.servers.push('');
        },
        removeServer(i) {
            this.servers.splice(i, 1);
            this.errors = {};
        },
        async saveServers() {
            this.errors = {};
            const servers = this.servers.map((s) => s.trim()).filter((s) => s !== '');
            const answer = await this.send('PUT', '/api/time', { servers }, '');
            if (answer) {
                this.servers = (answer.servers || []).map(String);
                this.done(servers.length === 0 ? 'Gespeichert: keine Referenz für die Uhr.' : 'Zeitserver gespeichert.');
                await this.loadTime();
            }
        },
        async refreshTime() {
            this.busy = true;
            await this.load();
            this.busy = false;
        },

        async saveForwarder() {
            this.errors = {};
            if (await this.send('PUT', '/api/domain/settings', { dns_forwarder: this.forwarder.trim() }, '')) {
                this.done('Gespeichert. Samba startet kurz neu.');
                await this.load();
            }
        },
        async savePolicy() {
            this.errors = {};
            const body = {};
            for (const [key] of POLICY) body[key] = parseInt(this.policy[key] ?? 0, 10) || 0;
            body.complexity = !!this.policy.complexity;
            const answer = await this.send('PUT', '/api/domain/password-policy', body, 'policy.');
            if (answer) {
                this.policy = answer;
                this.done('Kennwortrichtlinie gespeichert.');
            }
        },
        async runDbcheck(fix) {
            if (await this.send('POST', '/api/domain/dbcheck', { fix }, null)) {
                this.done(fix ? 'Datenbankprüfung mit Reparatur läuft.' : 'Datenbankprüfung läuft.');
                this.dbcheck = await this.get('/api/domain/dbcheck');
            }
        },
    });

    // ==== Benutzer =================================================================================================
    const USER_FIELDS = ['username', 'given_name', 'surname', 'display_name', 'upn', 'email', 'description', 'enabled',
        'must_change_password', 'password_never_expires', 'profile_path', 'home_directory', 'home_drive', 'script_path'];

    const usersPage = () => ({
        ...page(),
        q: '',
        ou: '',
        rows: [],
        total: 0,
        ous: [],
        ouOptions: [],
        groupOptions: [],
        editing: null,
        form: {},
        original: {},
        details: {},
        passwordFor: null,
        passwordName: '',
        passwordChange: true,

        async init() {
            Object.assign(this, fromUrl(['q', 'ou']));
            this.$watch('q', () => this.filter());
            this.$watch('ou', () => this.filter());
            await this.load();
        },
        async filter() {
            toUrl({ q: this.q.trim(), ou: this.ou });
            this.busy = true;
            await this.loadList();
            this.busy = false;
        },
        resetFilters() {
            this.q = '';
            this.ou = '';
        },
        async load() {
            this.ous = flattenOus(await this.get('/api/ous'));
            this.ouOptions = ouOptions(this.ous);
            if (!this.notReady) await this.loadList();
            this.loaded = true;
        },
        async loadList() {
            const list = await this.get('/api/users' + query({ search: this.q.trim(), ou_id: this.ou, recursive: this.ou ? 1 : '' }));
            this.rows = (list && list.items) || [];
            this.total = (list && list.total) || 0;
        },
        async loadGroups() {
            const g = await this.get('/api/groups');
            this.groupOptions = ((g && g.items) || []).map((x) => ({ value: String(x.id), label: String(x.name), hint: String(x.ou_path || '') }));
        },
        get filtered() {
            return this.q !== '' || this.ou !== '';
        },
        get locked() {
            return !!this.details.protected;
        },
        expired(u) {
            return (u.expires_at || 0) > 0 && u.expires_at < Date.now();
        },
        isAdmin(u) {
            return u.builtin && u.username === 'Administrator';
        },
        cancel() {
            this.editing = null;
            this.passwordFor = null;
            this.errors = {};
        },
        async create() {
            this.errors = {};
            const form = Object.fromEntries(USER_FIELDS.map((k) => [k, '']));
            Object.assign(form, { ou_id: this.ou, expires: '', group_ids: [], enabled: true, must_change_password: true, password_never_expires: false });
            this.form = form;
            this.original = {};
            this.details = {};
            await this.loadGroups();
            this.editing = 'new';
        },
        async edit(id) {
            this.errors = {};
            const u = await this.send('GET', '/api/users/' + enc(id), undefined, null);
            if (!u) return;
            const form = {};
            for (const k of USER_FIELDS) form[k] = typeof u[k] === 'boolean' ? u[k] : String(u[k] ?? '');
            form.ou_id = String(u.ou_id || '');
            form.expires = u.expires_at ? (() => { const d = new Date(u.expires_at); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; })() : '';
            form.group_ids = (u.groups || []).map((g) => String(g.id));
            this.form = form;
            this.original = clone(form);
            this.details = u;
            await this.loadGroups();
            this.editing = id;
        },
        /** the account's last day as the end of that day in ms, 0 = never */
        expiresMs() {
            const v = String(this.form.expires || '').trim();
            if (v === '') return 0;
            const m = v.match(/^(\d{4})-(\d{2})-(\d{2})$/);
            return m ? new Date(+m[1], +m[2] - 1, +m[3], 23, 59, 59, 999).getTime() : -1;
        },
        mapField(f) {
            if (f === 'expires_at') return 'expires';
            if (f === 'target_id' || f.startsWith('ids')) return 'ou_id';
            if (f.startsWith('group_ids')) return 'group_ids';
            return f;
        },
        async save(secrets) {
            this.errors = {};
            const display = String(this.form.display_name || '').trim();
            if (display.length > 64 || /[/\\]/.test(display)) {
                this.errors['form.display_name'] = 'Der Anzeigename hat höchstens 64 Zeichen und enthält kein / oder \\.';
                return;
            }
            this.saving = true;
            try {
                if (this.editing === 'new') {
                    const body = Object.fromEntries(USER_FIELDS.map((k) => [k, this.form[k]]));
                    Object.assign(body, { password: secrets.password || '', expires_at: this.expiresMs(), group_ids: [...this.form.group_ids] });
                    if (this.form.ou_id !== '') body.ou_id = this.form.ou_id;
                    const answer = await this.send('POST', '/api/users', body, 'form.', this.mapField);
                    clearSecrets();
                    if (answer) {
                        this.done(`Benutzer ${answer.username || ''} angelegt.`);
                        this.editing = null;
                        await this.loadList();
                    }
                    return;
                }
                const id = this.editing;
                const body = {};
                for (const k of USER_FIELDS) if (this.form[k] !== this.original[k]) body[k] = this.form[k];
                if (this.form.expires !== this.original.expires) body.expires_at = this.expiresMs();
                if (Object.keys(body).length) {
                    if (!await this.send('PUT', '/api/users/' + enc(id), body, 'form.', this.mapField)) return;
                    for (const k of Object.keys(body)) if (k in this.form) this.original[k] = this.form[k];
                    this.original.expires = this.form.expires;
                }
                if (this.form.ou_id !== this.original.ou_id) {
                    if (!await this.send('POST', '/api/move', { ids: [id], target_id: this.form.ou_id }, 'form.', this.mapField)) return;
                    this.original.ou_id = this.form.ou_id;
                }
                if (!sameSet(this.form.group_ids, this.original.group_ids)) {
                    if (!await this.send('PUT', `/api/users/${enc(id)}/groups`, { group_ids: [...this.form.group_ids] }, 'form.', this.mapField)) return;
                }
                this.done('Benutzer gespeichert.');
                this.editing = null;
                await this.loadList();
            } finally {
                this.saving = false;
            }
        },
        async toggle(u) {
            if (await this.send('PUT', '/api/users/' + enc(u.id), { enabled: !u.enabled }, null)) {
                this.done(u.enabled ? 'Benutzer deaktiviert.' : 'Benutzer aktiviert.');
                await this.loadList();
            }
        },
        async unlock(u) {
            if (await this.send('POST', `/api/users/${enc(u.id)}/unlock`, undefined, null)) {
                this.done('Konto entsperrt.');
                await this.loadList();
            }
        },
        askDelete(u) {
            this.$store.confirm.ask({
                title: 'Benutzer löschen?',
                text: `${u.display_name || u.username} (${u.username}) wird gelöscht. Das lässt sich nicht rückgängig machen; ein neues Konto mit demselben Namen bekommt eine neue SID.`,
                button: 'Löschen',
                ok: async () => {
                    if (await this.send('DELETE', '/api/users/' + enc(u.id), undefined, null)) {
                        this.done('Benutzer gelöscht.');
                        await this.loadList();
                    }
                },
            });
        },
        password(u) {
            this.errors = {};
            this.passwordChange = true;
            this.passwordName = u.username;
            this.passwordFor = u.id;
        },
        async savePassword(secrets) {
            this.errors = {};
            this.saving = true;
            const ok = await this.send('POST', `/api/users/${enc(this.passwordFor)}/password`,
                { password: secrets.password || '', must_change_password: !!this.passwordChange }, 'passwordForm.');
            this.saving = false;
            clearSecrets();
            if (ok) {
                this.done('Kennwort gesetzt.');
                this.passwordFor = null;
            }
        },
        closed(name) {
            if (name === 'password') this.passwordFor = null;
            else this.editing = null;
            this.errors = {};
        },
    });

    // ==== Gruppen ==================================================================================================
    const GROUP_TYPES = { security: 'Sicherheitsgruppe', distribution: 'Verteilergruppe' };
    const GROUP_SCOPES = { global: 'Global', domain_local: 'Lokal (in Domäne)', universal: 'Universal', builtin_local: 'Lokal (Builtin)' };
    const GROUP_FIELDS = ['name', 'description', 'email', 'type', 'scope'];
    const asOptions = (map) => Object.entries(map).map(([value, label]) => ({ value, label }));

    const groupsPage = () => ({
        ...page(),
        TYPES: GROUP_TYPES,
        SCOPES: GROUP_SCOPES,
        typeOptions: asOptions(GROUP_TYPES),
        scopeOptions: asOptions(GROUP_SCOPES),
        q: '',
        ou: '',
        type: '',
        scope: '',
        rows: [],
        total: 0,
        ous: [],
        ouOptions: [],
        memberOptions: [],
        editing: null,
        form: {},
        original: {},
        details: {},

        async init() {
            Object.assign(this, fromUrl(['q', 'ou', 'type', 'scope']));
            for (const k of ['q', 'ou', 'type', 'scope']) this.$watch(k, () => this.filter());
            await this.load();
        },
        async filter() {
            toUrl({ q: this.q.trim(), ou: this.ou, type: this.type, scope: this.scope });
            this.busy = true;
            await this.loadList();
            this.busy = false;
        },
        resetFilters() {
            this.q = '';
            this.ou = '';
            this.type = '';
            this.scope = '';
        },
        get filtered() {
            return this.q !== '' || this.ou !== '' || this.type !== '' || this.scope !== '';
        },
        async load() {
            this.ous = flattenOus(await this.get('/api/ous'));
            this.ouOptions = ouOptions(this.ous);
            if (!this.notReady) await this.loadList();
            this.loaded = true;
        },
        async loadList() {
            const list = await this.get('/api/groups' + query({ search: this.q.trim(), ou_id: this.ou, recursive: this.ou ? 1 : '', type: this.type, scope: this.scope }));
            this.rows = (list && list.items) || [];
            this.total = (list && list.total) || 0;
        },
        get builtin() {
            return !!this.details.builtin;
        },
        get primaryMembers() {
            return (this.details.members || []).filter((m) => m.primary);
        },
        get scopeChoices() {
            return Object.entries(GROUP_SCOPES).filter(([v]) => v !== 'builtin_local' || this.form.scope === 'builtin_local');
        },
        get memberOfText() {
            return (this.details.member_of || []).map((m) => m.name).join(', ') || '–';
        },
        /** users, groups and computers (grouped); members the lists lack stay selectable under "Andere" */
        async loadMembers() {
            const primary = new Set(this.primaryMembers.map((m) => String(m.id)));
            const seen = new Set(primary);
            const options = [];
            const lists = await Promise.all(['/api/users', '/api/groups', '/api/computers'].map((p) => this.get(p)));
            ['Benutzer', 'Gruppen', 'Computer'].forEach((group, i) => {
                for (const item of (lists[i] && lists[i].items) || []) {
                    const id = String(item.id);
                    if (id === this.editing || primary.has(id)) continue;
                    const label = String(item.display_name || item.name || item.username || id);
                    const hint = String(item.username || item.ou_path || '');
                    options.push({ value: id, label, hint: hint !== label ? hint : '', group });
                    seen.add(id);
                }
            });
            for (const m of (this.details.members || []).filter((x) => !x.primary)) {
                if (!seen.has(String(m.id))) options.push({ value: String(m.id), label: String(m.name), hint: String(m.username || ''), group: 'Andere' });
            }
            this.memberOptions = options;
        },
        cancel() {
            this.editing = null;
            this.errors = {};
        },
        async create() {
            this.errors = {};
            this.form = { name: '', description: '', email: '', type: 'security', scope: 'global', ou_id: this.ou, member_ids: [] };
            this.original = {};
            this.details = {};
            await this.loadMembers();
            this.editing = 'new';
        },
        async edit(id) {
            this.errors = {};
            const g = await this.send('GET', '/api/groups/' + enc(id), undefined, null);
            if (!g) return;
            const form = {};
            for (const k of GROUP_FIELDS) form[k] = String(g[k] ?? '');
            form.ou_id = String(g.ou_id || '');
            form.member_ids = (g.members || []).filter((m) => !m.primary).map((m) => String(m.id));
            this.details = g;
            this.form = form;
            this.original = clone(form);
            this.editing = id;
            await this.loadMembers();
        },
        mapField(f) {
            if (f === 'target_id' || f.startsWith('ids')) return 'ou_id';
            if (f.startsWith('member_ids')) return 'member_ids';
            return f;
        },
        async save() {
            this.errors = {};
            this.saving = true;
            try {
                if (this.editing === 'new') {
                    const body = Object.fromEntries(GROUP_FIELDS.map((k) => [k, this.form[k]]));
                    body.member_ids = [...this.form.member_ids];
                    if (this.form.ou_id !== '') body.ou_id = this.form.ou_id;
                    if (await this.send('POST', '/api/groups', body, 'form.', this.mapField)) {
                        this.done(`Gruppe ${this.form.name} angelegt.`);
                        this.editing = null;
                        await this.loadList();
                    }
                    return;
                }
                const id = this.editing;
                const body = {};
                for (const k of GROUP_FIELDS) if (this.form[k] !== this.original[k]) body[k] = this.form[k];
                if (Object.keys(body).length) {
                    if (!await this.send('PUT', '/api/groups/' + enc(id), body, 'form.', this.mapField)) return;
                    Object.assign(this.original, body);
                }
                if (this.form.ou_id !== this.original.ou_id) {
                    if (!await this.send('POST', '/api/move', { ids: [id], target_id: this.form.ou_id }, 'form.', this.mapField)) return;
                    this.original.ou_id = this.form.ou_id;
                }
                if (!sameSet(this.form.member_ids, this.original.member_ids)) {
                    if (!await this.send('PUT', `/api/groups/${enc(id)}/members`, { member_ids: [...this.form.member_ids] }, 'form.', this.mapField)) return;
                }
                this.done('Gruppe gespeichert.');
                this.editing = null;
                await this.loadList();
            } finally {
                this.saving = false;
            }
        },
        askDelete(g) {
            this.$store.confirm.ask({
                title: 'Gruppe löschen?',
                text: `Die Gruppe ${g.name} wird gelöscht. Ihre Mitglieder bleiben, verlieren aber die Rechte, die über die Gruppe vergeben sind.`,
                button: 'Löschen',
                ok: async () => {
                    if (await this.send('DELETE', '/api/groups/' + enc(g.id), undefined, null)) {
                        this.done('Gruppe gelöscht.');
                        await this.loadList();
                    }
                },
            });
        },
    });

    // ==== Computer =================================================================================================
    const computersPage = () => ({
        ...page(),
        q: '',
        ou: '',
        rows: [],
        total: 0,
        ous: [],
        ouOptions: [],
        editing: null,
        form: { description: '', enabled: true, ou_id: '' },
        details: {},

        async init() {
            Object.assign(this, fromUrl(['q', 'ou']));
            this.$watch('q', () => this.filter());
            this.$watch('ou', () => this.filter());
            await this.load();
        },
        async filter() {
            toUrl({ q: this.q.trim(), ou: this.ou });
            this.busy = true;
            await this.loadList();
            this.busy = false;
        },
        resetFilters() {
            this.q = '';
            this.ou = '';
        },
        async load() {
            this.ous = flattenOus(await this.get('/api/ous'));
            this.ouOptions = ouOptions(this.ous);
            if (!this.notReady) await this.loadList();
            this.loaded = true;
        },
        async loadList() {
            const list = await this.get('/api/computers' + query({ search: this.q.trim(), ou_id: this.ou, recursive: this.ou ? 1 : '' }));
            this.rows = (list && list.items) || [];
            this.total = (list && list.total) || 0;
        },
        get dc() {
            return !!this.details.is_dc;
        },
        get groupsText() {
            return (this.details.groups || []).map((g) => g.name).join(', ') || '–';
        },
        get osText() {
            return `${this.details.os || ''} ${this.details.os_version || ''}`.trim();
        },
        cancel() {
            this.editing = null;
            this.errors = {};
        },
        async edit(id) {
            this.errors = {};
            const c = await this.send('GET', '/api/computers/' + enc(id), undefined, null);
            if (!c) return;
            this.form = { description: String(c.description || ''), enabled: c.enabled !== false, ou_id: String(c.ou_id || '') };
            this.details = c;
            this.editing = id;
        },
        mapField(f) {
            return f === 'target_id' || f.startsWith('ids') ? 'ou_id' : f;
        },
        async save() {
            this.errors = {};
            const id = this.editing;
            const body = {};
            if (this.form.description !== String(this.details.description || '')) body.description = this.form.description;
            if (!!this.form.enabled !== (this.details.enabled !== false)) body.enabled = !!this.form.enabled;
            this.saving = true;
            try {
                if (Object.keys(body).length) {
                    if (!await this.send('PUT', '/api/computers/' + enc(id), body, 'form.', this.mapField)) return;
                    Object.assign(this.details, body);
                }
                if (this.form.ou_id !== String(this.details.ou_id || '')) {
                    if (!await this.send('POST', '/api/move', { ids: [id], target_id: this.form.ou_id }, 'form.', this.mapField)) return;
                }
                this.done('Computer gespeichert.');
                this.editing = null;
                await this.loadList();
            } finally {
                this.saving = false;
            }
        },
        async toggle(c) {
            if (await this.send('PUT', '/api/computers/' + enc(c.id), { enabled: !c.enabled }, null)) {
                this.done(c.enabled ? 'Computer deaktiviert.' : 'Computer aktiviert.');
                await this.loadList();
            }
        },
        askDelete(c) {
            this.$store.confirm.ask({
                title: 'Computer entfernen?',
                text: `${c.name} wird aus der Domäne entfernt. Danach kann sich dort niemand mehr mit einem Domänenkonto anmelden, bis der Rechner erneut beitritt.`,
                button: 'Entfernen',
                ok: async () => {
                    if (await this.send('DELETE', '/api/computers/' + enc(c.id), undefined, null)) {
                        this.done('Computer entfernt.');
                        await this.loadList();
                    }
                },
            });
        },
    });

    // ==== Organisationseinheiten ===================================================================================
    const OU_TYPES = { domain: 'Domäne', container: 'Container', builtin: 'Builtin' };

    const ousPage = () => ({
        ...page(),
        TYPES: OU_TYPES,
        ous: [],
        editing: null,
        form: { name: '', description: '', parent_id: '', block_inheritance: false },
        node: {},
        deleting: null,
        recursive: false,
        inheritanceFor: null,
        inheritance: null,

        async init() {
            await this.load();
        },
        async load() {
            this.ous = flattenOus(await this.get('/api/ous'));
            this.loaded = true;
        },
        byId(id) {
            return this.ous.find((o) => o.id === id) || { name: '', path: '', type: '' };
        },
        icon(o) {
            return o.type === 'domain' ? 'globe' : (o.type === 'ou' ? 'box' : 'list');
        },
        get isProtected() {
            return !!this.node.protected;
        },
        /** where an OU can go: the domain, OUs and containers, not into itself or below itself */
        get parentOptions() {
            const self = this.editing && this.editing !== 'new' ? this.ous.find((o) => o.id === this.editing) : null;
            return ouOptions(this.ous).filter((o) => {
                if (!self) return true;
                const path = this.byId(o.value).path;
                return o.value !== self.id && !(path + '/').startsWith(self.path + '/');
            });
        },
        cancel() {
            this.editing = null;
            this.deleting = null;
            this.inheritanceFor = null;
            this.recursive = false;
            this.errors = {};
        },
        create(parentId) {
            this.errors = {};
            this.form = { name: '', description: '', parent_id: parentId, block_inheritance: false };
            this.node = {};
            this.editing = 'new';
        },
        async edit(id) {
            this.errors = {};
            await this.load();
            const n = this.ous.find((o) => o.id === id);
            if (!n) {
                pk95.notice('error', 'Die Organisationseinheit gibt es nicht mehr.');
                return;
            }
            this.node = { ...n };
            this.form = { name: n.name, description: n.description, parent_id: n.parent_id, block_inheritance: n.block_inheritance };
            this.editing = id;
        },
        mapField(f) {
            return f === 'target_id' || f.startsWith('ids') ? 'parent_id' : f;
        },
        async save() {
            this.errors = {};
            const name = this.form.name.trim();
            this.saving = true;
            try {
                if (this.editing === 'new') {
                    if (await this.send('POST', '/api/ous', { name, parent_id: this.form.parent_id, description: this.form.description }, 'form.', this.mapField)) {
                        this.done(`Organisationseinheit ${name} angelegt.`);
                        this.editing = null;
                        await this.load();
                    }
                    return;
                }
                const id = this.editing;
                const body = {};
                if (!this.node.protected && name !== this.node.name) body.name = name;
                if (this.form.description !== this.node.description) body.description = this.form.description;
                if (this.node.type === 'ou' && !!this.form.block_inheritance !== this.node.block_inheritance) body.block_inheritance = !!this.form.block_inheritance;
                if (Object.keys(body).length) {
                    if (!await this.send('PUT', '/api/ous/' + enc(id), body, 'form.', this.mapField)) return;
                    Object.assign(this.node, body);
                }
                if (!this.node.protected && this.form.parent_id !== this.node.parent_id) {
                    if (!await this.send('POST', '/api/move', { ids: [id], target_id: this.form.parent_id }, 'form.', this.mapField)) return;
                }
                this.done('Organisationseinheit gespeichert.');
                this.editing = null;
                await this.load();
            } finally {
                this.saving = false;
            }
        },
        confirmDelete(id) {
            this.errors = {};
            this.recursive = false;
            this.deleting = id;
        },
        async remove() {
            this.errors = {};
            const id = this.deleting;
            this.saving = true;
            try {
                await pk95.api('/api/ous/' + enc(id) + (this.recursive ? '?recursive=1' : ''), { method: 'DELETE' });
            } catch (e) {
                this.saving = false;
                if (e.status === 409 && !this.recursive) {
                    // not empty: the dialog offers the recursive delete
                    this.errors.recursive = e.message || 'Die Organisationseinheit ist nicht leer.';
                } else if (e.status !== 401) {
                    pk95.notice('error', e.message);
                }
                return;
            }
            this.saving = false;
            this.done('Organisationseinheit gelöscht.');
            this.deleting = null;
            await this.load();
        },
        async showInheritance(id) {
            this.inheritance = await this.get(`/api/ous/${enc(id)}/gpo-inheritance`);
            this.inheritanceFor = id;
        },
        get inheritanceTitle() {
            const o = this.byId(this.inheritanceFor);
            return 'Gruppenrichtlinien für ' + (o.path || o.name);
        },
        closed(name) {
            if (name === 'delete') this.deleting = null;
            else if (name === 'inheritance') this.inheritanceFor = null;
            else this.editing = null;
            this.errors = {};
        },
    });

    // ==== DNS ======================================================================================================
    const DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'PTR'];
    const DNS_TYPE_LABELS = {
        A: 'A – IPv4-Adresse', AAAA: 'AAAA – IPv6-Adresse', CNAME: 'CNAME – Alias auf einen anderen Namen', MX: 'MX – Mailserver',
        TXT: 'TXT – Text', SRV: 'SRV – Dienst mit Port', PTR: 'PTR – Rückwärtsauflösung',
    };
    const DNS_VALUE_HELP = {
        A: 'IPv4-Adresse, etwa 192.168.1.20.', AAAA: 'IPv6-Adresse.', CNAME: 'Der Name, auf den dieser Name zeigt.',
        MX: 'Hostname des Mailservers (keine IP-Adresse).', TXT: 'Beliebiger Text.', SRV: 'Hostname des Servers, der den Dienst anbietet.',
        PTR: 'Der Hostname, den die Rückwärtsauflösung liefern soll.',
    };

    const dnsPage = () => ({
        ...page(),
        LABELS: DNS_TYPE_LABELS,
        typeFilterOptions: [...DNS_TYPES, 'NS', 'SOA'].map((t) => ({ value: t, label: t })),
        zone: '',
        type: '',
        q: '',
        zones: [],
        rows: [],
        editing: null,
        form: {},

        async init() {
            Object.assign(this, fromUrl(['zone', 'type', 'q']));
            this.$watch('zone', () => this.filter());
            this.$watch('type', () => this.filter());
            this.$watch('q', () => this.filter());
            await this.load();
        },
        async filter() {
            toUrl({ zone: this.zone, type: this.type, q: this.q.trim() });
            this.busy = true;
            await this.loadRecords();
            this.busy = false;
        },
        resetFilters() {
            this.type = '';
            this.q = '';
        },
        async load() {
            const list = await this.get('/api/dns/zones');
            this.zones = Array.isArray(list) ? list : [];
            if (this.zones.length && !this.zones.some((z) => z.name === this.zone)) {
                // default: the realm's forward zone (not _msdcs, not reverse)
                const first = this.zones.find((z) => !z.system && !z.reverse) || this.zones[0];
                this.zone = first ? String(first.name) : '';
                return; // the watcher loads the records
            }
            await this.loadRecords();
            this.loaded = true;
        },
        async loadRecords() {
            if (this.zone === '') { this.rows = []; this.loaded = true; return; }
            const r = await this.get(`/api/dns/zones/${enc(this.zone)}/records` + query({ type: this.type, q: this.q.trim() }));
            this.rows = Array.isArray(r) ? r : [];
            this.loaded = true;
        },
        get current() {
            return this.zones.find((z) => z.name === this.zone) || null;
        },
        get zoneOptions() {
            return this.zones.map((z) => ({ value: String(z.name), label: String(z.name), hint: num(z.record_count) }));
        },
        get types() {
            return DNS_TYPES.filter((t) => t !== 'PTR' || (this.current && this.current.reverse));
        },
        readOnly(r) {
            return r.system || ['NS', 'SOA'].includes(r.type);
        },
        chips(r) {
            if (r.type === 'MX') return ['Priorität ' + r.priority];
            if (r.type === 'SRV') return ['Priorität ' + r.priority, 'Gewicht ' + r.weight, 'Port ' + r.port];
            return [];
        },
        get valueLabel() {
            const t = this.form.type;
            return t === 'TXT' ? 'Text' : (t === 'A' || t === 'AAAA' ? 'Adresse' : 'Ziel');
        },
        get valueSpan() {
            return { MX: 'md:col-span-3', SRV: 'md:col-span-1' }[this.form.type] || 'md:col-span-4';
        },
        cancel() {
            this.editing = null;
            this.errors = {};
        },
        create() {
            this.errors = {};
            this.form = { name: '', type: 'A', value: '', ttl: '900', priority: '10', weight: '0', port: '', dynamic: false };
            this.editing = 'new';
        },
        edit(r) {
            this.errors = {};
            this.form = {
                name: String(r.name), type: String(r.type), value: String(r.value), ttl: String(r.ttl),
                priority: String(r.priority ?? 0), weight: String(r.weight ?? 0), port: String(r.port ?? 0), dynamic: !!r.dynamic,
            };
            this.editing = r.id;
        },
        async save() {
            this.errors = {};
            const int = (v) => { v = String(v ?? '').trim(); return /^\d+$/.test(v) ? parseInt(v, 10) : v; };
            const t = this.form.type;
            const body = { name: this.form.name.trim(), type: t, value: this.form.value.trim(), ttl: int(this.form.ttl) };
            if (t === 'MX' || t === 'SRV') body.priority = int(this.form.priority);
            if (t === 'SRV') { body.weight = int(this.form.weight); body.port = int(this.form.port); }
            const path = `/api/dns/zones/${enc(this.zone)}/records`;
            this.saving = true;
            const ok = this.editing === 'new' ? await this.send('POST', path, body) : await this.send('PUT', path + '/' + enc(this.editing), body);
            this.saving = false;
            if (ok) {
                this.done(this.editing === 'new' ? 'Eintrag angelegt.' : 'Eintrag gespeichert.');
                this.editing = null;
                await this.loadRecords();
            }
        },
        askDelete(r) {
            this.$store.confirm.ask({
                title: 'Eintrag löschen?',
                text: `${r.name} (${r.type} → ${limit(String(r.value), 60)}) wird gelöscht.`,
                button: 'Löschen',
                ok: async () => {
                    if (await this.send('DELETE', `/api/dns/zones/${enc(this.zone)}/records/${enc(r.id)}`, undefined, null)) {
                        this.done('Eintrag gelöscht.');
                        await this.loadRecords();
                    }
                },
            });
        },
    });

    // ==== Skripte ==================================================================================================
    const scriptsPage = () => ({
        ...page(),
        rows: [],
        share: 'NETLOGON',
        editing: null,
        form: { name: '', content: '' },

        async init() {
            await this.load();
        },
        async load() {
            const list = await this.get('/api/scripts');
            this.rows = Array.isArray(list) ? list : [];
            if (!this.notReady) {
                const domain = await this.get('/api/domain');
                if (domain && domain.realm) this.share = `\\\\${domain.realm}\\NETLOGON`;
            }
            this.loaded = true;
        },
        cancel() {
            this.editing = null;
            this.errors = {};
        },
        create() {
            this.errors = {};
            this.form = { name: '', content: '' };
            this.editing = 'new';
        },
        async edit(name) {
            this.errors = {};
            const s = await this.send('GET', '/api/scripts/' + enc(name), undefined, null);
            if (!s) return;
            this.form = { name: String(s.name || name), content: String(s.content || '') };
            this.editing = name;
        },
        async save() {
            this.errors = {};
            const name = this.editing === 'new' ? this.form.name.trim() : this.editing;
            if (name === '') {
                this.errors['form.name'] = 'Gib einen Dateinamen an, etwa logon.bat.';
                return;
            }
            if (this.editing === 'new' && !/^[A-Za-z0-9._-]{1,64}$/.test(name)) {
                this.errors['form.name'] = '1 bis 64 Zeichen: Buchstaben, Ziffern, Punkt, Minus und Unterstrich.';
                return;
            }
            this.saving = true;
            const ok = await this.send('PUT', '/api/scripts/' + enc(name), { content: this.form.content });
            this.saving = false;
            if (ok) {
                this.done(name + ' gespeichert.');
                this.editing = null;
                await this.load();
            }
        },
        askDelete(s) {
            this.$store.confirm.ask({
                title: 'Skript löschen?',
                text: `${s.name} wird aus NETLOGON gelöscht. Benutzer oder Gruppenrichtlinien, die es aufrufen, finden es dann nicht mehr.`,
                button: 'Löschen',
                ok: async () => {
                    if (await this.send('DELETE', '/api/scripts/' + enc(s.name), undefined, null)) {
                        this.done(s.name + ' gelöscht.');
                        await this.load();
                    }
                },
            });
        },
    });

    // ==== Gruppenrichtlinien =======================================================================================
    const GPO_STATUS = { enabled: 'Aktiv', user_disabled: 'Benutzerkonfiguration aus', computer_disabled: 'Computerkonfiguration aus', disabled: 'Aus' };
    const EDITIONS = { home: 'Home', pro: 'Pro', enterprise: 'Enterprise', education: 'Education' };
    const ACTIONS = { update: 'Aktualisieren', create: 'Erstellen', replace: 'Ersetzen', delete: 'Löschen' };
    const TONES = {
        gray: 'bg-gray-100 text-gray-600 dark:bg-gray-700 dark:text-gray-300',
        green: 'bg-green-100 text-green-800 dark:bg-green-900/60 dark:text-green-100',
        red: 'bg-red-100 text-red-800 dark:bg-red-900/60 dark:text-red-100',
        blue: 'bg-cerulean-100 text-cerulean-800 dark:bg-cerulean-900 dark:text-cerulean-100',
    };
    const LOCAL_GROUPS = {
        administrators: 'Administratoren', remote_desktop_users: 'Remotedesktopbenutzer', users: 'Benutzer',
        remote_management_users: 'Remoteverwaltungsbenutzer', backup_operators: 'Sicherungs-Operatoren',
        event_log_readers: 'Ereignisprotokollleser', network_configuration_operators: 'Netzwerkkonfigurations-Operatoren',
    };
    const VISIBILITY = { unchanged: 'Unverändert', hide: 'Ausblenden', show: 'Anzeigen' };
    const LOCATIONS = { desktop: 'Desktop', start_menu: 'Startmenü', programs: 'Startmenü → Programme' };
    const TARGET_TYPES = { url: 'Webadresse (URL)', file: 'Datei oder Programm (UNC-Pfad)' };
    const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');

    /** "ab Pro" or "nur Enterprise/Education"; null for every edition (Gpos::editionsLabel) */
    function editionsLabel(editions) {
        const names = Object.keys(EDITIONS).filter((k) => (editions || []).map(String).includes(k));
        if (!names.length || names.length === Object.keys(EDITIONS).length) return null;
        return names.join(',') === 'pro,enterprise,education' ? 'ab Pro' : 'nur ' + names.map((k) => EDITIONS[k]).join('/');
    }

    /** the four Group Policy Preferences lists (Gpp\Kind and its kinds), in the order of their sections */
    const kind = (k) => ({
        max: 50,
        hint: null,
        moveLabels: ['früher anwenden', 'später anwenden'],
        actionHelp: {},
        check: () => ({}),
        everyone: k.scope === 'computer' ? 'Alle Computer' : 'Alle Benutzer',
        listCount: (n) => k.count(n),
        editorTitle: (row) => k.rowLabel(row),
        errorField: (rest) => rest,
        ...k,
    });
    const KINDS = [
        kind({
            key: 'local_groups', endpoint: 'local-groups', scope: 'computer', title: 'Lokale Gruppen', area: 'Lokale Benutzer und Gruppen',
            count: (n) => (n === 1 ? '1 Gruppe' : n + ' Gruppen'), listCount: (n) => (n === 1 ? '1 lokale Gruppe' : n + ' lokale Gruppen'),
            since: '1.3.0', max: Object.keys(LOCAL_GROUPS).length,
            maxText: 'Jede lokale Gruppe kommt je Gruppenrichtlinie höchstens einmal vor.',
            intro: 'Ändert auf den Computern die Mitglieder lokaler Gruppen, etwa wer Administrator ist oder sich per Remotedesktop anmelden darf.',
            hint: 'Mitglieder sind Benutzer und Sicherheitsgruppen der Domäne; lokale Konten der Rechner lassen sich hier nicht wählen. Entfernt eine Zeile bei den Administratoren alle anderen Mitglieder, nimmt PK95 AD Domain Admins immer auf.',
            searchWords: 'lokale gruppen benutzer administratoren remotedesktop mitglieder einstellungen',
            addLabel: 'Lokale Gruppe hinzufügen', emptyText: 'Noch keine lokalen Gruppen.', newTitle: 'Neue lokale Gruppe',
            rowLabel: (row) => LOCAL_GROUPS[row.local_group] || row.local_group,
            editorTitle: (row) => 'Lokale Gruppe ' + (LOCAL_GROUPS[row.local_group] || row.local_group),
            gets: 'bekommen diese Änderung',
            columns: [['Lokale Gruppe', ''], ['Mitglieder', 'hidden sm:table-cell'], ['Gilt für', 'hidden sm:table-cell']],
            check(row) {
                if (row.add_ids.some((id) => row.remove_ids.includes(id))) return { members: 'Ein Konto kann nicht zugleich hinzugefügt und entfernt werden.' };
                if (row.add_ids.length + row.remove_ids.length > 100) return { members: 'Höchstens 100 Mitglieder je lokaler Gruppe.' };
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
                return {
                    local_group: String(item.group || 'administrators'), add_ids: add, remove_ids: remove,
                    remove_other_users: !!item.remove_other_users, remove_other_groups: !!item.remove_other_groups, names,
                };
            },
            toApi(row) {
                const members = [...row.add_ids.map((id) => ({ id: String(id), action: 'add' })), ...row.remove_ids.map((id) => ({ id: String(id), action: 'remove' }))];
                return { group: row.local_group, members, remove_other_users: !!row.remove_other_users, remove_other_groups: !!row.remove_other_groups };
            },
            searchText: (row) => `${LOCAL_GROUPS[row.local_group] || ''} ${row.local_group} ${Object.values(row.names).join(' ')}`,
            errorField: (rest) => rest.replace(/^(\d+)\.members(\..*)?$/, '$1.members').replace(/^(\d+)\.group$/, '$1.local_group'),
        }),
        kind({
            key: 'drives', endpoint: 'drives', scope: 'user', title: 'Netzlaufwerke', area: 'Laufwerkszuordnungen',
            count: (n) => (n === 1 ? '1 Laufwerk' : n + ' Laufwerke'), listCount: (n) => (n === 1 ? '1 Netzlaufwerk' : n + ' Netzlaufwerke'),
            since: '1.1.0', intro: 'Verbindet bei der Anmeldung Laufwerke, von oben nach unten.',
            hint: 'Die Freigaben liegen auf einem Fileserver oder NAS; die Benutzer brauchen dort Rechte mit ihrem Domänenkonto. Kennwörter für Laufwerke speichert PK95 AD bewusst nicht (unsicher, MS14-025).',
            searchWords: 'netzlaufwerke laufwerkszuordnungen laufwerke einstellungen',
            addLabel: 'Netzlaufwerk hinzufügen', emptyText: 'Noch keine Netzlaufwerke.', newTitle: 'Neues Netzlaufwerk',
            rowLabel: (row) => row.letter + ':' + (row.path !== '' ? ' ' + row.path : ''),
            editorTitle: (row) => `Netzlaufwerk ${row.letter}:`,
            gets: 'bekommen dieses Laufwerk', moveLabels: ['früher verbinden', 'später verbinden'],
            actionHelp: {
                update: 'Verbindet das Laufwerk oder ändert eine bestehende Verbindung (üblich).', create: 'Verbindet nur, wenn der Buchstabe noch frei ist.',
                replace: 'Trennt das Laufwerk und verbindet es neu.', delete: 'Trennt das Laufwerk.',
            },
            columns: [['Laufwerk', ''], ['Pfad', ''], ['Bezeichnung', 'hidden lg:table-cell'], ['Gilt für', 'hidden sm:table-cell'], ['Aktion', 'hidden md:table-cell']],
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
            key: 'printers', endpoint: 'printers', scope: 'user', title: 'Drucker', area: 'Drucker',
            count: (n) => n + ' Drucker', since: '1.3.0',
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
            columns: [['Drucker', ''], ['Gilt für', 'hidden sm:table-cell'], ['Aktion', 'hidden md:table-cell']],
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
            columns: [['Name', ''], ['Ziel', 'hidden md:table-cell'], ['Ort', 'hidden lg:table-cell'], ['Gilt für', 'hidden sm:table-cell'], ['Aktion', 'hidden md:table-cell']],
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

    /** API item → form row: kind fields plus uid, condition, group, changed_at, read-only flag and warning */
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
    /** form row → API item: new items without uid; read-only items exactly as they came */
    function toItem(k, row) {
        if (row.readonly && row.raw) return row.raw;
        const item = { ...k.toApi(row), target: row.condition !== 'all' && row.group !== '' ? { group_id: String(row.group), not: row.condition === 'not_member' } : null };
        return row.uid !== '' ? { uid: row.uid, ...item } : item;
    }

    const gposPage = () => ({
        ...page(),
        STATUS: GPO_STATUS,
        statusOptions: Object.entries(GPO_STATUS),
        KINDS,
        ACTIONS: Object.entries(ACTIONS),
        LOCAL_GROUPS: Object.entries(LOCAL_GROUPS),
        VISIBILITY: Object.entries(VISIBILITY),
        LOCATIONS: Object.entries(LOCATIONS),
        TARGET_TYPES: Object.entries(TARGET_TYPES),
        LETTERS,
        TONES,
        gpos: [],
        ous: [],
        target: '',
        inheritance: null,
        editing: null,
        form: { name: '', status: 'enabled' },
        linksFor: null,
        linkTarget: '',
        settingsFor: null,
        catalog: [],
        settings: {},
        settingsOriginal: {},
        otherSettings: {},
        settingsTab: 'computer',
        settingsSearch: '',
        onlyConfigured: false,
        gpp: {},
        gppOriginal: {},
        gppSupported: {},
        gppEditing: null,
        groupOptions: [],
        memberOptions: [],

        async init() {
            Object.assign(this, fromUrl(['target']));
            this.$watch('target', () => { toUrl({ target: this.target }); this.loadInheritance(); });
            await this.load();
        },
        async load() {
            this.ous = flattenOus(await this.get('/api/ous'));
            if (!this.notReady) {
                const list = await this.get('/api/gpos');
                this.gpos = Array.isArray(list) ? list : [];
                if (this.target === '' && this.ous.length) this.target = this.ous[0].id;
                else await this.loadInheritance();
            }
            this.loaded = true;
        },
        async loadInheritance() {
            this.inheritance = this.target ? await this.get(`/api/ous/${enc(this.target)}/gpo-inheritance`) : null;
        },
        get targetOptions() {
            return ouOptions(this.ous, true);
        },
        get targetNode() {
            return this.ous.find((o) => o.id === this.target) || null;
        },
        get linkCounts() {
            const counts = {};
            for (const g of this.gpos) for (const l of g.links || []) counts[l.target_id] = (counts[l.target_id] || 0) + 1;
            return counts;
        },
        get current() {
            return this.gpos.find((g) => g.id === this.linksFor) || null;
        },
        get linkOptions() {
            const linked = ((this.current || {}).links || []).map((l) => l.target_id);
            return this.targetOptions.filter((o) => !linked.includes(o.value));
        },
        get editingGpo() {
            return this.editing && this.editing !== 'new' ? this.gpos.find((g) => g.id === this.editing) || {} : {};
        },
        get settingsGpo() {
            return this.gpos.find((g) => g.id === this.settingsFor) || {};
        },
        prefCounts(g) {
            return KINDS.map((k) => ({ key: k.key, n: Number(((g.preference_counts || {})[k.key]) ?? (k.key === 'drives' ? g.drive_count || 0 : 0)) || 0, k }))
                .filter((x) => x.n > 0).map((x) => ({ key: x.key, text: x.k.listCount(x.n) }));
        },
        where(link) {
            return link.target_path !== '' ? link.target_path : link.target_name + ' (Domäne)';
        },
        closed(name) {
            if (name === 'links') { this.linksFor = null; this.linkTarget = ''; } else if (name === 'settings') { this.settingsFor = null; this.gppEditing = null; } else this.editing = null;
            this.errors = {};
        },

        // GPO
        create() {
            this.errors = {};
            this.form = { name: '', status: 'enabled' };
            this.editing = 'new';
        },
        async edit(id) {
            this.errors = {};
            const g = await this.send('GET', '/api/gpos/' + enc(id), undefined, null);
            if (!g) return;
            this.form = { name: String(g.name), status: String(g.status) };
            this.editing = id;
        },
        async save() {
            this.errors = {};
            const name = this.form.name.trim();
            this.saving = true;
            try {
                if (this.editing === 'new') {
                    if (await this.send('POST', '/api/gpos', { name })) {
                        this.done(`Gruppenrichtlinie ${name} angelegt. Verknüpfe sie mit der Domäne oder einer OU, damit sie gilt.`);
                        this.editing = null;
                        await this.load();
                    }
                    return;
                }
                const g = await this.send('GET', '/api/gpos/' + enc(this.editing), undefined, null);
                if (!g) return;
                const body = {};
                if (!g.builtin && name !== g.name) body.name = name;
                if (this.form.status !== g.status) body.status = this.form.status;
                if (Object.keys(body).length && !await this.send('PUT', '/api/gpos/' + enc(this.editing), body)) return;
                this.done('Gruppenrichtlinie gespeichert.');
                this.editing = null;
                await this.load();
            } finally {
                this.saving = false;
            }
        },
        askDelete(g) {
            this.$store.confirm.ask({
                title: 'Gruppenrichtlinie löschen?',
                text: `${g.name} wird mit allen Verknüpfungen und dem Ordner in SYSVOL gelöscht.`,
                button: 'Löschen',
                ok: async () => {
                    if (await this.send('DELETE', '/api/gpos/' + enc(g.id), undefined, null)) {
                        this.done('Gruppenrichtlinie gelöscht.');
                        await this.load();
                    }
                },
            });
        },

        // links
        links(id) {
            this.errors = {};
            this.linkTarget = '';
            this.linksFor = id;
        },
        async addLink() {
            this.errors = {};
            if (this.linkTarget === '') {
                this.errors.linkTarget = 'Wähle die Domäne oder eine OU.';
                return;
            }
            if (await this.send('POST', `/api/gpos/${enc(this.linksFor)}/links`, { target_id: this.linkTarget, enabled: true, enforced: false }, null)) {
                this.linkTarget = '';
                this.done('Verknüpft.');
                await this.load();
            }
        },
        async updateLink(link, field, value) {
            if (await this.send('PUT', `/api/gpos/${enc(this.linksFor)}/links/${enc(link.target_id)}`, { [field]: value }, null)) {
                this.done(field === 'enabled' ? (value ? 'Verknüpfung aktiviert.' : 'Verknüpfung deaktiviert.')
                    : (field === 'enforced' ? (value ? 'Verknüpfung erzwungen.' : 'Nicht mehr erzwungen.') : 'Reihenfolge geändert.'));
                await this.load();
            }
        },
        askRemoveLink(link) {
            const where = this.where(link);
            this.$store.confirm.ask({
                title: 'Verknüpfung entfernen?',
                text: `${this.current.name} gilt danach nicht mehr für ${where}. Die Gruppenrichtlinie selbst bleibt.`,
                button: 'Entfernen',
                ok: async () => {
                    if (await this.send('DELETE', `/api/gpos/${enc(this.linksFor)}/links/${enc(link.target_id)}`, undefined, null)) {
                        this.done('Verknüpfung entfernt.');
                        await this.load();
                    }
                },
            });
        },

        // inheritance
        async blockInheritance() {
            const node = this.targetNode;
            if (await this.send('PUT', '/api/ous/' + enc(node.id), { block_inheritance: !node.block_inheritance }, null)) {
                this.done(node.block_inheritance ? 'Vererbung wieder zugelassen.' : 'Vererbung blockiert.');
                await this.load();
            }
        },

        // settings: the catalog
        toForm(item, value) {
            if (item.type === 'bool') return value === null || value === undefined ? '' : (value ? '1' : '0');
            if (item.type === 'scripts') return (value || []).map((s) => ({ path: String(s.path ?? ''), parameters: String(s.parameters ?? '') }));
            return value === null || value === undefined ? '' : String(value);
        },
        toApi(item, value) {
            switch (item.type) {
                case 'bool': return value === '' || value === null || value === undefined ? null : value === '1';
                case 'int': {
                    const v = String(value ?? '').trim();
                    return v === '' ? null : (/^-?\d+$/.test(v) ? parseInt(v, 10) : v);
                }
                case 'enum': {
                    const o = (item.options || []).find((x) => String(x.value) === String(value));
                    return o ? o.value : null;
                }
                case 'scripts': {
                    const list = (value || []).filter((s) => String(s.path ?? '').trim() !== '');
                    return list.length ? list.map((s) => ({ path: String(s.path).trim(), parameters: String(s.parameters ?? '') })) : null;
                }
                default: return String(value ?? '').trim() === '' ? null : String(value);
            }
        },
        /** [label, tone] of a setting row (Gpos::settingStatus) */
        status(item) {
            const value = this.settings[item.key];
            if (item.type === 'bool') return value === '1' ? ['Aktiviert', 'green'] : (value === '0' ? ['Deaktiviert', 'red'] : ['Nicht konfiguriert', 'gray']);
            if (item.type === 'scripts') {
                const n = (value || []).filter((s) => String(s.path ?? '').trim() !== '').length;
                return n === 0 ? ['Nicht konfiguriert', 'gray'] : [n === 1 ? '1 Skript' : n + ' Skripte', 'blue'];
            }
            const text = String(value ?? '').trim();
            if (text === '') return ['Nicht konfiguriert', 'gray'];
            if (item.type === 'int') return [text + (item.unit ? ' ' + item.unit : ''), 'blue'];
            if (item.type === 'enum') {
                const o = (item.options || []).find((x) => String(x.value) === text);
                return [o ? String(o.label) : text, 'blue'];
            }
            return [limit(text.replace(/\s+/g, ' '), 40), 'blue'];
        },
        configured(item) {
            return this.status(item)[1] !== 'gray';
        },
        changed(item) {
            return norm(this.settings[item.key]) !== norm(this.settingsOriginal[item.key]);
        },
        hasError(item) {
            return Object.keys(this.errors).some((k) => k === 'settings.' + item.key || k.startsWith('settings.' + item.key + '.'));
        },
        editions(item) {
            return editionsLabel(item.editions);
        },
        optionLabel(o) {
            const label = String(o.label);
            const only = editionsLabel(o.editions);
            return only === null || label.includes(only) ? label : `${label} (${only})`;
        },
        chosenEditions(item) {
            const v = this.settings[item.key];
            const o = (item.options || []).find((x) => v !== '' && String(x.value) === String(v));
            return o ? editionsLabel(o.editions) : null;
        },
        helpOf(item) {
            const unit = item.unit ? ' ' + item.unit : '';
            const range = item.min !== undefined && item.max !== undefined && item.min !== null && item.max !== null ? `${item.min} bis ${item.max}${unit}.` : '';
            return `${item.help || ''} ${range}`.trim();
        },
        get needle() {
            return this.settingsSearch.trim().toLowerCase();
        },
        get filtering() {
            return this.needle !== '' || this.onlyConfigured;
        },
        get filterKey() {
            return this.needle + '|' + (this.onlyConfigured ? 1 : 0);
        },
        /** the catalog of the tab grouped by "group" (computer before user), with the visible items */
        get groups() {
            const out = [];
            for (const item of this.catalog.filter((i) => i.scope === this.settingsTab)) {
                const name = item.group || 'Allgemein';
                let g = out.find((x) => x.name === name);
                if (!g) out.push(g = { name, items: [] });
                g.items.push(item);
            }
            return out.map((g) => ({
                ...g,
                visible: g.items.filter((i) => (!this.onlyConfigured || this.configured(i))
                    && (this.needle === '' || `${i.label || ''} ${i.help || ''}`.toLowerCase().includes(this.needle))),
                configured: g.items.filter((i) => this.configured(i)).length,
            })).filter((g) => g.visible.length);
        },
        groupOpen(g) {
            return this.filtering || g.configured > 0 || g.items.some((i) => this.changed(i) || this.hasError(i));
        },
        tabCount(scope) {
            return this.catalog.filter((i) => i.scope === scope && this.configured(i)).length + this.gppRowCount(scope);
        },
        get changes() {
            return this.catalog.filter((i) => this.changed(i)).length + KINDS.reduce((n, k) => n + this.gppChanges(k.key)[1], 0);
        },
        get otherCount() {
            return Number(this.otherSettings.computer || 0) + Number(this.otherSettings.user || 0);
        },
        get showOther() {
            return Number(this.otherSettings[this.settingsTab] || 0) > 0
                || (this.otherCount === 0 && (this.otherSettings.extensions || []).length > 0 && this.settingsTab === 'computer');
        },
        get otherText() {
            const ext = this.otherSettings.extensions || [];
            return `Diese Gruppenrichtlinie enthält ${this.otherCount} weitere Einträge${ext.length ? ' (' + ext.join(', ') + ')' : ''}, die nur mit den Windows-Werkzeugen (GPMC) bearbeitet werden können. Sie bleiben unverändert.`;
        },
        get shown() {
            return this.groups.reduce((n, g) => n + g.visible.length, 0) + this.visibleKinds.length;
        },
        addScript(key) {
            this.settings[key] = [...(this.settings[key] || []), { path: '', parameters: '' }];
        },
        removeScript(key, i) {
            const list = [...(this.settings[key] || [])];
            list.splice(i, 1);
            this.settings[key] = list;
        },

        async openSettings(id) {
            this.errors = {};
            const g = await this.send('GET', '/api/gpos/' + enc(id), undefined, null);
            if (!g) return;
            if (!this.catalog.length) {
                const catalog = await this.get('/api/gpos/catalog');
                this.catalog = (Array.isArray(catalog) ? catalog : []).filter((i) => i && i.key && i.type);
            }
            const form = {};
            for (const item of this.catalog) form[item.key] = this.toForm(item, (g.settings || {})[item.key]);
            this.settings = form;
            this.settingsOriginal = clone(form);
            this.otherSettings = g.other_settings || {};
            await this.loadPreferences(id);
            this.settingsSearch = '';
            this.onlyConfigured = false;
            // start where something is configured: computer, else user
            this.settingsTab = this.tabCount('computer') === 0 && this.tabCount('user') > 0 ? 'user' : 'computer';
            await this.loadOptions();
            this.settingsFor = id;
        },
        discardSettings() {
            this.settings = clone(this.settingsOriginal);
            this.gpp = clone(this.gppOriginal);
            this.gppEditing = null;
            this.errors = {};
        },
        async saveSettings() {
            this.errors = {};
            const body = {};
            for (const item of this.catalog) if (this.changed(item)) body[item.key] = this.toApi(item, this.settings[item.key]);
            if (!Object.keys(body).length && KINDS.every((k) => !this.gppChanged(k.key))) {
                this.settingsFor = null;
                return;
            }
            this.checkPreferences();
            if (this.showFirstError()) return;
            this.saving = true;
            try {
                if (Object.keys(body).length) {
                    if (!await this.send('PUT', `/api/gpos/${enc(this.settingsFor)}/settings`, { settings: body }, '')) {
                        this.showFirstError();
                        return;
                    }
                    this.settingsOriginal = clone(this.settings);
                }
                if (!await this.savePreferences()) {
                    this.showFirstError();
                    return;
                }
            } finally {
                this.saving = false;
            }
            this.done('Einstellungen gespeichert. Windows-Rechner übernehmen sie bei der nächsten Aktualisierung (etwa alle 90 Minuten oder mit gpupdate).');
            this.settingsFor = null;
            this.gppEditing = null;
            await this.load();
        },
        /** the tab of the first field error (and its preferences row); true when there is one */
        showFirstError() {
            for (const key of Object.keys(this.errors)) {
                let m = key.match(/^gpp\.(\w+)(\.(\d+))?/);
                if (m && KIND[m[1]]) {
                    this.settingsTab = KIND[m[1]].scope;
                    this.settingsSearch = '';
                    this.onlyConfigured = false;
                    if (m[3] !== undefined) this.gppEditing = m[1] + '.' + m[3];
                    return true;
                }
                m = key.match(/^settings\.([\w-]+)/);
                const item = m && this.catalog.find((i) => i.key === m[1]);
                if (item) {
                    this.settingsTab = item.scope === 'user' ? 'user' : 'computer';
                    this.settingsSearch = '';
                    this.onlyConfigured = false;
                    return true;
                }
            }
            return false;
        },

        // settings: the preferences lists (Concerns\EditsPreferences)
        async loadPreferences(id) {
            this.gpp = {};
            this.gppSupported = {};
            this.gppEditing = null;
            await Promise.all(KINDS.map(async (k) => {
                this.gpp[k.key] = [];
                this.gppSupported[k.key] = false;
                try {
                    const answer = await pk95.api(`/api/gpos/${enc(id)}/${k.endpoint}`);
                    this.gppSupported[k.key] = true;
                    this.gpp[k.key] = (answer.items || []).map((item) => toRow(k, item));
                } catch (e) { /* a list this PK95 AD does not have stays unsupported */ }
            }));
            this.gppOriginal = clone(this.gpp);
        },
        /** security groups for the conditions; members for local groups (users and security groups) */
        async loadOptions() {
            const [groups, users] = await Promise.all([this.get('/api/groups?type=security'), this.get('/api/users')]);
            const options = {};
            for (const g of (groups && groups.items) || []) options[g.id] = { value: String(g.id), label: String(g.name), hint: String(g.ou_path || '') };
            for (const rows of Object.values(this.gpp)) for (const r of rows) if (r.group !== '' && !options[r.group]) options[r.group] = { value: r.group, label: r.group_name || r.group };
            this.groupOptions = Object.values(options);
            const members = {};
            for (const u of (users && users.items) || []) members[u.id] = { value: String(u.id), label: String(u.display_name || u.username || ''), hint: String(u.username || ''), group: 'Benutzer' };
            for (const g of (groups && groups.items) || []) members[g.id] = { value: String(g.id), label: String(g.name), hint: String(g.ou_path || ''), group: 'Gruppen' };
            for (const r of this.gpp.local_groups || []) for (const [id, name] of Object.entries(r.names)) if (!members[id]) members[id] = { value: id, label: name || id, group: 'Andere' };
            this.memberOptions = Object.values(members);
        },
        kindsOf(scope) {
            return KINDS.filter((k) => k.scope === scope);
        },
        get visibleKinds() {
            return this.kindsOf(this.settingsTab).filter((k) => {
                const rows = this.gpp[k.key] || [];
                const match = this.needle === '' || k.searchWords.includes(this.needle)
                    || rows.some((r) => `${k.searchText(r)} ${r.group_name}`.toLowerCase().includes(this.needle));
                return match && (!this.onlyConfigured || (this.gppSupported[k.key] && rows.length > 0));
            });
        },
        get gppArea() {
            return this.visibleKinds.map((k) => k.area).join(', ');
        },
        gppRowCount(scope) {
            return this.kindsOf(scope).reduce((n, k) => n + (this.gppSupported[k.key] ? (this.gpp[k.key] || []).length : 0), 0);
        },
        /** [indexes of new or changed rows, number of changes] (removed rows count, a pure reordering once) */
        gppChanges(key) {
            if (!this.gppSupported[key]) return [[], 0];
            const rows = this.gpp[key] || [];
            const original = this.gppOriginal[key] || [];
            const before = Object.fromEntries(original.map((r) => [r.uid, r]));
            const changed = [];
            rows.forEach((r, i) => { if (r.uid === '' || norm(before[r.uid]) !== norm(r)) changed.push(i); });
            const uids = rows.map((r) => r.uid);
            let count = changed.length + original.filter((r) => !uids.includes(r.uid)).length;
            if (count === 0 && norm(uids) !== norm(original.map((r) => r.uid))) count = 1;
            return [changed, count];
        },
        gppChanged(key) {
            return !!this.gppSupported[key] && norm(this.gpp[key] || []) !== norm(this.gppOriginal[key] || []);
        },
        sectionOpen(k) {
            return (this.gppSupported[k.key] && (this.gpp[k.key] || []).length > 0) || this.sectionErrors(k) || this.gppChanges(k.key)[1] > 0 || this.editIndex(k) !== null;
        },
        sectionErrors(k) {
            return Object.keys(this.errors).some((e) => e === 'gpp.' + k.key || e.startsWith('gpp.' + k.key + '.'));
        },
        sectionCount(k) {
            return this.gppSupported[k.key] ? k.count((this.gpp[k.key] || []).length) : 'ab PK95 AD ' + k.since;
        },
        editIndex(k) {
            return this.gppEditing !== null && this.gppEditing.startsWith(k.key + '.') ? parseInt(this.gppEditing.slice(k.key.length + 1), 10) : null;
        },
        rowMessages(k, i) {
            const prefix = `gpp.${k.key}.${i}.`;
            return Object.entries(this.errors).filter(([e]) => e.startsWith(prefix)).map(([, m]) => m);
        },
        rowChanged(k, i) {
            return this.gppChanges(k.key)[0].includes(i);
        },
        groupName(id) {
            const o = this.groupOptions.find((x) => x.value === id);
            return o ? o.label : null;
        },
        audience(k, row) {
            if (row.condition === 'all' || row.group === '') return k.everyone;
            const name = this.groupName(row.group) || row.group_name || row.group;
            return row.condition === 'not_member' ? 'Alle außer Mitgliedern von ' + name : 'Mitglieder von ' + name;
        },
        conditions(k) {
            return Object.entries(CONDITIONS(k));
        },
        conditionSummary(k, row) {
            const chosen = row.group !== '' ? (this.groupName(row.group) || row.group_name || null) : null;
            if (row.condition !== 'all') return chosen ? `${this.audience(k, row)} ${k.gets}.` : 'Wähle die Sicherheitsgruppe.';
            return `${k.everyone}, für die diese Gruppenrichtlinie gilt, ${k.gets}.`;
        },
        chosenGroup(row) {
            return row.group !== '' ? (this.groupName(row.group) || row.group_name || null) : null;
        },
        conditionChanged(row) {
            if (row.condition === 'all') { row.group = ''; row.group_name = ''; }
        },
        addGpp(k) {
            if (!this.gppSupported[k.key]) return;
            const rows = this.gpp[k.key];
            if (rows.length >= k.max) {
                this.errors['gpp.' + k.key] = k.maxText || `Höchstens ${k.max} ${k.title} je Gruppenrichtlinie.`;
                return;
            }
            rows.push(toRow(k, k.blank(rows)));
            this.gppEditing = k.key + '.' + (rows.length - 1);
        },
        editGpp(k, i) {
            if (this.gpp[k.key][i] && !this.gpp[k.key][i].readonly) this.gppEditing = k.key + '.' + i;
        },
        removeGpp(k, i) {
            this.gpp[k.key].splice(i, 1);
            this.gppEditing = null;
        },
        moveGpp(k, i, offset) {
            const rows = this.gpp[k.key];
            const to = i + offset;
            if (!rows[i] || !rows[to]) return;
            [rows[i], rows[to]] = [rows[to], rows[i]];
            if (this.gppEditing === `${k.key}.${i}`) this.gppEditing = `${k.key}.${to}`;
            else if (this.gppEditing === `${k.key}.${to}`) this.gppEditing = `${k.key}.${i}`;
        },
        checkPreferences() {
            for (const k of KINDS) {
                if (!this.gppChanged(k.key)) continue;
                this.gpp[k.key].forEach((row, i) => {
                    if (row.readonly) return;
                    if (row.condition !== 'all' && row.group === '') this.errors[`gpp.${k.key}.${i}.group`] = 'Wähle die Sicherheitsgruppe für die Bedingung.';
                    for (const [field, message] of Object.entries(k.check(row))) this.errors[`gpp.${k.key}.${i}.${field}`] = message;
                });
            }
        },
        async savePreferences() {
            for (const k of KINDS) {
                if (!this.gppChanged(k.key)) continue;
                const items = this.gpp[k.key].map((row) => toItem(k, row));
                // "items.2.target.group_id" → "gpp.drives.2.group"
                const map = (f) => {
                    if (f !== 'items' && !f.startsWith('items.')) return f;
                    const rest = f.slice('items.'.length);
                    return 'gpp.' + k.key + (rest === '' ? '' : '.' + k.errorField(rest).replace(/\.target(\.group_id)?$/, '.group'));
                };
                const answer = await this.send('PUT', `/api/gpos/${enc(this.settingsFor)}/${k.endpoint}`, { items }, '', map);
                if (!answer) return false;
                this.gpp[k.key] = (answer.items || []).map((item) => toRow(k, item));
                this.gppOriginal[k.key] = clone(this.gpp[k.key]);
            }
            return true;
        },
        localGroupUsed(row, value) {
            return (this.gpp.local_groups || []).some((r) => r !== row && r.local_group === value);
        },
        memberNames(row, field) {
            const names = Object.fromEntries(this.memberOptions.map((o) => [o.value, o.label]));
            return row[field].map((id) => names[id] || row.names[id] || id).join(', ');
        },
        removesOthers(row) {
            if (row.remove_other_users && row.remove_other_groups) return 'Benutzer und Gruppen';
            if (row.remove_other_users) return 'Benutzer';
            if (row.remove_other_groups) return 'Gruppen';
            return '';
        },
        localGroupLabel(row) {
            return LOCAL_GROUPS[row.local_group] || row.local_group;
        },
        actionLabel(a) {
            return ACTIONS[a] || a;
        },
        locationLabel(l) {
            return LOCATIONS[l] || l;
        },
        visibilityLabel(v) {
            return VISIBILITY[v] || v;
        },
    });

    document.addEventListener('alpine:init', () => {
        Alpine.data('domainPage', domainPage);
        Alpine.data('usersPage', usersPage);
        Alpine.data('groupsPage', groupsPage);
        Alpine.data('computersPage', computersPage);
        Alpine.data('ousPage', ousPage);
        Alpine.data('gposPage', gposPage);
        Alpine.data('dnsPage', dnsPage);
        Alpine.data('scriptsPage', scriptsPage);
    });
})();
