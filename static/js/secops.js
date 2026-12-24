/**
 * Sabotix — Consolidated Application JavaScript (Instrument Design System)
 * Version: 0.2.92
 */

(function () {
    'use strict';

    // --- Sprite & Icon Helper ---
    function getSpriteUrl() {
        const bodySprite = document.body && document.body.dataset.spriteUrl;
        return bodySprite || '/static/icons/lucide.svg';
    }

    function renderIcon(name, cls = '', size = 16) {
        return `<svg class="ic ${cls}" width="${size}" height="${size}" aria-hidden="true" focusable="false"><use href="${getSpriteUrl()}#${name}"></use></svg>`;
    }

    // --- i18n (I18N-06) ---
    // Messages the server renders into <script id="i18nMessages"> in the page's language (locale_service.js_messages).
    // t('key', {name: 'x', n: 3}): fills %(name)s; with a number `n` and key_one/key_other in the catalog, picks the
    // plural. A missing key comes back as the key itself, with one console warning per key.
    let i18nMessages = null;
    const i18nWarned = new Set();
    function t(key, params) {
        if (i18nMessages === null) {
            const el = document.getElementById('i18nMessages');
            try { i18nMessages = el ? JSON.parse(el.textContent) : {}; } catch (e) { i18nMessages = {}; }
        }
        let k = key;
        if (params && typeof params.n === 'number' && ((key + '_one') in i18nMessages || (key + '_other') in i18nMessages)) {
            k = params.n === 1 ? key + '_one' : key + '_other';
        }
        const msg = i18nMessages[k];
        if (msg === undefined) {
            if (!i18nWarned.has(k)) { i18nWarned.add(k); console.warn('SecOps.t: no message for', k); }
            return key;
        }
        return msg.replace(/%\((\w+)\)s/g, (m, name) => (params && name in params) ? String(params[name]) : m);
    }

    // Safe in text and in a quoted attribute: quotes are escaped too (SEC-082b M1), so a caller that puts the result
    // in `attr="…"` cannot be broken out of. Prefer createElement/textContent/dataset for new code.
    const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
    function escapeHtml(text) {
        if (!text) return '';
        return String(text).replace(/[&<>"']/g, (ch) => HTML_ESCAPES[ch]);
    }

    // A stored severity ('Critical', 'high', …) in the page's language; anything else comes back unchanged.
    function severityLabel(sev) {
        const s = String(sev || '').toLowerCase();
        return ['critical', 'high', 'medium', 'low', 'info'].includes(s) ? t('severity.' + s) : (sev || '');
    }

    function getSeverityBadge(sev) {
        const s = (sev || '').toLowerCase();
        const clsMap = {
            critical: 'critical',
            high: 'high',
            medium: 'medium',
            low: 'low'
        };
        const labelMap = {
            critical: t('severity.critical'),
            high: t('severity.high'),
            medium: t('severity.medium'),
            low: t('severity.low')
        };
        const cls = clsMap[s] || 'low';
        const label = escapeHtml(labelMap[s] || sev || t('search.finding'));
        return `<span class="severity-chip d-inline-flex align-items-center gap-1" style="font-size: 12px;"><span class="sev-dot" style="width: 8px; height: 8px; border-radius: 2px; background: var(--sev-${cls}); display: inline-block;"></span><span class="u" style="color: var(--sev-${cls});">${label}</span></span>`;
    }

    // --- Sidebar & Mobile Navigation ---
    function toggleSidebar() {
        const sidebar = document.querySelector('.sidebar');
        const backdrop = document.querySelector('.sidebar-backdrop');
        if (!sidebar) return;
        
        sidebar.classList.toggle('show');
        if (backdrop) backdrop.classList.toggle('show');
        
        if (sidebar.classList.contains('show')) {
            document.body.style.overflow = 'hidden';
        } else {
            document.body.style.overflow = '';
        }
    }

    // --- Theme Toggle ---
    // The button must show what pressing it will DO, not what is active:
    // a moon in light mode (press to go dark), a sun in dark mode.
    function syncThemeToggle(theme) {
        const btn = document.getElementById('themeToggleBtn');
        const useEl = document.querySelector('#themeToggleIcon use');
        const goingDark = theme !== 'dark';
        if (useEl) {
            useEl.setAttribute('href', `${getSpriteUrl()}#${goingDark ? 'moon' : 'sun'}`);
        }
        if (btn) {
            const label = goingDark ? t('theme.to_dark') : t('theme.to_light');
            btn.setAttribute('title', label);
            btn.setAttribute('aria-label', label);
        }
    }

    function toggleTheme() {
        const currentTheme = document.documentElement.getAttribute('data-bs-theme') || 'light';
        const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-bs-theme', newTheme);
        localStorage.setItem('theme', newTheme);
        syncThemeToggle(newTheme);
        window.dispatchEvent(new CustomEvent('secops:theme-changed', { detail: { theme: newTheme } }));
    }

    // --- Global Search & Command Palette ---
    function renderSearchResults(data, resultsContainerEl, query) {
        if (!data || data.length === 0) {
            resultsContainerEl.innerHTML = `<div class="p-4 text-center text-muted small">${renderIcon('circle-help', 'me-1')} ${escapeHtml(t('search.no_results'))}</div>`;
            return;
        }

        const portfolios = data.filter(d => d.type === 'portfolio');
        const projects = data.filter(d => d.type === 'project');
        const developers = data.filter(d => d.type === 'developer');
        const findings = data.filter(d => d.type === 'finding');
        const cves = data.filter(d => d.type === 'cve');
        const packages = data.filter(d => d.type === 'package');
        const runtimes = data.filter(d => d.type === 'runtime');
        const componentsSearch = data.filter(d => d.type === 'components_search');
        // The server gives each component row its own link (GSEARCH-PKG-01); only a path on this site is followed.
        const localHref = (h) => (typeof h === 'string' && h.startsWith('/') && !h.startsWith('//')) ? h : '/components/search';

        let html = '';

        // A CVE id opens the in-app CVE page (CVP-02); it comes first.
        if (cves.length > 0) {
            html += `<div class="search-category-header">${renderIcon('shield-alert', 'me-1')} ${escapeHtml(t('search.vulnerability'))}</div>`;
            cves.forEach(c => {
                html += `<a href="/cve/${encodeURIComponent(c.id)}" class="cmd-result-item" tabindex="0" data-search-cve>
                    <div class="d-flex align-items-center gap-3 text-truncate">
                        <div class="bg-light rounded p-2 d-flex align-items-center justify-content-center flex-shrink-0" style="width: 32px; height: 32px;">
                            ${renderIcon('shield-alert', 'text-danger')}
                        </div>
                        <div class="fw-semibold text-truncate m">${escapeHtml(c.name)}</div>
                    </div>
                    <span class="badge bg-light text-muted border flex-shrink-0">${escapeHtml(t('search.badge_cve_page'))}</span>
                </a>`;
            });
        }

        // Quick Page Navigation Match
        if ('metrics'.includes((query || '').toLowerCase())) {
            html += `<div class="search-category-header">${renderIcon('compass', 'me-1')} ${escapeHtml(t('search.quick_navigation'))}</div>`;
            html += `<a href="/metrics/posture" class="cmd-result-item" tabindex="0">
                <div class="d-flex align-items-center gap-3 text-truncate">
                    <div class="bg-light rounded p-2 d-flex align-items-center justify-content-center flex-shrink-0" style="width: 32px; height: 32px;">
                        ${renderIcon('chart-pie', 'text-muted')}
                    </div>
                    <div class="fw-semibold text-truncate">${escapeHtml(t('search.metrics_posture'))}</div>
                </div>
                <span class="badge bg-light text-muted border flex-shrink-0">${escapeHtml(t('search.badge_page'))}</span>
            </a>`;
        }

        if (portfolios.length > 0) {
            html += `<div class="search-category-header">${renderIcon('boxes', 'me-1')} ${escapeHtml(t('search.products'))}</div>`;
            portfolios.forEach(p => {
                html += `<a href="/product/${p.id}" class="cmd-result-item" tabindex="0">
                    <div class="d-flex align-items-center gap-3 text-truncate">
                        <div class="bg-light rounded p-2 d-flex align-items-center justify-content-center flex-shrink-0" style="width: 32px; height: 32px;">
                            ${renderIcon('boxes', 'text-info')}
                        </div>
                        <div class="text-truncate">
                            <div class="fw-semibold text-truncate">${escapeHtml(p.name)}</div>
                        </div>
                    </div>
                    <span class="badge bg-light text-muted border flex-shrink-0">${escapeHtml(t('search.badge_product'))}</span>
                </a>`;
            });
        }

        if (projects.length > 0) {
            html += `<div class="search-category-header">${renderIcon('box', 'me-1')} ${escapeHtml(t('search.projects'))}</div>`;
            projects.forEach(p => {
                html += `<a href="/project/${p.id}" class="cmd-result-item" tabindex="0">
                    <div class="d-flex align-items-center gap-3 text-truncate">
                        <div class="bg-light rounded p-2 d-flex align-items-center justify-content-center flex-shrink-0" style="width: 32px; height: 32px;">
                            ${renderIcon('box', 'text-primary')}
                        </div>
                        <div class="text-truncate">
                            <div class="fw-semibold text-truncate">${escapeHtml(p.name)}</div>
                        </div>
                    </div>
                    <span class="badge bg-light text-muted border flex-shrink-0">${escapeHtml(t('search.badge_project'))}</span>
                </a>`;
            });
        }

        if (packages.length > 0) {
            html += `<div class="search-category-header">${renderIcon('package-open', 'me-1')} ${escapeHtml(t('search.packages'))}</div>`;
            packages.forEach(p => {
                html += `<a href="${escapeHtml(localHref(p.href))}" class="cmd-result-item" tabindex="0" data-search-package>
                    <div class="d-flex align-items-center gap-3 text-truncate">
                        <div class="bg-light rounded p-2 d-flex align-items-center justify-content-center flex-shrink-0" style="width: 32px; height: 32px;">
                            ${renderIcon('package-open', 'text-primary')}
                        </div>
                        <div class="text-truncate">
                            <div class="fw-semibold text-truncate">${escapeHtml(p.name)}</div>
                            <div class="small text-muted text-truncate">${escapeHtml(p.ecosystem)}</div>
                        </div>
                    </div>
                    <span class="badge bg-light text-muted border flex-shrink-0">${escapeHtml(t('search.environments', {n: p.environments}))}</span>
                </a>`;
            });
        }

        if (runtimes.length > 0) {
            html += `<div class="search-category-header">${renderIcon('cpu', 'me-1')} ${escapeHtml(t('search.runtimes'))}</div>`;
            runtimes.forEach(r => {
                html += `<a href="${escapeHtml(localHref(r.href))}" class="cmd-result-item" tabindex="0" data-search-runtime>
                    <div class="d-flex align-items-center gap-3 text-truncate">
                        <div class="bg-light rounded p-2 d-flex align-items-center justify-content-center flex-shrink-0" style="width: 32px; height: 32px;">
                            ${renderIcon('cpu', 'text-warning')}
                        </div>
                        <div class="fw-semibold text-truncate">${escapeHtml(r.name)}</div>
                    </div>
                    <span class="badge bg-light text-muted border flex-shrink-0">${escapeHtml(t('search.environments', {n: r.environments}))}</span>
                </a>`;
            });
        }

        if (developers.length > 0) {
            html += `<div class="search-category-header">${renderIcon('user', 'me-1')} ${escapeHtml(t('search.people'))}</div>`;
            developers.forEach(u => {
                html += `<a href="/developer/${u.id}" class="cmd-result-item" tabindex="0">
                    <div class="d-flex align-items-center gap-3 text-truncate">
                        <div class="bg-light rounded p-2 d-flex align-items-center justify-content-center flex-shrink-0" style="width: 32px; height: 32px;">
                            ${renderIcon('user', 'text-success')}
                        </div>
                        <div class="text-truncate">
                            <div class="fw-semibold text-truncate">${escapeHtml(u.name)}</div>
                            ${u.email ? `<div class="small text-muted text-truncate">${escapeHtml(u.email)}</div>` : ''}
                        </div>
                    </div>
                    <span class="badge bg-light text-muted border flex-shrink-0">${escapeHtml(t('search.badge_developer'))}</span>
                </a>`;
            });
        }

        if (findings.length > 0) {
            html += `<div class="search-category-header">${renderIcon('bug', 'me-1')} ${escapeHtml(t('search.findings'))}</div>`;
            findings.forEach(f => {
                const badge = getSeverityBadge(f.severity);
                html += `<a href="/finding/${f.id}" class="cmd-result-item" tabindex="0">
                    <div class="d-flex align-items-center gap-3 text-truncate">
                        <div class="bg-light rounded p-2 d-flex align-items-center justify-content-center flex-shrink-0" style="width: 32px; height: 32px;">
                            ${renderIcon('bug', 'text-danger')}
                        </div>
                        <div class="text-truncate">
                            <div class="fw-semibold text-truncate">#${f.id} - ${escapeHtml(f.title)}</div>
                            ${f.component_name ? `<div class="small text-muted text-truncate">${escapeHtml(f.component_name)}</div>` : ''}
                        </div>
                    </div>
                    <div class="flex-shrink-0 ms-2">${badge}</div>
                </a>`;
            });
        }

        // Always the last row: the whole Components search for what was typed.
        componentsSearch.forEach(c => {
            html += `<a href="${escapeHtml(localHref(c.href))}" class="cmd-result-item" tabindex="0" data-search-components>
                <div class="d-flex align-items-center gap-3 text-truncate">
                    <div class="bg-light rounded p-2 d-flex align-items-center justify-content-center flex-shrink-0" style="width: 32px; height: 32px;">
                        ${renderIcon('search', 'text-muted')}
                    </div>
                    <div class="fw-semibold text-truncate">${escapeHtml(t('search.components_for', {q: c.name}))}</div>
                </div>
            </a>`;
        });

        resultsContainerEl.innerHTML = html;
    }

    function performGlobalSearch(query, resultsContainerEl) {
        if (!query) {
            resultsContainerEl.innerHTML = '<div class="p-4 text-center text-muted small">' + escapeHtml(t('search.start_typing')) + '</div>';
            return;
        }
        resultsContainerEl.innerHTML = '<div class="p-4 text-center text-muted small"><div class="spinner-border spinner-border-sm text-primary me-2" role="status"></div>' + escapeHtml(t('search.searching')) + '</div>';

        fetch(`/api/search?q=${encodeURIComponent(query)}`)
            .then(res => {
                if (!res.ok) throw new Error('Search failed');
                return res.json();
            })
            .then(data => {
                renderSearchResults(data, resultsContainerEl, query);
            })
            .catch(err => {
                console.error('Search error:', err);
                resultsContainerEl.innerHTML = `<div class="p-4 text-center text-danger small">${renderIcon('triangle-alert', 'me-1')} ${escapeHtml(t('search.failed'))}</div>`;
            });
    }

    function setupSearchInput(inputEl, resultsEl, isDropdown = false) {
        let debounceTimer;
        let activeIndex = -1;

        function updateActiveItem(items) {
            items.forEach((item, idx) => {
                if (idx === activeIndex) {
                    item.classList.add('active');
                    item.scrollIntoView({ block: 'nearest' });
                } else {
                    item.classList.remove('active');
                }
            });
        }

        inputEl.addEventListener('input', (e) => {
            clearTimeout(debounceTimer);
            const query = e.target.value.trim();
            activeIndex = -1;

            if (isDropdown) {
                if (query) {
                    resultsEl.style.display = 'block';
                } else {
                    resultsEl.style.display = 'none';
                }
            }

            if (!query) {
                resultsEl.innerHTML = '<div class="p-4 text-center text-muted small">' + escapeHtml(t('search.start_typing')) + '</div>';
                return;
            }

            debounceTimer = setTimeout(() => {
                performGlobalSearch(query, resultsEl);
            }, 300);
        });

        if (isDropdown) {
            inputEl.addEventListener('focus', () => {
                if (inputEl.value.trim()) {
                    resultsEl.style.display = 'block';
                }
            });
        }

        inputEl.addEventListener('keydown', (e) => {
            const items = resultsEl.querySelectorAll('.cmd-result-item');
            if (!items.length) return;

            if (e.key === 'ArrowDown') {
                e.preventDefault();
                activeIndex = (activeIndex + 1) % items.length;
                updateActiveItem(items);
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                activeIndex = (activeIndex - 1 + items.length) % items.length;
                updateActiveItem(items);
            } else if (e.key === 'Enter') {
                e.preventDefault();
                if (activeIndex >= 0 && items[activeIndex]) {
                    items[activeIndex].click();
                } else if (items[0]) {
                    items[0].click();
                }
            } else if (e.key === 'Escape') {
                if (isDropdown) {
                    resultsEl.style.display = 'none';
                }
            }
        });
    }

    // --- Activity Center Drawer ---
    function loadActivityCenter(spin = false) {
        const refreshIcon = document.getElementById('activityRefreshIcon');
        if (spin && refreshIcon) refreshIcon.classList.add('spin');

        fetch('/api/activity-center')
            .then(res => res.json())
            .then(data => {
                if (spin && refreshIcon) refreshIcon.classList.remove('spin');

                // Update badges
                const totalUnread = data.unread_count || 0;
                document.querySelectorAll('.activity-badge').forEach(el => {
                    el.textContent = totalUnread;
                    el.classList.toggle('d-none', totalUnread === 0);
                });

                const tabAlerts = document.getElementById('tabAlertsCount');
                const tabApprovals = document.getElementById('tabApprovalsCount');
                const tabScans = document.getElementById('tabScansCount');
                if (tabAlerts) tabAlerts.textContent = data.sla_breaches ? data.sla_breaches.length : 0;
                if (tabApprovals) tabApprovals.textContent = data.pending_approvals ? data.pending_approvals.length : 0;
                if (tabScans) tabScans.textContent = data.recent_scans ? data.recent_scans.length : 0;

                // 1. Render Alerts
                const alertsList = document.getElementById('alertsList');
                if (alertsList) {
                    if (!data.sla_breaches || data.sla_breaches.length === 0) {
                        alertsList.innerHTML = `
                            <div class="text-center py-5 text-muted">
                                ${renderIcon('shield-check', 'text-success mb-2 opacity-50', 32)}
                                <p class="small mb-0">${escapeHtml(t('activity.no_breaches'))}</p>
                            </div>`;
                    } else {
                        alertsList.innerHTML = data.sla_breaches.map(b => `
                            <div class="card border-0 shadow-sm p-3 mb-1" style="background: rgba(239, 68, 68, 0.04); border-left: 3px solid var(--sev-critical) !important;">
                                <div class="d-flex justify-content-between align-items-start gap-2 mb-1">
                                    <span class="badge bg-danger rounded-pill" style="font-size:0.65rem;">${escapeHtml(severityLabel(b.severity))}</span>
                                    <span class="text-danger small fw-bold" style="font-size:0.7rem;">${renderIcon('clock', 'me-1', 12)}${escapeHtml(b.expiration)}</span>
                                </div>
                                <a href="${escapeHtml(b.url)}" class="fw-bold text-dark text-decoration-none small text-truncate d-block mb-1 hover-primary">${escapeHtml(b.title)}</a>
                                <div class="small text-muted" style="font-size:0.75rem;">${renderIcon('git-fork', 'me-1', 12)}${escapeHtml(b.product_name)}</div>
                            </div>
                        `).join('');
                    }
                }

                // 2. Render Approvals
                const approvalsList = document.getElementById('approvalsList');
                if (approvalsList) {
                    if (!data.pending_approvals || data.pending_approvals.length === 0) {
                        approvalsList.innerHTML = `
                            <div class="text-center py-5 text-muted">
                                ${renderIcon('clipboard-check', 'text-primary mb-2 opacity-50', 32)}
                                <p class="small mb-0">${escapeHtml(t('activity.no_approvals'))}</p>
                            </div>`;
                    } else {
                        approvalsList.innerHTML = data.pending_approvals.map(ra => `
                            <div class="card border-0 shadow-sm p-3 mb-1" style="background: rgba(245, 158, 11, 0.04); border-left: 3px solid var(--sev-high) !important;">
                                <div class="d-flex justify-content-between align-items-start gap-2 mb-1">
                                    <span class="badge bg-warning text-dark rounded-pill" style="font-size:0.65rem;">${escapeHtml(t('activity.pending_approval'))}</span>
                                    <span class="text-muted small" style="font-size:0.7rem;">${escapeHtml(ra.created_at)}</span>
                                </div>
                                <a href="${escapeHtml(ra.url)}" class="fw-bold text-dark text-decoration-none small d-block mb-1 hover-primary">${escapeHtml(ra.title)}</a>
                                <div class="d-flex justify-content-between align-items-center small text-muted" style="font-size:0.75rem;">
                                    <span>${renderIcon('boxes', 'me-1', 12)}${escapeHtml(ra.product_name)}</span>
                                    <span class="fst-italic">${escapeHtml(t('activity.by', {name: ra.requester_name || t('activity.user')}))}</span>
                                </div>
                            </div>
                        `).join('');
                    }
                }

                // 3. Render Recent Scans
                const scansList = document.getElementById('scansList');
                if (scansList) {
                    if (!data.recent_scans || data.recent_scans.length === 0) {
                        scansList.innerHTML = `
                            <div class="text-center py-5 text-muted">
                                ${renderIcon('inbox', 'text-muted mb-2 opacity-50', 32)}
                                <p class="small mb-0">${escapeHtml(t('activity.no_scans'))}</p>
                            </div>`;
                    } else {
                        scansList.innerHTML = data.recent_scans.map(s => `
                            <div class="card border-0 shadow-sm p-3 mb-1">
                                <div class="d-flex justify-content-between align-items-center mb-1">
                                    <span class="badge bg-light text-dark border" style="font-size:0.7rem;">${renderIcon('target', 'me-1 text-primary', 12)}${escapeHtml(s.tool_name)}</span>
                                    <span class="text-muted small" style="font-size:0.7rem;">${escapeHtml(s.import_time)}</span>
                                </div>
                                <div class="fw-bold text-dark small mb-1">${escapeHtml(s.product_name)}</div>
                                <div class="d-flex gap-2 small text-muted" style="font-size:0.75rem;">
                                    <span>${escapeHtml(t('activity.total'))} <strong>${escapeHtml(String(s.findings_count))}</strong></span>
                                    ${s.new_count > 0 ? `<span class="text-danger">${escapeHtml(t('activity.new'))} <strong>${escapeHtml(String(s.new_count))}</strong></span>` : ''}
                                </div>
                            </div>
                        `).join('');
                    }
                }
            })
            .catch(err => {
                if (spin && refreshIcon) refreshIcon.classList.remove('spin');
                console.error('Error fetching activity center data:', err);
            });
    }

    // --- Table Sorting ---
    const tableSortStates = {};

    function sortTable(n, isNumber = false, tableEl = null) {
        const table = tableEl || document.querySelector('table');
        if (!table) return;
        const tableId = table.id || 'defaultTable';
        const col = Number(n);

        if (!tableSortStates[tableId]) {
            tableSortStates[tableId] = { column: -1, dir: 'asc' };
        }
        let dir = 'asc';
        if (tableSortStates[tableId].column === col && tableSortStates[tableId].dir === 'asc') {
            dir = 'desc';
        }
        tableSortStates[tableId] = { column: col, dir: dir };

        table.querySelectorAll('thead th[aria-sort]').forEach(header => {
            header.setAttribute('aria-sort', 'none');
        });
        const allThs = table.querySelectorAll('thead th');
        if (allThs[col]) {
            allThs[col].setAttribute('aria-sort', dir === 'asc' ? 'ascending' : 'descending');
        }

        const tbody = table.querySelector('tbody');
        if (!tbody) return;
        let rows = Array.from(tbody.querySelectorAll('tr'));
        rows = rows.filter(r => r.querySelectorAll('td').length > 1);

        rows.sort((a, b) => {
            const x = a.querySelectorAll('td')[col];
            const y = b.querySelectorAll('td')[col];
            if (!x || !y) return 0;

            let xVal = x.getAttribute('data-sort') || x.innerText.trim().toLowerCase();
            let yVal = y.getAttribute('data-sort') || y.innerText.trim().toLowerCase();

            if (isNumber) {
                xVal = parseFloat(xVal) || 0;
                yVal = parseFloat(yVal) || 0;
            }

            if (xVal < yVal) return dir === 'asc' ? -1 : 1;
            if (xVal > yVal) return dir === 'asc' ? 1 : -1;
            return 0;
        });

        const fragment = document.createDocumentFragment();
        rows.forEach(row => fragment.appendChild(row));
        tbody.appendChild(fragment);
    }

    function initTableSorting() {
        document.querySelectorAll('.table-sort-button').forEach(button => {
            if (button.dataset.sortInitialized) return;
            button.dataset.sortInitialized = 'true';
            button.addEventListener('click', () => {
                const table = button.closest('table');
                if (!table) return;
                const col = Number(button.dataset.column);
                const isNumber = button.dataset.number === 'true';
                sortTable(col, isNumber, table);
            });
        });
    }

    // --- Bulk Action Handling ---
    function toggleSelectAll() {
        const master = document.getElementById('selectAll');
        const mobileMaster = document.getElementById('mobileSelectAll');
        const isChecked = (master && master.checked) || (mobileMaster && mobileMaster.checked);

        if (master) master.checked = isChecked;
        if (mobileMaster) mobileMaster.checked = isChecked;

        document.querySelectorAll('.select-item').forEach(cb => {
            const tr = cb.closest('tr');
            const card = cb.closest('.mobile-finding-card');
            const isVisible = (!tr || tr.style.display !== 'none') && (!card || card.style.display !== 'none');
            if (isVisible) {
                cb.checked = isChecked;
            }
        });
        updateBulkState();
    }

    // A page holds 50 rows. When the filter matches more than that, ticking
    // every row on screen offers to act on the whole matching set instead —
    // otherwise a 300-finding filter takes six passes. The client never sends
    // 300 ids: it posts the filter and the server re-resolves it.
    let selectAllMatchingActive = false;

    function selectAllMatching() {
        selectAllMatchingActive = true;
        updateBulkState();
    }

    function updateBulkState() {
        const selected = document.querySelectorAll('.select-item:checked');
        const uniqueIds = new Set(Array.from(selected).map(cb => cb.value));
        const bar = document.getElementById('bulkActionBar');
        const count = document.getElementById('selectedCount');
        const onPage = document.querySelectorAll('.select-item').length;

        if (count) count.innerText = uniqueIds.size;
        if (bar) {
            if (uniqueIds.size > 0) {
                bar.classList.add('visible');
            } else {
                bar.classList.remove('visible');
                selectAllMatchingActive = false;
                const master = document.getElementById('selectAll');
                const mobileMaster = document.getElementById('mobileSelectAll');
                if (master) master.checked = false;
                if (mobileMaster) mobileMaster.checked = false;
            }

            const total = parseInt(bar.dataset.totalMatching || '0', 10);
            const offerEl = document.getElementById('bulkActionBarSelectAll');
            const allEl = document.getElementById('bulkActionBarAllSelected');
            if (offerEl) {
                const wholePageTicked = onPage > 0 && uniqueIds.size === onPage;
                const moreThanOnePage = total > onPage;
                offerEl.classList.toggle('d-none', !(wholePageTicked && moreThanOnePage));
                if (allEl) allEl.classList.toggle('d-none', !selectAllMatchingActive);
                const offerBtn = offerEl.querySelector('button');
                if (offerBtn) offerBtn.classList.toggle('d-none', selectAllMatchingActive);
                if (selectAllMatchingActive && count) count.innerText = total;
            }
        }
    }

    function clearSelection() {
        selectAllMatchingActive = false;
        document.querySelectorAll('.select-item').forEach(cb => cb.checked = false);
        const master = document.getElementById('selectAll');
        const mobileMaster = document.getElementById('mobileSelectAll');
        if (master) master.checked = false;
        if (mobileMaster) mobileMaster.checked = false;
        updateBulkState();
    }

    function quickSingleAction(findingId, actionType) {
        selectAllMatchingActive = false;  // a row action is never "all matching"
        document.querySelectorAll('.select-item').forEach(cb => cb.checked = (parseInt(cb.value, 10) === findingId));
        updateBulkState();
        submitBulkAction(actionType);
    }

    function submitBulkAction(actionType) {
        const selected = Array.from(new Set(Array.from(document.querySelectorAll('.select-item:checked')).map(cb => parseInt(cb.value, 10))));
        if (selected.length === 0) return;

        if (actionType === 'false_p' || actionType === 'risk_accepted') {
            const modalEl = document.getElementById('bulkStatusModal');
            const modalTitle = document.getElementById('bulkStatusModalTitle');
            const confirmBtn = document.getElementById('confirmBulkActionBtn');
            const noteInput = document.getElementById('bulkStatusModalNote');

            if (!modalEl || !confirmBtn || !noteInput) {
                console.warn('Bulk modal elements not found in DOM.');
                return;
            }

            if (modalTitle) {
                modalTitle.innerText = actionType === 'false_p' ? t('bulk.mark_fp') : t('bulk.request_ra');
            }
            noteInput.value = '';

            const raExtra = document.getElementById('raExtraFields');
            const fpExtra = document.getElementById('fpExtraFields');
            if (raExtra) raExtra.style.display = actionType === 'risk_accepted' ? 'block' : 'none';
            if (fpExtra) fpExtra.style.display = actionType === 'false_p' ? 'block' : 'none';

            const newBtn = confirmBtn.cloneNode(true);
            confirmBtn.parentNode.replaceChild(newBtn, confirmBtn);

            newBtn.addEventListener('click', function () {
                const note = noteInput.value.trim();
                if (!note) {
                    alert(t('bulk.need_note'));
                    return;
                }

                let ra_name = '', ra_expiry = '', ra_reactivate = '1', ra_restart = '0';
                let fp_name = '', fp_review = '';

                if (actionType === 'risk_accepted') {
                    const elName = document.getElementById('ra_name');
                    const elExp = document.getElementById('ra_expiry');
                    const elPerm = document.getElementById('ra_is_permanent');
                    const elReact = document.getElementById('ra_reactivate_expired');
                    const elRest = document.getElementById('ra_restart_sla');

                    if (elName) ra_name = elName.value.trim();
                    if (elExp) ra_expiry = elExp.value;
                    const isPermanent = elPerm && elPerm.checked;
                    if (!isPermanent && !ra_expiry) {
                        alert(t('bulk.need_expiry'));
                        return;
                    }
                    if (elReact) ra_reactivate = elReact.checked ? '1' : '0';
                    if (elRest) ra_restart = elRest.checked ? '1' : '0';
                } else if (actionType === 'false_p') {
                    const elFpName = document.getElementById('fp_name');
                    const elFpRev = document.getElementById('fp_review_date');
                    if (elFpName) fp_name = elFpName.value.trim();
                    if (elFpRev) fp_review = elFpRev.value;
                }

                submitBulkPayload(selected, actionType, note, {
                    ra_name, ra_expiry, ra_reactivate_expired: ra_reactivate, ra_restart_sla: ra_restart,
                    fp_name, fp_review_date: fp_review
                });

                const modalInstance = bootstrap.Modal.getInstance(modalEl);
                if (modalInstance) modalInstance.hide();
            });

            const modal = new bootstrap.Modal(modalEl);
            modal.show();
        } else if (actionType === 'create_issue') {
            const modalEl = document.getElementById('bulkCreateIssueModal');
            const confirmBtn = document.getElementById('confirmBulkIssueBtn');
            const pathInput = document.getElementById('bulkProjectPath');
            const countSpan = document.getElementById('bulkIssueCount');

            if (modalEl && confirmBtn && pathInput) {
                if (countSpan) countSpan.innerText = selected.length;
                const newBtn = confirmBtn.cloneNode(true);
                confirmBtn.parentNode.replaceChild(newBtn, confirmBtn);

                newBtn.addEventListener('click', function () {
                    const path = pathInput.value.trim();
                    if (!path) {
                        alert(t('bulk.need_project_path'));
                        return;
                    }
                    if (!confirm(t('bulk.confirm_issues_in', {n: selected.length, path: path}))) return;

                    submitBulkPayload(selected, actionType, null, { project_path: path });
                    const modalInstance = bootstrap.Modal.getInstance(modalEl);
                    if (modalInstance) modalInstance.hide();
                });

                const modal = new bootstrap.Modal(modalEl);
                modal.show();
            } else {
                if (!confirm(t('bulk.confirm_issues', {n: selected.length}))) return;
                submitBulkPayload(selected, actionType, null, {});
            }
        } else {
            if (!confirm(t('bulk.confirm_apply', {n: selected.length, action: actionType}))) return;
            submitBulkPayload(selected, actionType, null, {});
        }
    }

    function submitBulkPayload(findingIds, action, note, extra = {}) {
        const formData = new FormData();
        formData.append('finding_ids', JSON.stringify(findingIds));
        formData.append('action', action);

        // "All matching" posts the filter, not the ids: the id set lives on
        // the server and may be far larger than one page. The server refuses
        // an over-cap match rather than truncating it.
        if (selectAllMatchingActive) {
            formData.append('select_all_matching', '1');
            formData.append('filter_qs', window.location.search.replace(/^\?/, ''));
        }

        const csrfMeta = document.querySelector('meta[name="csrf-token"]');
        if (csrfMeta) {
            formData.append('csrf_token', csrfMeta.getAttribute('content'));
        }

        // Return URL context
        formData.append('return_url', window.location.pathname + window.location.search);

        // Project ID context if present
        const projectCtxEl = document.querySelector('[data-project-id]');
        if (projectCtxEl && projectCtxEl.dataset.projectId) {
            formData.append('project_id', projectCtxEl.dataset.projectId);
        }

        if (note) formData.append('note', note);
        if (extra) {
            Object.keys(extra).forEach(k => {
                if (extra[k] !== undefined && extra[k] !== null && extra[k] !== '') {
                    formData.append(k, extra[k]);
                }
            });
        }

        fetch('/projects/bulk', {
            method: 'POST',
            body: formData,
            headers: {
                'X-Requested-With': 'XMLHttpRequest'
            }
        }).then(response => {
            if (response.redirected) {
                window.location.href = response.url;
            } else {
                location.reload();
            }
        }).catch(err => {
            alert(t('bulk.submit_error', {error: String(err)}));
            console.error(err);
        });
    }

    // --- Search Select Portal ---
    function initSearchSelectPortals() {
        document.querySelectorAll('.search-select').forEach(wrapper => {
            if (wrapper.dataset.searchSelectInitialized) return;
            wrapper.dataset.searchSelectInitialized = 'true';
            const input = wrapper.querySelector('.search-input');
            if (!input) return;

            let items = [];
            try {
                items = JSON.parse(input.dataset.options || '[]');
            } catch (e) {
                items = [];
            }

            const autoSubmit = wrapper.dataset.autosubmit === 'true' || input.dataset.autosubmit === 'true' || (input.form && wrapper.classList.contains('auto-submit'));

            const dropdown = document.createElement('div');
            dropdown.className = 'search-dropdown-portal';
            dropdown.style.display = 'none';
            document.body.appendChild(dropdown);

            items.forEach(val => {
                const opt = document.createElement('div');
                opt.className = 'search-option';
                opt.textContent = val;
                opt.addEventListener('click', () => {
                    input.value = val;
                    dropdown.style.display = 'none';
                    if (autoSubmit && input.form) {
                        input.form.submit();
                    }
                });
                dropdown.appendChild(opt);
            });

            function positionDropdown() {
                const rect = input.getBoundingClientRect();
                dropdown.style.top = (rect.bottom + window.scrollY) + 'px';
                dropdown.style.left = (rect.left + window.scrollX) + 'px';
                dropdown.style.width = rect.width + 'px';
            }

            function filterOptions(query) {
                const q = (query || '').toLowerCase();
                let visible = 0;
                dropdown.querySelectorAll('.search-option').forEach(opt => {
                    const match = opt.textContent.toLowerCase().includes(q);
                    opt.style.display = match ? '' : 'none';
                    if (match) visible++;
                });
                dropdown.style.display = visible > 0 ? 'block' : 'none';
            }

            input.addEventListener('focus', () => {
                positionDropdown();
                filterOptions(input.value);
            });

            input.addEventListener('input', () => {
                positionDropdown();
                filterOptions(input.value);
            });

            document.addEventListener('click', (e) => {
                if (!wrapper.contains(e.target) && !dropdown.contains(e.target)) {
                    dropdown.style.display = 'none';
                }
            });

            window.addEventListener('scroll', () => {
                if (dropdown.style.display !== 'none') positionDropdown();
            }, true);
            window.addEventListener('resize', () => {
                if (dropdown.style.display !== 'none') positionDropdown();
            });
        });
    }

    // TOK-01: "All projects" only widens read, import and gate; say so while it is ticked.
    function initTokenAllProjectsNote() {
        const box = document.getElementById('tokenAllProjects');
        const note = document.getElementById('tokenAllProjectsNote');
        if (!box || !note) return;
        const sync = function () { note.classList.toggle('d-none', !box.checked); };
        box.addEventListener('change', sync);
        sync();
    }

    // --- Multi-User Picker Component Helper ---
    function initMultiUserPicker(opts) {
        if (!opts) return;
        const modal = typeof opts.modal === 'string' ? document.getElementById(opts.modal) : opts.modal;
        if (!modal) return;

        const filterInput = typeof opts.filterInput === 'string' ? document.getElementById(opts.filterInput) || modal.querySelector(opts.filterInput) : opts.filterInput;
        const clearFilterBtn = typeof opts.clearFilterBtn === 'string' ? document.getElementById(opts.clearFilterBtn) || modal.querySelector(opts.clearFilterBtn) : opts.clearFilterBtn;
        const listGroup = typeof opts.listGroup === 'string' ? document.getElementById(opts.listGroup) || modal.querySelector(opts.listGroup) : opts.listGroup;
        const emptyMsg = typeof opts.emptyMsg === 'string' ? document.getElementById(opts.emptyMsg) || modal.querySelector(opts.emptyMsg) : opts.emptyMsg;
        const chipContainer = typeof opts.chipContainer === 'string' ? document.getElementById(opts.chipContainer) || modal.querySelector(opts.chipContainer) : opts.chipContainer;
        const countBadge = typeof opts.countBadge === 'string' ? document.getElementById(opts.countBadge) || modal.querySelector(opts.countBadge) : opts.countBadge;
        const form = typeof opts.form === 'string' ? document.getElementById(opts.form) || modal.querySelector(opts.form) : opts.form || modal.querySelector('form');
        const errorMsg = typeof opts.errorMsg === 'string' ? document.getElementById(opts.errorMsg) || modal.querySelector(opts.errorMsg) : opts.errorMsg;
        const checkboxList = typeof opts.checkboxList === 'string' ? document.getElementById(opts.checkboxList) || modal.querySelector(opts.checkboxList) : opts.checkboxList;
        const checkboxClass = opts.checkboxClass || 'user-picker-checkbox';
        const rowClass = opts.rowClass || 'user-row';

        function updateSelection() {
            const checkboxes = modal.querySelectorAll('.' + checkboxClass);
            const selected = [];
            checkboxes.forEach(function (cb) {
                if (cb.checked) {
                    selected.push({ id: cb.value, name: cb.dataset.name });
                }
            });

            if (countBadge) countBadge.textContent = t('picker.selected', {n: selected.length});

            if (chipContainer) {
                if (selected.length > 0) {
                    chipContainer.classList.remove('d-none');
                    // Built with the DOM, never as markup: a value or name may come from another system (a Jira
                    // version name, INTG-06 A3) and hold quotes (SEC-082b M1).
                    chipContainer.replaceChildren(...selected.map(function (item) {
                        const chip = document.createElement('span');
                        chip.className = 'chip d-inline-flex align-items-center gap-1 py-0.5 px-2';
                        chip.style.fontSize = '11px';
                        const label = document.createElement('span');
                        label.textContent = item.name || '';
                        const remove = document.createElement('button');
                        remove.type = 'button';
                        remove.className = 'btn-close ms-1';
                        remove.style.fontSize = '0.5rem';
                        remove.dataset.removeUserId = item.id;
                        remove.setAttribute('aria-label', t('picker.remove'));
                        chip.append(label, remove);
                        return chip;
                    }));

                    if (errorMsg) errorMsg.classList.add('d-none');
                    if (checkboxList) checkboxList.classList.remove('border-danger');
                } else {
                    chipContainer.classList.add('d-none');
                    chipContainer.replaceChildren();
                }
            }
        }

        if (chipContainer) {
            chipContainer.addEventListener('click', function (e) {
                const btn = e.target.closest('[data-remove-user-id]');
                if (!btn) return;
                const uid = btn.getAttribute('data-remove-user-id');
                // Compared as a property, not through a `[value="..."]` selector: a value may hold a quote (INTG-06 A3).
                const cb = Array.from(modal.querySelectorAll('.' + checkboxClass)).find(function (box) { return box.value === uid; });
                if (cb) {
                    cb.checked = false;
                    updateSelection();
                }
            });
        }

        if (listGroup) {
            listGroup.addEventListener('change', function (e) {
                if (e.target.classList.contains(checkboxClass)) {
                    updateSelection();
                }
            });
        }

        if (filterInput) {
            function filterUsers() {
                const q = filterInput.value.trim().toLowerCase();
                const rows = listGroup ? listGroup.querySelectorAll('.' + rowClass) : [];
                let visibleCount = 0;
                rows.forEach(function (row) {
                    const match = !q || (row.dataset.label && row.dataset.label.indexOf(q) !== -1);
                    if (match) {
                        row.style.removeProperty('display');
                        visibleCount++;
                    } else {
                        row.style.setProperty('display', 'none', 'important');
                    }
                });
                if (emptyMsg) {
                    if (visibleCount === 0) emptyMsg.classList.remove('d-none');
                    else emptyMsg.classList.add('d-none');
                }
                if (clearFilterBtn) {
                    if (q.length > 0) clearFilterBtn.classList.remove('d-none');
                    else clearFilterBtn.classList.add('d-none');
                }
            }

            filterInput.addEventListener('input', filterUsers);

            if (clearFilterBtn) {
                clearFilterBtn.addEventListener('click', function () {
                    filterInput.value = '';
                    filterUsers();
                    filterInput.focus();
                });
            }
        }

        // requireSelection: false for a list where choosing none is valid (the issue tracker workflow list).
        if (form && opts.requireSelection !== false) {
            form.addEventListener('submit', function (e) {
                const checkedCount = modal.querySelectorAll('.' + checkboxClass + ':checked').length;
                if (checkedCount === 0) {
                    e.preventDefault();
                    if (errorMsg) errorMsg.classList.remove('d-none');
                    if (checkboxList) checkboxList.classList.add('border-danger');
                }
            });
        }

        modal.addEventListener('hidden.bs.modal', function () {
            if (filterInput) {
                filterInput.value = '';
                const rows = listGroup ? listGroup.querySelectorAll('.' + rowClass) : [];
                rows.forEach(function (row) { row.style.removeProperty('display'); });
                if (emptyMsg) emptyMsg.classList.add('d-none');
                if (clearFilterBtn) clearFilterBtn.classList.add('d-none');
            }
            const checkboxes = modal.querySelectorAll('.' + checkboxClass);
            checkboxes.forEach(function (cb) { cb.checked = false; });
            updateSelection();
            if (errorMsg) errorMsg.classList.add('d-none');
            if (checkboxList) checkboxList.classList.remove('border-danger');
        });
    }

    function initReferencesCollapse() {
        const shell = document.querySelector('[data-refs-shell]');
        if (!shell) return;

        const body = shell.querySelector('.refs-body');
        const footer = document.querySelector('[data-refs-footer]');
        const toggles = Array.from(document.querySelectorAll('[data-refs-toggle]'));
        const hint = document.querySelector('[data-refs-hint]');
        if (!body || toggles.length === 0) return;

        const clipped = body.scrollHeight > body.clientHeight + 4;
        if (!clipped) {
            // Fits under the cap: no control at all, no fade, nothing to explain.
            return;
        }

        shell.classList.add('is-clipped');
        toggles.forEach(function (btn) {
            btn.classList.remove('d-none');
            btn.classList.add('d-inline-flex');
        });
        if (footer) {
            footer.classList.remove('d-none');
            footer.classList.add('d-flex');
        }

        const sync = function () {
            const expanded = shell.classList.contains('is-expanded');
            toggles.forEach(function (btn) {
                btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
                const label = btn.querySelector('[data-refs-toggle-label]');
                if (label) label.textContent = expanded ? t('expand.show_less') : t('expand.show_all');
            });
            if (hint) {
                hint.textContent = expanded ? t('expand.notes_expanded') : t('expand.notes_collapsed');
            }
        };

        toggles.forEach(function (btn) {
            btn.addEventListener('click', function () {
                shell.classList.toggle('is-expanded');
                sync();
            });
        });
        sync();
    }

    function initDescriptionCollapse() {
        const shell = document.querySelector('[data-desc-shell]');
        if (!shell) return;

        const body = shell.querySelector('.desc-body');
        const footer = document.querySelector('[data-desc-footer]');
        const toggles = Array.from(document.querySelectorAll('[data-desc-toggle]'));
        const hint = document.querySelector('[data-desc-hint]');
        if (!body || toggles.length === 0) return;

        const clipped = body.scrollHeight > body.clientHeight + 4;
        if (!clipped) {
            // Fits under the cap: no control at all, no fade, nothing to explain.
            return;
        }

        shell.classList.add('is-clipped');
        toggles.forEach(function (btn) {
            btn.classList.remove('d-none');
            btn.classList.add('d-inline-flex');
        });
        if (footer) {
            footer.classList.remove('d-none');
            footer.classList.add('d-flex');
        }

        const sync = function () {
            const expanded = shell.classList.contains('is-expanded');
            toggles.forEach(function (btn) {
                btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
                const label = btn.querySelector('[data-desc-toggle-label]');
                if (label) label.textContent = expanded ? t('expand.show_less') : t('expand.show_more');
            });
            if (hint) {
                hint.textContent = expanded ? t('expand.description_expanded') : t('expand.description_collapsed');
            }
        };

        toggles.forEach(function (btn) {
            btn.addEventListener('click', function () {
                const wasExpanded = shell.classList.contains('is-expanded');
                shell.classList.toggle('is-expanded');
                sync();
                if (wasExpanded) {
                    const header = shell.closest('.card')?.querySelector('.card-header');
                    if (header) {
                        const rect = header.getBoundingClientRect();
                        if (rect.top < 60) {
                            header.scrollIntoView({ behavior: 'smooth', block: 'start' });
                        }
                    }
                }
            });
        });
        sync();
    }

    // --- Expose Globals for Backward Compatibility & Templates ---
    window.SecOps = {
        t,
        toggleSidebar,
        toggleTheme,
        syncThemeToggle,
        performGlobalSearch,
        renderSearchResults,
        setupSearchInput,
        loadActivityCenter,
        sortTable,
        toggleSelectAll,
        updateBulkState,
        clearSelection,
        selectAllMatching,
        quickSingleAction,
        submitBulkAction,
        submitBulkPayload,
        initSearchSelectPortals,
        initMultiUserPicker,
        initReferencesCollapse,
        initDescriptionCollapse,
        renderIcon,
        getSeverityBadge,
        escapeHtml
    };

    window.toggleSidebar = toggleSidebar;
    window.toggleTheme = toggleTheme;
    window.performGlobalSearch = performGlobalSearch;
    window.renderSearchResults = renderSearchResults;
    // --- Reusable Edit Modal Population ---
    function initEditModal(modalId, mapFn) {
        const modalEl = typeof modalId === 'string' ? document.getElementById(modalId) : modalId;
        if (!modalEl) return;

        modalEl.addEventListener('show.bs.modal', function (event) {
            const btn = event.relatedTarget;
            if (!btn) return;
            const d = btn.dataset;
            if (!d) return;

            if (typeof mapFn === 'function') {
                mapFn(d, modalEl, btn);
                return;
            }

            Object.keys(d).forEach(function (key) {
                const val = d[key];
                const snakeKey = key.replace(/([A-Z])/g, "_$1").toLowerCase();
                const candidates = [
                    '#edit_' + snakeKey,
                    '#edit_' + key,
                    '#' + snakeKey,
                    '#' + key,
                    `[name="${snakeKey}"]`,
                    `[name="${key}"]`
                ];
                let targetEl = null;
                for (let i = 0; i < candidates.length; i++) {
                    targetEl = modalEl.querySelector(candidates[i]);
                    if (targetEl) break;
                }

                if (targetEl) {
                    if (targetEl.type === 'checkbox') {
                        targetEl.checked = (val === '1' || val === 'true' || val === true);
                    } else {
                        targetEl.value = val;
                    }
                    targetEl.dispatchEvent(new Event('change', { bubbles: true }));
                }
            });
        });
    }

    function populateEditModalFromDataset(btn, modalId) {
        const modalEl = modalId ? document.getElementById(modalId) : document.querySelector('.modal.show') || document.querySelector('.modal');
        if (!modalEl || !btn || !btn.dataset) return;
        const d = btn.dataset;
        Object.keys(d).forEach(function (key) {
            const val = d[key];
            const snakeKey = key.replace(/([A-Z])/g, "_$1").toLowerCase();
            const candidates = [
                '#edit_' + snakeKey,
                '#edit_' + key,
                '#' + snakeKey,
                '#' + key,
                `[name="${snakeKey}"]`,
                `[name="${key}"]`
            ];
            let targetEl = null;
            for (let i = 0; i < candidates.length; i++) {
                targetEl = modalEl.querySelector(candidates[i]);
                if (targetEl) break;
            }
            if (targetEl) {
                if (targetEl.type === 'checkbox') {
                    targetEl.checked = (val === '1' || val === 'true' || val === true);
                } else {
                    targetEl.value = val;
                }
                targetEl.dispatchEvent(new Event('change', { bubbles: true }));
            }
        });
    }

    // Expose helpers globally
    window.toggleSidebar = toggleSidebar;
    window.toggleTheme = toggleTheme;
    window.setupSearchInput = setupSearchInput;
    window.loadActivityCenter = loadActivityCenter;
    window.sortTable = sortTable;
    window.toggleSelectAll = toggleSelectAll;
    window.updateBulkState = updateBulkState;
    window.clearSelection = clearSelection;
    window.selectAllMatching = selectAllMatching;
    window.quickSingleAction = quickSingleAction;
    window.submitBulkAction = submitBulkAction;
    window.submitBulkPayload = submitBulkPayload;
    window.getSeverityBadge = getSeverityBadge;
    window.escapeHtml = escapeHtml;
    window.initMultiUserPicker = initMultiUserPicker;
    window.initReferencesCollapse = initReferencesCollapse;
    window.initDescriptionCollapse = initDescriptionCollapse;
    window.initEditModal = initEditModal;
    window.populateEditModal = populateEditModalFromDataset;

    // --- DOM Ready Initialization ---
    document.addEventListener('DOMContentLoaded', () => {
        // Copyable ids (ui.copy_id). Delegated so chips rendered later work too.
        document.addEventListener('click', async (event) => {
            const chip = event.target.closest('[data-copy]');
            if (!chip) return;
            event.preventDefault();
            try {
                await navigator.clipboard.writeText(chip.dataset.copy);
                chip.classList.add('copied');
                setTimeout(() => chip.classList.remove('copied'), 1200);
            } catch (_) {
                // No clipboard (plain http, old Safari): select a text the person can copy by hand instead of
                // failing silently. A copy_id chip shows its value, so its own text is selected. A copy_line chip
                // shows words ("Copy as seed line") and keeps the value in data-copy: reveal its hidden value span
                // and select that.
                let target = chip;
                if (chip.hasAttribute('data-copy-line')) {
                    const valueSpan = chip.querySelector('.copy-line-value');
                    if (valueSpan) {
                        valueSpan.hidden = false;
                        chip.classList.add('copy-fallback');
                        target = valueSpan;
                    }
                }
                const range = document.createRange();
                range.selectNodeContents(target);
                const selection = window.getSelection();
                selection.removeAllRanges();
                selection.addRange(range);
            }
        });

        document.querySelectorAll('form[data-confirm-message]').forEach((form) => {
            form.addEventListener('submit', (event) => {
                if (!window.confirm(form.dataset.confirmMessage || 'Continue?')) {
                    event.preventDefault();
                }
            });
        });

        // A button can carry its own confirmation when only one of a form's
        // answers is destructive (the advisory triage form: agree closes the
        // finding, disagree does not).
        document.querySelectorAll('form:not([data-confirm-message])').forEach((form) => {
            if (!form.querySelector('button[data-confirm-message]')) return;
            form.addEventListener('submit', (event) => {
                const message = event.submitter && event.submitter.dataset.confirmMessage;
                if (message && !window.confirm(message)) {
                    event.preventDefault();
                }
            });
        });

        // 0. Theme toggle reflects the theme the pre-paint script picked
        syncThemeToggle(document.documentElement.getAttribute('data-bs-theme') || 'light');

        // 0b. Filter bars: mark the form dirty when a control changes.
        // Selects used to auto-submit while the text inputs waited for Apply,
        // even though filter_bar wraps them all in ONE form — so changing a
        // select silently applied whatever half-typed search was sitting in
        // the box. Apply is the single path now, so the pending state has to
        // be visible or the page just looks unresponsive.
        document.querySelectorAll('.filter-bar-card form').forEach(form => {
            if (!form.querySelector('[type="submit"]')) return;
            const markDirty = () => form.classList.add('filters-dirty');
            form.addEventListener('change', markDirty);
            form.addEventListener('input', markDirty);
            form.addEventListener('submit', () => form.classList.remove('filters-dirty'));
        });

        // 0c. Finding references & description: collapse when they overflow.
        // Whether the control is needed is measured, not counted: long URLs
        // wrap, so a ten-line field can occupy far more than ten lines.
        // Descriptions can also contain extensive traces or code blocks.
        initReferencesCollapse();
        initDescriptionCollapse();
        // Defined inside this IIFE, so it has to be called from inside it
        // too -- the scans block below the IIFE cannot see it, and calling
        // it there threw a ReferenceError that also killed every handler
        // registered after it in that block.

        // 1. Sidebar link click on mobile
        document.querySelectorAll('.sidebar .nav-item').forEach(item => {
            item.addEventListener('click', () => {
                if (window.innerWidth <= 1024) {
                    toggleSidebar();
                }
            });
        });

        // 2. Global search inputs
        const globalInput = document.getElementById('globalSearchInput');
        const globalResults = document.getElementById('globalSearchResults');
        if (globalInput && globalResults) {
            setupSearchInput(globalInput, globalResults, true);
            document.addEventListener('click', (e) => {
                if (!globalInput.contains(e.target) && !globalResults.contains(e.target)) {
                    globalResults.style.display = 'none';
                }
            });
        }

        // 3. Command palette modal search input & keyboard shortcut
        const cmdInput = document.getElementById('cmdSearchInput');
        const cmdResults = document.getElementById('cmdResults');
        if (cmdInput && cmdResults) {
            setupSearchInput(cmdInput, cmdResults, false);
        }

        const cmdModalEl = document.getElementById('cmdPaletteModal');
        if (cmdModalEl) {
            cmdModalEl.addEventListener('shown.bs.modal', () => {
                if (cmdInput) cmdInput.focus();
            });
        }

        document.addEventListener('keydown', (e) => {
            if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
                e.preventDefault();
                if (cmdModalEl) {
                    const modal = bootstrap.Modal.getOrCreateInstance(cmdModalEl);
                    modal.show();
                }
            } else if (e.key === 'Escape') {
                clearSelection();
            }
        });

        // 4. Changelog modal lazy-loader
        const changelogModal = document.getElementById('changelogModal');
        if (changelogModal) {
            changelogModal.addEventListener('show.bs.modal', function () {
                const contentDiv = document.getElementById('changelogContent');
                if (contentDiv && !contentDiv.dataset.loaded) {
                    fetch('/changelog?partial=true')
                        .then(response => {
                            if (!response.ok) throw new Error('HTTP ' + response.status);
                            return response.text();
                        })
                        .then(html => {
                            contentDiv.innerHTML = html;
                            contentDiv.dataset.loaded = 'true';
                        })
                        .catch(err => {
                            console.error('Failed to load changelog:', err);
                            contentDiv.innerHTML = '<div class="text-center py-4 text-danger"><p class="mb-2">' + escapeHtml(t('changelog.load_failed')) + '</p><a href="/changelog" class="btn btn-sm btn-outline-primary">' + escapeHtml(t('changelog.open_page')) + '</a></div>';
                        });
                }
            });
        }

        // 4b. Generic lazy-loaded modal panels (data-lazy-src on the modal,
        //     data-lazy-content on the element the fragment lands in). Fetched
        //     on every open rather than cached: a grant or revoke reloads the
        //     whole page, so a cached panel could only ever be stale.
        document.querySelectorAll('.modal[data-lazy-src]').forEach(function (modalEl) {
            modalEl.addEventListener('show.bs.modal', function () {
                const target = modalEl.querySelector('[data-lazy-content]');
                const src = modalEl.dataset.lazySrc;
                if (!target || !src) return;

                fetch(src, { headers: { 'X-Requested-With': 'XMLHttpRequest' } })
                    .then(function (response) {
                        if (!response.ok) throw new Error('HTTP ' + response.status);
                        return response.text();
                    })
                    .then(function (html) {
                        target.innerHTML = html;
                        // The user picker binds its handlers at load time, so a
                        // fragment injected afterwards has to be wired up here.
                        initMultiUserPicker({
                            modal: target.querySelector('#grantUserInline'),
                            filterInput: '#userFilterInput',
                            clearFilterBtn: '#clearUserFilterBtn',
                            listGroup: '#userListGroup',
                            emptyMsg: '#userListEmpty',
                            chipContainer: '#selectedUserChips',
                            countBadge: '#selectedUserCount',
                            form: '#grantUserForm',
                            errorMsg: '#userSelectError',
                            checkboxList: '#userCheckboxList',
                            checkboxClass: 'user-picker-checkbox',
                            rowClass: 'user-row'
                        });
                    })
                    .catch(function (err) {
                        console.error('Failed to load modal content:', err);
                        target.innerHTML = '<div class="text-center py-4 text-danger">' + escapeHtml(t('panel.load_failed')) + ' <a href="' + src.split('?')[0] + '">' + escapeHtml(t('panel.open_full_page')) + '</a></div>';
                    });
            });
        });

        // 5. Activity center auto-refresh
        if (document.getElementById('activityCenterDrawer')) {
            loadActivityCenter();
            setInterval(loadActivityCenter, 60000);
        }

        // 6. Table sorting buttons
        initTableSorting();

        // 7. Search select dropdown portals
        initSearchSelectPortals();

        // 8. Multi-user pickers
        initMultiUserPicker({
            modal: 'addUserModal',
            filterInput: 'userFilterInput',
            clearFilterBtn: 'clearUserFilterBtn',
            listGroup: 'userListGroup',
            emptyMsg: 'userListEmpty',
            chipContainer: 'selectedUserChips',
            countBadge: 'selectedUserCount',
            form: 'grantUserForm',
            errorMsg: 'userSelectError',
            checkboxList: 'userCheckboxList',
            checkboxClass: 'user-picker-checkbox',
            rowClass: 'user-row'
        });

        // TOK-01 / SELECTOR-STD-01 P2: the token form's Products and Projects are `ui.scope_select` (initScopeSelect).
        initTokenAllProjectsNote();

        initMultiUserPicker({
            modal: 'addMemberModal',
            filterInput: 'teamMemberFilterInput',
            clearFilterBtn: 'clearTeamMemberFilterBtn',
            listGroup: 'teamMemberListGroup',
            emptyMsg: 'teamMemberListEmpty',
            chipContainer: 'selectedTeamMemberChips',
            countBadge: 'selectedTeamMemberCount',
            form: 'teamMemberForm',
            errorMsg: 'teamMemberSelectError',
            checkboxList: 'teamMemberCheckboxList',
            checkboxClass: 'team-user-checkbox',
            rowClass: 'team-user-row'
        });

        // 9. (was: select filters in the team grant modals; those are `ui.scope_select` now, SELECTOR-STD-01 P6)

        // 10. Edit Modals
        // KC-01: the users page's one reset confirmation, aimed at the row whose button opened it.
        initEditModal('resetPasswordModal', function(d, modalEl) {
            const form = modalEl.querySelector('[data-reset-password-form]');
            if (form && d.resetUrl) form.setAttribute('action', d.resetUrl);
            const label = modalEl.querySelector('[data-reset-user-label]');
            if (label) label.textContent = d.userLabel || '';
            const otp = modalEl.querySelector('#resetPasswordOtp');
            if (otp) otp.checked = false;
        });
        // KC-01: a temporary password is in this POST response only. Swap the history entry for the plain users
        // page, so a reload or Back asks the server again (and gets the page without it) instead of resubmitting.
        const oneTimeCredential = document.querySelector('[data-one-time-credential]');
        if (oneTimeCredential && oneTimeCredential.dataset.replaceUrl && window.history.replaceState) {
            window.history.replaceState(null, '', oneTimeCredential.dataset.replaceUrl);
        }

        initEditModal('editProductModal', function(d, modalEl) {
            if (modalEl.querySelector('#edit_prod_id')) modalEl.querySelector('#edit_prod_id').value = d.id || '';
            if (modalEl.querySelector('#edit_prod_name')) modalEl.querySelector('#edit_prod_name').value = d.name || '';
            if (modalEl.querySelector('#edit_prod_desc')) modalEl.querySelector('#edit_prod_desc').value = d.desc || '';
            // SELECTOR-STD-01: a Project the person may move gets the Product picker (a `ui.scope_select`, told through its
            // own event so the suggestion box follows); any other gets the read-only Product, posted unchanged.
            const productSelect = modalEl.querySelector('#edit_prod_type');
            const productMove = modalEl.querySelector('[data-edit-product-move]');
            const productFixed = modalEl.querySelector('[data-edit-product-fixed]');
            const mayMove = !!productSelect && d.mayMove === '1';
            if (productSelect) {
                productSelect.disabled = !mayMove;
                if (mayMove) {
                    productSelect.value = d.type || '';
                    productSelect.dispatchEvent(new CustomEvent('scope-select:set', {detail: {value: d.type || ''}}));
                }
            }
            if (productMove) productMove.hidden = !mayMove;
            if (productFixed) {
                productFixed.hidden = mayMove;
                const keep = productFixed.querySelector('[data-edit-product-keep]');
                if (keep) { keep.value = d.type || ''; keep.disabled = mayMove; }
                const label = productFixed.querySelector('[data-edit-product-name]');
                if (label) label.textContent = d.typeName || label.dataset.noneLabel || '';
            }
            if (modalEl.querySelector('#edit_dedup_enabled')) modalEl.querySelector('#edit_dedup_enabled').checked = (d.dedup === '1');
            if (modalEl.querySelector('#edit_dedup_scope')) modalEl.querySelector('#edit_dedup_scope').value = d.dedupScope || 'environment';
            if (modalEl.querySelector('#edit_ai_review')) modalEl.querySelector('#edit_ai_review').value = d.aireview !== undefined ? d.aireview : '';
            if (modalEl.querySelector('#edit_criticality')) modalEl.querySelector('#edit_criticality').value = d.criticality || 'none';
            if (modalEl.querySelector('#edit_user_records')) modalEl.querySelector('#edit_user_records').value = d.userRecords || '';
            if (modalEl.querySelector('#edit_revenue')) modalEl.querySelector('#edit_revenue').value = d.revenue || '';
            if (modalEl.querySelector('#edit_external_audience')) modalEl.querySelector('#edit_external_audience').value = d.ext || '0';
            if (modalEl.querySelector('#edit_internet_accessible')) modalEl.querySelector('#edit_internet_accessible').value = d.net || '0';
            if (modalEl.querySelector('#edit_grading_enabled')) modalEl.querySelector('#edit_grading_enabled').value = d.grading || '1';
        });

        initEditModal('editProjectModal', function(d, modalEl) {
            if (modalEl.querySelector('#edit_proj_id')) modalEl.querySelector('#edit_proj_id').value = d.id || '';
            if (modalEl.querySelector('#edit_proj_name')) modalEl.querySelector('#edit_proj_name').value = d.name || '';
            if (modalEl.querySelector('#edit_proj_desc')) modalEl.querySelector('#edit_proj_desc').value = d.desc || '';
            if (modalEl.querySelector('#edit_proj_scm')) modalEl.querySelector('#edit_proj_scm').value = d.scm || '';
            if (modalEl.querySelector('#edit_ai_review')) modalEl.querySelector('#edit_ai_review').value = d.aireview !== undefined ? d.aireview : '';
        });

        initEditModal('editEnvModal', function(d, modalEl) {
            if (modalEl.querySelector('#edit_env_id')) modalEl.querySelector('#edit_env_id').value = d.id || '';
            if (modalEl.querySelector('#edit_env_name')) modalEl.querySelector('#edit_env_name').value = d.name || '';
            // A stored value the form does not offer (an old row) is shown as it is, as an extra option, so saving
            // the row unchanged sends it back; the server accepts an unoffered value only when it is the row's own.
            const setSelect = function(select, value) {
                if (!select) return;
                select.querySelectorAll('option[data-stored]').forEach(function(o) { o.remove(); });
                select.value = value;
                if (select.value !== value) {
                    const extra = document.createElement('option');
                    extra.value = value;
                    extra.textContent = value;
                    extra.setAttribute('data-stored', '1');
                    select.appendChild(extra);
                    select.value = value;
                }
            };
            setSelect(modalEl.querySelector('#edit_env_type'), d.type || 'ci_cd');
            setSelect(modalEl.querySelector('#edit_env_status'), d.status || 'active');
            if (modalEl.querySelector('#edit_env_desc')) modalEl.querySelector('#edit_env_desc').value = d.desc || '';
            const scmInput = modalEl.querySelector('#edit_env_scm_uri');
            if (scmInput) {
                scmInput.value = d.scm || '';
                // SEC-14: an address on a host with a connection is the Project owner's to change; the server refuses
                // it anyway, the field only says so before the form is sent. The value stays visible and is sent.
                const locked = d.scmLocked === '1';
                scmInput.readOnly = locked;
                scmInput.style.backgroundColor = locked ? 'var(--sunken)' : '';
                if (locked) scmInput.setAttribute('aria-describedby', 'edit_env_scm_locked_hint');
                else scmInput.removeAttribute('aria-describedby');
                const hint = modalEl.querySelector('#edit_env_scm_locked_hint');
                if (hint) hint.hidden = !locked;
            }
            if (modalEl.querySelector('#edit_env_ai_review')) modalEl.querySelector('#edit_env_ai_review').value = d.aireview !== undefined ? d.aireview : '';
            let div = modalEl.querySelector('#edit_scope_div');
            if (div) {
                if (d.type === 'pentest') {
                    div.classList.remove('d-none');
                    if (modalEl.querySelector('#edit_env_start')) modalEl.querySelector('#edit_env_start').value = d.start || '';
                    if (modalEl.querySelector('#edit_env_end')) modalEl.querySelector('#edit_env_end').value = d.end || '';
                } else {
                    div.classList.add('d-none');
                }
            }
        });

        // SAST-05: "Request the same acceptance" fills the risk-acceptance request from an earlier finding on the
        // same code line. Only the form is filled; the request still goes through the normal approval.
        initEditModal('advancedRiskAcceptanceModal', function(d, modalEl) {
            if (d.raPrefill !== '1') return;
            const set = (name, value) => {
                const el = modalEl.querySelector(`[name="${name}"]`);
                if (el) el.value = value || '';
            };
            set('justification', d.justification);
            set('security_recommendation', d.securityRecommendation);
            const permanent = modalEl.querySelector('#findingRaPermanentCheck');
            if (permanent) {
                permanent.checked = d.permanent === '1';
                permanent.dispatchEvent(new Event('change'));
            }
            if (d.permanent !== '1') set('expiration_date', d.expirationDate);
        });
        initEditModal('editFindingModal', function(d, modalEl) {
            if (modalEl.querySelector('#edit_finding_id')) modalEl.querySelector('#edit_finding_id').value = d.id || '';
            if (modalEl.querySelector('#edit_finding_title')) modalEl.querySelector('#edit_finding_title').value = d.title || '';
            if (modalEl.querySelector('#edit_finding_severity')) modalEl.querySelector('#edit_finding_severity').value = d.severity || 'Medium';
            if (modalEl.querySelector('#edit_finding_desc')) modalEl.querySelector('#edit_finding_desc').value = d.desc || '';
            if (modalEl.querySelector('#edit_finding_mit')) modalEl.querySelector('#edit_finding_mit').value = d.mit || '';
            if (modalEl.querySelector('#edit_finding_comp_name')) modalEl.querySelector('#edit_finding_comp_name').value = d.compName || '';
            if (modalEl.querySelector('#edit_finding_comp_ver')) modalEl.querySelector('#edit_finding_comp_ver').value = d.compVer || '';
            if (modalEl.querySelector('#edit_finding_active')) modalEl.querySelector('#edit_finding_active').value = d.active !== undefined ? d.active : '1';
        });

        initEditModal('editRuleModal', function(d, modalEl) {
            if (modalEl.querySelector('#edit_rule_id')) modalEl.querySelector('#edit_rule_id').value = d.id || '';
            if (modalEl.querySelector('#edit_rule_name')) modalEl.querySelector('#edit_rule_name').value = d.name || '';
            if (modalEl.querySelector('#edit_rule_target_type')) modalEl.querySelector('#edit_rule_target_type').value = d.type || 'global';
            if (modalEl.querySelector('#edit_rule_cve')) modalEl.querySelector('#edit_rule_cve').value = d.cve || '';
            if (modalEl.querySelector('#edit_rule_comp_name')) modalEl.querySelector('#edit_rule_comp_name').value = d.compName || '';
            if (modalEl.querySelector('#edit_rule_max_severity')) modalEl.querySelector('#edit_rule_max_severity').value = d.maxSev || '';
            if (modalEl.querySelector('#edit_rule_max_risk_level')) modalEl.querySelector('#edit_rule_max_risk_level').value = d.maxRiskLevel || '';
            if (modalEl.querySelector('#edit_rule_active')) modalEl.querySelector('#edit_rule_active').value = d.active !== undefined ? d.active : '1';
            if (typeof toggleTarget === 'function') {
                toggleTarget(d.type, 'edit_target_div', 'edit_rule_target_id', d.targetId);
            }
        });

        // CPE-02 part 14: the package-to-CPE mapping edit dialog, filled from the row whose button opened it.
        initCpeMappingEditModal('cpeMappingEditModal');
    });

    // The dialog edits the evidence URL and the note of one mapping; the form posts to that mapping's own URL. Values
    // are set as properties, never as markup, so nothing stored is parsed as HTML.
    function initCpeMappingEditModal(modalId) {
        initEditModal(modalId, function(d, modalEl) {
            const form = modalEl.querySelector('[data-cpe-mapping-edit-form]');
            if (form && d.updateUrl) form.setAttribute('action', d.updateUrl);
            const label = modalEl.querySelector('[data-cpe-mapping-label]');
            if (label) label.textContent = d.mappingLabel || '';
            const evidence = modalEl.querySelector('[name="evidence_url"]');
            if (evidence) evidence.value = d.evidenceUrl || '';
            const note = modalEl.querySelector('[name="note"]');
            if (note) note.value = d.note || '';
        });
    }
    window.initCpeMappingEditModal = initCpeMappingEditModal;
})();

// Code below runs outside the IIFE above; it reads messages through the same catalog (I18N-06).
function secopsT(key, params) {
    return (window.SecOps && window.SecOps.t) ? window.SecOps.t(key, params) : key;
}

// Audit Log: one accessible modal, populated from server-rendered inert
// templates. Text stays text throughout; audit detail is never parsed as HTML.
function initAuditDetailModal() {
    const auditModal = document.querySelector('#auditDetailModal');
    if (!auditModal) return;
    const title = auditModal.querySelector('[data-audit-detail-modal-title]');
    const body = auditModal.querySelector('[data-audit-detail-body]');
    document.querySelectorAll('[data-audit-detail-template]').forEach(button => {
        button.addEventListener('click', () => {
            const template = document.getElementById(button.dataset.auditDetailTemplate);
            if (!template || !body) return;
            body.replaceChildren(template.content.cloneNode(true));
            if (title) title.textContent = button.dataset.auditDetailTitle || 'Audit event';
        });
    });
    auditModal.addEventListener('hidden.bs.modal', () => {
        if (body) body.replaceChildren();
    });
}
document.addEventListener('DOMContentLoaded', initAuditDetailModal);

// SCANCFG-01 phase 4: the "Use saved definition" picker of the run form and the schedule form. A chosen definition
// replaces the scanner, the scope and the rulesets (the server ignores them beside it), so those blocks
// (`[data-definition-override]`) are hidden, not disabled: they keep their own state for when the choice is cleared.
// The definition's one-line summary (written by the server, set as text) says what it will run with, and a Trivy Image
// definition shows the image field the run still needs.
function initDefinitionPicker(root = document) {
    root.querySelectorAll('select[data-definition-select]').forEach(select => {
        const summary = document.querySelector('[data-definition-summary]');
        const imageTarget = document.querySelector('[data-image-scan-target]');
        const apply = () => {
            const option = select.selectedOptions[0];
            const active = select.value !== '';
            document.querySelectorAll('[data-definition-override]').forEach(node => { node.hidden = active; });
            if (summary) {
                summary.textContent = active ? (option.dataset.summary || '') : '';
                summary.hidden = !active || !summary.textContent;
            }
            // DAST-20-C: an active DAST definition's red line (the server wrote the sentence into data-warning).
            const warning = document.querySelector('[data-definition-warning]');
            if (warning) {
                warning.textContent = active ? (option.dataset.warning || '') : '';
                warning.hidden = !warning.textContent;
            }
            if (imageTarget) {
                if (active) {
                    imageTarget.hidden = option.dataset.scanner !== 'Trivy Image';
                    const input = imageTarget.querySelector('input[name="image_ref"]');
                    if (input) input.disabled = imageTarget.hidden;
                } else {
                    // Hand the image field back to the scanner radios' own rule.
                    const checked = document.querySelector('input[name="scanner"]:checked');
                    if (checked) checked.dispatchEvent(new Event('change', { bubbles: true }));
                }
            }
        };
        select.addEventListener('change', apply);
        // After the run form's own scanner initialiser (registered below), which sets the image field from the radios.
        setTimeout(apply, 0);
    });
}
document.addEventListener('DOMContentLoaded', () => initDefinitionPicker());

// SCANCFG-03: the Run scan form's "Keep these settings". The name follows the scanner, the scope and the branch until
// the person types one (the same rule as services/scan_definition_runs.suggest_name); "Run on a schedule" needs "Save
// as a definition", so ticking it ticks that too and clearing that clears it; the submit buttons follow: "Run now",
// "Run now and save", and "Save only" while a definition is to be saved. The weekday matters for a weekly cadence only.
function initKeepSettings(root = document) {
    const section = root.querySelector('[data-keep-settings]');
    if (!section) return;
    const saveDefinition = section.querySelector('[data-keep-save-definition]');
    const saveSchedule = section.querySelector('[data-keep-save-schedule]');
    const name = section.querySelector('[data-keep-definition-name]');
    const cadence = section.querySelector('[data-keep-cadence]');
    const weekday = section.querySelector('[data-keep-weekday]');
    const runButton = document.querySelector('[data-keep-run-button]');
    const runLabel = runButton ? runButton.querySelector('[data-keep-run-label]') : null;
    const saveOnly = document.querySelector('[data-keep-save-only]');
    let typed = name ? name.hasAttribute('data-keep-name-typed') : false;
    const suggest = () => {
        const scanner = document.querySelector('input[name="scanner"]:checked')?.value || 'scan';
        const scope = (document.querySelector('#scopeInput')?.value || '').split(/[,\n]/).map(s => s.trim()).filter(Boolean);
        let ref = (document.querySelector('#refInput')?.value || '').trim();
        if (ref.startsWith('refs/heads/')) ref = ref.slice('refs/heads/'.length);
        const parts = [scanner, ...scope];
        if (ref) parts.push(ref);
        let text = parts.join('-').replace(/\//g, '-').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/-{2,}/g, '-');
        text = text.replace(/^[-._]+|[-._]+$/g, '').toLowerCase().slice(0, 80).replace(/[-._]+$/, '');
        return text || 'scan';
    };
    const sync = () => {
        if (saveSchedule && saveDefinition && saveSchedule.checked && !saveDefinition.checked) saveDefinition.checked = true;
        // A saved definition picked above replaces the section (it is hidden): nothing new is saved then.
        const picked = document.querySelector('select[data-definition-select]')?.value || '';
        const saving = !picked && !!saveDefinition && saveDefinition.checked;
        if (name) {
            name.disabled = !saving;
            if (!typed) name.value = suggest();
        }
        if (weekday && cadence) weekday.disabled = cadence.value !== 'weekly';
        if (runLabel && runButton) runLabel.textContent = saving ? runButton.dataset.labelRunSave : runButton.dataset.labelRun;
        if (saveOnly) saveOnly.hidden = !saving;
    };
    name?.addEventListener('input', () => { typed = name.value.trim() !== ''; });
    saveDefinition?.addEventListener('change', () => {
        if (!saveDefinition.checked && saveSchedule) saveSchedule.checked = false;
        sync();
    });
    saveSchedule?.addEventListener('change', sync);
    cadence?.addEventListener('change', sync);
    ['#refInput', '#scopeInput'].forEach(selector => document.querySelector(selector)?.addEventListener('input', sync));
    document.querySelectorAll('input[name="scanner"]').forEach(input => input.addEventListener('change', sync));
    document.querySelector('select[data-definition-select]')?.addEventListener('change', sync);
    sync();
}
document.addEventListener('DOMContentLoaded', () => initKeepSettings());

// SCANCFG-03: the schedule form's two ways to name what runs: a saved definition, or the settings typed below saved
// as a new one. Only the chosen half is shown and posted.
function initScheduleDefinitionMode(root = document) {
    const radios = root.querySelectorAll('input[name="definition_mode"]');
    if (!radios.length) return;
    const apply = () => {
        const mode = root.querySelector('input[name="definition_mode"]:checked')?.value || 'existing';
        root.querySelectorAll('[data-schedule-mode]').forEach(block => {
            const active = block.dataset.scheduleMode === mode;
            block.hidden = !active;
            block.querySelectorAll('input, select, textarea').forEach(input => { input.disabled = !active; });
        });
    };
    radios.forEach(radio => radio.addEventListener('change', apply));
    apply();
}
document.addEventListener('DOMContentLoaded', () => initScheduleDefinitionMode());

// MS-07C-SEL: the registry host of a container image reference, by Docker's reference rule, as
// services/manual_scan_service.image_registry_host reads it: the first path component when it holds a `.` or a `:` or
// is `localhost`, else Docker Hub; the three Docker Hub names read as `docker.io`; '' when the host is not plain.
function registryHostOf(imageRef) {
    const name = String(imageRef || '').trim().split('@')[0];
    if (!name) return '';
    const slash = name.indexOf('/');
    if (slash < 0) return 'docker.io';
    const first = name.slice(0, slash);
    if (!(first.includes('.') || first.includes(':') || first.toLowerCase() === 'localhost')) return 'docker.io';
    let host = first.toLowerCase();
    if (host.endsWith('.')) host = host.slice(0, -1);
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[0-9]{1,5})?$/.test(host)) return '';
    return ['docker.io', 'index.docker.io', 'registry-1.docker.io'].includes(host) ? 'docker.io' : host;
}

// MS-07C-SEL: the Run scan form's "Registry login". The server draws every login this Project may use (name and host)
// and the hosts that have a login but none for it; this keeps the ones of the image's host, chooses the only one,
// asks for a choice among several (the select is then required), or says the registry has a login but not for this
// Project. When the choice is hidden, the select is disabled, so nothing is sent and the server decides; it checks a
// choice again in any case. A definition that keeps its own login hides the choice.
function initRegistryLogin(root = document) {
    const box = root.querySelector('[data-registry-login]');
    if (!box || box.hasAttribute('data-registry-login-fixed')) return;
    const target = box.closest('[data-image-scan-target]');
    const input = target ? target.querySelector('input[name="image_ref"]') : null;
    const choice = box.querySelector('[data-registry-login-choice]');
    const select = box.querySelector('select[data-registry-login-select]');
    const several = box.querySelector('[data-registry-login-several]');
    const blocked = box.querySelector('[data-registry-login-blocked]');
    const placeholder = select ? select.querySelector('[data-registry-login-placeholder]') : null;
    const blockedHosts = (box.dataset.blockedHosts || '').split(' ').filter(Boolean);
    if (!input || !select || !choice) return;
    const profileOptions = [...select.options].filter(option => option.dataset.host !== undefined);
    const noneOption = select.querySelector('[data-registry-login-none]');
    const definitionKeepsLogin = () => {
        const picker = document.querySelector('select[data-definition-select]');
        const option = picker ? picker.selectedOptions[0] : null;
        return Boolean(picker && picker.value && option && option.hasAttribute('data-keeps-registry-login'));
    };
    let lastHost = null;
    const sync = () => {
        const host = registryHostOf(input.value);
        const off = input.disabled || target.hidden || definitionKeepsLogin();
        const mine = profileOptions.filter(option => option.dataset.host === host);
        // The select holds only this host's logins (Safari draws a hidden <option> anyway), the placeholder only when
        // there is a choice to make, and "No login" always.
        const chosen = select.value;
        select.replaceChildren(...[...(mine.length > 1 && placeholder ? [placeholder] : []), ...mine, noneOption]
            .filter(Boolean));
        if ([...select.options].some(option => option.value === chosen)) select.value = chosen;
        const showChoice = !off && host !== '' && mine.length > 0;
        choice.hidden = !showChoice;
        select.disabled = !showChoice;
        select.required = showChoice && mine.length > 1;
        if (several) several.hidden = !(showChoice && mine.length > 1);
        if (blocked) blocked.hidden = off || host === '' || mine.length > 0 || !blockedHosts.includes(host);
        if (host !== lastHost) {
            // A new host: its only login is chosen; among several none is, until the person picks one. The choice the
            // page was opened with (a Check, a refused run) is kept when it fits the host.
            const current = select.selectedOptions[0];
            const fits = current && select.value !== ''
                && (current.dataset.host === host || current.hasAttribute('data-registry-login-none'));
            if (!(lastHost === null && fits)) select.value = mine.length === 1 ? mine[0].value : '';
            lastHost = host;
        }
    };
    const later = () => setTimeout(sync, 0);
    input.addEventListener('input', sync);
    input.addEventListener('change', sync);
    document.querySelectorAll('input[name="scanner"]').forEach(radio => radio.addEventListener('change', later));
    document.querySelector('select[data-definition-select]')?.addEventListener('change', later);
    later();
}
document.addEventListener('DOMContentLoaded', () => initRegistryLogin());

// MS-07C-SEL: the image registry profile form's "Which Projects may use this login": the Product and Project lists
// (`ui.scope_select`) show only while "Only the Products and Projects below" is chosen, and the
// whole block only for a Container image registry (OCI) profile.
function initRegistryBindings(root = document) {
    root.querySelectorAll('[data-registry-bindings]').forEach(box => {
        if (box.dataset.bindingsReady) return;
        box.dataset.bindingsReady = '1';
        const lists = box.querySelector('[data-registry-binding-lists]');
        const syncScope = () => {
            const bound = box.querySelector('input[name="bound_only"][value="1"]');
            if (lists) lists.hidden = !(bound && bound.checked);
        };
        box.querySelectorAll('input[name="bound_only"]').forEach(radio => radio.addEventListener('change', syncScope));
        syncScope();
        // The Product and Project lists are `ui.scope_select` (initScopeSelect), SELECTOR-STD-01 P2.
    });
    root.querySelectorAll('select[name="ecosystem"]').forEach(select => {
        const form = select.closest('form');
        if (!form) return;
        const apply = () => {
            form.querySelectorAll('[data-oci-only]').forEach(node => { node.hidden = select.value !== 'oci'; });
        };
        select.addEventListener('change', apply);
        apply();
    });
}
document.addEventListener('DOMContentLoaded', () => initRegistryBindings());

// Scans: preserve cancellation input while keeping runner progress current.
document.addEventListener('DOMContentLoaded', () => {
    const project = document.querySelector('[data-schedule-project]');
    if (project) {
        project.addEventListener('change', () => {
            if (!project.value) return;
            const url = new URL(project.dataset.scheduleUrl, window.location.origin);
            url.searchParams.set('project_id', project.value);
            window.location.assign(url);
        });
    }
    const cadence = document.querySelector('#scheduleCadence');
    const weekday = document.querySelector('#scheduleWeekday');
    const syncCadence = () => {
        if (!cadence || !weekday) return;
        weekday.disabled = cadence.value !== 'weekly';
    };
    cadence?.addEventListener('change', syncCadence);
    syncCadence();

    // The run form's ref is the person's own choice (no prefill); its script lives in manual_scans/run_scan.html.
    const imageTarget = document.querySelector('[data-image-scan-target]');
    const semgrepRulesets = document.querySelector('[data-semgrep-rulesets]');
    const syncScannerOptions = () => {
        const scanner = document.querySelector('input[name="scanner"]:checked');
        // SCANCFG-03: a Trivy Image definition opened with "Run now" fixes the image field open (no scanner radios).
        if (imageTarget && !imageTarget.hasAttribute('data-image-target-fixed')) {
            imageTarget.hidden = scanner?.value !== 'Trivy Image';
            const input = imageTarget.querySelector('input[name="image_ref"]');
            if (input) input.disabled = imageTarget.hidden;
        }
        if (semgrepRulesets) {
            const inactive = scanner?.value !== 'Semgrep';
            semgrepRulesets.classList.toggle('opacity-50', inactive);
            semgrepRulesets.setAttribute('aria-disabled', String(inactive));
            semgrepRulesets.querySelectorAll('input').forEach(input => {
                input.disabled = inactive;
            });
            const hint = semgrepRulesets.querySelector('[data-semgrep-rulesets-hint]');
            if (hint) hint.hidden = !inactive;
        }
    };
    document.querySelectorAll('input[name="scanner"]').forEach(input => {
        input.addEventListener('change', syncScannerOptions);
    });
    syncScannerOptions();

    // data-scan-confirm is the original, scans-only attribute; data-confirm-submit
    // is the general one. Both hang the confirm off the submit button's own form,
    // which is what keeps these out of inline onsubmit= handlers.
    document.querySelectorAll('[data-scan-confirm], [data-confirm-submit]').forEach(button => {
        const message = button.dataset.scanConfirm || button.dataset.confirmSubmit;
        const form = button.closest('form');
        if (!form || !message) return;
        form.addEventListener('submit', event => {
            if (!window.confirm(message)) event.preventDefault();
        });
    });
});


// The scan page's status and log pollers moved to static/js/scan_detail.js (SCAN-DETAIL-01).

// Focus after a dialog closes (FDI-07 B1), one rule for every modal. Bootstrap hands focus back to the button that
// opened a dialog; a dialog opened from script (the what's-new window) has no such button, and in WebKit focus then
// stayed on <body>, where Tab and Option+Tab did nothing until a reload. The opener is recorded when the dialog
// opens; when it has closed and focus is on <body> or still inside it, focus returns to the opener if it is still on
// the page and visible, otherwise to the page's first heading (or <main>).
function initModalFocusReturn() {
    const openers = new WeakMap();
    const usable = (el) => el && el.isConnected && el !== document.body && el.getClientRects().length > 0
        && !el.closest('.modal:not(.show)') && !el.closest('[inert]');
    document.addEventListener('show.bs.modal', (event) => {
        const from = event.relatedTarget || document.activeElement;
        if (usable(from) && !event.target.contains(from)) openers.set(event.target, from);
    });
    document.addEventListener('hidden.bs.modal', (event) => {
        const dialog = event.target;
        const active = document.activeElement;
        // A handler (Bootstrap's own, or a page's) that already put focus somewhere sensible wins.
        if (active && active !== document.body && !dialog.contains(active)) return;
        const opener = openers.get(dialog);
        openers.delete(dialog);
        if (usable(opener)) { opener.focus(); return; }
        const main = document.querySelector('main');
        const target = main?.querySelector('h1, h2') || main;
        if (!target) return;
        if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
        target.focus({ preventScroll: true });
    });
}
initModalFocusReturn();

// What's new window (WN-01). The server marks a full page with an empty placeholder when the user has
// something pending; this fetches the window fragment, inserts it and wires it. "Close" is Bootstrap's own
// dismiss, "Don't show again" records the release. Any failure stays silent: the page is the user's work.
async function initWhatsNew(root = document) {
    const placeholder = root.querySelector('[data-whats-new-src]');
    if (!placeholder || !window.bootstrap) return;
    let html;
    try {
        const resp = await fetch(placeholder.dataset.whatsNewSrc, {
            credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
        if (resp.status !== 200) return;
        html = await resp.text();
    } catch (err) {
        console.warn("What's new window not loaded", err);
        return;
    }
    placeholder.insertAdjacentHTML('afterend', html);
    const el = document.querySelector('[data-whats-new]');
    if (!el) return;
    const modal = window.bootstrap.Modal.getOrCreateInstance(el);
    const dismissUrl = el.querySelector('[data-dismiss-url]')?.dataset.dismissUrl;
    el.querySelector('[data-whats-new-dismiss]')?.addEventListener('click', async (event) => {
        const button = event.currentTarget;
        button.disabled = true;
        const body = new FormData();
        const csrfMeta = document.querySelector('meta[name="csrf-token"]');
        if (csrfMeta) body.append('csrf_token', csrfMeta.getAttribute('content'));
        try {
            const resp = await fetch(dismissUrl, { method: 'POST', body, credentials: 'same-origin' });
            if (!resp.ok) throw new Error(resp.status);
            modal.hide();
        } catch (err) {
            console.warn("What's new dismissal failed", err);
            button.disabled = false;
        }
    });
    modal.show();
}
window.initWhatsNew = initWhatsNew;
document.addEventListener('DOMContentLoaded', () => { initWhatsNew(); });

// First-sign-in language dialog (I18N-11). The server marks a full page with an empty placeholder when the signed-in
// user never chose a language; this fetches the dialog, inserts it, tells Save which page to come back to and shows it.
// Bootstrap's modal traps focus, closes on Esc and the close buttons, and initModalFocusReturn returns focus. Closing
// stores nothing here: the server already noted "asked" in the session when it placed the placeholder. Any failure
// stays silent: the page is the user's work.
async function initLocalePrompt(root = document) {
    const placeholder = root.querySelector('[data-locale-prompt-src]');
    if (!placeholder || !window.bootstrap) return;
    let html;
    try {
        const resp = await fetch(placeholder.dataset.localePromptSrc, {
            credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
        if (resp.status !== 200) return;
        html = await resp.text();
    } catch (err) {
        console.warn('Language dialog not loaded', err);
        return;
    }
    placeholder.insertAdjacentHTML('afterend', html);
    const el = document.querySelector('[data-locale-prompt]');
    if (!el) return;
    const next = el.querySelector('[data-locale-prompt-next]');
    if (next) next.value = window.location.pathname + window.location.search;
    window.bootstrap.Modal.getOrCreateInstance(el).show();
}
window.initLocalePrompt = initLocalePrompt;
document.addEventListener('DOMContentLoaded', () => { initLocalePrompt(); });

// A text box that hides the cards whose data-search text does not contain what is typed (OWASP-08: this was an
// inline script on /standards). Configured, not hard-wired: `input` and `empty` are element ids, `items` a selector.
// Does nothing on a page without the input.
function initCardFilter({ input, items, empty } = {}) {
    const box = document.getElementById(input);
    if (!box) return;
    const cards = Array.from(document.querySelectorAll(items));
    const none = empty ? document.getElementById(empty) : null;
    box.addEventListener('input', () => {
        const query = box.value.trim().toLowerCase();
        let visible = 0;
        cards.forEach(card => {
            const match = !query || (card.getAttribute('data-search') || '').includes(query);
            card.style.display = match ? '' : 'none';
            if (match) visible++;
        });
        if (none) none.classList.toggle('d-none', visible > 0);
    });
}
window.initCardFilter = initCardFilter;
document.addEventListener('DOMContentLoaded', () => {
    initCardFilter({ input: 'standardSearchInput', items: '.standard-card-item', empty: 'noStandardsMatch' });
});

// INTG-04 part D: the Dependency updates page (/renovate; it was an inline script there). The project picker and a
// click on a project (`data-select-project`) show that project's rows only, and the search box narrows them by text;
// the counter follows, and the URL keeps the project (`?project=`) without a reload. The picker sits in a GET form that
// works without this script (the server hides the rows of another project); here the choice applies at once, so the
// form's own button is hidden. Does nothing on another page.
function initDependencyUpdates() {
    const table = document.querySelector('[data-dependency-updates]');
    const select = document.getElementById('projectFilter');
    if (!table || !select) return;
    const search = document.getElementById('mrSearch');
    const counter = document.getElementById('mrCount');
    const apply = () => {
        const project = select.value;
        const text = (search ? search.value : '').toLowerCase();
        let visible = 0;
        table.querySelectorAll('.mr-row').forEach(row => {
            const show = (project === 'all' || row.dataset.project === project)
                && (!text || row.textContent.toLowerCase().includes(text));
            row.hidden = !show;
            if (show) visible++;
        });
        if (counter) counter.textContent = visible;
        document.querySelectorAll('.project-row').forEach(row => {
            row.style.background = row.dataset.slug === project
                ? 'color-mix(in oklab, var(--accent) 10%, var(--surface))' : '';
        });
    };
    const show = project => {
        select.value = project;
        const url = new URL(window.location);
        if (project === 'all') url.searchParams.delete('project');
        else url.searchParams.set('project', project);
        history.replaceState(null, '', url);
        apply();
    };
    const submit = document.querySelector('[data-dependency-apply]');
    if (submit) submit.hidden = true;
    select.addEventListener('change', () => show(select.value));
    if (search) search.addEventListener('input', apply);
    // A second click on the chosen project shows every project again.
    document.querySelectorAll('[data-select-project]').forEach(element => {
        const pick = event => {
            event.preventDefault();
            event.stopPropagation();
            const project = element.dataset.selectProject;
            show(select.value === project ? 'all' : project);
        };
        element.addEventListener('click', pick);
        element.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') pick(event); });
    });
    // The server hid the rows of another project; show what the picker says (a slug that is no repository of this
    // reader reads "All Projects" here, and lists the reader's own rows, never another's).
    apply();
}
window.initDependencyUpdates = initDependencyUpdates;
document.addEventListener('DOMContentLoaded', () => { initDependencyUpdates(); });

// RPT-01 part 4: a scan report's page while the report is queued or being generated (templates/reports/scan_detail.html).
// The page carries its status URL, the status it was rendered with and the interval; this asks the URL and reloads the
// page once the status changes (Download appears when it is ready, the reason when it failed). A failed or redirected
// answer (signed out, access gone) stops nothing on the page: it shows the page's own notice and tries again.
// Does nothing on another page. Configurable: `selector`, `interval` (milliseconds) and `onChange` for another page.
function initScanReportStatus({ root = document, selector = '[data-scan-report-status-url]', interval, onChange } = {}) {
    const page = root.querySelector(selector);
    if (!page) return null;
    const url = page.dataset.scanReportStatusUrl;
    const shown = page.dataset.scanReportStatus;
    const every = interval || parseInt(page.dataset.pollMs, 10) || 5000;
    const notice = page.querySelector('[data-scan-report-refresh]');
    let timer = null;
    const stop = () => { if (timer !== null) { window.clearInterval(timer); timer = null; } };
    async function check() {
        if (document.hidden) return;
        try {
            const response = await fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
            if (!response.ok || response.redirected) throw new Error('Status unavailable');
            const state = await response.json();
            if (notice) notice.hidden = true;
            if (state.status !== shown || state.finished) {
                stop();
                if (onChange) onChange(state); else window.location.reload();
            }
        } catch (_) {
            if (notice) notice.hidden = false;
        }
    }
    timer = window.setInterval(check, every);
    return { stop, check };
}
window.initScanReportStatus = initScanReportStatus;
document.addEventListener('DOMContentLoaded', () => { initScanReportStatus(); });

// RPT-07: the scan report form's compliance appendix. The regulatory-context box belongs to the appendix: it is
// available while the appendix box is ticked, and unticked and disabled otherwise (the server ignores it alone too).
// Configurable: `root`, `toggle` and `context` selectors. Does nothing on another page.
function initScanReportComplianceOptions({ root = document, toggle = '[data-compliance-toggle]',
                                           context = '[data-compliance-context]' } = {}) {
    const main = root.querySelector(toggle);
    const sub = root.querySelector(context);
    if (!main || !sub) return null;
    const sync = () => {
        sub.disabled = !main.checked;
        if (!main.checked) sub.checked = false;
    };
    main.addEventListener('change', sync);
    sync();
    return { sync };
}
window.initScanReportComplianceOptions = initScanReportComplianceOptions;
document.addEventListener('DOMContentLoaded', () => { initScanReportComplianceOptions(); });

// RPT-04 part 3: the scan report schedule form (templates/reports/scan_schedule_form.html). Only the day field of the
// chosen cadence is shown and posted: a weekly schedule has a weekday, a monthly one a day of the month. The other field
// is hidden and disabled. Without script both are shown and the server reads the one the cadence names.
// Configurable: `root`, `cadence` (the select) and `days` (the fields, each naming its cadence in data-schedule-day).
// Does nothing on another page.
function initScanReportScheduleDays({ root = document, cadence = '[data-schedule-cadence]',
                                      days = '[data-schedule-day]' } = {}) {
    const select = root.querySelector(cadence);
    if (!select) return null;
    const fields = Array.from(root.querySelectorAll(days));
    const sync = () => {
        fields.forEach(field => {
            const on = field.dataset.scheduleDay === select.value;
            field.hidden = !on;
            field.querySelectorAll('select, input').forEach(control => { control.disabled = !on; });
        });
    };
    select.addEventListener('change', sync);
    sync();
    return { sync };
}
window.initScanReportScheduleDays = initScanReportScheduleDays;
document.addEventListener('DOMContentLoaded', () => { initScanReportScheduleDays(); });

// CIGEN-03: the code box (partials/ci_snippet.html). The Copy button names the <pre> it copies; the answer goes to the
// box's own status line, in the page's language. Without a clipboard (plain http, old Safari) the text is selected
// for a manual copy instead of failing silently. Used by the wizard and the documentation pages.
function initCiSnippets(root = document) {
    root.querySelectorAll('[data-code-copy]').forEach(button => {
        button.addEventListener('click', async () => {
            const code = document.getElementById(button.dataset.codeCopy);
            // The nearest box: the code box itself, or the agent card whose summary row carries its own Copy button.
            const box = button.closest('[data-ci-snippet], [data-agent-card]');
            const status = box ? box.querySelector('[data-copy-status]') : null;
            if (!code) return;
            try {
                await navigator.clipboard.writeText(code.textContent);
                if (status) status.textContent = secopsT('integration.copied');
            } catch (_) {
                const range = document.createRange();
                range.selectNodeContents(code);
                const selection = window.getSelection();
                selection.removeAllRanges();
                selection.addRange(range);
                if (status) status.textContent = secopsT('integration.copy_unavailable');
            }
        });
    });
}
window.initCiSnippets = initCiSnippets;

// CIGEN-04 part 2: the "Use it with your AI coding agent" card is a <details> whose summary row holds Copy and Download.
// A click on either must not open or close the card, and the download link must still download: the click is cancelled
// (so the summary does not toggle) and the attachment is requested by address, which leaves the page where it is.
function initAgentCard(root = document) {
    root.querySelectorAll('[data-agent-card] > summary').forEach(summary => {
        summary.addEventListener('click', event => {
            const control = event.target.closest('button, a');
            if (!control || !summary.contains(control)) return;
            event.preventDefault();
            if (control.tagName === 'A' && control.href) window.location.assign(control.href);
        });
    });
}
window.initAgentCard = initAgentCard;

// Suggestion list for a text input that also takes a new name (`<input data-combobox list="id">` + `<datalist id>`).
// The browser's own datalist popup is drawn outside the page, by the browser, where no CSS reaches it: in Safari it
// opened far from its field (the CI wizard's Project box, 2026-10-24), so the script takes the `list` attribute off,
// keeps the datalist as the source of the names (read at every opening, so a script that rewrites it is followed)
// and draws its own list. The list is a child of <body>, position: fixed at the input's rectangle, so no card, sticky
// column or transform on the way can clip or move it; it is placed again on scroll and resize, and flips above the
// input when the window has no room below. Without the script the input keeps the native datalist.
function initCombobox(root = document) {
    root.querySelectorAll('input[data-combobox][list]').forEach(input => {
        if (input.dataset.comboboxReady) return;
        const source = document.getElementById(input.getAttribute('list'));
        if (!source) return;
        input.dataset.comboboxReady = '1';
        input.removeAttribute('list');
        const listbox = document.createElement('ul');
        listbox.className = 'combobox-list';
        listbox.id = `${input.id || 'combobox'}-listbox`;
        listbox.setAttribute('role', 'listbox');
        if (input.id) {
            const label = document.querySelector(`label[for="${CSS.escape(input.id)}"]`);
            if (label) {
                if (!label.id) label.id = `${input.id}-label`;
                listbox.setAttribute('aria-labelledby', label.id);
            }
        }
        listbox.hidden = true;
        document.body.appendChild(listbox);
        input.setAttribute('role', 'combobox');
        input.setAttribute('aria-autocomplete', 'list');
        input.setAttribute('aria-haspopup', 'listbox');
        input.setAttribute('aria-expanded', 'false');
        input.setAttribute('aria-controls', listbox.id);

        let active = -1;
        let items = [];
        let choosing = false;
        const isOpen = () => !listbox.hidden;
        const names = () => Array.from(source.options).map(option => option.value).filter(Boolean);
        const place = () => {
            if (!isOpen()) return;
            const box = input.getBoundingClientRect();
            if (box.bottom < 0 || box.top > window.innerHeight) { listbox.style.visibility = 'hidden'; return; }
            listbox.style.visibility = '';
            const margin = 8;
            const width = Math.min(Math.max(box.width, 160), window.innerWidth - 2 * margin);
            const left = Math.max(margin, Math.min(box.left, window.innerWidth - width - margin));
            const below = window.innerHeight - box.bottom - margin;
            const above = box.top - margin;
            listbox.style.maxHeight = 'none';
            const wanted = Math.min(listbox.scrollHeight, 240);
            const up = below < wanted && above > below;
            const room = Math.max(60, Math.min(240, up ? above : below));
            listbox.style.left = `${left}px`;
            listbox.style.width = `${width}px`;
            listbox.style.maxHeight = `${room}px`;
            const height = Math.min(listbox.getBoundingClientRect().height, room);
            listbox.style.top = `${up ? box.top - height - 2 : box.bottom + 2}px`;
            listbox.dataset.placement = up ? 'above' : 'below';
        };
        const setActive = index => {
            active = index;
            items.forEach((item, i) => item.setAttribute('aria-selected', i === index ? 'true' : 'false'));
            if (index >= 0 && items[index]) {
                input.setAttribute('aria-activedescendant', items[index].id);
                items[index].scrollIntoView({block: 'nearest'});
            } else {
                input.removeAttribute('aria-activedescendant');
            }
        };
        const close = () => {
            listbox.hidden = true;
            input.setAttribute('aria-expanded', 'false');
            input.removeAttribute('aria-activedescendant');
            active = -1;
        };
        const open = showAll => {
            const typed = input.value.trim().toLowerCase();
            const all = names();
            // A value that is already one of the names shows every name: someone returning to change it.
            const everything = showAll || typed === '' || all.some(name => name.toLowerCase() === typed);
            const shown = everything ? all : all.filter(name => name.toLowerCase().includes(typed));
            if (!shown.length) { close(); return; }
            items = shown.map((name, i) => {
                const item = document.createElement('li');
                item.id = `${listbox.id}-${i}`;
                item.className = 'combobox-option';
                item.setAttribute('role', 'option');
                item.setAttribute('aria-selected', 'false');
                item.textContent = name;
                return item;
            });
            listbox.replaceChildren(...items);
            listbox.hidden = false;
            input.setAttribute('aria-expanded', 'true');
            setActive(-1);
            place();
        };
        const choose = index => {
            if (index < 0 || !items[index]) return;
            input.value = items[index].textContent;
            close();
            // The page's own listeners (the streams list, the next suggestions) follow the same events a typed name fires.
            choosing = true;
            input.dispatchEvent(new Event('input', {bubbles: true}));
            input.dispatchEvent(new Event('change', {bubbles: true}));
            choosing = false;
        };

        input.addEventListener('focus', () => open(false));
        input.addEventListener('click', () => { if (!isOpen()) open(false); });
        input.addEventListener('input', () => { if (!choosing && document.activeElement === input) open(false); });
        input.addEventListener('blur', close);
        input.addEventListener('keydown', event => {
            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                event.preventDefault();
                if (!isOpen()) { open(true); if (!isOpen()) return; }
                setActive(event.key === 'ArrowDown' ? (active + 1) % items.length : (active <= 0 ? items.length - 1 : active - 1));
            } else if (event.key === 'Enter' && isOpen() && active >= 0) {
                event.preventDefault();
                choose(active);
            } else if (event.key === 'Escape' && isOpen()) {
                event.preventDefault();
                event.stopPropagation();    // closes the list, not the modal or page behind it
                close();
            } else if (event.key === 'Tab') {
                close();
            }
        });
        // The list never takes focus: a press on it must not blur the input before the click lands.
        listbox.addEventListener('mousedown', event => event.preventDefault());
        listbox.addEventListener('click', event => {
            const item = event.target.closest('.combobox-option');
            if (item) choose(items.indexOf(item));
        });
        window.addEventListener('scroll', place, true);
        window.addEventListener('resize', place);
    });
}
window.initCombobox = initCombobox;
document.addEventListener('DOMContentLoaded', () => initCombobox());

// SELECTOR-STD-01 P1: `ui.scope_select` (templates/partials/components.html). The macro renders native <select>s (and,
// for mode `scope`, a checkbox list) that post the right field names without this script; the script only narrows and
// decorates. Its strings come from the macro's data-msg-* attributes, already in the page's language.
//   * Cascade (modes product, project, environment, target): Product narrows Project narrows Environment from the
//     data-product / data-project of the embedded options. The options are kept as a snapshot and every select is
//     rebuilt from it, so narrowing and widening are one operation. In an action picker a single remaining option is
//     picked; a filter never picks and never disables.
//   * From `data-combobox-min` options up (default 8) a control becomes a text box with suggestions (`initCombobox`):
//     the <select> stays, hidden, as the one carrier of the chosen id; the text names it, and a text that names no
//     option blocks the submit. A group with `data-search-url` (more options than the page embeds) asks the server
//     (`GET /scope/options`, the same options_for) as the person types.
//   * Mode `scope`: a filter box, chips and a count (aria-live) over two checkbox lists; a ticked Product covers its
//     Projects (greyed, "covered via <Product>", their own ticks kept and restored when the Product is unticked).
function initScopeSelect(root = document) {
    root.querySelectorAll('[data-scope-select]').forEach(group => {
        if (group.dataset.scopeReady) return;
        group.dataset.scopeReady = '1';
        if (group.dataset.mode === 'scope') initScopeMulti(group); else initScopeCascade(group);
    });
}

function scopeMessage(group, key, params) {
    return (group.dataset[key] || '').replace(/\{(\w+)\}/g, (match, name) => (params && name in params) ? String(params[name]) : match);
}

function initScopeCascade(group) {
    const isFilter = group.dataset.kind === 'filter';
    const optional = group.dataset.optional === '1';      // an optional choice is never picked for the person
    const mode = group.dataset.mode;
    const comboMin = parseInt(group.dataset.comboboxMin, 10) || 8;
    const searchUrl = group.dataset.searchUrl || '';
    const message = (key, params) => scopeMessage(group, key, params);
    const fire = select => select.dispatchEvent(new Event('change', {bubbles: true}));

    const levels = [];
    group.querySelectorAll('.scope-select-control').forEach(control => {
        const select = control.querySelector('select');
        if (!select) return;
        const entries = [];
        select.querySelectorAll('option').forEach(option => {
            if (!option.value) return;
            const holder = option.parentElement;
            entries.push({
                value: option.value,
                label: option.textContent,
                group: holder.tagName === 'OPTGROUP' ? holder.label : '',
                product: option.dataset.product || '',
                project: option.dataset.project || '',
                context: option.dataset.context || '',
                extra: option.dataset.extra === '1',
                disabled: option.disabled,                    // an option the page draws disabled (option_state) stays so, with its reason
                title: option.title,
                data: Object.assign({}, option.dataset),      // every data- attribute (Run scan: latest-ref) survives a re-render
            });
        });
        levels.push({
            name: control.dataset.scopeLevel, control, select, entries, parent: null, input: null, shown: [],
            placeholder: select.options[0].textContent, required: select.required, search: false,
        });
    });
    if (!levels.length) return;
    levels.forEach((level, i) => { level.parent = i > 0 ? levels[i - 1] : null; });
    const parentKey = level => (level.name === 'project' ? 'product' : 'project');
    // Only a Product > Project > Environment target needs its parent first; a Project picker with a Product in front
    // lists every Project until a Product is chosen.
    const needsParent = level => mode === 'target' && !isFilter && !!level.parent;

    const visible = level => {
        if (!level.parent) return level.entries;
        const parentValue = level.parent.select.value;
        if (parentValue) return level.entries.filter(entry => entry[parentKey(level)] === parentValue);
        return needsParent(level) ? [] : level.entries;
    };
    const displayOf = (entry, list) => {
        const same = list.filter(other => other.label.toLowerCase() === entry.label.toLowerCase()).length > 1;
        return same ? `${entry.label} (${entry.context || '#' + entry.value})` : entry.label;
    };

    function syncCombo(level, list) {
        if (!level.input) return;
        level.shown = list.map(entry => ({entry, text: displayOf(entry, list)}));
        const datalist = document.getElementById(level.input.getAttribute('data-scope-list') || '');
        if (datalist) datalist.replaceChildren(...level.shown.map(item => new Option(item.text, item.text)));
        level.input.disabled = level.select.disabled;
        level.input.placeholder = level.select.options[0].textContent;
        const chosen = level.shown.find(item => item.entry.value === level.select.value);
        if (chosen) {
            level.input.value = chosen.text;
            level.input.setCustomValidity('');
        } else if (document.activeElement !== level.input) {
            level.input.value = '';
            level.input.setCustomValidity('');
        }
    }

    function render(level, silent) {
        const list = visible(level);
        const previous = level.select.value;
        const waiting = needsParent(level) && !level.parent.select.value;
        const first = new Option(waiting ? message(level.parent.name === 'product' ? 'msgFirstProduct' : 'msgFirstProject') : level.placeholder, '');
        level.select.replaceChildren(first);
        let holder = level.select;
        let lastGroup = null;
        list.forEach(entry => {
            if (level.name === 'project' && entry.group) {
                if (entry.group !== lastGroup) {
                    holder = document.createElement('optgroup');
                    holder.label = entry.group;
                    level.select.appendChild(holder);
                    lastGroup = entry.group;
                }
            } else {
                holder = level.select;
                lastGroup = null;
            }
            const option = new Option(entry.label, entry.value);
            if (entry.product) option.dataset.product = entry.product;
            if (entry.project) option.dataset.project = entry.project;
            if (entry.context) option.dataset.context = entry.context;
            if (entry.extra) option.dataset.extra = '1';
            if (entry.disabled) option.disabled = true;
            if (entry.title) option.title = entry.title;
            if (entry.data) Object.keys(entry.data).forEach(key => { if (!(key in option.dataset)) option.dataset[key] = entry.data[key]; });
            holder.appendChild(option);
        });
        if (list.some(entry => entry.value === previous)) level.select.value = previous;
        else if (!isFilter && !optional && !level.search && list.length === 1 && !list[0].disabled) level.select.value = list[0].value;
        else level.select.value = '';
        level.select.disabled = !isFilter && list.length === 0;
        syncCombo(level, list);
        if (!silent && level.select.value !== previous) fire(level.select);
    }

    function resolve(level) {
        // The typed text names an option (case-insensitive) or it names none; a half-typed name is invalid, not "All".
        const text = level.input.value.trim().toLowerCase();
        const named = text ? level.shown.find(item => item.text.toLowerCase() === text) : null;
        const found = named && !named.entry.disabled ? named : null;      // a disabled option cannot be chosen: its reason is the message
        const next = found ? found.entry.value : '';
        level.input.setCustomValidity(text && !found ? ((named && named.entry.title) || message('msgNoMatch')) : '');
        if (level.select.value !== next) { level.select.value = next; fire(level.select); }
    }

    function enhance(level) {
        const id = level.select.id;
        const input = document.createElement('input');
        input.type = 'text';
        input.id = `${id}-text`;
        input.className = 'form-control form-control-sm scope-select-input';
        input.autocomplete = 'off';
        input.spellcheck = false;
        input.required = level.required;
        input.setAttribute('data-combobox', '');
        input.setAttribute('data-scope-list', `${id}-options`);
        input.setAttribute('list', `${id}-options`);
        const datalist = document.createElement('datalist');
        datalist.id = `${id}-options`;
        level.select.after(input, datalist);
        const label = level.control.querySelector('label');
        if (label) label.setAttribute('for', input.id);
        level.select.hidden = true;
        level.select.required = false;
        level.select.tabIndex = -1;
        level.select.setAttribute('aria-hidden', 'true');
        level.input = input;
        input.addEventListener('input', () => { if (!level.refreshing) { resolve(level); if (level.search) level.ask(input.value.trim()); } });
        input.addEventListener('change', () => { if (!level.refreshing) resolve(level); });
    }

    // The server search of a control with more options than the page embeds (never a cascade level with a parent
    // that is itself searched: only the single kinds use it).
    function enableSearch(level) {
        level.search = true;
        const hint = group.querySelector('[data-scope-hint]');
        let timer = null;
        let pending = null;
        const run = text => {
            if (pending) pending.abort();
            pending = new AbortController();
            const params = new URLSearchParams({action: group.dataset.searchAction, kind: group.dataset.searchKind, q: text});
            const parentValue = level.parent ? level.parent.select.value : '';
            if (level.name === 'project' && parentValue) params.set('product_id', parentValue);
            const fixedProject = group.dataset.searchProject || (level.name === 'environment' ? parentValue : '');
            if (fixedProject) params.set('project_id', fixedProject);
            if (group.dataset.searchLevel) params.set('level', group.dataset.searchLevel);
            fetch(`${searchUrl}?${params.toString()}`, {credentials: 'same-origin', headers: {Accept: 'application/json'}, signal: pending.signal})
                .then(response => (response.ok ? response.json() : null))
                .then(data => {
                    if (!data || !Array.isArray(data.rows)) return;
                    const kept = level.entries.find(entry => entry.value === level.select.value);
                    // The page's own extra choices ("New Product...") are not rows of the set: they stay, where they were.
                    const extras = level.entries.filter(entry => entry.extra);
                    const extrasFirst = level.entries.length > 0 && level.entries[0].extra;
                    level.entries = data.rows.map(row => ({
                        value: String(row.id),
                        label: row.name,
                        group: row.product_name || '',
                        product: row.product_id != null ? String(row.product_id) : '',
                        project: row.project_id != null ? String(row.project_id) : '',
                        context: row.product_name || '',
                    }));
                    level.entries = extrasFirst ? extras.concat(level.entries) : level.entries.concat(extras);
                    if (kept && !level.entries.some(entry => entry.value === kept.value)) level.entries.push(kept);
                    level.refreshing = true;
                    render(level, true);
                    level.refreshing = false;
                    if (level.input) {
                        resolve(level);
                        // The suggestion list reads the datalist when it opens; open it again on the new rows.
                        level.refreshing = true;
                        if (document.activeElement === level.input) level.input.dispatchEvent(new Event('input', {bubbles: true}));
                        level.refreshing = false;
                    }
                    if (hint) hint.textContent = data.matched > data.rows.length ? message('msgMore', {n: data.rows.length, total: data.matched}) : '';
                })
                .catch(() => {});
        };
        level.ask = text => { clearTimeout(timer); timer = setTimeout(() => run(text), 180); };
        level.refresh = () => run('');
    }

    // A deep link or a back navigation comes back with the child chosen: walk the parents up to it first, or the
    // cascade would narrow the choice away.
    levels.slice().reverse().forEach(level => {
        if (!level.select.value || !level.parent || level.parent.select.value) return;
        const entry = level.entries.find(candidate => candidate.value === level.select.value);
        const parentValue = entry ? entry[parentKey(level)] : '';
        if (parentValue && Array.from(level.parent.select.options).some(option => option.value === parentValue)) level.parent.select.value = parentValue;
    });

    levels.forEach(level => {
        if (searchUrl && level === levels[levels.length - 1]) enableSearch(level);
        if (level.search || level.entries.length >= comboMin) enhance(level);
    });
    levels.forEach(level => render(level, true));
    // A page that fills a control after it opened (the Edit Project modal) says so with this event instead of setting
    // `select.value` alone, which would leave the suggestion box showing the old text.
    levels.forEach(level => level.select.addEventListener('scope-select:set', event => {
        const wanted = String((event.detail && event.detail.value) || '');
        level.select.value = wanted;
        if (level.select.value !== wanted) level.select.value = '';
        syncCombo(level, visible(level));
    }));
    levels.forEach((level, i) => {
        const child = levels[i + 1];
        if (!child) return;
        level.select.addEventListener('change', () => {
            render(child, false);
            if (child.search) child.refresh();
        });
    });
    initCombobox(group);
}

function initScopeMulti(group) {
    const filter = group.querySelector('[data-scope-filter]');
    const count = group.querySelector('[data-scope-count]');
    const chips = group.querySelector('[data-scope-chips]');
    const none = group.querySelector('[data-scope-none]');
    const sections = Array.from(group.querySelectorAll('.scope-multi-group'));
    const message = (key, params) => scopeMessage(group, key, params);

    // A covered box (its Product or Project is ticked) shows ticked and greyed with the name that covers it; its own
    // tick is remembered and given back when the cover goes. Returns true when the box is an own pick.
    function cover(box, coveredBy) {
        const row = box.closest('.scope-multi-row');
        const chip = row.querySelector('[data-scope-covered]');
        if (coveredBy) {
            if (box.dataset.own === undefined) box.dataset.own = box.checked ? '1' : '0';
            box.checked = true;
            box.disabled = true;
            chip.textContent = message('msgCovered', {product: coveredBy});
            chip.hidden = false;
            row.classList.add('is-covered');
            return false;
        }
        if (box.dataset.own !== undefined) { box.checked = box.dataset.own === '1'; delete box.dataset.own; }
        box.disabled = false;
        chip.hidden = true;
        row.classList.remove('is-covered');
        return box.checked;
    }

    function update() {
        const picked = [];
        sections.forEach(section => {
            const productBox = section.querySelector('[data-scope-product]');
            const productName = productBox && productBox.checked ? productBox.dataset.name : null;
            if (productName) picked.push({box: productBox, name: productName});
            section.querySelectorAll('[data-scope-project]').forEach(box => {
                if (cover(box, productName)) picked.push({box, name: box.dataset.name});
                // an Environment is covered by its Product first, else by its own Project
                const via = productName || (box.checked ? box.dataset.name : null);
                section.querySelectorAll('[data-scope-environment][data-project="' + box.value + '"]').forEach(envBox => {
                    if (cover(envBox, via)) picked.push({box: envBox, name: envBox.dataset.name});
                });
            });
        });
        count.textContent = message(picked.length === 1 ? 'msgSelectedOne' : 'msgSelectedOther', {n: picked.length});
        chips.replaceChildren(...picked.map(item => {
            const chip = document.createElement('button');
            chip.type = 'button';
            chip.className = 'scope-multi-chip';
            chip.textContent = `${item.name} ×`;
            chip.setAttribute('aria-label', `${group.dataset.msgRemove} ${item.name}`);
            chip.addEventListener('click', () => {
                item.box.checked = false;
                item.box.dispatchEvent(new Event('change', {bubbles: true}));
                filter.focus();
            });
            return chip;
        }));
        chips.hidden = picked.length === 0;
    }

    function narrow() {
        const query = filter.value.trim().toLowerCase();
        let any = false;
        sections.forEach(section => {
            const productHit = !query || (section.dataset.label || '').includes(query);
            let rowHit = false;
            section.querySelectorAll('.scope-multi-project').forEach(row => {
                const selfHit = productHit || (row.dataset.label || '').includes(query);
                // the Environments under a Project follow it; one that matches keeps its Project row as context
                const projectId = row.querySelector('[data-scope-project]').value;
                let envHit = false;
                section.querySelectorAll('.scope-multi-environment[data-project="' + projectId + '"]').forEach(envRow => {
                    const hit = selfHit || (envRow.dataset.label || '').includes(query);
                    envRow.hidden = !hit;
                    envHit = envHit || hit;
                });
                const hit = selfHit || envHit;
                row.hidden = !hit;
                rowHit = rowHit || hit;
            });
            const visible = productHit || rowHit;
            section.hidden = !visible;
            any = any || visible;
        });
        none.hidden = any;
    }

    group.addEventListener('change', event => { if (event.target.matches('input[type="checkbox"]')) update(); });
    filter.addEventListener('input', narrow);
    filter.addEventListener('keydown', event => {
        if (event.key === 'Enter') {
            // Enter moves to the first match; it never submits the form around the list. A row that names the typed
            // text comes before the Product heading that merely holds it.
            event.preventDefault();
            const query = filter.value.trim().toLowerCase();
            const open = Array.from(group.querySelectorAll('input[type="checkbox"]'))
                .filter(box => !box.disabled && !box.closest('[hidden]'));
            const first = open.find(box => query && box.dataset.name.toLowerCase().includes(query)) || open[0];
            if (first) first.focus();
        } else if (event.key === 'Escape' && filter.value) {
            event.preventDefault();
            event.stopPropagation();
            filter.value = '';
            narrow();
        }
    });
    update();
}
window.initScopeSelect = initScopeSelect;
document.addEventListener('DOMContentLoaded', () => initScopeSelect());

// CIGEN-03: the CI integration wizard (templates/integration/). Three small behaviours, none of them needed to get
// the right answer: the scanner list's filter (step 2), the Product > Project > Environment suggestions and the
// choice of a scan stream (step 3). The server decides everything else; every form is a plain GET form.
function initIntegrationWizard(root = document) {
    const wizard = root.querySelector('[data-integration-wizard]');
    if (!wizard) return;
    const hide = (el, on) => {
        // The rows are d-flex (display: flex !important), which `hidden` and an inline display lose against.
        if (on) el.style.setProperty('display', 'none', 'important'); else el.style.removeProperty('display');
    };

    const filter = document.getElementById('scannerFilter');
    if (filter) {
        const rows = Array.from(wizard.querySelectorAll('[data-scanner-row]'));
        const groups = Array.from(wizard.querySelectorAll('[data-scanner-group]'));
        const none = document.getElementById('noScannerMatch');
        filter.addEventListener('input', () => {
            const query = filter.value.trim().toLowerCase();
            let visible = 0;
            rows.forEach(row => {
                const match = !query || (row.dataset.search || '').includes(query);
                hide(row, !match);
                if (match) visible++;
            });
            groups.forEach(group => hide(group, !Array.from(group.querySelectorAll('[data-scanner-row]'))
                .some(row => row.style.getPropertyValue('display') !== 'none')));
            if (none) none.classList.toggle('d-none', visible > 0);
        });
    }

    const form = wizard.querySelector('[data-integration-target-form]');
    if (!form) return;
    // DAST-20-C: a mode that starts a saved scan on the platform needs none of the pipeline's fields (the ZAP address, for
    // one), so the browser must not hold the form back for them; the server names what is missing.
    form.querySelectorAll('input[name="mode"]').forEach(radio => {
        radio.addEventListener('change', () => {
            if (radio.checked) form.noValidate = radio.value === 'platform' || radio.value === 'zap_definition';
        });
    });
    const treeElement = document.getElementById('integrationTree');
    let tree = [];
    try { tree = treeElement ? JSON.parse(treeElement.textContent) : []; } catch (_) { tree = []; }
    const product = form.querySelector('#product');
    const project = form.querySelector('#project');
    const environment = form.querySelector('#environment');
    const projectList = document.getElementById('projectOptions');
    const environmentList = document.getElementById('environmentOptions');
    if (product && project && environment && projectList && environmentList) {
        const fill = (list, names) => list.replaceChildren(...names.map(name => {
            const option = document.createElement('option');
            option.value = name;
            return option;
        }));
        const chosenProduct = () => tree.find(p => String(p.id) === product.value);
        const syncEnvironments = () => {
            const parent = chosenProduct();
            const typed = project.value.trim();
            const row = parent && (parent.projects.find(p => p.name === typed)
                || parent.projects.find(p => (p.former_names || []).includes(typed)));
            fill(environmentList, row ? row.environments.map(e => e.name) : []);
        };
        const syncProjects = () => {
            const parent = chosenProduct();
            fill(projectList, parent ? parent.projects.map(p => p.name) : []);
            syncEnvironments();
        };
        // One real choice is not a choice (the Run scan form does the same).
        if (!product.value && tree.length === 1) product.value = String(tree[0].id);
        product.addEventListener('change', syncProjects);
        project.addEventListener('input', syncEnvironments);
        syncProjects();

        // CIGEN-UX-01: the live line under Project and Environment. It says what an upload does with the typed name,
        // by the rule of the v3 import (`import_v3_service.resolve_target`): a name is trimmed, then matched exactly
        // (case and inner spaces count), a Project is global to its name (one in another Product is refused), an
        // Environment is the Project's own. Only `integrationTree` is read: no request. A name the import would read
        // through a former name (rename history) is the tree's `former_names` of a Project or an Environment (the
        // server lists only the names the import resolves, current names first); it reads as that one. The texts are the
        // server's translated templates (data-t-*), filled with textContent; a typed name is never markup.
        const chain = form.querySelector('[data-name-texts]');
        const projectState = form.querySelector('[data-name-state="project"]');
        const environmentState = form.querySelector('[data-name-state="environment"]');
        if (chain && projectState && environmentState) {
            const texts = chain.dataset;
            const platform = form.hasAttribute('data-platform-form');
            // The server's own notion of "reads like": the same once case, spaces, hyphens and underscores are ignored.
            const fold = value => value.toLowerCase().replace(/[\s\-_]+/g, '');
            const distance = (a, b) => {
                let row = Array.from({length: b.length + 1}, (_unused, j) => j);
                for (let i = 1; i <= a.length; i++) {
                    const next = [i];
                    for (let j = 1; j <= b.length; j++) {
                        next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
                    }
                    row = next;
                }
                return row[b.length];
            };
            // The closest other name: folded equal, or an edit distance of at most 2 that is smaller than the shorter
            // name (two short names are never "near" each other: `ui` and `db`).
            const nearest = (name, names) => {
                const key = fold(name);
                if (!key) return null;
                let best = null;
                let score = 3;
                names.forEach(candidate => {
                    if (candidate === name) return;
                    const other = fold(candidate);
                    const d = other === key ? 0 : distance(key, other);
                    if (d <= 2 && d < Math.min(key.length, other.length) && d < score) { best = candidate; score = d; }
                });
                return best;
            };
            const show = (element, field, tone, template, values = {}, fix = null) => {
                const key = JSON.stringify([tone, template, values, fix]);
                if (element.dataset.shown === key) return;     // an unchanged line is not rewritten: a screen reader would read it again
                element.dataset.shown = key;
                element.replaceChildren();
                element.className = 'cig-state';
                if (!tone || !template) return;
                element.classList.add(`cig-state-${tone}`);
                const dot = document.createElement('span');
                dot.className = 'cig-state-dot';
                dot.setAttribute('aria-hidden', 'true');
                const text = document.createElement('span');
                template.split(/%\((\w+)\)s/).forEach((part, i) => {
                    if (i % 2 === 0) {
                        if (part) text.append(part);
                    } else if (part === 'name') {
                        const mono = document.createElement('span');
                        mono.className = 'm';
                        mono.textContent = values[part];
                        text.append(mono);
                    } else {
                        text.append(String(values[part]));
                    }
                });
                if (fix) {
                    const button = document.createElement('button');
                    button.type = 'button';
                    button.className = 'cig-state-act';
                    button.textContent = texts.tUse || '';
                    // The same events a typed name fires, so the lists, the streams and this line follow.
                    button.addEventListener('click', () => {
                        field.value = fix;
                        field.dispatchEvent(new Event('input', {bubbles: true}));
                        field.dispatchEvent(new Event('change', {bubbles: true}));
                        field.focus();
                    });
                    text.append(' ', button);
                }
                element.append(dot, text);
            };
            const renderStates = () => {
                const parent = chosenProduct();
                const projectName = project.value.trim();
                const environmentName = environment.value.trim();
                let row = null;
                let blocked = false;       // a Project the import would refuse: nothing to say about its Environments
                if (!parent || !projectName) {
                    show(projectState, project, '', '');
                    blocked = true;
                } else {
                    row = parent.projects.find(p => p.name === projectName) || null;
                    const formerOf = (product, name) => product.projects.find(p => (p.former_names || []).includes(name)) || null;
                    if (row) {
                        const count = row.environments.length;
                        show(projectState, project, 'existing',
                            count === 0 ? texts.tProjectExistingNone : (count === 1 ? texts.tProjectExistingOne : texts.tProjectExistingMany),
                            {num: count});
                    } else {
                        const other = tree.find(p => p !== parent && p.projects.some(r => r.name === projectName));
                        const guess = other ? null : nearest(projectName, parent.projects.map(p => p.name));
                        // A current name wins over a former one (the import tries it first), as above.
                        const former = other ? null : formerOf(parent, projectName);
                        const otherFormer = other || former ? null : tree.find(p => p !== parent && formerOf(p, projectName));
                        if (other || otherFormer) {
                            show(projectState, project, 'warn', texts.tProjectElsewhere, {product: (other || otherFormer).name});
                            blocked = true;
                        } else if (former) {
                            row = former;       // its Environments are the ones the upload reaches
                            show(projectState, project, 'existing', platform ? texts.tFormerPlatform : texts.tFormer,
                                {name: former.name});
                        } else if (platform) {
                            show(projectState, project, 'warn', guess ? texts.tProjectMissingNear : texts.tProjectMissing,
                                guess ? {name: guess} : {}, guess);
                        } else if (guess) {
                            show(projectState, project, 'warn', texts.tProjectNear, {name: guess}, guess);
                        } else {
                            show(projectState, project, 'new', texts.tProjectNew, {product: parent.name});
                        }
                    }
                }
                if (blocked || !environmentName || (!row && platform)) {
                    show(environmentState, environment, '', '');
                } else if (!row) {
                    show(environmentState, environment, 'new', texts.tEnvironmentNew);     // a new Project: its Environment is new too
                } else if (row.environments.some(e => e.name === environmentName)) {
                    show(environmentState, environment, 'existing', texts.tEnvironmentExisting);
                } else if (row.environments.some(e => (e.former_names || []).includes(environmentName))) {
                    const reached = row.environments.find(e => (e.former_names || []).includes(environmentName));
                    show(environmentState, environment, 'existing', platform ? texts.tFormerPlatform : texts.tFormer,
                        {name: reached.name});
                } else {
                    const guess = nearest(environmentName, row.environments.map(e => e.name));
                    if (platform) {
                        show(environmentState, environment, 'warn', guess ? texts.tEnvironmentMissingNear : texts.tEnvironmentMissing,
                            guess ? {name: guess} : {}, guess);
                    } else if (guess) {
                        show(environmentState, environment, 'warn', texts.tEnvironmentNear, {name: guess}, guess);
                    } else {
                        show(environmentState, environment, 'new', texts.tEnvironmentNew);
                    }
                }
            };
            product.addEventListener('change', renderStates);
            ['input', 'change'].forEach(name => {
                project.addEventListener(name, renderStates);
                environment.addEventListener(name, renderStates);
            });
            renderStates();
        }
    }

    // CIGEN-03-F3: the scan stream box. The list of the Environment's streams is drawn by the server (the page for a
    // selection it already knows, GET data-streams-url when Product, Project, Environment or the names change); this
    // only swaps it in. A chosen existing stream fills test_title and service and hides them (they stay in the form
    // and travel); "Start a new stream" shows them under Advanced with the defaults. Names the person typed are never
    // overwritten (`edited`): they travel to the endpoint as test_title and service, and the server marks the stream
    // they continue, or "Start a new stream" when they name none, as the page does. Nothing here is needed to get a
    // right answer: without the script the server lists the streams once the person continues.
    const fieldset = form.querySelector('[data-stream-fieldset]');
    const title = form.querySelector('#test_title');
    const service = form.querySelector('#service');
    const list = fieldset && fieldset.querySelector('[data-stream-list]');
    const advanced = fieldset && fieldset.querySelector('[data-stream-advanced]');
    const seen = form.querySelector('input[name="streams_seen"]');
    if (fieldset && title && service && list && advanced) {
        const chosen = () => list.querySelector('input[name="stream"]:checked');
        const defaults = () => [fieldset.dataset.defaultTitle || '', fieldset.dataset.defaultService || ''];
        // `edited`: the two fields hold names the person typed (or the page rendered from a typed selection), not a
        // stream's values or defaults this script wrote. The page shows a continued stream's values or the defaults
        // itself, so anything else in the fields at load is the person's.
        const first = chosen();
        let edited = !(first && first.value !== 'new')
            && (title.value !== defaults()[0] || service.value !== defaults()[1]);
        // CIGEN-UX-01: while "Advanced" is closed, one line names the stream the two fields hold (the title, and the
        // service, which an empty field sends as its default). The script never opens "Advanced" on its own: the page
        // opens it for a value that differs from its default or for an error, and the person opens it otherwise.
        const summary = form.querySelector('[data-stream-summary]');
        const summarize = () => {
            if (!summary) return;
            const name = title.value.trim() || defaults()[0];
            const named = service.value.trim() || defaults()[1];
            const template = named ? summary.dataset.tService : summary.dataset.tNone;
            if (template) summary.textContent = template.replace(/%\((\w+)\)s/g, (_match, key) => (key === 'name' ? name : named));
            summary.hidden = advanced.open || advanced.hidden;
        };
        const apply = (userChoice) => {
            const radio = chosen();
            const existing = !!radio && radio.value !== 'new';
            if (existing && (userChoice || !edited)) {
                title.value = radio.dataset.streamTitle || '';
                service.value = radio.dataset.streamService || '';
                edited = false;
            } else if (!existing && userChoice) {
                [title.value, service.value] = defaults();
                edited = false;
            }
            advanced.hidden = existing && !edited && !advanced.querySelector('[aria-invalid]');
            summarize();
        };
        advanced.addEventListener('toggle', summarize);
        title.addEventListener('input', summarize);
        service.addEventListener('input', summarize);
        list.addEventListener('change', event => {
            if (event.target && event.target.matches('input[name="stream"]')) apply(true);
        });
        apply(false);

        const product = form.querySelector('#product');
        const project = form.querySelector('#project');
        const environment = form.querySelector('#environment');
        const url = fieldset.dataset.streamsUrl;
        if (url && product && project && environment) {
            // The names go with the question only when the person wrote them: otherwise the newest stream of the
            // Environment is the answer, whatever the previous Environment's stream left in the fields.
            const params = () => {
                const query = new URLSearchParams({
                    scanner: fieldset.dataset.scanner || '', product_id: product.value,
                    project: project.value.trim(), environment: environment.value.trim(),
                });
                if (edited) {
                    query.set('test_title', title.value.trim());
                    query.set('service', service.value.trim());
                }
                return query;
            };
            let lastKey = params().toString();
            let timer = null;
            let serial = 0;
            const reload = () => {
                const key = params().toString();
                if (key === lastKey) return;
                lastKey = key;
                const mine = ++serial;
                fetch(`${url}?${key}`, {headers: {Accept: 'application/json'}, credentials: 'same-origin'})
                    .then(response => response.ok ? response.json() : Promise.reject(new Error('streams')))
                    .then(data => {
                        // A newer selection is on its way, or the selection moved while this was in flight: this
                        // list does not reflect it, so neither the list nor streams_seen may claim it does.
                        if (mine !== serial || params().toString() !== key) return;
                        const draft = document.createElement('template');
                        draft.innerHTML = data.html;     // the server's own, escaped markup
                        list.replaceChildren(draft.content);
                        fieldset.dataset.defaultTitle = data.default_title || '';
                        fieldset.dataset.defaultService = data.default_service || '';
                        if (seen) seen.value = data.count ? String(data.environment_id) : '';
                        if (data.count) {
                            apply(false);
                        } else {
                            // No stream to continue: the defaults, unless the person wrote their own.
                            if (!edited) [title.value, service.value] = defaults();
                            advanced.hidden = false;
                            summarize();
                        }
                    })
                    .catch(() => { /* silent: the server lists the streams when the person continues */ });
            };
            const soon = () => { clearTimeout(timer); timer = setTimeout(reload, 300); };
            const typed = () => { edited = true; soon(); };
            title.addEventListener('input', typed);
            service.addEventListener('input', typed);
            product.addEventListener('change', soon);
            project.addEventListener('input', soon);
            project.addEventListener('change', soon);
            environment.addEventListener('input', soon);
            environment.addEventListener('change', soon);
            soon();      // the Product may have been picked for the person (one real choice)
        } else {
            title.addEventListener('input', () => { edited = true; });
            service.addEventListener('input', () => { edited = true; });
        }
    }
}
window.initIntegrationWizard = initIntegrationWizard;
document.addEventListener('DOMContentLoaded', () => {
    initIntegrationWizard(); initCiSnippets(); initAgentCard();
    initCardFilter({ input: 'scannerIndexFilter', items: '.scanner-index-row', empty: 'noScannerIndexMatch' });
});

/* WN-06 hints. The page only carries a placeholder with a fixed URL and its endpoint; the card is a POST (it records
   the hint as shown), and 204 means nothing to show. The card never takes focus; Esc closes it while focus is inside.
   Every failure is silent: a hint is never worth an error on the page. */
async function initHints(root = document) {
    const placeholder = root.querySelector('[data-hint-src]');
    if (!placeholder) return;
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    const post = (url, fields = {}) => {
        const body = new FormData();
        if (csrfMeta) body.append('csrf_token', csrfMeta.getAttribute('content'));
        Object.entries(fields).forEach(([k, v]) => body.append(k, v));
        return fetch(url, { method: 'POST', body, credentials: 'same-origin',
                            headers: { 'X-Requested-With': 'XMLHttpRequest' } });
    };
    let html;
    try {
        const resp = await post(placeholder.dataset.hintSrc, { page: placeholder.dataset.hintPage });
        if (resp.status !== 200) return;
        html = await resp.text();
    } catch (err) {
        console.warn('Hint not loaded', err);
        return;
    }
    placeholder.insertAdjacentHTML('afterend', html);
    const card = document.querySelector('[data-hint]');
    if (!card) return;
    const close = () => card.remove();
    card.querySelector('[data-hint-close]')?.addEventListener('click', close);
    card.addEventListener('keydown', (event) => { if (event.key === 'Escape') close(); });
    card.querySelectorAll('[data-hint-dismiss], [data-hint-off]').forEach((button) => {
        button.addEventListener('click', async () => {
            button.disabled = true;
            try {
                const resp = await post(button.dataset.url);
                if (!resp.ok) throw new Error(resp.status);
                close();
            } catch (err) {
                console.warn('Hint action failed', err);
                button.disabled = false;
            }
        });
    });
}
window.initHints = initHints;
document.addEventListener('DOMContentLoaded', () => { initHints(); });

// --- Tab bars (ui.tab_bar): WAI-ARIA tabs, one panel visible ---
// The part every tab bar shares (CIGEN-03 took it out of the settings page's script; its behaviour is the same):
// a click or Home/End/arrow key selects a tab, the others lose focus order (tabindex -1) and their panels are hidden.
// `onSelect(tab, {quiet})` is the page's own side effect (the settings page keeps its URL fragment and form field in
// step); `quiet` is true for a selection the page makes itself on load. Returns the tabs and `select`.
function initTabBar(tablist, { onSelect } = {}) {
    const tabs = tablist ? Array.from(tablist.querySelectorAll('[role="tab"]')) : [];
    function select(tab, { focus = false, quiet = false } = {}) {
        tabs.forEach((t) => {
            const on = t === tab;
            t.setAttribute('aria-selected', on ? 'true' : 'false');
            t.tabIndex = on ? 0 : -1;
            const panel = document.getElementById(t.getAttribute('aria-controls'));
            if (panel) panel.hidden = !on;
        });
        if (onSelect) onSelect(tab, { quiet });
        if (focus) tab.focus();
    }
    if (tabs.length) {
        tabs.forEach((tab) => tab.addEventListener('click', () => select(tab)));
        tablist.addEventListener('keydown', (event) => {
            const index = tabs.indexOf(document.activeElement);
            if (index < 0) return;
            const next = { ArrowRight: tabs[(index + 1) % tabs.length],
                           ArrowLeft: tabs[(index - 1 + tabs.length) % tabs.length],
                           Home: tabs[0], End: tabs[tabs.length - 1] }[event.key];
            if (!next) return;
            event.preventDefault();
            select(next, { focus: true });
        });
    }
    return { tabs, select };
}
window.initTabBar = initTabBar;
// The documentation pages' example tabs (templates/integration/scanner.html).
document.addEventListener('DOMContentLoaded', () => {
    const examples = document.getElementById('example-tabs');
    if (examples) initTabBar(examples);
});

// --- Settings page: sections as tabs, what is unsaved, Test Connection (SET-06) ---
// One form holds every tab, so switching tabs never loses what was typed. The fragment (#section-<name>) opens a
// tab and the form carries it in `active_section`, so a save comes back to the same tab. The save bar says how many
// fields changed and in which tabs, and each such tab shows a dot.
// The unsaved fields of a settings form: every field against its state when the page settled (the recipients chips
// rewrite their hidden field on load, so the baseline is taken after the page's own DOMContentLoaded handlers).
function trackUnsaved(form) {
    const SKIP = new Set(['csrf_token', 'active_category', 'active_section']);
    const fieldState = (el) => (el.type === 'checkbox' || el.type === 'radio') ? String(el.checked) : el.value;
    const fields = () => Array.from(form.elements).filter((el) => el.name && !SKIP.has(el.name) && !el.disabled
        && !['submit', 'button', 'file'].includes(el.type));
    let baseline = null;
    setTimeout(() => { baseline = new Map(fields().map((el) => [el, fieldState(el)])); }, 0);
    return {
        form,
        changed: () => fields().filter((el) => baseline && baseline.has(el) && baseline.get(el) !== fieldState(el)),
    };
}

// The settings page has several forms, and a save sends only its own. When one is submitted while another has
// unsaved fields, the submit is held and the save bar asks: save them, continue without them, or cancel.
function initUnsavedGuard(main, saveBar, refreshBar) {
    const box = document.getElementById('unsavedGuard');
    const row = document.getElementById('settingsSaveRow');
    if (!saveBar || !box || !row) return;
    const trackers = [main, ...Array.from(document.querySelectorAll('form[data-unsaved-title]'), trackUnsaved)];
    const message = box.querySelector('[data-guard-message]');
    const saveOne = box.querySelector('[data-guard-save]');
    const saveAll = box.querySelector('[data-guard-save-all]');
    let held = null;     // the submit being asked about
    let passing = false; // true while this code submits a form itself

    const send = (form, submitter) => {
        passing = true;
        try { form.requestSubmit(submitter || null); } finally { passing = false; }
    };

    function close() {
        held = null;
        delete saveBar.dataset.guard;
        box.classList.add('d-none');
        row.classList.remove('d-none');
        saveOne.disabled = saveAll.disabled = false;
        refreshBar();
    }

    function ask(form, submitter, others) {
        const pressed = trackers.find((t) => t.form === form);
        const toSave = pressed && pressed.changed().length ? [pressed, ...others] : others;
        held = { form, submitter, toSave };
        const sections = others.filter((t) => t !== main).map((t) => t.form.dataset.unsavedTitle);
        message.textContent = [
            others.includes(main) ? box.dataset.msgAbove : '',
            sections.length ? box.dataset.msgSections.replace('__SECTIONS__', sections.join(', ')) : '',
        ].filter(Boolean).join(' ');
        saveOne.hidden = toSave.length !== 1;
        saveAll.hidden = toSave.length === 1;
        saveBar.dataset.guard = '1';
        saveBar.classList.remove('d-none');
        row.classList.add('d-none');
        box.classList.remove('d-none');

        const focus = () => (toSave.length === 1 ? saveOne : saveAll).focus();
        // Sent from a dialog (logo upload, the report's confirmation): the dialog's backdrop would cover the bar, so it
        // closes first. Bootstrap gives the focus back to the dialog's opener when it has closed; take it after that.
        const modal = document.querySelector('.modal.show');
        if (modal && window.bootstrap) {
            modal.addEventListener('hidden.bs.modal', () => setTimeout(focus, 0), { once: true });
            window.bootstrap.Modal.getOrCreateInstance(modal).hide();
        } else {
            focus();
        }
    }

    // Saves every unsaved form. The browser can send one; the others go in the background first, and the messages of
    // all of them show on the page the last one returns to.
    async function save() {
        const { toSave } = held;
        const invalid = toSave.find((t) => !t.form.checkValidity());
        if (invalid) {
            close();
            invalid.form.reportValidity();
            return;
        }
        // Last, by the browser: a section whose change asks for a confirmation, else a section, else the form above.
        const last = toSave.find((t) => t.changed().some((el) => el.closest('[data-needs-confirm]')))
            || toSave.filter((t) => t !== main).pop() || main;
        saveOne.disabled = saveAll.disabled = true;
        for (const t of toSave.filter((other) => other !== last)) {
            let redirected = false;
            try {
                const response = await fetch(t.form.getAttribute('action'), {
                    method: 'POST', body: new URLSearchParams(new FormData(t.form)), redirect: 'manual',
                });
                redirected = response.type === 'opaqueredirect';  // every accepted save answers with a redirect
            } catch (_) { /* handled below */ }
            if (!redirected) {
                send(t.form);  // not saved: let the browser send it, so the server's answer is on screen
                return;
            }
        }
        send(last.form);
    }

    document.addEventListener('submit', (event) => {
        if (passing || event.defaultPrevented) return;  // a script of the form already handles this one
        const others = trackers.filter((t) => t.form !== event.target && t.changed().length);
        if (!others.length) return;
        event.preventDefault();
        ask(event.target, event.submitter, others);
    });
    saveOne.addEventListener('click', save);
    saveAll.addEventListener('click', save);
    box.querySelector('[data-guard-continue]').addEventListener('click', () => {
        const { form, submitter } = held;
        close();
        send(form, submitter);
    });
    const cancel = () => {
        const { submitter } = held;
        close();
        if (submitter) submitter.focus();
    };
    box.querySelector('[data-guard-cancel]').addEventListener('click', cancel);
    box.addEventListener('keydown', (event) => { if (event.key === 'Escape') cancel(); });
}

function initSettingsTabs(form = document.getElementById('settingsForm')) {
    if (!form) return;
    const tablist = document.getElementById('settings-tabs');
    const sectionInput = form.querySelector('input[name="active_section"]');
    const discard = document.getElementById('settingsDiscard');
    const saveBar = document.getElementById('saveBar');
    const summary = document.getElementById('settingsUnsavedSummary');

    const bar = initTabBar(tablist, {
        onSelect(tab, { quiet }) {
            const slug = tab.dataset.tab;
            if (sectionInput) sectionInput.value = slug;
            if (!quiet) history.replaceState(null, '', '#section-' + slug);
            if (discard) discard.href = discard.href.split('#')[0] + '#section-' + slug;
        },
    });
    const tabs = bar.tabs;
    const select = bar.select;

    if (tabs.length) {
        const fromHash = (window.location.hash || '').replace(/^#section-/, '');
        const opened = tabs.find((t) => t.dataset.tab === fromHash);
        if (opened) select(opened, { quiet: true });
        else if (sectionInput) sectionInput.value = tabs[0].dataset.tab;
        // A browser's validation message on a field in a hidden tab: open that tab so the message can show.
        form.addEventListener('invalid', (event) => {
            const panel = event.target.closest('.settings-section');
            const tab = panel && panel.hidden && tabs.find((t) => t.getAttribute('aria-controls') === panel.id);
            if (tab) select(tab);
        }, true);
    }

    const tracker = trackUnsaved(form);

    function refresh() {
        const changed = new Map();  // panel id -> changed field names
        tracker.changed().forEach((el) => {
            const panel = el.closest('.settings-section');
            const key = panel ? panel.id : '';
            if (!changed.has(key)) changed.set(key, new Set());
            changed.get(key).add(el.name);
        });
        let count = 0;
        changed.forEach((names) => { count += names.size; });
        tabs.forEach((t) => {
            const dot = t.querySelector('.tab-bar-dot');
            if (dot) dot.hidden = !changed.has(t.getAttribute('aria-controls'));
        });
        if (saveBar) saveBar.classList.toggle('d-none', count === 0 && !saveBar.dataset.guard);
        if (summary) {
            const names = tabs.filter((t) => changed.has(t.getAttribute('aria-controls')))
                .map((t) => t.dataset.tab.replace(/-/g, ' '));
            summary.textContent = secopsT('settings.unsaved', {n: count})
                + (names.length ? ' · ' + secopsT('settings.unsaved_in', {tabs: names.join(', ')}) : '');
        }
    }

    setTimeout(refresh, 0);  // after the tracker has taken its baseline
    ['input', 'change'].forEach((type) => form.addEventListener(type, refresh));
    form.addEventListener('click', () => setTimeout(refresh, 0));  // chip add/remove change a hidden field

    // Discard: a link to this same URL only jumps to its fragment, so reload instead (the tab comes back from the
    // fragment; the form has autocomplete="off", so the browser does not put the edited values back).
    if (discard) {
        discard.addEventListener('click', (event) => {
            event.preventDefault();
            window.location.reload();
        });
    }

    initUnsavedGuard(tracker, saveBar, refresh);

    // Test Connection: only rendered where a real test exists; the button carries its endpoint.
    form.querySelectorAll('[data-settings-test]').forEach((button) => {
        button.addEventListener('click', () => runSettingsTest(form, button));
    });
}

async function runSettingsTest(form, button) {
    const slug = button.dataset.section;
    const section = document.getElementById('section-' + slug);
    const result = document.getElementById('test-result-' + slug);
    const icon = (name, cls) => (window.SecOps && window.SecOps.renderIcon) ? window.SecOps.renderIcon(name, cls, 13) : '';
    const original = button.innerHTML;
    const data = {};
    section.querySelectorAll('input, textarea, select').forEach((el) => {
        if (!el.name) return;
        if (el.type === 'checkbox') data[el.name] = el.checked ? 'true' : 'false';
        else if (el.type === 'hidden' && section.querySelector(`input[type="checkbox"][name="${el.name}"]`)) return;
        else data[el.name] = el.value;
    });
    button.disabled = true;
    button.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>' + secopsT('settings.testing').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
    result.textContent = secopsT('settings.connecting');
    try {
        const response = await fetch(button.dataset.settingsTest, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json',
                       'X-CSRFToken': form.querySelector('input[name="csrf_token"]').value },
            body: JSON.stringify(data),
        });
        const body = await response.json();
        const text = document.createElement('span');
        text.className = body.success ? 'text-success small' : 'text-danger small';
        text.innerHTML = icon(body.success ? 'circle-check' : 'circle-x', 'me-1');
        text.append(body.success ? (body.message || secopsT('settings.connected')) : secopsT('settings.error'));
        if (!body.success && body.message) text.title = body.message;
        result.replaceChildren(text);
    } catch (err) {
        result.innerHTML = `<span class="text-danger small">${icon('circle-alert', 'me-1')} </span>`;
        result.firstElementChild.append(secopsT('settings.connectivity_error'));
    } finally {
        button.disabled = false;
        button.innerHTML = original;
    }
}

window.SecOps = window.SecOps || {};
window.SecOps.initSettingsTabs = initSettingsTabs;
document.addEventListener('DOMContentLoaded', () => { initSettingsTabs(); });


// DAST-02: the routing rule form's live preview. The server renders the panel (escaped by Jinja) and the labels that
// follow its count; this only asks again as the form is typed, and keeps the move box and the button in step with it.
document.addEventListener('DOMContentLoaded', () => {
    const form = document.querySelector('form[data-dast-preview-url]');
    if (!form) return;
    const panel = document.querySelector('[data-dast-preview]');
    const move = form.querySelector('input[name="move"]');
    const moveLabel = form.querySelector('[data-dast-move-label]');
    const submit = form.querySelector('[data-dast-submit-label]');
    let state = {
        movable: form.dataset.dastMovable === '1',
        submit_label: form.dataset.dastSubmitLabel,
        submit_move_label: form.dataset.dastSubmitMoveLabel,
    };
    let timer;
    let seq = 0;

    function sync() {
        if (move) {
            move.disabled = !state.movable;
            if (!state.movable) move.checked = false;
        }
        if (submit) {
            submit.textContent = move && move.checked && state.movable ? state.submit_move_label : state.submit_label;
        }
    }

    async function refresh() {
        const params = new URLSearchParams({
            host: form.elements.host.value,
            path_prefix: form.elements.path_prefix.value,
            target_project_id: form.elements.target_project_id.value,
        });
        if (form.dataset.dastRuleId) params.set('rule_id', form.dataset.dastRuleId);
        const mine = ++seq;
        try {
            const response = await fetch(`${form.dataset.dastPreviewUrl}?${params}`, {
                headers: { Accept: 'application/json' },
            });
            if (!response.ok || response.redirected) return;
            const body = await response.json();
            if (mine !== seq) return;  // a newer answer is on its way
            panel.innerHTML = body.html;
            if (moveLabel) moveLabel.textContent = body.move_label;
            state = body;
            sync();
        } catch (_) {
            // The panel keeps its last answer; the move itself recounts on the server.
        }
    }

    form.addEventListener('input', (event) => {
        if (event.target === move) return;
        window.clearTimeout(timer);
        timer = window.setTimeout(refresh, 300);
    });
    form.addEventListener('change', (event) => {
        if (event.target === move) sync();
    });
    sync();
});

// DAST-04: the Suggestions tab's one Dismiss modal. Each row's Dismiss button carries the host and prefix
// (`data-dast-dismiss-host`, `data-dast-dismiss-prefix`); when the modal opens from it, the form's hidden fields and
// the sentence naming what is hidden follow. The POST itself is the form's, with its CSRF token.
function initDastSuggestionDismiss(modal = document.getElementById('dast-dismiss-modal')) {
    if (!modal) return;
    const form = modal.querySelector('[data-dast-dismiss-form]');
    if (!form) return;
    modal.addEventListener('show.bs.modal', (event) => {
        const button = event.relatedTarget;
        if (!button) return;
        const host = button.dataset.dastDismissHost || '';
        const prefix = button.dataset.dastDismissPrefix || '';
        form.elements.host.value = host;
        form.elements.prefix.value = prefix;
        const where = form.querySelector('[data-dast-dismiss-where]');
        if (where) where.textContent = `${host}${prefix || '/'}`;
        if (form.elements.note) form.elements.note.value = '';
    });
}
document.addEventListener('DOMContentLoaded', () => { initDastSuggestionDismiss(); });

// CPE-02 part 8: a form whose note is required for some of its answers only (the CPE check card: a note is required
// to disagree, optional to agree). `data-note-required-for` lists the submit buttons' `value`s, comma-separated; the
// field marked `data-note` becomes required just before one of those buttons submits. The server checks it too.
function initNoteRequiredFor(form) {
    const note = form.querySelector('[data-note]');
    if (!note) return;
    const values = (form.dataset.noteRequiredFor || '').split(',').map((v) => v.trim()).filter(Boolean);
    form.querySelectorAll('button[type="submit"][name="action"]').forEach((button) => {
        button.addEventListener('click', () => {
            note.required = values.includes(button.value);
        });
    });
}
window.initNoteRequiredFor = initNoteRequiredFor;

document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('form[data-note-required-for]').forEach(initNoteRequiredFor);
});

// INTG-03 part B: the Test buttons of Settings > Integrations (templates/config/integration_connections.html and
// integration_connection_form.html). A button carries `data-integration-test-url` and the key of the cell it writes
// (`data-integration-test-target` -> `[data-integration-test-result]`); its own `data-label-*` hold the texts in the
// page's language, and the answer's texts come from the server already translated, so nothing here is English and
// everything is written as textContent. The form's result cell (`data-integration-test-detailed`) also lists facts.
function initIntegrationConnectionTest(root = document) {
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    const chip = (label, dot) => {
        const span = document.createElement('span');
        span.className = 'chip';
        const mark = document.createElement('span');
        mark.style.cssText = 'width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0;';
        mark.style.background = dot || 'var(--ink-4)';
        const text = document.createElement('span');
        text.textContent = label;
        span.append(mark, text);
        return span;
    };
    const line = (cls, text) => {
        const div = document.createElement('div');
        div.className = cls;
        div.textContent = text;
        return div;
    };
    root.querySelectorAll('[data-integration-test-url]').forEach((button) => {
        button.addEventListener('click', async () => {
            const cell = document.querySelector(
                `[data-integration-test-result="${CSS.escape(button.dataset.integrationTestTarget || '')}"]`);
            const detailed = cell && cell.hasAttribute('data-integration-test-detailed');
            // Test before save (`data-integration-test-form`): the button's form is sent as it is (its CSRF token
            // included; disabled fields are left out, as on submit), and a form the save would refuse answers 400
            // with the save's sentences (`problems`).
            const fromForm = button.hasAttribute('data-integration-test-form') && button.form;
            if (fromForm && button.hasAttribute('data-integration-test-blocked')) return;
            button.disabled = true;
            button.setAttribute('data-integration-test-running', '');
            if (cell) cell.replaceChildren(line('small text-muted', button.dataset.labelRunning || ''));
            try {
                const body = fromForm ? new URLSearchParams(new FormData(button.form)) : new URLSearchParams();
                if (!fromForm && csrfMeta) body.append('csrf_token', csrfMeta.getAttribute('content'));
                const response = await fetch(button.dataset.integrationTestUrl, {
                    method: 'POST', body, headers: { Accept: 'application/json' },
                });
                const refused = fromForm && response.status === 400
                    && (response.headers.get('Content-Type') || '').includes('application/json');
                if ((!response.ok && !refused) || response.redirected) throw new Error(String(response.status));
                const result = await response.json();
                if (!cell) return;
                const head = document.createElement('div');
                head.className = 'd-flex align-items-center gap-2 flex-wrap';
                head.append(chip(result.label, result.dot), line('small text-muted', result.tested_at || ''));
                const parts = [head];
                if (result.message) parts.push(line('small text-muted mt-1', result.message));
                if (Array.isArray(result.problems)) {
                    result.problems.forEach((problem) => { parts.push(line('small text-danger mt-1', problem)); });
                }
                // INTG-04: a GitHub test's steps, one row each (a dot, the step's title, its request and answer).
                if (detailed && Array.isArray(result.steps) && result.steps.length) {
                    const steps = document.createElement('div');
                    steps.className = 'd-flex flex-column gap-2 mt-2';
                    result.steps.forEach((step) => {
                        const row = document.createElement('div');
                        row.className = 'd-flex gap-2 align-items-start';
                        row.dataset.testStep = step.ok ? 'ok' : 'failed';
                        const mark = document.createElement('span');
                        mark.style.cssText = 'width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; margin-top: 5px;';
                        mark.style.background = step.dot || 'var(--ink-4)';
                        const text = document.createElement('div');
                        text.style.minWidth = '0';
                        text.append(line('small fw-semibold', step.title || ''), line('small text-muted text-break', step.detail || ''));
                        row.append(mark, text);
                        steps.append(row);
                    });
                    parts.push(steps);
                }
                // INTG-14 part C1: what the token can do (one row per feature: a dot, the feature, its state and why),
                // then the warnings (a token with more than it needs, one that expires soon). Same row as a step.
                const detailRow = (dot, title, detail, kind, value) => {
                    const row = document.createElement('div');
                    row.className = 'd-flex gap-2 align-items-start';
                    row.dataset[kind] = value;
                    const mark = document.createElement('span');
                    mark.style.cssText = 'width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; margin-top: 5px;';
                    mark.style.background = dot || 'var(--ink-4)';
                    const text = document.createElement('div');
                    text.style.minWidth = '0';
                    text.append(line('small fw-semibold', title || ''));
                    if (detail) text.append(line('small text-muted text-break', detail));
                    row.append(mark, text);
                    return row;
                };
                if (detailed && Array.isArray(result.features) && result.features.length) {
                    const features = document.createElement('div');
                    features.className = 'd-flex flex-column gap-2 mt-2';
                    result.features.forEach((feature) => {
                        const detail = [feature.state_label, feature.reason].filter(Boolean).join(' · ');
                        features.append(detailRow(feature.dot, feature.label, detail, 'testFeature', feature.state));
                    });
                    parts.push(features);
                }
                if (detailed && Array.isArray(result.warnings) && result.warnings.length) {
                    const warnings = document.createElement('div');
                    warnings.className = 'd-flex flex-column gap-2 mt-2';
                    result.warnings.forEach((warning) => {
                        warnings.append(detailRow('var(--sev-medium)', warning, '', 'testWarning', '1'));
                    });
                    parts.push(warnings);
                }
                if (detailed && Array.isArray(result.facts) && result.facts.length) {
                    const list = document.createElement('dl');
                    list.className = 'integration-kv mb-0 mt-2';
                    result.facts.forEach(([label, value]) => {
                        const dt = document.createElement('dt');
                        dt.textContent = label;
                        const dd = document.createElement('dd');
                        dd.textContent = value;
                        list.append(dt, dd);
                    });
                    parts.push(list);
                }
                cell.replaceChildren(...parts);
            } catch (_) {
                if (cell) cell.replaceChildren(line('small text-danger', button.dataset.labelFailed || ''));
            } finally {
                button.removeAttribute('data-integration-test-running');
                // A form's fields may have been emptied meanwhile: the page's own check keeps `-blocked` current.
                button.disabled = button.hasAttribute('data-integration-test-blocked');
            }
        });
    });
}
window.initIntegrationConnectionTest = initIntegrationConnectionTest;
document.addEventListener('DOMContentLoaded', () => { initIntegrationConnectionTest(); });

// Test before save: the form's Test button (`data-integration-test-form`) is enabled once every field marked
// `data-test-required` that is in use (not disabled: initIntegrationConnectionForm disables the fields of the provider,
// edition and credential kind not chosen) has a value. A credential field may stay empty while the stored credential is
// of the chosen provider and kind (`data-test-stored`) and "Clear the stored credential" is not ticked. The texts come
// from the page (`data-label-missing` on the reason element, `data-test-label` on each field); the request and its
// result are initIntegrationConnectionTest's. Names no provider.
function initIntegrationConnectionTestRequirements(root = document) {
    const form = root.querySelector('form[data-integration-connection-form]');
    const button = form && form.querySelector('[data-integration-test-form]');
    if (!button) return;
    const reason = form.querySelector('[data-integration-test-reason]');
    const provider = form.querySelector('[data-connection-provider]');
    const chosenAuth = () => {
        const field = Array.from(form.querySelectorAll('[data-connection-auth]')).find((el) => !el.disabled
            && (el.tagName === 'SELECT' || el.checked));
        return field ? field.value : '';
    };
    const update = () => {
        const kind = `${provider ? provider.value : ''} ${chosenAuth()}`;
        const clearing = Array.from(form.querySelectorAll('input[name="clear_secret"]'))
            .some((el) => !el.disabled && el.checked);
        const missing = [];
        form.querySelectorAll('[data-test-required]').forEach((field) => {
            if (field.disabled || field.value.trim()) return;
            if (!clearing && field.dataset.testStored && field.dataset.testStored === kind) return;
            const label = field.dataset.testLabel || '';
            if (!missing.includes(label)) missing.push(label);
        });
        const blocked = missing.length > 0;
        button.toggleAttribute('data-integration-test-blocked', blocked);
        if (!button.hasAttribute('data-integration-test-running')) button.disabled = blocked;
        if (reason) {
            reason.textContent = blocked ? `${reason.dataset.labelMissing || ''} ${missing.join(', ')}` : '';
            reason.hidden = !blocked;
        }
    };
    form.addEventListener('input', update);
    // After initIntegrationConnectionForm's own change handler has enabled and disabled the fields.
    form.addEventListener('change', () => { window.setTimeout(update, 0); });
    update();
}
window.initIntegrationConnectionTestRequirements = initIntegrationConnectionTestRequirements;
document.addEventListener('DOMContentLoaded', () => { initIntegrationConnectionTestRequirements(); });

// INTG-04 part A: the connection form shows, and sends, only the fields of the chosen provider and credential kind.
// A block marked `data-provider-only="github"` is for that provider, `data-auth-only="a b"` for those credential kinds,
// `data-edition-only="cloud"` (INTG-07 part A2) for those editions, `data-issues-only="on|off"` (INTG-14 part B) for the
// state of the Issues box; a block is shown when every one of its marks
// matches, and the fields inside any hidden block are disabled, so a GitLab token and a GitHub private key are never
// sent together. The order is provider, then edition, then credential kind: Azure DevOps' Entra kinds are marked
// `data-edition-only="cloud"`, so choosing Server narrows the credential kinds to the personal access token. A field
// marked `data-keep-disabled` stays disabled. The server renders the same state, and checks everything again.
// What differs per provider is data, not code (INTG-08 part A, organizer item 9): the form's `data-provider-rules`
// JSON (routes/integration_connections._form_behaviour) says whether a new form ticks Issues, which edition fixes the
// address, which editions derive the API address (the field read-only and empty, its placeholder the derived
// address) and which have no corporate CA; the address placeholder is the web address field's
// `data-placeholder-<provider>[-<edition>]`. This function names no provider.
function initIntegrationConnectionForm(form) {
    const provider = form.querySelector('[data-connection-provider]');
    if (!provider) return;
    const webUrl = form.querySelector('[data-connection-web-url]');
    const apiUrl = form.querySelector('[data-connection-api-url]');
    const issues = form.querySelector('[data-connection-issues]');
    const ca = form.querySelector('[data-connection-ca]');
    let rules = {};
    try {
        rules = JSON.parse(form.dataset.providerRules || '{}') || {};
    } catch (_) {
        rules = {};
    }
    const blocks = Array.from(document.querySelectorAll('[data-provider-only], [data-auth-only], [data-edition-only]'));
    // INTG-05 part B: on a fresh new-connection form (`data-issues-follow-provider`) the Issues box follows the
    // provider (its rule's `issues`: unticked for GitHub and Azure DevOps since INTG-05 part D) until the
    // administrator ticks or unticks it. An existing connection's form, and one re-rendered after a refused save, keep
    // the box as the server drew it.
    let issuesFollowProvider = form.hasAttribute('data-issues-follow-provider') && !!issues;
    if (issues) issues.addEventListener('change', () => { issuesFollowProvider = false; });
    // INTG-14 part B: what depends on the Issues box (`data-issues-only="on"` shown while it is ticked, `"off"` while it
    // is not; the token card's scope list and its Issues rows) follows the box. The server draws the same state.
    const issuesOnly = Array.from(document.querySelectorAll('[data-issues-only]'));
    const syncIssuesOnly = () => {
        const on = !!(issues && issues.checked && !issues.disabled);
        issuesOnly.forEach((el) => { el.hidden = (el.dataset.issuesOnly === 'on') !== on; });
    };
    if (issues) issues.addEventListener('change', syncIssuesOnly);
    let typedWebUrl = webUrl ? webUrl.value : '';
    let typedApiUrl = apiUrl ? apiUrl.value : '';
    const checked = (selector) => {
        const field = Array.from(form.querySelectorAll(selector)).find((el) => !el.disabled
            && (el.tagName === 'SELECT' || el.checked));
        return field ? field.value : '';
    };
    const listed = (list, value) => list.split(' ').includes(value);
    const has = (list, value) => Array.isArray(list) && list.includes(value);
    // The dataset key of a `data-*` name: `placeholder-<provider>-self_hosted` -> `placeholder<Provider>SelfHosted`.
    const datasetKey = (text) => text.replace(/[-_]+([a-z0-9])/g, (_m, letter) => letter.toUpperCase());
    // `null` for a mark not decided yet: it does not hide anything in that pass.
    const matches = (el, chosen, edition, auth) => {
        const marks = el.dataset;
        if (marks.providerOnly && !listed(marks.providerOnly, chosen)) return false;
        if (edition !== null && marks.editionOnly && !listed(marks.editionOnly, edition)) return false;
        if (auth !== null && marks.authOnly && !listed(marks.authOnly, auth)) return false;
        return true;
    };
    const apply = (chosen, edition, auth) => {
        blocks.forEach((el) => { el.hidden = !matches(el, chosen, edition, auth); });
        blocks.forEach((el) => {
            el.querySelectorAll('input, select, textarea').forEach((field) => {
                if (field.hasAttribute('data-keep-disabled')) {
                    field.disabled = true;
                    return;
                }
                let node = field.closest('[data-provider-only], [data-auth-only], [data-edition-only]');
                let off = false;
                while (node && !off) {
                    off = node.hidden;
                    node = node.parentElement && node.parentElement.closest(
                        '[data-provider-only], [data-auth-only], [data-edition-only]');
                }
                field.disabled = off;
            });
        });
    };
    const firstEnabled = (selector) => {
        if (checked(selector)) return;
        const first = Array.from(form.querySelectorAll(selector)).find((el) => !el.disabled);
        if (first && first.type === 'radio') first.checked = true;
    };
    const sync = () => {
        const chosen = provider.value;
        const rule = rules[chosen] || {};
        // Pass one: the provider; then its edition, then (inside that edition) its credential kind.
        apply(chosen, null, null);
        firstEnabled('[data-connection-edition]');
        const edition = checked('[data-connection-edition]');
        apply(chosen, edition, null);
        firstEnabled('[data-connection-auth]');
        const auth = checked('[data-connection-auth]');
        apply(chosen, edition, auth);
        // A credential scope option (`data-connection-scope`, a radio group inside one edition's block) changes the
        // API address a provider derives; the rule names it as `<edition>:<scope>`.
        firstEnabled('[data-connection-scope]');
        const scope = checked('[data-connection-scope]');
        if (issuesFollowProvider) issues.checked = !!rule.issues;
        syncIssuesOnly();
        if (ca) ca.disabled = has(rule.no_ca, edition);
        if (webUrl) {
            webUrl.placeholder = webUrl.dataset[datasetKey(`placeholder-${chosen}-${edition}`)]
                || webUrl.dataset[datasetKey(`placeholder-${chosen}`)] || '';
            const fixedUrl = (rule.fixed || {})[edition] || '';
            if (fixedUrl && !webUrl.readOnly) {
                typedWebUrl = webUrl.value;
                webUrl.value = fixedUrl;
            } else if (!fixedUrl && webUrl.readOnly) {
                webUrl.value = typedWebUrl;
            }
            webUrl.readOnly = !!fixedUrl;
        }
        if (apiUrl) {
            const derived = has(rule.derived, edition);
            if (derived && !apiUrl.readOnly) {
                typedApiUrl = apiUrl.value;
                apiUrl.value = '';
            } else if (!derived && apiUrl.readOnly) {
                apiUrl.value = typedApiUrl;
            }
            apiUrl.readOnly = derived;
            const placeholders = rule.api || {};
            const scoped = (rule.api_scope || {})[`${edition}:${scope}`];
            apiUrl.placeholder = scoped || placeholders[edition] || placeholders['*'] || '';
        }
    };
    form.addEventListener('change', (event) => {
        if (event.target.matches('[data-connection-provider], [data-connection-auth], [data-connection-edition], [data-connection-scope]')) sync();
    });
    sync();
}
window.initIntegrationConnectionForm = initIntegrationConnectionForm;
document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('form[data-integration-connection-form]').forEach(initIntegrationConnectionForm);
});

// INTG-09 part B: a switch that is its own small form (the connection page's Polling card): changing it posts the
// form, the server answers with a flash and a redirect. Nothing else is in that form, so nothing half-typed goes along.
function initSubmitOnChange(root = document) {
    root.querySelectorAll('input[data-submit-on-change]').forEach((input) => {
        if (input.dataset.submitWired || !input.form) return;
        input.dataset.submitWired = '1';
        input.addEventListener('change', () => {
            if (input.form.requestSubmit) input.form.requestSubmit(); else input.form.submit();
        });
    });
}
window.initSubmitOnChange = initSubmitOnChange;
document.addEventListener('DOMContentLoaded', () => { initSubmitOnChange(); });

// INTG-05 part A (K18 b): the "Issue tracker target" section of the Project Settings window
// (templates/projects/_issue_tracker_binding.html). Its fields and buttons belong to `#issueBindingForm` (outside the
// window's own form) through the `form` attribute; a button's `formaction` is its route. The answer is JSON with the
// section rendered again by the server, which replaces this one; nothing here builds text. Without script the same
// buttons post the form and the server answers with a flash and a redirect. The connection select shows the label
// and the blocks (`data-provider-only`) of the chosen connection's provider.
function initIssueBindingSection(form = document.querySelector('form[data-issue-binding-form]')) {
    if (!form || form.dataset.bindingWired) return;
    form.dataset.bindingWired = '1';
    const section = () => document.querySelector('[data-issue-binding-section]');
    const syncProvider = () => {
        const root = section();
        const select = root && root.querySelector('[data-binding-connection]');
        if (!select) return;
        const option = select.options[select.selectedIndex];
        const provider = option ? option.dataset.provider : '';
        // A block may name several providers (`data-provider-only="github jira"`, INTG-05 part C).
        root.querySelectorAll('[data-provider-only]').forEach((el) => {
            el.hidden = !el.dataset.providerOnly.split(' ').includes(provider);
        });
        const label = root.querySelector('[data-binding-ref-label]');
        if (label && option && option.dataset.refLabel) label.textContent = option.dataset.refLabel;
        // INTG-05 part B: the target's placeholder follows the provider (group/project, owner/repo).
        const target = root.querySelector('[data-binding-target]');
        if (target && option && option.dataset.placeholder) target.placeholder = option.dataset.placeholder;
    };
    // INTG-06 part A3: a required field with listed values that is an array is a filterable checkbox list with a chip
    // strip, wired by the same picker as the access and API-token lists. Run on load and on every section the server
    // draws again; the initial change event paints the chips of the values already ticked.
    const initWorkflowPickers = (root) => {
        (root || section() || document).querySelectorAll('[data-wf-picker]').forEach((picker) => {
            if (picker.dataset.wfWired || !window.initMultiUserPicker) return;
            picker.dataset.wfWired = '1';
            window.initMultiUserPicker({
                modal: picker,
                filterInput: picker.querySelector('[data-wf-filter]'),
                clearFilterBtn: picker.querySelector('[data-wf-clear]'),
                listGroup: picker.querySelector('[data-wf-list]'),
                emptyMsg: picker.querySelector('[data-wf-empty]'),
                chipContainer: picker.querySelector('[data-wf-chips]'),
                countBadge: picker.querySelector('[data-wf-count]'),
                checkboxClass: 'wf-picker-checkbox',
                rowClass: 'wf-picker-row',
                requireSelection: false,
            });
            const first = picker.querySelector('.wf-picker-checkbox');
            if (first) first.dispatchEvent(new Event('change', { bubbles: true }));
        });
    };
    // INTG-06 part A2: the Workflow block. A rule's transition select is live only while its "This transition"
    // radio is chosen.
    const syncWorkflowModes = (root) => {
        (root || section() || document).querySelectorAll('[data-wf-transition]').forEach((select) => {
            const chosen = (root || section() || document).querySelector(
                `input[name="binding_wf_${select.dataset.wfTransition}_mode"]:checked`);
            select.disabled = !chosen || chosen.value !== 'transition';
        });
    };
    // Changing the project key or the connection of a binding that has a workflow policy: the transition ids it
    // names may not exist in the other project, so the block's warning shows (the server draws it hidden).
    const syncKeyWarning = () => {
        const root = section();
        const warning = root && root.querySelector('[data-wf-key-warning]');
        if (!warning) return;
        const target = root.querySelector('[data-binding-target]');
        const connection = root.querySelector('[data-binding-connection]');
        const keyChanged = !!target && target.value.trim().toUpperCase() !== (warning.dataset.savedKey || '').toUpperCase();
        const connectionChanged = !!connection && connection.value !== warning.dataset.savedConnection;
        warning.hidden = !(keyChanged || connectionChanged);
    };
    document.addEventListener('change', (event) => {
        if (event.target.matches('[data-binding-connection]')) { syncProvider(); syncKeyWarning(); }
        if (event.target.matches('[data-wf-mode]')) syncWorkflowModes();
    });
    document.addEventListener('input', (event) => {
        if (event.target.matches('[data-binding-target]')) syncKeyWarning();
    });
    // Enter in a text field of the section means Validate, as it did before the Check workflow button joined it
    // (the form's default button is the first submit button in the document).
    document.addEventListener('keydown', (event) => {
        const field = event.target;
        if (event.key !== 'Enter' || !field.matches || !field.matches('input[form="issueBindingForm"]')
            || field.type === 'checkbox' || field.type === 'radio') return;
        event.preventDefault();
        const validate = document.querySelector('[form="issueBindingForm"][data-binding-action="validate"]');
        if (validate && !validate.disabled && form.requestSubmit) form.requestSubmit(validate);
    });
    form.addEventListener('submit', async (event) => {
        const button = event.submitter;
        if (button && button.dataset.confirmText && !window.confirm(button.dataset.confirmText)) {
            event.preventDefault();
            return;
        }
        if (!window.fetch) return;
        event.preventDefault();
        const url = (button && button.getAttribute('formaction')) || form.getAttribute('action');
        const buttons = Array.from(document.querySelectorAll('[form="issueBindingForm"][type="submit"]'));
        buttons.forEach((b) => { b.disabled = true; });
        let replaced = false;
        try {
            const response = await fetch(url, {
                method: 'POST', body: new FormData(form), credentials: 'same-origin',
                headers: { Accept: 'application/json' },
            });
            if (response.redirected) { window.location.href = response.url; return; }
            const result = await response.json();
            const current = section();
            if (result && typeof result.html === 'string' && current) {
                const holder = document.createElement('div');
                holder.innerHTML = result.html;
                const fresh = holder.querySelector('[data-issue-binding-section]');
                if (fresh) {
                    current.replaceWith(fresh);
                    replaced = true;
                    syncProvider();
                    syncWorkflowModes();
                    initWorkflowPickers(fresh);
                    const notice = fresh.querySelector('[data-binding-validation], [data-binding-notice]');
                    (notice || fresh).scrollIntoView({ block: 'nearest', behavior: 'smooth' });
                }
            }
        } catch (_) {
            // No answer the section can show: the buttons come back, nothing changed on the page.
        } finally {
            if (!replaced) buttons.forEach((b) => { b.disabled = false; });
        }
    });
    syncProvider();
    initWorkflowPickers();
}
window.initIssueBindingSection = initIssueBindingSection;

// INTG-12 part B: issue rules (templates/issue_rules/, templates/projects/_issue_rules.html; routes/issue_rules.py).
// The rule form's fields all belong to `#ruleForm` through the `form` attribute, so this reads the form's elements, not
// its children. `initIssueRulesForm` is the form's own behaviour (scope choice, the scanner filter, which grouping is on
// offer) and works on the rule's page and in the Project Settings window alike. `initIssueRulesSection` is the window's:
// its buttons post `#ruleForm` with `fetch` and the server's answer (the section rendered again) replaces the section;
// Edit, Add rule and Cancel load it the same way. Preview (both places) asks the GET route for the card and draws it in
// the form's preview slot: it writes nothing, and the csrf token is left out of its address.
function initIssueRulesForm(root = document) {
    const form = document.getElementById('ruleForm');
    if (!form) return;
    const fields = (name) => Array.from(form.elements).filter((el) => el.name === name);
    const syncScope = () => {
        const chosen = fields('scope_type').find((el) => el.type === 'radio' && el.checked);
        if (!chosen) return;
        root.querySelectorAll('[data-rule-scope-block]').forEach((block) => {
            const active = block.dataset.ruleScopeBlock === chosen.value;
            block.hidden = !active;
            block.querySelectorAll('select').forEach((select) => { select.disabled = !active; });
        });
    };
    // Grouping by component version is on offer only while the rule is limited to package and OS findings.
    const syncGrouping = () => {
        const choice = root.querySelector('[data-rule-grouping-choice] input');
        if (!choice) return;
        const kinds = fields('categories').filter((el) => el.checked).map((el) => el.value);
        const allowed = kinds.length > 0 && kinds.every((kind) => kind === 'package' || kind === 'os');
        choice.disabled = !allowed;
        if (!allowed && choice.checked) {
            const none = fields('grouping').find((el) => el.value === 'none');
            if (none) none.checked = true;
        }
    };
    root.querySelectorAll('[data-rule-picker]').forEach((picker) => {
        if (picker.dataset.pickerWired) return;
        picker.dataset.pickerWired = '1';
        const filter = picker.querySelector('[data-rule-picker-filter]');
        const count = picker.querySelector('[data-rule-picker-count]');
        const rows = Array.from(picker.querySelectorAll('[data-rule-picker-row]'));
        const refresh = () => {
            if (count) count.textContent = secopsT('picker.selected', { n: rows.filter((row) => row.querySelector('input').checked).length });
        };
        if (filter) filter.addEventListener('input', () => {
            const needle = filter.value.trim().toLowerCase();
            rows.forEach((row) => { row.hidden = needle !== '' && !row.dataset.rulePickerRow.includes(needle); });
        });
        rows.forEach((row) => row.querySelector('input').addEventListener('change', refresh));
        refresh();
    });
    if (!form.dataset.rulesWired) {
        form.dataset.rulesWired = '1';
        document.addEventListener('change', (event) => {
            if (!event.target.form || event.target.form !== form) return;
            if (event.target.name === 'scope_type') syncScope();
            if (event.target.name === 'categories') syncGrouping();
        });
    }
    syncScope();
    syncGrouping();
}
window.initIssueRulesForm = initIssueRulesForm;

function initIssueRulesPreview() {
    if (document.body.dataset.rulesPreviewWired) return;
    document.body.dataset.rulesPreviewWired = '1';
    document.addEventListener('click', async (event) => {
        const button = event.target.closest('[data-rule-preview-button]');
        if (!button) return;
        const form = document.getElementById('ruleForm');
        const slot = document.querySelector('[data-rule-preview-slot]');
        if (!form || !slot || !window.fetch) return;
        event.preventDefault();
        const params = new URLSearchParams();
        new FormData(form).forEach((value, key) => {
            if (key !== 'csrf_token' && typeof value === 'string') params.append(key, value);
        });
        button.disabled = true;
        try {
            const response = await fetch(`${button.dataset.previewUrl}?${params.toString()}`, {
                credentials: 'same-origin', headers: { Accept: 'application/json' },
            });
            const result = await response.json();
            if (result && typeof result.html === 'string') {
                slot.innerHTML = result.html;
                slot.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            }
        } catch (_) {
            // No answer: the slot keeps what it had.
        } finally {
            button.disabled = false;
        }
    });
}
window.initIssueRulesPreview = initIssueRulesPreview;

function initIssueRulesSection() {
    const form = document.querySelector('form[data-issue-rules-form]');
    if (!form || form.dataset.rulesSectionWired) return;
    form.dataset.rulesSectionWired = '1';
    const section = () => document.querySelector('[data-issue-rules-section]');
    const draw = (html) => {
        const current = section();
        if (!current || typeof html !== 'string') return false;
        const holder = document.createElement('div');
        holder.innerHTML = html;
        const fresh = holder.querySelector('[data-issue-rules-section]');
        if (!fresh) return false;
        current.replaceWith(fresh);
        initIssueRulesForm(fresh);
        const notice = fresh.querySelector('[data-rules-notice]');
        (notice || fresh).scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        return true;
    };
    document.addEventListener('click', async (event) => {
        const link = event.target.closest('[data-rules-load]');
        if (!link || !section() || !section().contains(link) || !window.fetch) return;
        event.preventDefault();
        try {
            const response = await fetch(link.dataset.rulesLoad, { credentials: 'same-origin', headers: { Accept: 'application/json' } });
            const result = await response.json();
            draw(result && result.html);
        } catch (_) {
            // Nothing the section can show: it stays as it was.
        }
    });
    form.addEventListener('submit', async (event) => {
        if (!window.fetch) return;
        event.preventDefault();
        const button = event.submitter;
        const url = (button && button.getAttribute('formaction')) || form.getAttribute('action');
        const body = new FormData(form);
        // A button's own name and value (the mode it asks for) travel with the form.
        if (button && button.name) body.append(button.name, button.value);
        const buttons = Array.from(document.querySelectorAll('[form="ruleForm"][type="submit"]'));
        buttons.forEach((b) => { b.disabled = true; });
        let replaced = false;
        try {
            const response = await fetch(url, { method: 'POST', body, credentials: 'same-origin', headers: { Accept: 'application/json' } });
            if (response.redirected) { window.location.href = response.url; return; }
            const result = await response.json();
            replaced = draw(result && result.html);
        } catch (_) {
            // No answer the section can show: the buttons come back, nothing changed on the page.
        } finally {
            if (!replaced) buttons.forEach((b) => { b.disabled = false; });
        }
    });
}
window.initIssueRulesSection = initIssueRulesSection;

document.addEventListener('DOMContentLoaded', () => {
    initIssueRulesForm();
    initIssueRulesPreview();
    initIssueRulesSection();
});

// The finding page's "Bind a target" links to `/project/<id>#issue-tracker`: open the Project Settings window there.
function openIssueBindingFromHash() {
    // `#automatic-issues` (INTG-12 part B) reopens the window at the rules section, where a no-script save lands.
    // `#issue-target-default` (ISSUE-AUTOBIND-01 part C) opens the Product page's Settings window at the Product's
    // default issue target; on Settings > Connected features there is no such window and the browser's own anchor does.
    let anchor = 'issue-tracker';
    let modalId = 'productSettingsModal';
    if (window.location.hash === '#automatic-issues') anchor = 'automatic-issues';
    if (window.location.hash === '#issue-target-default') { anchor = 'issue-target-default'; modalId = 'editProductModal'; }
    if (window.location.hash !== '#' + anchor) return;
    const modalEl = document.getElementById(modalId);
    const target = document.getElementById(anchor);
    if (!modalEl || !target || !window.bootstrap) return;
    modalEl.addEventListener('shown.bs.modal', () => target.scrollIntoView({ block: 'start' }), { once: true });
    window.bootstrap.Modal.getOrCreateInstance(modalEl).show();
}
document.addEventListener('DOMContentLoaded', () => {
    initIssueBindingSection();
    openIssueBindingFromHash();
});

// DISC-02: the repository discovery list (/config/discover-projects). One form holds two tab panels (Importable /
// Already imported); the filter box narrows the rows of both by their `data-search` text (path, name, project), the
// numbers in the tab labels follow the visible rows, and a panel with rows but no match shows its "no match" line.
// The filter is client-side only and has no name, so it is never posted; Enter in it does not submit the form. Rows
// that are ticked but hidden by the filter (or on the other tab) are still posted, so the "N selected" counter counts
// every ticked box and says how many of them the filter hides. Does nothing on another page.
function initDiscoveryList({ form = document.querySelector('[data-discovery-form]'), input = '#discovery-filter',
                             tabs = 'discovery-tabs', selected = '[data-discovery-selected]' } = {}) {
    if (!form) return;
    const box = form.querySelector(input);
    const tablist = document.getElementById(tabs);
    const counter = form.querySelector(selected);
    const panels = Array.from(form.querySelectorAll('[data-discovery-panel]'));
    const bar = tablist ? initTabBar(tablist) : null;

    const setLabel = (name, count) => {
        const tab = tablist && tablist.querySelector(`[data-tab="${name}"]`);
        const label = tab && tab.querySelector('span');
        if (label) label.textContent = label.textContent.replace(/\d+/, String(count));
    };
    const countSelected = () => {
        const ticked = Array.from(form.querySelectorAll('input[name="project_ids"]:checked'));
        if (!counter) return;
        const hidden = ticked.filter((c) => c.closest('tr[data-repository-id]').hidden).length;
        let text = counter.dataset.selectedTemplate.replace('__N__', String(ticked.length));
        if (hidden) text += ' · ' + counter.dataset.hiddenTemplate.replace('__N__', String(hidden));
        counter.textContent = text;
    };
    const apply = () => {
        const query = box ? box.value.trim().toLowerCase() : '';
        panels.forEach((panel) => {
            const rows = Array.from(panel.querySelectorAll('tr[data-repository-id]'));
            let visible = 0;
            rows.forEach((row) => {
                const match = !query || (row.getAttribute('data-search') || '').includes(query);
                row.hidden = !match;
                if (match) visible++;
            });
            setLabel(panel.dataset.discoveryPanel, visible);
            const none = panel.querySelector('[data-discovery-nomatch]');
            if (none) none.hidden = visible > 0;
        });
        countSelected();
    };

    if (box) {
        box.addEventListener('input', apply);
        box.addEventListener('keydown', (event) => {
            if (event.key === 'Enter') event.preventDefault();
        });
    }
    form.addEventListener('change', (event) => {
        if (event.target && event.target.name === 'project_ids') countSelected();
    });
    if (bar) {
        const initial = tablist.querySelector(`[data-tab="${form.dataset.initialTab}"]`);
        bar.select(initial || bar.tabs[0]);
        tablist.addEventListener('click', countSelected);
        tablist.addEventListener('keydown', countSelected);
    }
    apply();
}
window.initDiscoveryList = initDiscoveryList;
document.addEventListener('DOMContentLoaded', () => initDiscoveryList());

// UX-1 D4: the header checkbox of the Importable table ticks the visible rows that can be imported, up to the cap the
// route enforces (`data-max-selected` on the form). initDiscoveryList counts the ticked boxes from the `change` events
// dispatched here. Does nothing on another page, or when the list has no Importable table.
function initDiscoverySelectAll(form = document.querySelector('[data-discovery-form]')) {
    const head = form && form.querySelector('[data-discovery-select-all]');
    if (!head) return;
    const cap = parseInt(form.dataset.maxSelected, 10) || 100;
    const note = form.querySelector('[data-discovery-cap-note]');
    const panel = head.closest('[data-discovery-panel]');
    const boxes = () => Array.from(panel.querySelectorAll('tr[data-repository-id]')).filter((tr) => !tr.hidden)
        .map((tr) => tr.querySelector('input[name="project_ids"]')).filter((box) => box && !box.disabled);
    const total = () => form.querySelectorAll('input[name="project_ids"]:checked').length;
    const sync = () => {
        const shown = boxes();
        const ticked = shown.filter((box) => box.checked).length;
        head.checked = shown.length > 0 && ticked === shown.length;
        head.indeterminate = ticked > 0 && ticked < shown.length;
        head.disabled = shown.length === 0;
        if (note) note.hidden = total() < cap;
    };
    head.addEventListener('change', () => {
        boxes().forEach((box) => {
            const want = head.checked && (box.checked || total() < cap);
            if (box.checked !== want) {
                box.checked = want;
                box.dispatchEvent(new Event('change', { bubbles: true }));
            }
        });
        sync();
    });
    form.addEventListener('change', (event) => {
        if (event.target.name === 'project_ids') sync();
    });
    // The filter and the tabs hide rows after their own listeners run: look again on the next turn of the loop.
    const later = () => setTimeout(sync, 0);
    const filter = form.querySelector('[data-discovery-filter]');
    if (filter) filter.addEventListener('input', later);
    const tabs = document.getElementById('discovery-tabs');
    if (tabs) tabs.addEventListener('click', later);
    sync();
}
window.initDiscoverySelectAll = initDiscoverySelectAll;
document.addEventListener('DOMContentLoaded', () => initDiscoverySelectAll());

// --- Custom parser pages (PARSE-14 part 2) ---------------------------------------------------------------------------
// The Test modal on /config/parsers posts a sample to the parser's test endpoint and lists the first findings. Every
// word comes from the form's data attributes; every value from the report goes in through textContent.
function initParserTestForms(root = document) {
    root.querySelectorAll('form[data-parser-test]').forEach((form) => {
        const pid = form.dataset.parserTest;
        const results = document.getElementById(`test-results-${pid}`);
        const errorBox = document.getElementById(`test-error-${pid}`);
        const count = document.getElementById(`count-${pid}`);
        const tbody = document.getElementById(`preview-tbody-${pid}`);
        if (!results || !errorBox || !count || !tbody) return;
        const cell = (text, className) => {
            const td = document.createElement('td');
            if (className) td.className = className;
            td.textContent = text;
            return td;
        };
        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            results.classList.add('d-none');
            errorBox.classList.add('d-none');
            try {
                const resp = await fetch(form.dataset.parserTestUrl, { method: 'POST', body: new FormData(form), credentials: 'same-origin' });
                const data = await resp.json();
                if (!data.success) {
                    errorBox.textContent = (form.dataset.tFailed || '%s').replace('__ERROR__', data.error || '');
                    errorBox.classList.remove('d-none');
                    return;
                }
                count.textContent = String(data.count);
                tbody.replaceChildren();
                (data.preview || []).forEach((f) => {
                    const tr = document.createElement('tr');
                    const title = cell(f.title || form.dataset.tMissing || '', 'ps-2 text-wrap fw-medium text-body');
                    if (!f.title) title.classList.add('text-danger');
                    tr.appendChild(title);
                    const sevTd = document.createElement('td');
                    const chip = document.createElement('span');
                    const tone = { Critical: 'text-danger', High: 'text-warning', Medium: 'text-info', Low: 'text-success' }[f.severity] || 'text-muted';
                    chip.className = `chip ${tone}`;
                    chip.textContent = f.severity || '';
                    sevTd.appendChild(chip);
                    tr.appendChild(sevTd);
                    tr.appendChild(cell(f.component_name || '—', 'text-muted'));
                    const cveTd = cell('', 'pe-2 text-muted');
                    const code = document.createElement('code');
                    code.textContent = f.cve || '—';
                    cveTd.appendChild(code);
                    tr.appendChild(cveTd);
                    tbody.appendChild(tr);
                });
                results.classList.remove('d-none');
            } catch (err) {
                errorBox.textContent = (form.dataset.tUnreachable || '%s').replace('__ERROR__', String(err));
                errorBox.classList.remove('d-none');
            }
        });
    });
}
window.initParserTestForms = initParserTestForms;
document.addEventListener('DOMContentLoaded', () => { initParserTestForms(); });

// The parser builder wizard (templates/config/parser_builder.html). The sample file never leaves the browser's
// File object except as the body of each step's request (K9 a); the definition document lives in `state.doc` and
// mirrors the form; the structure, the dry run and the identity block arrive rendered from the server.
function initParserBuilder(root = document) {
    const page = root.querySelector('[data-parser-builder]');
    const configEl = document.getElementById('parserBuilderConfig');
    if (!page || !configEl) return;
    let cfg;
    try { cfg = JSON.parse(configEl.textContent); } catch (_) { return; }
    const T = cfg.t || {};
    const V = cfg.vocabulary;
    const DRAFT_KEY = 'parserBuilder:draft';
    const q = (sel) => page.querySelector(sel);
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    const csrf = csrfMeta ? csrfMeta.getAttribute('content') : '';
    const state = { doc: cfg.doc || null, section: 0, format: cfg.doc ? cfg.doc.file_format : null, report: null,
                    comparison: null, ranFor: null, guessed: false, previewAll: false, current: 'upload' };

    const sampleInput = q('[data-builder-sample]');
    const secondInput = q('[data-builder-second]');
    const nameInput = q('[data-builder-name]');
    const categorySelect = q('[data-builder-category]');
    const versionInput = q('[data-builder-version]');
    const requestPanel = document.getElementById('builder-step-request');

    const bar = initTabBar(document.getElementById('builderSteps'), {
        onSelect: (tab) => { if (requestPanel) requestPanel.hidden = true; state.current = tab.dataset.tab; persist(); },
    });
    function go(name) {
        const tab = bar.tabs.find((t) => t.dataset.tab === name);
        if (tab) {
            bar.select(tab);
        } else if (name === 'request' && requestPanel) {
            bar.tabs.forEach((t) => {
                t.setAttribute('aria-selected', 'false');
                const panel = document.getElementById(t.getAttribute('aria-controls'));
                if (panel) panel.hidden = true;
            });
            requestPanel.hidden = false;
            state.current = 'request';
            prepareRequest();
        }
        window.scrollTo({ top: 0, behavior: 'smooth' });
    }
    page.querySelectorAll('[data-builder-go]').forEach((b) => b.addEventListener('click', () => {
        if (b.hasAttribute('data-builder-needs-run') && !state.report) { setStatus(T.dry_run_first); return; }
        go(b.dataset.builderGo);
    }));

    function setStatus(text) { const el = q('[data-builder-status-1]'); if (el) el.textContent = text || ''; }
    function formData(extra = {}) {
        const fd = new FormData();
        fd.append('csrf_token', csrf);
        Object.entries(extra).forEach(([k, v]) => { if (v !== undefined && v !== null) fd.append(k, v); });
        return fd;
    }
    async function post(url, fd) {
        const resp = await fetch(url, { method: 'POST', body: fd, credentials: 'same-origin' });
        let data = null;
        try { data = await resp.json(); } catch (_) { data = null; }
        return { status: resp.status, data };
    }
    function docJson() { return JSON.stringify(state.doc); }
    function persist() {
        try {
            sessionStorage.setItem(DRAFT_KEY, JSON.stringify({
                doc: state.doc, name: nameInput ? nameInput.value : '', category: categorySelect ? categorySelect.value : '',
                version: versionInput ? versionInput.value : '', definitionId: cfg.definition ? cfg.definition.id : null,
                step: state.current, format: state.format }));
        } catch (_) { /* storage may be unavailable; the wizard works without it */ }
    }
    function restoreDraft() {
        let draft = null;
        try { draft = JSON.parse(sessionStorage.getItem(DRAFT_KEY) || 'null'); } catch (_) { draft = null; }
        if (!draft || !draft.doc) return;
        const sameTarget = (draft.definitionId || null) === (cfg.definition ? cfg.definition.id : null);
        if (!sameTarget) return;
        state.doc = draft.doc;
        state.format = draft.format || draft.doc.file_format;
        if (nameInput && !nameInput.readOnly && draft.name) nameInput.value = draft.name;
        if (categorySelect && !categorySelect.disabled && draft.category) categorySelect.value = draft.category;
        if (versionInput && draft.version) versionInput.value = draft.version;
        const band = q('[data-builder-restored]');
        if (band) band.hidden = false;
    }

    // ---- step 1: inspect ----------------------------------------------------------------------------------------
    function sampleFile() { return sampleInput && sampleInput.files && sampleInput.files[0]; }
    const inspectButton = q('[data-builder-inspect]');
    if (inspectButton) inspectButton.addEventListener('click', inspect);
    async function inspect() {
        const file = sampleFile();
        const unsupported = q('[data-builder-unsupported]');
        if (unsupported) unsupported.hidden = true;
        if (!file) { setStatus(T.no_file); return; }
        if (cfg.limits && file.size > cfg.limits.sample_bytes) { setStatus(`${file.name}: ${file.size} B > ${cfg.limits.sample_bytes} B`); return; }
        setStatus(T.uploading);
        inspectButton.disabled = true;
        try {
            const { status, data } = await post(cfg.urls.inspect, formData({ sample: file }));
            if (!data) { setStatus(T.network); return; }
            if (!data.ok) {
                setStatus(data.error || '');
                if (data.kind === 'unsupported' && unsupported) unsupported.hidden = false;
                return;
            }
            setStatus('');
            state.format = data.format;
            const fmt = q('[data-builder-format]'); if (fmt) fmt.textContent = data.format.toUpperCase();
            const fn = q('[data-builder-filename]'); if (fn) fn.textContent = data.filename || '';
            const structure = q('[data-builder-structure]'); if (structure) structure.innerHTML = data.structure_html;
            const notes = q('[data-builder-notes]');
            if (notes) { notes.replaceChildren(); (data.notes || []).forEach((n) => { const li = document.createElement('li'); li.textContent = n; notes.appendChild(li); }); }
            const info = q('[data-builder-sample-info]'); if (info) info.textContent = `${data.filename} · ${data.sample_bytes} B · ${data.format.toUpperCase()}`;
            if (!state.doc || (!cfg.definition && state.doc.file_format !== data.format)) {
                state.doc = data.doc;
                state.guessed = true;
                state.ai = null;
            }
            const guessBand = q('[data-builder-guess-band]'); if (guessBand) guessBand.hidden = !state.guessed;
            state.report = null; state.ranFor = null;
            const skeleton = q('[data-ai-skeleton]');
            if (skeleton && data.skeleton_html) skeleton.innerHTML = data.skeleton_html;
            if (proposeButton) proposeButton.disabled = !(data.skeleton && !data.skeleton.too_large);
            const aiResult = q('[data-ai-result]'); if (aiResult) aiResult.replaceChildren();
            renderEditor();
            persist();
            go('inspect');
        } catch (_) {
            setStatus(T.network);
        } finally {
            inspectButton.disabled = false;
        }
    }

    // ---- step 2: the AI proposal (PARSE-14 part 3; admin only, the button exists only when the step is on) ---------
    const proposeButton = q('[data-ai-propose]');
    if (proposeButton) proposeButton.addEventListener('click', propose);
    async function propose() {
        const file = sampleFile();
        const status = q('[data-ai-status]');
        const result = q('[data-ai-result]');
        if (!file) { if (status) status.textContent = T.no_file; return; }
        proposeButton.disabled = true;
        if (status) status.textContent = T.proposing;
        try {
            const { data } = await post(cfg.urls.propose, formData({
                sample: file, name: nameInput ? nameInput.value : '',
                definition_id: cfg.definition ? String(cfg.definition.id) : '' }));
            if (!data) { if (status) status.textContent = T.network; return; }
            if (status) status.textContent = data.html ? '' : (data.error || '');
            if (result && data.html) result.innerHTML = data.html;
            if (data.doc) {
                state.doc = data.doc;
                state.section = 0;
                state.ai = { doc: docJson(), model: data.model || '', token: data.origin_token || '' };
                state.guessed = false;
                state.report = null; state.ranFor = null;
                const guessBand = q('[data-builder-guess-band]'); if (guessBand) guessBand.hidden = true;
                renderEditor();
                renderFacts();
                persist();
            }
        } catch (_) {
            if (status) status.textContent = T.network;
        } finally {
            proposeButton.disabled = false;
        }
    }
    function origin() {
        if (!state.ai) return 'manual';
        return state.ai.doc === docJson() ? 'ai' : 'ai_edited';
    }

    // ---- step 3: the editor -------------------------------------------------------------------------------------
    const specOf = (spec) => (typeof spec === 'string' ? { path: spec } : Object.assign({}, spec));
    const sourceKind = (spec) => ('const' in spec ? 'const' : ('concat' in spec ? 'concat' : (spec.scope === 'ancestor' ? 'ancestor' : 'path')));
    const outputOf = (attr) => (V.attribute_to_output[attr] || attr);
    function section() { return state.doc.sections[state.section]; }
    function mappedOutputs() {
        const names = new Set();
        (state.doc.sections || []).forEach((s) => Object.keys(s.fields || {}).forEach((n) => names.add(n)));
        return names;
    }
    function el(tag, attrs = {}, children = []) {
        const node = document.createElement(tag);
        Object.entries(attrs).forEach(([k, v]) => {
            if (k === 'class') node.className = v;
            else if (k === 'text') node.textContent = v;
            else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
            else node.setAttribute(k, v);
        });
        children.forEach((c) => node.appendChild(c));
        return node;
    }
    function option(value, label, selected) {
        const o = el('option', { value, text: label });
        if (selected) o.selected = true;
        return o;
    }
    function sampleValue(name) {
        const row = state.report && state.report.preview && state.report.preview[0];
        if (!row) return '';
        const map = { title: row.title, severity: row.severity, file_path: row.file_path, line: row.line, cve: row.cve,
                      cwe: row.cwe, component_name: row.component, unique_id: row.uid };
        const v = map[name];
        return v === undefined || v === null || v === '' ? '' : String(v);
    }
    function paramDefault(kind) {
        return { text: '', template: '', sep: ',', int: 0, length: 100, table: {}, part: V.file_line_parts[0] }[kind];
    }
    function transformChip(field, index, transform) {
        const spec = V.transforms[transform.op] || { required: {}, optional: {} };
        const chip = el('span', { class: 'chip m', style: 'height: auto; padding: 2px 6px; gap: 4px; flex-wrap: wrap;' });
        chip.appendChild(el('span', { text: transform.op }));
        Object.entries(Object.assign({}, spec.required, spec.optional)).forEach(([pname, kind]) => {
            let input;
            if (kind === 'part') {
                input = el('select', { class: 'form-select form-select-sm', style: 'width: auto; height: 20px; padding: 0 4px; font-size: 10.5px;' });
                V.file_line_parts.forEach((p) => input.appendChild(option(p, p, transform[pname] === p)));
            } else {
                input = el('input', { class: 'form-control form-control-sm', style: 'width: 70px; height: 20px; padding: 0 4px; font-size: 10.5px;', placeholder: pname });
                input.value = kind === 'table' ? Object.entries(transform[pname] || {}).map(([k, v]) => `${k}=${v}`).join(', ')
                            : (transform[pname] === undefined || transform[pname] === null ? '' : String(transform[pname]));
            }
            input.addEventListener('change', () => {
                let value = input.value;
                if (kind === 'int' || kind === 'length') value = parseInt(value, 10); if (Number.isNaN(value)) value = kind === 'length' ? 1 : 0;
                if (kind === 'table') {
                    const table = {};
                    input.value.split(',').forEach((pair) => { const i = pair.indexOf('='); if (i > 0) table[pair.slice(0, i).trim()] = pair.slice(i + 1).trim(); });
                    value = table;
                }
                transform[pname] = value;
                markChanged();
            });
            chip.appendChild(input);
        });
        chip.appendChild(el('button', { type: 'button', class: 'btn btn-sm btn-light border py-0 px-1', style: 'height: 18px; font-size: 10px;', text: '×',
                                        'aria-label': T.remove, onclick: () => { const s = specOf(section().fields[field]); s.transforms.splice(index, 1); if (!s.transforms.length) delete s.transforms; section().fields[field] = s; renderEditor(); markChanged(); } }));
        return chip;
    }
    function fieldRow(name, rawSpec) {
        const spec = specOf(rawSpec);
        const kind = sourceKind(spec);
        const row = el('div', { class: 'd-grid py-2 border-bottom', style: 'grid-template-columns: 150px minmax(160px, 1.4fr) minmax(180px, 1.2fr) minmax(120px, 1fr) 28px; gap: 8px; align-items: start; border-color: var(--line-2) !important;', 'data-field-row': name });
        const label = el('span', { class: 'm fw-semibold', style: 'font-size: 11.5px; padding-top: 6px;', text: name });
        if (V.required.includes(name)) label.appendChild(el('span', { class: 'text-danger', text: ' *' }));
        row.appendChild(label);
        const source = el('div', { class: 'd-flex flex-wrap gap-1' });
        const kindSelect = el('select', { class: 'form-select form-select-sm', style: 'width: auto; max-width: 100%;' });
        [['path', T.path], ['ancestor', T.ancestor], ['const', T.const], ['concat', T.concat]].forEach(([v, l]) => kindSelect.appendChild(option(v, l, v === kind)));
        const value = el('input', { class: 'form-control form-control-sm m', style: 'flex: 1 1 120px; min-width: 100px;' });
        value.value = kind === 'const' ? String(spec.const) : (kind === 'concat' ? (spec.concat || []).join('') : (spec.path || ''));
        const depth = el('input', { type: 'number', class: 'form-control form-control-sm m', style: 'width: 64px;', min: '1', max: String(V.max_ancestor_depth), title: T.depth });
        depth.value = String(spec.depth || 1);
        depth.hidden = kind !== 'ancestor';
        const write = () => {
            const s = specOf(section().fields[name]);
            const transforms = s.transforms;
            const next = {};
            const k = kindSelect.value;
            if (k === 'const') next.const = value.value;
            else if (k === 'concat') next.concat = [value.value];
            else { next.path = value.value; if (k === 'ancestor') { next.scope = 'ancestor'; next.depth = parseInt(depth.value, 10) || 1; } }
            if (transforms) next.transforms = transforms;
            section().fields[name] = (Object.keys(next).length === 1 && 'path' in next) ? next.path : next;
            depth.hidden = k !== 'ancestor';
            markChanged();
        };
        kindSelect.addEventListener('change', write);
        value.addEventListener('change', write);
        depth.addEventListener('change', write);
        source.appendChild(kindSelect); source.appendChild(value); source.appendChild(depth);
        row.appendChild(source);
        const transforms = el('div', { class: 'd-flex flex-wrap gap-1 align-items-center' });
        (spec.transforms || []).forEach((t, i) => transforms.appendChild(transformChip(name, i, t)));
        const add = el('select', { class: 'form-select form-select-sm', style: 'width: auto; height: 22px; padding: 0 20px 0 6px; font-size: 11px;' });
        add.appendChild(option('', T.add_transform, true));
        Object.keys(V.transforms).forEach((op) => add.appendChild(option(op, op, false)));
        add.addEventListener('change', () => {
            if (!add.value) return;
            const s = specOf(section().fields[name]);
            const t = { op: add.value };
            Object.entries(V.transforms[add.value].required).forEach(([p, k]) => { t[p] = paramDefault(k); });
            s.transforms = (s.transforms || []).concat([t]);
            section().fields[name] = s;
            renderEditor(); markChanged();
        });
        transforms.appendChild(add);
        row.appendChild(transforms);
        row.appendChild(el('span', { class: 'm text-muted text-truncate', style: 'font-size: 11px; padding-top: 6px;', text: sampleValue(name) || '—', title: sampleValue(name) || T.no_sample }));
        const remove = el('button', { type: 'button', class: 'btn btn-sm btn-light border py-0 px-1', style: 'height: 26px;', text: '×', 'aria-label': T.remove,
                                      onclick: () => { delete section().fields[name]; renderEditor(); markChanged(); } });
        if (V.required.includes(name)) remove.disabled = true;
        row.appendChild(remove);
        return row;
    }
    function renderSeverity() {
        const host = q('[data-builder-severity]');
        if (!host) return;
        host.replaceChildren();
        const sec = section();
        sec.severity = sec.severity || { mapping: {}, unknown: 'Info' };
        sec.severity.mapping = sec.severity.mapping || {};
        Object.entries(sec.severity.mapping).forEach(([word, sev]) => {
            const row = el('div', { class: 'd-flex gap-2 align-items-center mb-1' });
            const wordInput = el('input', { class: 'form-control form-control-sm m', style: 'flex: 1 1 100px;', placeholder: T.word });
            wordInput.value = word;
            const sel = el('select', { class: 'form-select form-select-sm', style: 'width: auto;' });
            V.severities.forEach((s) => sel.appendChild(option(s, s, s === sev)));
            const rewrite = () => {
                const mapping = {};
                host.querySelectorAll('[data-sev-row]').forEach((r) => { const w = r.querySelector('input').value; if (w) mapping[w] = r.querySelector('select').value; });
                sec.severity.mapping = mapping; markChanged();
            };
            wordInput.addEventListener('change', rewrite);
            sel.addEventListener('change', rewrite);
            row.setAttribute('data-sev-row', '');
            row.appendChild(wordInput); row.appendChild(el('span', { class: 'text-muted', text: '→' })); row.appendChild(sel);
            row.appendChild(el('button', { type: 'button', class: 'btn btn-sm btn-light border py-0 px-1', text: '×', 'aria-label': T.remove, onclick: () => { delete sec.severity.mapping[wordInput.value]; delete sec.severity.mapping[word]; renderSeverity(); markChanged(); } }));
            host.appendChild(row);
        });
        const unknown = q('[data-builder-unknown]');
        if (unknown) {
            unknown.replaceChildren();
            V.severities.forEach((s) => unknown.appendChild(option(s, s, s === (sec.severity.unknown || 'Info'))));
            unknown.onchange = () => { sec.severity.unknown = unknown.value; markChanged(); };
        }
    }
    function renderDedup() {
        const host = q('[data-builder-dedup]');
        if (!host) return;
        host.replaceChildren();
        const mapped = mappedOutputs();
        const chosen = new Set(state.doc.dedup_fields || []);
        V.dedup_allowed.forEach((attr) => {
            if (!mapped.has(outputOf(attr))) return;
            const id = `dedup-${attr}`;
            const wrap = el('label', { class: 'chip', for: id, style: 'cursor: pointer;' });
            const box = el('input', { type: 'checkbox', id, class: 'form-check-input m-0', style: 'width: 12px; height: 12px;' });
            box.checked = chosen.has(attr);
            box.addEventListener('change', () => {
                const next = (state.doc.dedup_fields || []).filter((f) => f !== attr);
                if (box.checked) next.push(attr);
                state.doc.dedup_fields = next; markChanged();
            });
            wrap.appendChild(box); wrap.appendChild(el('span', { class: 'm', text: attr }));
            host.appendChild(wrap);
        });
    }
    function renderSections() {
        const host = q('[data-builder-sections]');
        if (!host) return;
        host.replaceChildren();
        state.doc.sections.forEach((s, i) => {
            const b = el('button', { type: 'button', role: 'tab', class: 'tab-bar-item', 'aria-selected': i === state.section ? 'true' : 'false', text: s.name || `#${i + 1}` });
            b.addEventListener('click', () => { state.section = i; renderEditor(); });
            host.appendChild(b);
        });
    }
    function renderEditor() {
        if (!state.doc) return;
        if (!state.doc.sections || !state.doc.sections.length) state.doc.sections = [{ name: 'findings', scan_class: 'vulnerability', fields: {}, severity: { mapping: {}, unknown: 'Info' } }];
        if (state.section >= state.doc.sections.length) state.section = 0;
        const sec = section();
        sec.fields = sec.fields || {};
        renderSections();
        const name = q('[data-section-name]'); if (name) { name.value = sec.name || ''; name.onchange = () => { sec.name = name.value; renderSections(); markChanged(); }; }
        const pathWrap = q('[data-section-path-wrap]'); if (pathWrap) pathWrap.hidden = state.doc.file_format === 'csv';
        const path = q('[data-section-path]'); if (path) { path.value = sec.findings_path || ''; path.onchange = () => { sec.findings_path = path.value; markChanged(); }; }
        const cls = q('[data-section-class]');
        if (cls) { cls.replaceChildren(); V.scan_classes.forEach((c) => cls.appendChild(option(c, c, c === (sec.scan_class || 'vulnerability')))); cls.onchange = () => { sec.scan_class = cls.value; markChanged(); }; }
        const fields = q('[data-builder-fields]');
        if (fields) { fields.replaceChildren(); Object.entries(sec.fields).forEach(([n, s]) => fields.appendChild(fieldRow(n, s))); }
        const addSelect = q('[data-builder-add-field-select]');
        if (addSelect) { addSelect.replaceChildren(); V.output_fields.filter((f) => !(f in sec.fields)).forEach((f) => addSelect.appendChild(option(f, f, false))); }
        renderSeverity();
        renderDedup();
        const tags = q('[data-builder-tags]'); if (tags) { tags.value = (state.doc.tags || []).join(', '); tags.onchange = () => { const list = tags.value.split(',').map((t) => t.trim()).filter(Boolean); if (list.length) state.doc.tags = list; else delete state.doc.tags; markChanged(); }; }
        const json = q('[data-builder-json-text]'); if (json) json.value = JSON.stringify(state.doc, null, 2);
        const facts = q('[data-builder-doc-facts]');
        if (facts) facts.textContent = `${state.doc.sections.length} · ${Object.keys(sec.fields).length} · ${docJson().length} B`;
        const removeSection = q('[data-builder-remove-section]');
        if (removeSection) removeSection.disabled = state.doc.sections.length < 2;
    }
    function markChanged() {
        state.ranFor = null;
        const json = q('[data-builder-json-text]'); if (json) json.value = JSON.stringify(state.doc, null, 2);
        persist();
    }
    const addField = q('[data-builder-add-field]');
    if (addField) addField.addEventListener('click', () => {
        const sel = q('[data-builder-add-field-select]');
        if (!sel || !sel.value) return;
        section().fields[sel.value] = '';
        renderEditor(); markChanged();
    });
    const addSeverity = q('[data-builder-add-severity]');
    if (addSeverity) addSeverity.addEventListener('click', () => {
        const sec = section();
        sec.severity = sec.severity || { mapping: {}, unknown: 'Info' };
        let word = '';
        let n = 1;
        while (word === '' || word in sec.severity.mapping) { word = `word${n++}`; }
        sec.severity.mapping[word] = 'Info';
        renderSeverity(); markChanged();
    });
    const addSection = q('[data-builder-add-section]');
    if (addSection) addSection.addEventListener('click', () => {
        if (state.doc.sections.length >= V.max_sections) return;
        const sec = { name: `section${state.doc.sections.length + 1}`, scan_class: 'vulnerability',
                      fields: { title: '', severity: '' }, severity: { mapping: {}, unknown: 'Info' } };
        if (state.doc.file_format !== 'csv') sec.findings_path = '';
        state.doc.sections.push(sec);
        state.section = state.doc.sections.length - 1;
        renderEditor(); markChanged();
    });
    page.querySelectorAll('[data-builder-views] [data-view]').forEach((b) => b.addEventListener('click', () => {
        page.querySelectorAll('[data-builder-views] [data-view]').forEach((o) => o.setAttribute('aria-selected', o === b ? 'true' : 'false'));
        q('[data-builder-form]').hidden = b.dataset.view !== 'form';
        q('[data-builder-json]').hidden = b.dataset.view !== 'json';
    }));
    const jsonText = q('[data-builder-json-text]');
    if (jsonText) jsonText.addEventListener('blur', () => {
        const err = q('[data-builder-json-error]');
        try {
            const parsed = JSON.parse(jsonText.value);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('object');
            state.doc = parsed;
            if (err) err.hidden = true;
            renderEditor(); markChanged();
        } catch (e) {
            if (err) { err.textContent = (T.invalid_json || '%(error)s').replace('%(error)s', e.message); err.hidden = false; }
        }
    });

    // ---- step 4: dry run ----------------------------------------------------------------------------------------
    const runButton = q('[data-builder-run]');
    if (runButton) runButton.addEventListener('click', () => dryRun(false));
    async function dryRun(all) {
        const file = sampleFile();
        if (!file) { setStatus(T.no_file); go('upload'); return; }
        if (!state.doc) return;
        const host = q('[data-builder-dry-run]');
        runButton.disabled = true;
        try {
            const fd = formData({ sample: file, definition: docJson(), name: nameInput ? nameInput.value : '', preview: all ? 'all' : '' });
            if (secondInput && secondInput.files && secondInput.files[0]) fd.append('second', secondInput.files[0]);
            const { data } = await post(cfg.urls.dry_run, fd);
            if (!data) { setStatus(T.network); return; }
            if (data.html && host) host.innerHTML = data.html;
            if (!data.ok && !data.html && host) { host.textContent = data.error || ''; }
            state.report = data.ok ? data.report : null;
            state.comparison = data.comparison || null;
            state.ranFor = data.ok ? docJson() : null;
            state.previewAll = all;
            bindPreview(host);
            renderFacts();
            renderEditor();
            go('dry-run');
        } catch (_) {
            setStatus(T.network);
        } finally {
            runButton.disabled = false;
        }
    }
    function bindPreview(host) {
        if (!host) return;
        const all = host.querySelector('[data-preview-all]');
        if (all) all.addEventListener('click', () => dryRun(true));
        const rows = Array.from(host.querySelectorAll('[data-preview-row]'));
        const size = (cfg.limits && cfg.limits.preview_rows) || 25;
        const prev = host.querySelector('[data-preview-prev]');
        const next = host.querySelector('[data-preview-next]');
        const label = host.querySelector('[data-preview-page]');
        if (!prev || !next || rows.length <= size) return;
        let pageIndex = 0;
        const pages = Math.ceil(rows.length / size);
        const show = () => {
            rows.forEach((r, i) => { r.hidden = Math.floor(i / size) !== pageIndex; });
            if (label) label.textContent = `${pageIndex + 1} / ${pages}`;
            prev.disabled = pageIndex === 0;
            next.disabled = pageIndex >= pages - 1;
        };
        prev.addEventListener('click', () => { pageIndex = Math.max(0, pageIndex - 1); show(); });
        next.addEventListener('click', () => { pageIndex = Math.min(pages - 1, pageIndex + 1); show(); });
        show();
    }

    // ---- step 5: activate ---------------------------------------------------------------------------------------
    function renderFacts() {
        const name = nameInput ? nameInput.value : '';
        const set = (sel, text) => { const n = q(sel); if (n) n.textContent = text; };
        set('[data-fact-name]', name);
        set('[data-fact-origin]', state.ai ? `${origin()} · ${state.ai.model}` : (state.guessed ? 'manual (first guess)' : 'manual'));
        set('[data-fact-format]', state.doc ? `${String(state.doc.file_format || '').toUpperCase()} · ${state.doc.sections.length} · ${Object.keys(section().fields).length}` : '');
        set('[data-fact-identity]', state.doc ? (state.doc.dedup_fields || []).join(', ') : '');
        if (state.report) set('[data-fact-dry-run]', state.report.summary + (state.comparison && !state.comparison.errors ? ` ${state.comparison.summary}` : ''));
        const snippet = q('[data-builder-snippet]');
        if (snippet) snippet.textContent = `curl -sS -X POST "$SECOPS_URL/api/v3/import" \\\n  -H "Authorization: Bearer $SECOPS_TOKEN" \\\n  -F "scan_type=${name}" -F "product=<product>" -F "project=<project>" -F "environment=<environment>" \\\n  -F "file=@report.${state.format || 'json'}"`;
    }
    const activateButton = q('[data-builder-activate]');
    if (activateButton) activateButton.addEventListener('click', activate);
    function showErrors(list) {
        const box = q('[data-builder-activate-errors]');
        const ul = q('[data-builder-activate-error-list]');
        if (!box || !ul) return;
        ul.replaceChildren();
        (list || []).forEach((e) => ul.appendChild(el('li', { text: e })));
        box.hidden = !(list && list.length);
    }
    async function activate() {
        if (!state.doc) return;
        if (!state.report || state.ranFor !== docJson()) { showErrors([T.dry_run_first]); go('dry-run'); return; }
        activateButton.disabled = true;
        showErrors([]);
        const block = q('[data-builder-block]'); if (block) block.replaceChildren();
        try {
            const aliases = q('[data-builder-aliases]');
            const note = q('[data-builder-note]');
            const enabled = q('[data-builder-import-enabled]');
            const fd = formData({ name: nameInput ? nameInput.value : '', category: categorySelect ? categorySelect.value : '',
                                  aliases: aliases ? aliases.value : '', definition: docJson(),
                                  origin_token: state.ai ? (state.ai.token || '') : '',
                                  note: note ? note.value : '', definition_id: cfg.definition ? String(cfg.definition.id) : '',
                                  import_enabled: enabled && !enabled.checked ? '0' : '1' });
            const { status, data } = await post(cfg.urls.activate, fd);
            if (!data) { showErrors([T.network]); return; }
            if (data.ok) {
                try { sessionStorage.removeItem(DRAFT_KEY); } catch (_) { /* ignore */ }
                window.location.href = data.redirect || cfg.urls.list;
                return;
            }
            if (status === 409 && data.blocked) {
                if (block) { block.innerHTML = data.html; bindIdentityBlock(block); }
                return;
            }
            showErrors(data.errors || [data.error || '']);
        } catch (_) {
            showErrors([T.network]);
        } finally {
            activateButton.disabled = false;
        }
    }
    function bindIdentityBlock(block) {
        const revert = block.querySelector('[data-identity-revert]');
        const asNew = block.querySelector('[data-identity-as-new]');
        if (revert && cfg.doc) revert.addEventListener('click', () => {
            state.doc.dedup_fields = cfg.doc.dedup_fields;
            state.doc.file_format = cfg.doc.file_format;
            const wanted = new Set((cfg.doc.dedup_fields || []).map(outputOf));
            (cfg.doc.sections || []).forEach((orig) => {
                const mine = state.doc.sections.find((s) => s.name === orig.name);
                if (!mine) { state.doc.sections.push(JSON.parse(JSON.stringify(orig))); return; }
                mine.findings_path = orig.findings_path;
                wanted.forEach((f) => { if (orig.fields && f in orig.fields) mine.fields[f] = JSON.parse(JSON.stringify(orig.fields[f])); else delete mine.fields[f]; });
            });
            state.doc.sections = state.doc.sections.filter((s) => (cfg.doc.sections || []).some((o) => o.name === s.name));
            block.replaceChildren();
            renderEditor(); markChanged(); go('definition');
        });
        if (asNew) asNew.addEventListener('click', () => {
            try {
                sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ doc: state.doc, name: '', category: categorySelect ? categorySelect.value : '',
                                                                   version: versionInput ? versionInput.value : '', definitionId: null, step: 'upload', format: state.format }));
            } catch (_) { /* ignore */ }
            window.location.href = window.location.pathname;
        });
    }

    // ---- exit: the coded parser request ---------------------------------------------------------------------------
    function prepareRequest() {
        const set = (sel, value) => { const n = q(sel); if (n && !n.value) n.value = value || ''; };
        set('[data-request-scanner]', nameInput ? nameInput.value : '');
        set('[data-request-version]', versionInput ? versionInput.value : '');
        const cat = q('[data-request-category]'); if (cat && categorySelect) cat.value = categorySelect.value;
        const def = q('[data-request-definition]'); if (def) def.value = state.doc ? docJson() : '';
    }
    const requestForm = q('[data-builder-request-form]');
    if (requestForm) requestForm.addEventListener('submit', async (event) => {
        event.preventDefault();
        const url = (event.submitter && event.submitter.getAttribute('formaction')) || requestForm.action;
        const fd = new FormData(requestForm);
        const file = sampleFile();
        if (file) fd.append('sample', file);
        const resp = await fetch(url, { method: 'POST', body: fd, credentials: 'same-origin' });
        if (!resp.ok) return;
        const blob = await resp.blob();
        const disposition = resp.headers.get('Content-Disposition') || '';
        const match = disposition.match(/filename="([^"]+)"/);
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = match ? match[1] : 'parser-request.md';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });

    // ---- boot ---------------------------------------------------------------------------------------------------
    if (!cfg.doc) restoreDraft();
    if (nameInput) nameInput.addEventListener('change', persist);
    if (categorySelect) categorySelect.addEventListener('change', persist);
    if (versionInput) versionInput.addEventListener('change', persist);
    if (state.doc) { renderEditor(); renderFacts(); }
}
window.initParserBuilder = initParserBuilder;
document.addEventListener('DOMContentLoaded', () => { initParserBuilder(); });

// FP-DECISION-CARD-01: the finding page's decision card (templates/partials/fp_decision_card.html). The scope radios
// show the artifact's CVE lists and the count; "Mark false positive" opens the inline confirmation (focus moves to
// Confirm; Back or Escape returns it); Reset restores the prefilled reason. Every text is in the page already, in the
// viewer's language; nothing here is English. Without this script the buttons submit directly.
function initFpDecisionCard(section) {
    const form = section.querySelector('[data-fpdc-form]');
    if (!form) return;
    const reason = form.querySelector('[data-fpdc-reason]');
    const reset = form.querySelector('[data-fpdc-reset]');
    const mark = form.querySelector('[data-fpdc-mark]');
    const confirmBox = form.querySelector('[data-fpdc-confirm]');
    const confirmYes = form.querySelector('[data-fpdc-confirm-yes]');
    const back = form.querySelector('[data-fpdc-back]');
    const list = form.querySelector('[data-fpdc-artifact-list]');
    const count = form.querySelector('[data-fpdc-count]');
    const radios = Array.from(form.querySelectorAll('[data-fpdc-scope]'));

    if (reason && reset) {
        const prefill = reason.defaultValue;
        const refreshReset = () => { reset.hidden = reason.value === prefill || !prefill; };
        reason.addEventListener('input', refreshReset);
        reset.addEventListener('click', () => { reason.value = prefill; refreshReset(); reason.focus(); });
        refreshReset();
    }

    const artifactChosen = () => radios.some((radio) => radio.checked && radio.value === 'artifact');
    const refreshScope = () => {
        const artifact = artifactChosen();
        if (list) list.hidden = !artifact;
        if (count) count.hidden = !artifact;
        form.querySelectorAll('[data-fpdc-q]').forEach((q) => {
            q.hidden = q.dataset.fpdcQ !== (artifact ? 'artifact' : 'finding');
        });
    };
    radios.forEach((radio) => radio.addEventListener('change', refreshScope));
    refreshScope();

    if (!mark || !confirmBox || !confirmYes) return;
    const close = () => {
        confirmBox.hidden = true;
        mark.setAttribute('aria-expanded', 'false');
        mark.focus();
    };
    mark.setAttribute('aria-expanded', 'false');
    mark.addEventListener('click', (event) => {
        // The reason is required; let the browser say so before the confirmation opens.
        if (reason && !reason.checkValidity()) return;
        event.preventDefault();
        confirmBox.hidden = false;
        mark.setAttribute('aria-expanded', 'true');
        confirmYes.focus();
    });
    if (back) back.addEventListener('click', close);
    confirmBox.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') { event.preventDefault(); close(); }
    });
}
window.initFpDecisionCard = initFpDecisionCard;
document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('[data-fp-decision-card]').forEach(initFpDecisionCard);
});

// --- Profile page tabs (PROFILE-02) ---
// The page draws every panel on the server; `initTabBar` shows one. This adds what the Profile page needs on top:
// the URL's fragment opens the tab that holds it (a tab's own name, `#security`, or any id inside a panel, so the old
// anchors `#language`, `#report-emails` (now inside the E-mail notifications card), `#hints`, `#api-tokens`, `#account` keep working, also after a preference form
// sends the person back to `/profile/#hints`), the target is scrolled to once its panel is visible, a click on a tab
// keeps the fragment in step, and the activity calendar opens on today (its right edge). Arrow, Home and End keys come
// from `initTabBar`. Does nothing on another page.
function initProfileTabs(root = document.querySelector('[data-profile-tabs]')) {
    if (!root) return;
    const tablist = root.querySelector('[role="tablist"]');
    const scrollCalendars = () => {
        root.querySelectorAll('[data-calendar]').forEach((wrap) => { wrap.scrollLeft = wrap.scrollWidth; });
    };
    // An administrator's view of someone else (/profile/<id>) has the Overview alone and no tab bar.
    if (!tablist) { scrollCalendars(); return; }
    const bar = initTabBar(tablist, {
        onSelect(tab, { quiet }) {
            if (!quiet) history.replaceState(null, '', '#' + tab.dataset.tab);
            scrollCalendars();
        },
    });
    const tabs = bar.tabs;
    const tabFor = (hash) => {
        if (!hash) return null;
        const named = tabs.find((t) => t.dataset.tab === hash);
        if (named) return { tab: named, target: null };
        let target = null;
        try { target = document.getElementById(decodeURIComponent(hash)); } catch (e) { target = null; }
        const panel = target && target.closest('[role="tabpanel"]');
        const tab = panel && tabs.find((t) => t.getAttribute('aria-controls') === panel.id);
        return tab ? { tab, target } : null;
    };
    const open = () => {
        const hit = tabFor((window.location.hash || '').replace(/^#/, ''));
        if (!hit) return;
        bar.select(hit.tab, { quiet: true });
        if (hit.target) hit.target.scrollIntoView();
    };
    open();
    window.addEventListener('hashchange', open);
    scrollCalendars();
}
window.initProfileTabs = initProfileTabs;
document.addEventListener('DOMContentLoaded', () => { initProfileTabs(); });

// --- E-mail notification forms (NOTIF-01) ---
// The kinds of a notification form are shown while its level is Custom. The server draws them open, so without this
// script both forms still save; a kind sent with another level is ignored there. Does nothing on another page.
function initNotificationForms(root = document) {
    root.querySelectorAll('[data-notification-form]').forEach((form) => {
        const kinds = form.querySelector('[data-notification-kinds]');
        if (!kinds) return;
        const sync = () => {
            const level = form.querySelector('input[name="level"]:checked');
            kinds.hidden = !level || level.value !== 'custom';
        };
        form.addEventListener('change', (event) => { if (event.target.name === 'level') sync(); });
        // A browser may put the radios of an earlier visit back after this ran; `pageshow` comes after that.
        window.addEventListener('pageshow', sync);
        sync();
    });
}
window.initNotificationForms = initNotificationForms;
document.addEventListener('DOMContentLoaded', () => { initNotificationForms(); });

// --- Profile Scorecard trend (PROFILE-02 follow-up) ---
// The 12-week Critical / High / Active lines of the Scorecard. The series and the three series names come from the JSON
// bridge `#scorecardTrendData` (the server's own numbers and translated words), the colours from charts.js. The chart
// sits in a tab that may be hidden when it is built; Chart.js resizes it when the tab is shown. Does nothing on a page
// without the canvas, or when Chart.js did not load.
function initScorecardTrend() {
    const canvas = document.getElementById('scorecardTrendChart');
    const bridge = document.getElementById('scorecardTrendData');
    if (!canvas || !bridge || typeof Chart === 'undefined' || !window.SecOpsCharts) return;
    let data;
    try { data = JSON.parse(bridge.textContent); } catch (e) { return; }
    const series = (data && data.series) || {};
    const names = (data && data.labels) || {};
    if (!series.labels || !series.labels.length) return;
    const c = window.SecOpsCharts.getThemeColors();
    const line = (key, color) => ({
        label: names[key], data: series[key] || [], borderColor: color, backgroundColor: color + '14',
        borderWidth: 2, tension: 0.35, fill: true, pointRadius: 2,
    });
    const chart = new Chart(canvas.getContext('2d'), {
        type: 'line',
        data: { labels: series.labels, datasets: [line('critical', c.critical), line('high', c.high), line('active', c.accent)] },
        options: { responsive: true, maintainAspectRatio: false },
    });
    window.SecOpsCharts.registerChart(chart);
}
window.initScorecardTrend = initScorecardTrend;
document.addEventListener('DOMContentLoaded', () => { initScorecardTrend(); });
