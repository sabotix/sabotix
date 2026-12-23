/*
 * The settings page's own script (UX-4, audit A5). It was an inline <script> in templates/settings.html (and one in
 * templates/config/partials/ai_gateway_card.html); the server's values reach it through data attributes, never
 * through Jinja inside JavaScript:
 *   #settingsPageConfig   data-reveal-url, data-readonly, data-msg-* (the page's own words, translated on the server)
 *   #ai-gateway-card      data-gw-near-percent, data-gw-periods (JSON), data-gw-msg-testing, data-gw-msg-failed
 * Tabs, the unsaved-changes bar and Test Connection are SecOps.initSettingsTabs (secops.js, SET-06).
 */
(function () {
    'use strict';

    const config = document.getElementById('settingsPageConfig');
    const data = (config && config.dataset) || {};
    const T = {
        noRecipients: data.msgNoRecipients || '',
        invalidEmail: data.msgInvalidEmail || '',
        duplicateEmail: data.msgDuplicateEmail || '',
        removeEmail: data.msgRemoveEmail || '',
        generating: data.msgGenerating || '',
        sending: data.msgSending || '',
    };

    function getSpriteUrl() {
        return (document.body && document.body.dataset.spriteUrl) || '/static/icons/lucide.svg';
    }
    function renderSvgIcon(name, cls, size) {
        cls = cls || '';
        size = size || 14;
        return `<svg class="ic ${cls}" width="${size}" height="${size}" aria-hidden="true" focusable="false"><use href="${getSpriteUrl()}#${name}"></use></svg>`;
    }
    function escapeHtml(str) {
        return str.replace(/[&<>'"]/g, tag => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            "'": '&#39;',
            '"': '&quot;'
        }[tag] || tag));
    }

    // The secret fields: an empty input says "set" in its placeholder; the eye button fetches the stored value once
    // (reveal_setting, audited), after that it only flips the field between text and password.
    async function toggleSecret(key) {
        const id = 'input-' + key;
        const input = document.getElementById(id);
        const iconContainer = document.getElementById('icon-' + id);
        if (!input || !iconContainer) { return; }

        if (input.getAttribute('data-secret-set') === 'true' && input.value === '') {
            try {
                iconContainer.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
                const response = await fetch(data.revealUrl, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRFToken': document.querySelector('input[name="csrf_token"]').value
                    },
                    body: JSON.stringify({ key: key })
                });
                const res = await response.json();
                if (res.success) {
                    input.value = res.value;
                    input.setAttribute('data-secret-set', 'revealed');
                    input.type = 'text';
                    iconContainer.innerHTML = renderSvgIcon('eye-off', '', 14);
                } else {
                    console.error("Reveal failed:", res.message);
                    iconContainer.innerHTML = renderSvgIcon('eye', '', 14);
                }
            } catch (err) {
                console.error("Reveal error:", err);
                iconContainer.innerHTML = renderSvgIcon('eye', '', 14);
            }
        } else if (input.type === 'password') {
            input.type = 'text';
            iconContainer.innerHTML = renderSvgIcon('eye-off', '', 14);
        } else {
            input.type = 'password';
            iconContainer.innerHTML = renderSvgIcon('eye', '', 14);
        }
    }
    document.addEventListener('click', (event) => {
        const button = event.target.closest('[data-secret-toggle]');
        if (button) { toggleSecret(button.getAttribute('data-secret-toggle')); }
    });

    // Manager report recipients (chips), the preview button's and the send confirmation's loading states.
    function initManagerReport() {
        const recipientsHiddenInput = document.getElementById('input-MANAGER_REPORT_RECIPIENTS');
        const chipsList = document.getElementById('managerRecipientsChipsList');
        const recipientInput = document.getElementById('managerRecipientInput');
        const addRecipientBtn = document.getElementById('addManagerRecipientBtn');
        const recipientError = document.getElementById('managerRecipientError');
        const isReadonly = data.readonly === 'true';

        if (recipientsHiddenInput && chipsList) {
            let recipients = (recipientsHiddenInput.value || '')
                .split(',')
                .map(e => e.trim())
                .filter(Boolean);

            const emailRegex = /^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$/;

            function renderChips() {
                chipsList.innerHTML = '';
                if (recipients.length === 0) {
                    chipsList.innerHTML = '<span class="text-muted small fst-italic" style="font-size: 0.8rem;"></span>';
                    chipsList.firstChild.textContent = T.noRecipients;
                } else {
                    recipients.forEach((email, idx) => {
                        const chip = document.createElement('span');
                        chip.className = 'badge bg-light text-dark border d-inline-flex align-items-center px-2 py-1 rounded-pill';
                        chip.style.fontSize = '0.8rem';
                        chip.style.fontWeight = '500';

                        let html = `${renderSvgIcon('mail', 'me-1 text-primary', 12)}<span>${escapeHtml(email)}</span>`;
                        if (!isReadonly) {
                            html += `<button type="button" class="btn-close ms-2 remove-chip-btn" style="font-size: 0.55rem; padding: 0.2rem;" aria-label="${escapeHtml(T.removeEmail.replace('__EMAIL__', email))}" data-index="${idx}"></button>`;
                        }
                        chip.innerHTML = html;
                        chipsList.appendChild(chip);
                    });
                }
                recipientsHiddenInput.value = recipients.join(', ');
            }

            function addEmail(rawVal) {
                if (recipientError) recipientError.classList.add('d-none');
                const val = (rawVal || '').trim();
                if (!val) return;

                const parts = val.split(',').map(s => s.trim()).filter(Boolean);
                let hasError = false;

                for (const email of parts) {
                    if (!emailRegex.test(email)) {
                        if (recipientError) {
                            recipientError.textContent = T.invalidEmail.replace('__EMAIL__', email);
                            recipientError.classList.remove('d-none');
                        }
                        hasError = true;
                        continue;
                    }
                    if (recipients.includes(email)) {
                        if (recipientError) {
                            recipientError.textContent = T.duplicateEmail.replace('__EMAIL__', email);
                            recipientError.classList.remove('d-none');
                        }
                        continue;
                    }
                    recipients.push(email);
                }

                renderChips();
                if (!hasError && recipientInput) {
                    recipientInput.value = '';
                }
            }

            if (!isReadonly) {
                chipsList.addEventListener('click', (e) => {
                    const btn = e.target.closest('.remove-chip-btn');
                    if (btn) {
                        const idx = parseInt(btn.getAttribute('data-index'), 10);
                        if (!isNaN(idx) && idx >= 0 && idx < recipients.length) {
                            recipients.splice(idx, 1);
                            renderChips();
                        }
                    }
                });

                if (recipientInput) {
                    recipientInput.addEventListener('keydown', (e) => {
                        if (e.key === 'Enter' || e.key === ',') {
                            e.preventDefault();
                            addEmail(recipientInput.value);
                        } else if (e.key === 'Backspace' && recipientInput.value === '' && recipients.length > 0) {
                            recipients.pop();
                            renderChips();
                        }
                    });

                    recipientInput.addEventListener('paste', () => {
                        setTimeout(() => {
                            if (recipientInput.value.includes(',')) {
                                addEmail(recipientInput.value);
                            }
                        }, 50);
                    });
                }

                if (addRecipientBtn) {
                    addRecipientBtn.addEventListener('click', () => {
                        if (recipientInput) addEmail(recipientInput.value);
                    });
                }
            }

            renderChips();
        }

        // Preview Report Loading State
        const previewBtn = document.getElementById('previewManagerReportBtn');
        if (previewBtn) {
            previewBtn.addEventListener('click', () => {
                const origHtml = previewBtn.innerHTML;
                previewBtn.classList.add('disabled');
                previewBtn.style.pointerEvents = 'none';
                previewBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span>';
                previewBtn.appendChild(document.createTextNode(T.generating));
                setTimeout(() => {
                    previewBtn.classList.remove('disabled');
                    previewBtn.style.pointerEvents = '';
                    previewBtn.innerHTML = origHtml;
                }, 4000);
            });
        }

        // Send Manager Report Confirmation & Loading State
        const confirmSendBtn = document.getElementById('sendManagerReportModalConfirmBtn');
        const sendForm = document.getElementById('sendManagerReportForm');
        if (confirmSendBtn && sendForm) {
            // requestSubmit, not submit(): the unsaved-changes bar (secops.js) sees the submit and may hold it.
            confirmSendBtn.addEventListener('click', () => sendForm.requestSubmit());
            sendForm.addEventListener('submit', (event) => setTimeout(() => {
                if (event.defaultPrevented) return;  // held: the button stays usable
                confirmSendBtn.disabled = true;
                confirmSendBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span>';
                confirmSendBtn.appendChild(document.createTextNode(T.sending));
            }, 0));
        }
    }

    // INT-06-H: the included AI service card's connection test answers JSON (routes/ai_gateway.py); this only shows it
    // and the numbers it carries.
    function initGatewayCard() {
        const card = document.getElementById('ai-gateway-card');
        const form = document.getElementById('gw-test-form');
        const button = document.getElementById('gw-test-button');
        const result = document.getElementById('gw-test-result');
        if (!card || !form || !button || !result) return;

        let periods = {};
        try { periods = JSON.parse(card.dataset.gwPeriods || '{}') || {}; } catch (e) { periods = {}; }
        const GT = {
            testing: card.dataset.gwMsgTesting || '',
            failed: card.dataset.gwMsgFailed || '',
        };
        const nearPercent = parseFloat(card.dataset.gwNearPercent);
        const NEAR_PERCENT = isNaN(nearPercent) ? 80 : nearPercent;

        function bandOf(used, limit) {
            if (used == null || limit == null || limit <= 0) return 'none';
            if (used >= limit) return 'reached';
            return used * 100 >= limit * NEAR_PERCENT ? 'near' : 'none';
        }
        function show(text, ok) {
            const span = document.createElement('span');
            span.className = ok ? 'text-success' : 'text-danger';
            span.textContent = text;
            result.replaceChildren(span);
        }
        function fill(name, text) {
            const el = card.querySelector('[data-gw-' + name + ']');
            if (el) el.textContent = text;
        }
        function showUsage(usage) {
            fill('used', String(usage.used));
            fill('limit', usage.limit == null ? '—' : String(usage.limit));
            fill('period', periods[usage.period] || '—');
            let resets = '—';
            if (usage.resets_at) {
                const when = new Date(usage.resets_at);
                if (!isNaN(when.getTime())) {
                    resets = when.toLocaleDateString(document.documentElement.lang || undefined,
                                                     { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' });
                }
            }
            fill('resets', resets);
            const block = card.querySelector('[data-gw-usage]');
            const none = card.querySelector('[data-gw-no-usage]');
            if (block) block.hidden = false;
            if (none) none.hidden = true;
        }

        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            const original = button.innerHTML;
            button.disabled = true;
            button.textContent = GT.testing;
            try {
                const response = await fetch(form.action, {
                    method: 'POST',
                    headers: { 'X-CSRFToken': form.querySelector('input[name="csrf_token"]').value },
                });
                const body = await response.json();
                show(body.message || GT.failed, !!body.success);
                if (body.success && body.usage && body.usage.used != null) {
                    showUsage(body.usage);
                    // The bands are drawn by the server from the figures it remembers (the test just refreshed them).
                    if (bandOf(body.usage.used, body.usage.limit) !== card.dataset.gwBand) {
                        setTimeout(() => window.location.reload(), 1500);
                    }
                }
            } catch (err) {
                show(GT.failed, false);
            } finally {
                button.disabled = false;
                button.innerHTML = original;
            }
        });
    }

    function init() {
        initManagerReport();
        initGatewayCard();
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
