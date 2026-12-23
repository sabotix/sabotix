/*
 * The Universal parsers page's own script (UX-5, audit M8). The scanner catalog used to render one Edit window per
 * scanner (26 of them); there is one now, #scannerEditModal, and the row's Edit button carries what to put in it:
 *   data-scanner-url       the row's update address (the form's action)
 *   data-scanner-name      the scanner's name, for the window's title
 *   data-scanner-parser    "builtin:<key>" or "custom:<id>"
 *   data-scanner-category, -aliases, -drivers   the field values
 *   data-scanner-locked    "1" for a default scanner, whose parser cannot change
 * The form's data-title-template holds the translated title with __NAME__ where the name goes.
 */
(function () {
    'use strict';

    function fillScannerEditModal(d, modalEl) {
        const form = modalEl.querySelector('[data-scanner-edit-form]');
        if (!form) return;
        if (d.scannerUrl) form.setAttribute('action', d.scannerUrl);

        const title = modalEl.querySelector('.modal-title');
        const template = form.dataset.titleTemplate;
        if (title && template) title.textContent = template.replace('__NAME__', d.scannerName || '');

        const parser = form.querySelector('[data-scanner-field="parser"]');
        const lockedInput = form.querySelector('[data-scanner-locked-parser]');
        const lockedNote = form.querySelector('[data-scanner-locked-note]');
        const locked = d.scannerLocked === '1';
        if (parser) {
            parser.value = d.scannerParser || '';
            // A choice the list no longer has leaves no option selected: fall back to the first one, as a fresh select does.
            if (parser.selectedIndex < 0) parser.selectedIndex = 0;
            parser.disabled = locked;
        }
        if (lockedInput) {
            lockedInput.value = d.scannerParser || '';
            lockedInput.disabled = !locked;
        }
        if (lockedNote) lockedNote.hidden = !locked;

        const category = form.querySelector('[data-scanner-field="category"]');
        if (category) {
            category.value = d.scannerCategory || '';
            if (category.selectedIndex < 0) category.selectedIndex = 0;
        }
        const aliases = form.querySelector('[data-scanner-field="aliases"]');
        if (aliases) aliases.value = d.scannerAliases || '';
        const drivers = form.querySelector('[data-scanner-field="drivers"]');
        if (drivers) drivers.value = d.scannerDrivers || '';
    }

    document.addEventListener('DOMContentLoaded', function () {
        if (typeof window.initEditModal === 'function') {
            window.initEditModal('scannerEditModal', fillScannerEditModal);
        }
    });
})();
