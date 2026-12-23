# Font Awesome to Lucide Icon Mapping

This document maps all Font Awesome icon classes used across the Sabotix dashboard to their equivalent [Lucide](https://lucide.dev/) SVG symbol names stored in `static/icons/lucide.svg`.

## Icon Usage

In Jinja templates:
```jinja
{% from 'partials/icons.html' import icon %}

{{ icon('shield', size=16, cls='me-2') }}
```

Rendered SVG markup:
```html
<svg class="ic me-2" width="16" height="16" aria-hidden="true" focusable="false">
    <use href="/static/icons/lucide.svg#shield"></use>
</svg>
```

CSS styling in `static/css/components.css`:
```css
.ic {
    stroke: currentColor;
    fill: none;
    stroke-width: 1.4;
    vertical-align: -0.15em;
}
```

---

## Icon Mapping Table

| Font Awesome Class | Lucide Symbol ID | Notes |
|---|---|---|
| `fa-4x` | `zoom-in` | |
| `fa-align-left` | `text-align-start` | |
| `fa-arrow-` | `arrow-right` | Fixed malformed class |
| `fa-arrow-down` | `arrow-down` | |
| `fa-arrow-down-short-wide` | `arrow-down-narrow-wide` | |
| `fa-arrow-left` | `arrow-left` | |
| `fa-arrow-right` | `arrow-right` | |
| `fa-arrow-trend-down` | `trending-down` | |
| `fa-arrow-trend-up` | `trending-up` | |
| `fa-arrow-up` | `arrow-up` | |
| `fa-arrow-up-right-from-square` | `external-link` | |
| `fa-arrow-up-short-wide` | `arrow-up-narrow-wide` | |
| `fa-arrows-rotate` | `refresh-cw` | |
| `fa-ban` | `ban` | |
| `fa-bars-staggered` | `menu` | |
| `fa-bell` | `bell` | |
| `fa-biohazard` | `biohazard` | |
| `fa-bolt` | `zap` | |
| `fa-box` | `box` | |
| `fa-box-archive` | `archive` | |
| `fa-box-open` | `package-open` | |
| `fa-brackets-curly` | `code-xml` | Replaces FA Pro broken icon |
| `fa-brain` | `brain` | |
| `fa-briefcase` | `briefcase` | |
| `fa-bug` | `bug` | |
| `fa-building-shield` | `shield` | |
| `fa-bullseye` | `target` | |
| `fa-calculator` | `calculator` | |
| `fa-calendar` | `calendar` | |
| `fa-calendar-check` | `calendar-check` | |
| `fa-calendar-day` | `calendar-days` | |
| `fa-chart-area` | `chart-area` | |
| `fa-chart-line` | `chart-line` | |
| `fa-chart-pie` | `chart-pie` | |
| `fa-check` | `check` | |
| `fa-check-circle` | `circle-check` | Aliased with `fa-circle-check` |
| `fa-check-double` | `check-check` | |
| `fa-chevron-down` | `chevron-down` | |
| `fa-chevron-left` | `chevron-left` | |
| `fa-chevron-right` | `chevron-right` | |
| `fa-circle` | `circle` | |
| `fa-circle-check` | `circle-check` | |
| `fa-circle-dashed` | `circle-dashed` | |
| `fa-circle-dot` | `circle-dot` | |
| `fa-circle-exclamation` | `circle-alert` | |
| `fa-circle-info` | `info` | Aliased with `fa-info-circle` |
| `fa-circle-notch` | `loader-circle` | |
| `fa-circle-plus` | `circle-plus` | |
| `fa-circle-question` | `circle-question-mark` | |
| `fa-circle-xmark` | `circle-x` | |
| `fa-clipboard-check` | `clipboard-check` | |
| `fa-clipboard-list` | `clipboard-list` | |
| `fa-clipboard-question` | `clipboard-check` | |
| `fa-clock` | `clock` | |
| `fa-clock-rotate-left` | `rotate-ccw-clock` | |
| `fa-clone` | `copy` | |
| `fa-cloud-arrow-up` | `cloud-upload` | |
| `fa-code` | `code` | |
| `fa-code-branch` | `git-branch` | |
| `fa-code-merge` | `git-merge` | |
| `fa-comment-dots` | `message-square-more` | |
| `fa-comments` | `messages-square` | |
| `fa-compass` | `compass` | |
| `fa-copy` | `copy` | |
| `fa-cube` | `box` | |
| `fa-cubes` | `boxes` | |
| `fa-diagram-project` | `git-fork` | |
| `fa-download` | `download` | |
| `fa-ellipsis-vertical` | `ellipsis-vertical` | |
| `fa-envelope` | `mail` | |
| `fa-envelope-circle-check` | `mail-check` | |
| `fa-external-link` | `external-link` | |
| `fa-eye` | `eye` | |
| `fa-eye-slash` | `eye-off` | |
| `fa-file-contract` | `file-text` | |
| `fa-file-csv` | `file-spreadsheet` | |
| `fa-file-export` | `file-up` | |
| `fa-file-import` | `file-down` | |
| `fa-file-lines` | `file-text` | |
| `fa-file-pdf` | `file-text` | |
| `fa-file-signature` | `file-pen` | |
| `fa-filter` | `funnel` | |
| `fa-fire` | `flame` | |
| `fa-flag` | `flag` | |
| `fa-floppy-disk` | `save` | Aliased with `fa-save` |
| `fa-folder-open` | `folder-open` | |
| `fa-folder-tree` | `folder-tree` | |
| `fa-gavel` | `gavel` | |
| `fa-gear` | `settings` | |
| `fa-ghost` | `ghost` | |
| `fa-gitlab` | *Font Awesome Brand* | Kept as `fa-brands fa-gitlab` |
| `fa-globe` | `globe` | |
| `fa-graduation-cap` | `graduation-cap` | |
| `fa-hashtag` | `hash` | |
| `fa-heart` | `heart` | |
| `fa-heart-pulse` | `activity` | |
| `fa-hourglass-end` | `hourglass` | |
| `fa-hourglass-half` | `hourglass` | |
| `fa-hourglass-start` | `hourglass` | |
| `fa-house` | `house` | |
| `fa-house-user` | `house` | |
| `fa-id-badge` | `badge-check` | |
| `fa-id-card` | `contact-round` | |
| `fa-inbox` | `inbox` | |
| `fa-info-circle` | `info` | |
| `fa-key` | `key` | |
| `fa-laptop-code` | `laptop` | |
| `fa-layer-group` | `layers` | |
| `fa-lightbulb` | `lightbulb` | |
| `fa-link` | `link` | |
| `fa-link-slash` | `link-2-off` | |
| `fa-linux` | *Font Awesome Brand* | Kept as `fa-brands fa-linux` |
| `fa-list` | `list` | |
| `fa-list-check` | `list-todo` | |
| `fa-lock` | `lock` | |
| `fa-lock-open` | `lock-open` | |
| `fa-magnifying-glass` | `search` | Aliased with `fa-search` |
| `fa-map` | `map` | |
| `fa-microchip` | `cpu` | |
| `fa-minus` | `minus` | |
| `fa-moon` | `moon` | |
| `fa-network-wired` | `network` | |
| `fa-newspaper` | `newspaper` | |
| `fa-note-sticky` | `sticky-note` | |
| `fa-paper-plane` | `send` | |
| `fa-pause-circle` | `circle-pause` | |
| `fa-pen` | `pen` | |
| `fa-pen-field` | `pen-line` | |
| `fa-pen-to-square` | `square-pen` | |
| `fa-people-group` | `users-round` | |
| `fa-plug` | `plug` | |
| `fa-plug-circle-xmark` | `plug-zap` | |
| `fa-plus` | `plus` | |
| `fa-print` | `printer` | |
| `fa-radiation` | `radiation` | |
| `fa-ranking-star` | `award` | |
| `fa-right-from-bracket` | `log-out` | |
| `fa-right-to-bracket` | `log-in` | |
| `fa-robot` | `bot` | |
| `fa-rotate` | `rotate-cw` | |
| `fa-rotate-left` | `rotate-ccw` | |
| `fa-rotate-right` | `rotate-cw` | |
| `fa-save` | `save` | |
| `fa-screwdriver-wrench` | `wrench` | Aliased with `fa-toolbox` |
| `fa-scroll` | `scroll` | |
| `fa-search` | `search` | |
| `fa-server` | `server` | |
| `fa-shield-check` | `shield-check` | |
| `fa-shield-halved` | `shield` | |
| `fa-shield-virus` | `shield-alert` | |
| `fa-sitemap` | `network` | |
| `fa-skull-crossbones` | `skull` | |
| `fa-slack` | *Font Awesome Brand* | Kept as `fa-brands fa-slack` |
| `fa-sliders` | `sliders-horizontal` | |
| `fa-sort` | `arrow-up-down` | |
| `fa-sort-down` | `arrow-down` | |
| `fa-sort-up` | `arrow-up` | |
| `fa-spinner` | `loader-circle` | |
| `fa-star` | `star` | |
| `fa-stopwatch` | `timer` | |
| `fa-table` | `table` | |
| `fa-tag` | `tag` | |
| `fa-tags` | `tags` | |
| `fa-thumbs-down` | `thumbs-down` | |
| `fa-thumbs-up` | `thumbs-up` | |
| `fa-toolbox` | `wrench` | |
| `fa-tools` | `wrench` | |
| `fa-tower-broadcast` | `radio` | |
| `fa-trash` | `trash-2` | |
| `fa-trash-can` | `trash-2` | |
| `fa-triangle-exclamation` | `triangle-alert` | |
| `fa-trophy` | `trophy` | |
| `fa-upload` | `upload` | |
| `fa-user` | `user` | |
| `fa-user-check` | `user-check` | |
| `fa-user-gear` | `user-cog` | |
| `fa-user-group` | `users` | |
| `fa-user-pen` | `user-pen` | |
| `fa-user-plus` | `user-plus` | |
| `fa-user-shield` | `user-shield` | |
| `fa-user-slash` | `user-x` | |
| `fa-user-tie` | `user-check` | |
| `fa-users` | `users` | |
| `fa-users-gear` | `users-round` | |
| `fa-users-slash` | `users-round` | |
| `fa-vial` | `flask-conical` | |
| `fa-virus-covid` | `bug` | |
| `fa-virus-slash` | `shield-check` | |
| `fa-wand-magic-sparkles` | `sparkles` | |
| `fa-xmark` | `x` | |

## Lucide names outside the sprite

The sprite is a subset of Lucide. A name that is not in it renders as nothing, silently.
`tests/test_sprite_icon_names.py` checks every name the templates, Python and JavaScript ask for. These names were
used without being in the sprite and now point at a symbol the sprite has (2026-09-30):

| Asked for | Use | Where |
|---|---|---|
| `alert-triangle` | `triangle-alert` | Lucide's current name for the same glyph |
| `filter` | `funnel` | Lucide's current name for the same glyph |
| `database` | `server` | Package registries (sidebar, registry profiles, No-Fix dashboard) |
| `route` | `git-fork` | Package registry routing rules |
| `palette` | `id-card` | Instance branding (sidebar, settings category) |
| `arrow-left-right` | `history` | Metrics flow, "Prior Period Comparison" |

To use a Lucide icon the sprite lacks, add its `<symbol>` from lucide-static (ISC) to `static/icons/lucide.svg`;
do not pick a name the test cannot find.
