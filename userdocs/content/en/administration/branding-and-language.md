---
title: Instance branding, language, and hints
type: how-to
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-23
endpoints:
  - config.settings
  - branding.get_logo
  - branding.get_favicon
  - branding.upload_logo
  - branding.upload_favicon
  - branding.favicon_from_logo
  - branding.reset_logo
  - branding.reset_favicon
settings:
  - SITE_NAME
  - HEADER_TEXT
  - FOOTER_TEXT
  - SOURCE_CODE_URL
  - WEBSITE_URL
  - DEFAULT_LOCALE
  - HINTS_ENABLED
  - HINTS_DEFAULT_FREQUENCY
enabled_by:
---

# Instance branding, language, and hints

Configure your organization branding, custom logos, broadcast banners, default interface language, and instance-wide page hints.

## Before you start {#before-you-start}

- Only an `admin` can open **Administration › Instance branding** and change any setting on this page. A security administrator (`sec_admin`) can open **Settings › Application** and read the default language and hint settings, but cannot change them. Other roles cannot open these pages.

## Customizing instance branding {#instance-branding}

On this page you set the site name, add a header banner and footer text, and upload a logo and favicon.

![The instance branding settings with the General tab and the site name field](../img/administration/branding.png#only-light)
![The instance branding settings with the General tab and the site name field](../img/administration/branding-dark.png#only-dark)

### Setting site name and broadcast banners {#site-name-and-banners}

1. Open **Administration › Instance branding**.
2. Update **Administration › Instance branding › General › Site name** (`SITE_NAME`, default empty). This name appears in the browser title, at the top of the sidebar, in the footer's copyright line, on the sign-in page and in the e-mails the dashboard sends. If left blank, the built-in default is used.
3. In **Administration › Instance branding › Broadcast Banners**, configure the banner texts:
    - **Header banner** (`HEADER_TEXT`, default empty): Enter Markdown content displayed as an informational banner across the top of every dashboard page.
    - **Footer text** (`FOOTER_TEXT`, default empty): Enter Markdown content displayed at the bottom of every dashboard page above copyright notices.
4. Select **Save changes**.

Banner content is automatically sanitized to remove unsafe HTML and scripts before rendering.

### Saving a page with more than one section {#unsaved-changes}

A settings page can hold several parts that are saved separately: the fields at the top with their own **Save changes** bar, and sections further down, each with its own **Save changes** button. If you select one of these buttons while another part has unsaved changes, nothing is sent yet and the bar at the bottom of the page tells you which changes are not saved. Select **Save changes** (or **Save all**, when more than one part has changes) to keep them, **Continue without them** to carry on and drop them, or **Cancel** to stay on the page.

### Uploading logo and favicon {#uploading-logo-and-favicon}

The dashboard keeps the logo and favicon in its database, so every copy of the dashboard shows the same images.

1. Open **Administration › Instance branding**.
2. Locate the **Visual Assets** cards:
    - **Custom Logo**: Select **Upload Logo**. Choose an image file in PNG, JPEG, ICO, WEBP, or GIF format up to 300 KB. The uploaded logo replaces the default icon in the sidebar and on the sign-in page. When no favicon has been uploaded yet, the dashboard also builds one from this logo. A favicon you uploaded yourself is never replaced by a logo upload.
    - **Custom Favicon**: Select **Upload Favicon** and choose an ICO, PNG, GIF or WEBP file up to 100 KB. When a custom logo is set, **Generate from Logo** builds a 16, 32 and 48 px favicon from it instead.
3. Browsers keep a logo or favicon for up to an hour, so a change or reset can take that long to show in an open browser.

### Resetting visual assets {#resetting-assets}

To revert visual assets back to default system icons:

1. Under **Visual Assets**, select **Reset** on the logo or favicon card (shown only while a custom image is set).
2. Select **Reset to Default** in the confirmation window. The custom image is removed and the default icon is used again.

Browsers keep a logo or favicon for up to an hour, so a reset can take that long to show in an open browser.

## Licence, source code and website links {#source-code-link}

The product is free software, licensed under the GNU Affero General Public License version 3 (AGPL-3.0). Among other things, that licence gives everyone who uses the dashboard over a network the right to the source code of the version they use. For that reason the page footer states the licence and shows a **Source code** link when the installation has an address for its source.

By default the link points at the address built into the version you run. If you run a modified version, point the link at your own source instead:

1. Open **Administration › Instance branding**.
2. In **Administration › Instance branding › Links**, enter the address in **Source code address** (`SOURCE_CODE_URL`, default empty). It must be an http or https address, for example the page of your fork.
3. Select **Save changes**.

Selecting **Reset** next to the field restores the built-in address. A version that has no built-in address shows neither the licence line nor the link until you enter one. The sign-in page does not carry the source code link.

### Website link {#website-link}

The dashboard links to the product's website in the top bar beside the help button, in the page footer and on the sign-in page. The link shows your site name (in the top bar of a narrow screen, only an icon) and opens in a new tab. The dashboard itself sends nothing to that website.

To point the link at another address, for example your own security team's page:

1. Open **Administration › Instance branding**.
2. In **Administration › Instance branding › Links**, enter the address in **Website address** (`WEBSITE_URL`, default empty). It must be an http or https address.
3. Select **Save changes**.

An empty field means the address built into the version you run; **Reset** next to the field goes back to it. A version that has no built-in address shows no website link until you enter one.

## Setting default language {#default-language}

The dashboard supports English and Turkish interface localizations.

1. Open **Settings › Application**.
2. Find **Settings › Application › General › Default language** (`DEFAULT_LOCALE`, default English).
3. Select English or Türkçe.
4. Select **Save changes**.

The selected default language applies to the sign-in page, system emails, and any user who has not selected a personal language preference. Signed-in users can still pick their own language with the **Language** button at the bottom of the sidebar.

## Managing page hints {#page-hints}

Contextual hints introduce dashboard features on relevant screens. Administrators can regulate hint visibility instance-wide:

1. Open **Settings › Application**.
2. In **Settings › Application › Hints**, set:
    - **Page hints** (`HINTS_ENABLED`, default on): When turned off, page hints are completely hidden for all users across the instance, overriding individual preferences.
    - **Default hint frequency** (`HINTS_DEFAULT_FREQUENCY`, default **At most once a day**): how often a user who has not chosen a frequency sees a hint — **At most once a day**, **At most once a week** or **Once per sign-in**.
3. Select **Save changes**.

## See also {#see-also}

- [Manage users and authentication](users-and-authentication.md)
- [Profile and What's new](../you/my-preferences.md)
