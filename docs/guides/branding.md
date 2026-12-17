# Branding

The sign-in pages of a tenant (`https://auth.acme.example.com/auth/login` for a tenant `acme`, the system
tenant's at `auth.example.com`) can wear the tenant's look instead of Clavia's: its name, its accent colour, a page
background in each colour scheme, and its logo. This guide is for whoever sets it.

The look is managed with your tenant's Management API, by a token carrying `read:branding` or
`update:branding`. Each tenant has its own; nothing of one shows on another tenant's pages. After the
upgrade that brings it, run `$CLAVIA management-api:register` once in each tenant (with `--tenant`),
then grant the scopes to whoever needs them, as for any scope (see [Scopes and roles](scopes-and-roles.md)).

## What a look holds

Each value is optional, and each falls back on its own to Clavia's:

- a **display name**, shown above the heading of every page: up to 255 characters on one line;
- an **accent colour**, `#` and six hexadecimal digits, for the primary buttons, the links and the chosen
  options. The text on a button is worked out, white or dark, whichever reads better, and so is the
  colour of the links in each scheme: your colour where it reads on the page's card, Clavia's link
  colour where it does not;
- a **page background** for each colour scheme, the colour behind the card. Clavia refuses one its own
  text would not read on, at a contrast of 4.5:1 (WCAG 2.2 AA): a light background must keep the dark
  text readable, a dark one the light text;
- a **logo**, in place of Clavia's mark: a PNG, JPEG or WebP image, 16 to 1024 pixels a side, at most
  256 KiB, recognised by its content. Never SVG.

The pages load the colours from a stylesheet and the logo from an address of the sign-in origin itself
(`/auth/branding/tenant.css` and `/auth/branding/tenant-logo`), each named by a version, never inline and
never from anywhere else.

## Setting it

With `update:branding`, change any of the values; a member left out is kept, a null one is cleared and
Clavia's own takes its place:

```bash
curl -s -X PATCH https://management.example.com/api/v1/branding \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"display_name": "Acme", "accent_color": "#0f766e", "page_background": {"light": "#f7f4ee"}}'
```

The answer is the look as it now is, the one `GET /api/v1/branding` (`read:branding`) gives:

```json
{
  "display_name": "Acme",
  "accent_color": "#0f766e",
  "page_background": {"light": "#f7f4ee", "dark": null},
  "logo_version": null
}
```

A value Clavia refuses is `422`, its member pointed at (`/page_background/light` for a background too
dark for the dark text), and nothing changes.

## The logo

Send the image itself, with `update:branding`:

```bash
curl -s -X PUT https://management.example.com/api/v1/branding/logo \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: image/png' --data-binary @acme.png
```

`204`, and `logo_version` names the new image. `GET /api/v1/branding/logo` downloads it;
`DELETE /api/v1/branding/logo` gives the pages Clavia's mark back.

## With an application's look

An application can have a look of its own: its name, its `accent_color` and its logo, set on the
client (see the Management API's reference). The pages of a request for that application wear both, the
application's winning value by value: its colour and its logo over the tenant's, its name in the
heading ("Sign in to Acme Reports"). What the application does not set stays the tenant's, the page
backgrounds always, since an application has none. The tenant's name is never put in a heading: it shows
above the heading of the pages that name no application.

An application nobody vetted (one that registered itself with no initial access token) never wears a
look of its own: its pages wear the tenant's.

## An organization's look

Each of the tenant's [organizations](organizations.md) can have a look of its own, worn by the pages of a request
that names it (`organization`, by its id or its name): its accent colour, its page backgrounds and its logo, under
the tenant's rules. Its name is its display name, which the pages show above their heading. With `update:branding`:

```bash
curl -s -X PATCH https://management.example.com/api/v1/organizations/org_K4q8Zt2Lm6Xp9Wd3/branding \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"accent_color": "#1f2a44"}'
```

`GET` reads it (`read:branding`), and `…/branding/logo` takes its logo as the tenant's does. Deleting the
organization takes its look along.

On a page, each value is the last level's that sets it: the organization's, then the application's, then the
tenant's, then Clavia's. An organization with a logo alone keeps every colour of the others. A page wears the
organization's look from the moment the request names it, the login page included; a request that names none, and
the page where a person chooses one, wear the application's and the tenant's.

## A stylesheet of your own

Beyond the values, a tenant can give its pages a stylesheet of its own, with `update:branding`:

```bash
curl -s -X PUT https://management.example.com/api/v1/branding/css \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"css": ".clavia-card { border-radius: 4px; box-shadow: none; }"}'
```

Every page of the tenant links it last, in a cascade layer of its own, `tenant`, so its rules style over Clavia's
and over the branding's colours. Clavia never serves what was sent: it parses it, holds it to an allowlist, and
writes it out again from the parse, which is what `GET /api/v1/branding/css` and the pages get (comments dropped).
The allowlist:

- at most 32 KiB, no backslash anywhere (no escape), and no control character but a tab (lines may end in CRLF);
- no at-rule but `@media`, `@supports` and `@keyframes`;
- no function but `var()`, `calc()`, `min()`, `max()`, `clamp()`, `rgb()`, `rgba()`, `hsl()`, `hsla()`,
  `color-mix()`, `linear-gradient()` and `radial-gradient()`. Nothing can load anything: `url()`, `image-set()`,
  `@import` and `@font-face` are refused, and the pages' policy loads nothing from anywhere else anyway;
- no `!important`, and nothing in an at-rule's condition or name but what a condition or a name needs (no quote,
  brace, semicolon or comment);
- a value's plain words are names or `calc()`'s operators, with no unicode range (`U+`), and a string or a selector
  holds no brace, semicolon, `@` or comment.

Anything else is `422`, each refusal at `/css` with its `line`, naming what was refused. A page where a person
decides what an application gets (a consent, a device's approval), or that carries a notice (an application nobody
checked, where a consent sends them, a device's warning, a refused request's next step), is served without your
stylesheet, in the branding's colours alone. `DELETE /api/v1/branding/css` takes it away. An
organization has no stylesheet of its own.

### The stylesheet's contract

These classes and custom properties are public: a release that renames or removes one says so in its changelog as a
breaking change. Anything else of the pages' markup may change in any release.

Classes:

- `clavia-page`: the page's `<body>`;
- `clavia-card`: the card holding the page;
- `clavia-brand`: the top of the card, its logo, its name and the heading (`.clavia-brand h1`);
- `clavia-footer`: the line at the foot of the card;
- `clavia-preferences`: the language and colour scheme choices under the card.

Custom properties, each a colour unless said otherwise:

- `--ground`: behind the card;
- `--surface`: the card;
- `--ink`, `--ink-secondary`, `--ink-muted`: the text;
- `--line`: the borders;
- `--link`: the links;
- `--accent`, `--accent-hover`, `--accent-text`: the primary button, and its text;
- `--radius-md`, `--radius-xl`: the corners, of the controls and of the card (lengths);
- `--font-sans`: the typeface (a font family; Clavia's own fonts alone can be loaded).

## In the audit trail

Every change is recorded as `branding.updated`, by whoever made it, naming the values that changed
(`display_name`, `accent_color`, `page_background`, `logo`, `css`), never what they became; its target is the tenant, or
the organization whose look it is. Changing nothing records nothing.
