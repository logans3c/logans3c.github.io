---
layout: page
title: Style guide
description: The colors, type and building blocks of the logan0x theme, in one place. This page is for reviewing the design and is hidden from search engines.
permalink: /lab/styleguide/
sitemap: false
noindex: true
---

{% assign theme = site.data.tokens.themes['ink-night'] %}

## Colors

These colors come from the avatar: black ink, worn yellow, a cold coat and steel. Every text color passes the WCAG contrast check, which runs automatically on every build.

<ul class="swatches">
{%- for c in theme.color %}
  <li class="swatch"><span class="swatch__chip" style="background: var(--c-{{ c[0] }})"></span><span class="swatch__name">{{ c[0] }}</span><code>{{ c[1] }}</code></li>
{%- endfor %}
</ul>

### Code colors

<ul class="swatches">
{%- for c in theme.code %}
  <li class="swatch"><span class="swatch__chip" style="background: var(--code-{{ c[0] }})"></span><span class="swatch__name">{{ c[0] }}</span><code>{{ c[1] }}</code></li>
{%- endfor %}
</ul>

## Type

<div class="type-specimen">
  <p class="type-specimen__display">Big Shoulders Display</p>
  <p class="type-specimen__note">Headlines and labels. Heavy and condensed, like a comic title. Has no slashed zero, so the zero in <span class="type-specimen__inline">logan<span class="zero">0</span>x</span> gets a claw slash.</p>
  <p class="type-specimen__body">IBM Plex Sans for reading. It is clear at small sizes and has a matching Arabic design: <span lang="ar" dir="rtl">كيف تجيب باقي القسمة رياضيا</span></p>
  <p class="type-specimen__mono"><code>IBM Plex Mono for code: 0O 1lI {} [] () =&gt; !==</code></p>
</div>

## Heading level two

Body text sits at about 70 characters per line, because longer lines make the eye lose its place when it jumps to the next line. Links look like <a href="#colors">this link</a>, and <code>inline code</code> looks like this.

### Heading level three

- A list item with a little text.
- Another item, with **bold text** inside it.

> A plain quote, for when you quote someone or something.

## Callouts and hidden blocks

These are written with Obsidian callout syntax, so they also work in Obsidian.

> [!blood] First blood
> We got first blood on this one.

> [!note] A note
> Callouts without a minus sign are always open.

> [!flag]- The flag
> The flag is hidden until the reader opens it. It can hold text, `code`, or a screenshot.

> [!solution]- The full solution
> ```python
> import requests
> print(requests.get("https://example.com").status_code)
> ```

## Code block

```python
import httpx

async def login(client):
    r = await client.post("/login.php", data={"email": "admin", "password": "..."})
    assert r.status_code == 302, "login failed"
    return r.cookies  # a session cookie
```
