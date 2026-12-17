# c0ff33 — CTF Writeups

A static, dependency-light blog for CTF writeups. Dark terminal aesthetic,
light reading mode, instant search, category filters, sticky table of contents,
copy buttons, and one page per challenge.

Built with Python + Markdown + Pygments and plain HTML/CSS/JS. No framework, no
build daemon, no trackers.

## Quick start

```sh
# from this directory
python3 build.py          # regenerate index, category pages and writeups
./serve.sh                # serves http://localhost:8080
```

Or use any static file server:

```sh
python3 -m http.server 8080
```

## What is here

```
.
├── build.py                 # static site generator
├── content/writeups/        # source Markdown (safe to edit; bsides-2k26/ = BSides Algiers writeups)
├── events_data.py           # metadata for the BSides Algiers 2k26 event
├── assets/
│   ├── css/style.css        # theme + article typography
│   ├── js/app.js            # search, filters, TOC, theme, terminal
│   └── img/                 # screenshots and recovered images
├── writeups/                # generated challenge pages
├── events/                  # generated event archive pages (alphactf-2026, bsides-2k26)
├── categories/              # generated category pages
├── index.html               # generated home page
├── 404.html                 # generated not-found page
└── serve.sh
```

## Add or update a writeup

1. Drop the Markdown file in `content/writeups/`.
2. Add an entry to the `CHALLENGES` list near the top of `build.py`:

```python
{
    "slug": "my-challenge",
    "file": "my-challenge.md",
    "title": "My Challenge",
    "category": "web",              # web | forensics | misc | rev | osint
    "points": 500,
    "difficulty": "Hard",           # Easy | Medium | Hard | Insane
    "author": "challenge-author",
    "event": "AlphaCTF 2026",
    "status": "solved",             # solved | partial | open
    "flag": "Alphactf{...}",
    "excerpt": "One or two sentences for the card and meta description.",
    "tags": ["sqli", "node.js", "auth bypass"],
},
```

3. Run `python3 build.py` again.

The leading challenge metadata block in the Markdown (`**Category:**`,
`**Points:**`, `**Author:**`, …) is removed automatically because the article
header already renders it. The flag panel is generated from the entry above.

## Deploy

`./deploy.sh` builds the site and writes a clean copy to `docs/` containing only
the generated files (`index.html`, `writeups/`, `categories/`, `assets/`, …).
The Markdown sources and `build.py` are not copied.

Set `SITE_URL` to the final public URL so the social preview image is absolute:

```sh
SITE_URL="https://c0ff33.github.io/ctf-writeups" ./deploy.sh
```

### GitHub Pages

1. Create an empty repository on GitHub.
2. From this directory:

   ```sh
   git init
   git add .
   git commit -m "c0ff33 CTF writeups"
   git branch -M main
   git remote add origin git@github.com:<user>/<repo>.git
   git push -u origin main
   ```

3. In the repository: **Settings → Pages → Build and deployment**,
   source **Deploy from a branch**, branch **main**, folder **/docs**.
4. The site is published at `https://<user>.github.io/<repo>/`.
   For a custom domain, add it in the same Pages screen and point a `CNAME`
   record at `<user>.github.io`.

Relative links work both at the root and under a repository subpath.

### Netlify / Cloudflare Pages

Connect the repository and use:

```text
Build command:    python3 -m pip install -r requirements.txt && ./deploy.sh
Publish directory: docs
```

Or run `./deploy.sh` locally and drag `docs/` into Netlify Drop or the Cloudflare
Pages direct-upload screen.

### VPS with nginx

Copy `docs/` to the server and point nginx at it:

```nginx
server {
    listen 80;
    server_name c0ff33.example.com;
    root /var/www/c0ff33-writeups;
    index index.html;
    location / { try_files $uri $uri/ =404; }
}
```

Then get a certificate with `certbot --nginx -d c0ff33.example.com`.

Caddy is even shorter:

```caddy
c0ff33.example.com {
    root * /var/www/c0ff33-writeups
    file_server
}
```

### Quick local check

```sh
./serve.sh          # http://localhost:8080
```


## Notes

- Dark theme is the default. The theme choice is saved in `localStorage`.
- Search supports titles, categories, tags, excerpts, authors and flags.
- Keyboard shortcuts: `/` or `Ctrl/Cmd + K` focuses search, `Esc` clears it.
- The source writeups were imported from `../alphactfWriteups/`.
- All flags are published for educational purposes after the event.
