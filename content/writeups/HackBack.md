# AlphaCTF 2026 — HackBack (OSINT, 500 pts)

**Author:** F0DH1L  
**Category:** OSINT  
**Points:** 500  
**Flag format:** `Alphactf{...}`

> Spoiler warning: this writeup contains the full solution and the flag.

---

## TL;DR

The challenge starts with a message signed by **“Toyor Al Jannah”**. The intended rabbit hole is to figure out who “they” are and what team they belong to. The real answer is hidden in the Git history of a small Flask site hosted on PythonAnywhere: the site exposes its `/.git/` directory, and the very first commit still contains a deleted `flag.txt`.

**Flag:**

```text
Alphactf{you_actual_found_GG_maybe_you_are_hacker_maybe_we_can_verify_that_later}
```

---

## Challenge description

The description is written like a ransom/recruitment message:

> Hey Victim,
>
> I hope you are doing well (though I'm sure you're not xd).
>
> We have officially hacked you.
>
> Now, you will hand this over to an investigator (but trust me, he won't be able to help you).
>
> To recover your data, you need to find us. We don't want money from you; we believe you are a talented person, and we want you to be part of our team. Find us, and I'm sure you will.
>
> Cordially,
> Toyor Al Jannah

Hints:

1. *You received the message from Toyor Al Jannah, not Heaven's_Birds.*
2. *They said they want you to be part of their team. What team is that? Can you find it?*

The first hint is important. It immediately kills the most obvious assumption: **Toyor Al Jannah** can be translated as “Birds of Paradise” / “Heaven’s Birds”, but the challenge explicitly says this is **not** the Algerian CTF team `Heaven's_Birds`.

So the name is a clue, not the answer.

---

## Step 1 — Understanding the name

`طيور الجنة` (*Toyor Al Jannah*) literally means “Birds of Paradise” or “Heaven’s Birds”.

Naturally, the first searches pulled up:

- the famous Jordanian children’s TV channel **Toyor Al-Janah**,
- tourism companies with the same name,
- random social media accounts,
- and the CTF team `Heaven's_Birds`.

None of those were the answer. The hint had already warned about the `Heaven's_Birds` trap, so I treated the translation as a lead rather than the solution.

The useful question was:

> Is there an actual CTF team or online identity called **ToyorAlJannah**?

---

## Step 2 — Searching CTFtime

Normal search engines were noisy because of the children’s channel and tourism businesses. So I went directly to CTFtime.

CTFtime has a team-name autocomplete endpoint used by the team search box:

```text
https://ctftime.org/team/list/?q=QUERY
```

It returns JSON when requested like an AJAX call:

```bash
curl -s \
  -H 'X-Requested-With: XMLHttpRequest' \
  -H 'Accept: application/json' \
  'https://ctftime.org/team/list/?q=toyor'
```

Response:

```json
["ToyorAlJannah"]
```

That was a strong hit.

The team page was:

```text
https://ctftime.org/team/458557
```

It had a very “CTF challenge” description:

> You reallly think you found us ?

And exactly one member:

```text
0xxxxxxxxx7
```

At this point it looked like the challenge author had created this team as part of the story. The misspelled “reallly” and the taunting text made it feel like either the final answer or another decoy.

The member profile was more interesting:

```text
https://ctftime.org/user/281725
```

It listed a website:

```text
https://x.com/0xxxxxxxxx7
```

---

## Step 3 — The X account and the screenshot

The X account was named **john doe**, created in December 2026, with exactly one post.

The post was an image. I pulled the tweet data from the page source and downloaded the image. It was a screenshot of the challenge message opened in an editor.

The screenshot was not the flag, but it contained a small but important detail: the browser tab was named **ToyorAlJannah**, and the address bar ended in something like:

```text
...honanywhere.com
```

That tail is from:

```text
pythonanywhere.com
```

So the “hacker group” had a PythonAnywhere site.

Dead end avoided: I also tried to fetch the tweet through various Twitter mirrors and APIs, but the image itself only repeated the challenge description. The useful clue was the platform, not the tweet text.

---

## Step 4 — The PythonAnywhere site

I guessed the subdomain from the tab name:

```text
https://toyoraljannah.pythonanywhere.com/
```

It worked.

The page was another taunt:

```html
<!-- old versions are gone. probably. -->
<h1>You think you found us? Believe me, you're not.</h1>
<p>Nice try, investigator. This is just the front door.</p>
<p>The proof that the flag is literally here, but you can't see it.</p>
<iframe ... src="https://www.youtube.com/embed/hCFI7oi6XRc" ...></iframe>
<p>Not even close... but we never forget our past.</p>
<p>- Toyor Al Jannah</p>
```

Several hints here:

- “old versions are gone. probably.”
- “we never forget our past”
- “this is just the front door”
- “the proof that the flag is literally here, but you can't see it”

The YouTube embed was a Spacetoon children’s song and led nowhere. The Wayback Machine also had no snapshots at that time. Directory brute force on common names (`/old`, `/backup`, `/flag`, etc.) returned 404.

The important clue was the HTML comment about **old versions**.

---

## Step 5 — The exposed `.git` directory

The site was a small Flask app, and it exposed its `.git` directory. This was intentional — the `app.py` in the repository even has a route that serves `.git` files for the challenge.

The first checks were:

```bash
curl -s https://toyoraljannah.pythonanywhere.com/.git/HEAD
curl -s https://toyoraljannah.pythonanywhere.com/.git/config
curl -s https://toyoraljannah.pythonanywhere.com/.git/refs/heads/master
curl -s https://toyoraljannah.pythonanywhere.com/.git/logs/HEAD
```

`/.git/logs/HEAD` is usually the quickest way to see the repository history:

```text
0000000... 1689102... commit (initial): initial deployment
1689102... d8c12ad... commit: cleanup before launch
d8c12ad... c8c547b... commit: final version
c8c547b... aa172bf... commit: thats actually the final version
```

The commit names were a huge hint:

- `initial deployment`
- `cleanup before launch`
- `final version`
- `thats actually the final version`

The “cleanup before launch” commit almost certainly removed something.

A normal `git clone` over the dumb HTTP endpoint did not work because `info/refs` was not available, so I fetched the Git objects manually. Git loose objects are zlib-compressed files stored at:

```text
.git/objects/<first-2-hex>/<remaining-38-hex>
```

A small Python script was enough to fetch and decompress the objects, then walk the commit history.

Simplified idea:

```python
import urllib.request
import zlib

BASE = "https://toyoraljannah.pythonanywhere.com/.git"

def get_object(sha):
    url = f"{BASE}/objects/{sha[:2]}/{sha[2:]}"
    raw = urllib.request.urlopen(url).read()
    data = zlib.decompress(raw)
    header, body = data.split(b"\x00", 1)
    obj_type, size = header.decode().split(" ")
    return obj_type, body
```

Walking the commits led to the **initial deployment** commit:

```text
16891020370577ae55bea684a665bf61a51a66c6
```

Its tree contained:

```text
flag.txt
```

That file was removed in the later “cleanup before launch” commit, but the old blob was still present in the repository.

The blob hash was:

```text
f25b91b261bb3f8aaa9e2de2a53a303b64e30998
```

Fetching and decompressing it gave:

```text
Alphactf{you_actual_found_GG_maybe_you_are_hacker_maybe_we_can_verify_that_later}
```

---

## Flag

```text
Alphactf{you_actual_found_GG_maybe_you_are_hacker_maybe_we_can_verify_that_later}
```

---

## What made this challenge interesting

The challenge was not just “find a username”. It had several layers of misdirection:

1. **The translated name trap** — `Toyor Al Jannah` looks like `Heaven's_Birds`, and the hint explicitly tells you that is the wrong answer.
2. **The CTFtime decoy** — the `ToyorAlJannah` team page says “You reallly think you found us ?”, which makes you think you found the wrong group.
3. **The social-media dead end** — the X account’s only post is just the original challenge message.
4. **The “old versions” clue** — the PythonAnywhere page tells you that the current page is not the whole story.
5. **The exposed `.git` directory** — the real flag is sitting in the deleted `flag.txt` from the first commit.

The key lesson: when a web challenge says “old versions are gone” and exposes a `.git` directory, always check the commit history. Deleted files often live forever in Git.

---

## Mini cheat sheet

Useful commands from this challenge:

```bash
# CTFtime team autocomplete
curl -s -H 'X-Requested-With: XMLHttpRequest' \
  -H 'Accept: application/json' \
  'https://ctftime.org/team/list/?q=toyor'

# Exposed Git metadata
curl -s https://toyoraljannah.pythonanywhere.com/.git/logs/HEAD
curl -s https://toyoraljannah.pythonanywhere.com/.git/refs/heads/master

# Fetch and decompress a loose Git object
python3 - <<'PY'
import urllib.request, zlib
sha = "PUT_OBJECT_SHA_HERE"
url = f"https://toyoraljannah.pythonanywhere.com/.git/objects/{sha[:2]}/{sha[2:]}"
data = zlib.decompress(urllib.request.urlopen(url).read())
print(data.split(b"\x00", 1)[1].decode(errors="replace"))
PY
```

---

## Final note

If you are sharing this writeup publicly, please keep the personal/business details that showed up during the OSINT process out of it. They were unrelated to the challenge and only served as noise. The CTF-relevant path is the one above: name → CTFtime team → member → X screenshot → PythonAnywhere → exposed `.git` → deleted `flag.txt`.
