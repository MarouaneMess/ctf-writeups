#!/usr/bin/env python3
"""
Build a static CTF writeups site for c0ff33.

Reads Markdown from content/writeups/, renders it with Python-Markdown and
Pygments, and writes a self-contained static site (index, category pages and
one page per writeup) into the project root.

Usage:
    python3 build.py
    python3 -m http.server 8080
"""

from __future__ import annotations

import html
import json
import math
import os
import re
from pathlib import Path

import markdown
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name
from pygments.util import ClassNotFound

ROOT = Path(__file__).resolve().parent
CONTENT_DIR = ROOT / "content" / "writeups"
try:
    from events_data import BSIDES_CHALLENGES
except ImportError:
    BSIDES_CHALLENGES = []
SITE_URL = os.environ.get(
    "SITE_URL", "https://marouanemess.github.io/ctf-writeups"
).rstrip("/")  # e.g. https://c0ff33.github.io/ctf-writeups

SITE = {
    "name": "c0ff33",
    "title": "c0ff33 — CTF Writeups",
    "tagline": "Breaking things, writing them down.",
    "description": (
        "CTF writeups by c0ff33 — web exploitation, forensics, reverse engineering, "
        "OSINT and misc. Real paths, dead ends included."
    ),
    "event": "AlphaCTF 2026 · BSides Algiers 2k26",
    "year": 2026,
}

CATEGORY_ORDER = ["web", "forensics", "misc", "rev", "crypto", "pwn", "blockchain", "game", "osint"]

CATEGORIES = {
    "web": {
        "name": "Web",
        "color": "#5bd6ff",
        "icon": "globe",
        "blurb": "Auth bypasses, injection and trust issues in the browser-facing layer.",
    },
    "forensics": {
        "name": "Forensics",
        "color": "#ffb86b",
        "icon": "forensics",
        "blurb": "Memory dumps, registry hives, packet captures and the artifacts attackers leave behind.",
    },
    "misc": {
        "name": "Misc",
        "color": "#c792ea",
        "icon": "flask",
        "blurb": "Jails, agents, weird logic and everything that refuses to fit a box.",
    },
    "rev": {
        "name": "Reverse Engineering",
        "color": "#ff6ac1",
        "icon": "cpu",
        "blurb": "APKs, binaries and Minecraft redstone — taking things apart to see how they think.",
    },
    "osint": {
        "name": "OSINT",
        "color": "#5ef2b2",
        "icon": "eye",
        "blurb": "Following public footprints to the one thing that was never meant to be public.",
    },
    "crypto": {
        "name": "Cryptography",
        "color": "#64d8cb",
        "icon": "lock",
        "blurb": "RSA, AES, elliptic curves and the number theory behind the locks.",
    },
    "pwn": {
        "name": "Binary Exploitation",
        "color": "#ff5555",
        "icon": "bug",
        "blurb": "Memory corruption, logic bugs and container escapes — getting code to run where it should not.",
    },
    "game": {
        "name": "Game",
        "color": "#f1fa8c",
        "icon": "gamepad",
        "blurb": "Custom engines, driving puzzles and automation — breaking games at their own rules.",
    },
    "blockchain": {
        "name": "Blockchain",
        "color": "#f5c2e7",
        "icon": "chain",
        "blurb": "Smart contracts, local EVMs, proof-of-work and on-chain secrets.",
    },
}

CHALLENGES = [
    {
        "slug": "unsaved-masterpiece",
        "file": "unsaved-masterpiece.md",
        "title": "Unsaved Masterpiece",
        "category": "forensics",
        "points": 500,
        "difficulty": "Hard",
        "author": "graychi",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{brr_whoosh_badum}",
        "excerpt": (
            "A Windows 10 crash dump hides an unsaved MS Paint drawing. Volatility, a "
            "5.72 MB bitmap buffer, and a bottom-up DIB flipped to reveal the flag."
        ),
        "tags": ["memory forensics", "volatility", "mspaint", "crash dump"],
    },
    {
        "slug": "the-case",
        "file": "The-Case.md",
        "title": "The Case",
        "category": "forensics",
        "points": 436,
        "difficulty": "Medium",
        "author": "graychi",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{Gr8_J0b_YoU_S0lV3d_The_C4s3_<:)}",
        "excerpt": (
            "A compromised workstation, a hijacked Edge update task, a password spray "
            "and a C2 beacon. Fifteen forensic questions, one case server, one flag."
        ),
        "tags": ["windows forensics", "evtx", "scheduled tasks", "c2"],
    },
    {
        "slug": "hackback",
        "file": "HackBack.md",
        "title": "HackBack",
        "category": "osint",
        "points": 500,
        "difficulty": "Medium",
        "author": "F0DH1L",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{you_actual_found_GG_maybe_you_are_hacker_maybe_we_can_verify_that_later}",
        "excerpt": (
            "A ransom note signed “Toyor Al Jannah” turns into an OSINT trail: an exposed "
            ".git directory and a deleted flag.txt in the first commit."
        ),
        "tags": ["osint", "git", "pythonanywhere", "dorking"],
    },
    {
        "slug": "catch-them-all",
        "file": "catch-them-all.md",
        "title": "Catch Them All",
        "category": "forensics",
        "points": 362,
        "difficulty": "Medium",
        "author": "graychi",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{P0k3mOn_g0tT4_C4tch_Th3m_4ll!!_Wh4t_th3_H3ll_1S_Plc}",
        "excerpt": (
            "A password-protected MEGA link leads to a Modbus/TCP capture. Shuffled "
            "register writes, sorted by address and decoded as big-endian ASCII."
        ),
        "tags": ["modbus", "pcap", "plc", "network forensics"],
    },
    {
        "slug": "hmph",
        "file": "Hmph.md",
        "title": "Hmph",
        "category": "forensics",
        "points": 500,
        "difficulty": "Hard",
        "author": "graychi",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{Hehe_d1d_Y0u_r3AllY_tH1nK_W3_wiLL_g1v3_u_A_F1L3}",
        "excerpt": (
            "The EDR deleted the binary, but Amcache remembers its hash. ANY.RUN holds "
            "the sample, and the C2 holds the flag."
        ),
        "tags": ["amcache", "malware", "any.run", "c2", "pyinstaller"],
    },
    {
        "slug": "echofeed",
        "file": "echofeed.md",
        "title": "EchoFeed",
        "category": "rev",
        "points": 500,
        "difficulty": "Hard",
        "author": "",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{good_job_Android_go_brrrrr}",
        "excerpt": (
            "An Android group-chat app where everyone sees the public feed but not "
            "private messages. Decompile the APK, understand auth, and read more than allowed."
        ),
        "tags": ["android", "apk", "jadx", "reverse engineering"],
    },
    {
        "slug": "alerty",
        "file": "alerty.md",
        "title": "Alerty",
        "category": "web",
        "points": 500,
        "difficulty": "Hard",
        "author": "hxuu",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{pr0t0_p0llut10n_d37a5da5e614502e}",
        "excerpt": (
            "A tiny Express app posts alerts to a Discord webhook. What if the webhook "
            "is not Discord? Prototype pollution opens the door to the flag."
        ),
        "tags": ["express", "prototype pollution", "node.js", "flagsvc"],
    },
    {
        "slug": "alpha-flix",
        "file": "alpha-flix.md",
        "title": "Alpha-flix",
        "category": "web",
        "points": 500,
        "difficulty": "Hard",
        "author": "denzeno",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{D0nt_Y3ll_At_m3_N3tfl1x_D03s_1t_T00}",
        "excerpt": (
            "Two plan trust issues and a SQL injection in the catalog. Upgrade to Premium, "
            "leak the hidden Episode 8, and grab the flag from a response header."
        ),
        "tags": ["sql injection", "api", "auth bypass", "spa"],
    },
    {
        "slug": "chouf-w-ma-touchich",
        "file": "chouf-w-ma-touchich.md",
        "title": "chouf w ma touchich",
        "category": "misc",
        "points": 500,
        "difficulty": "Hard",
        "author": "",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{your_own_ast_betrayed_you}",
        "excerpt": (
            "A Python AST jail strips every function call and import, then runs your code "
            "with empty builtins. Look at the interpreter, but don’t touch it."
        ),
        "tags": ["python", "ast jail", "sandbox escape"],
    },
    {
        "slug": "noobvsprovshacker",
        "file": "noobvsprovshacker.md",
        "title": "noobvsprovshacker",
        "category": "rev",
        "points": 500,
        "difficulty": "Easy",
        "author": "nothoudaifa",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{0010100110011101}",
        "excerpt": (
            "A Minecraft 26.3 world with a redstone circuit. Show off your redstone "
            "skills, read the binary, and decode the flag."
        ),
        "tags": ["minecraft", "redstone", "world data"],
    },
    {
        "slug": "kumbernetes",
        "file": "kumbernetes.md",
        "title": "kumbernetes",
        "category": "pwn",
        "points": 1000,
        "difficulty": "Hard",
        "author": "derrm",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{madirch_rohk_fahm_w_tktb_kuberernetes_plugins_whdk}",
        "excerpt": (
            "A Kubernetes namespace, a C++ CSI driver and a check-then-mount race. "
            "Flip a symlink until kubelet mounts the node root."
        ),
        "tags": ["kubernetes", "csi", "toctou", "container escape"],
    },
    {
        "slug": "cite-6-resto",
        "file": "cite-6-resto.md",
        "title": "Cite 6 Resto",
        "category": "web",
        "points": 1000,
        "difficulty": "Hard",
        "author": "F0DH1L",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{i_thought_cite_6_resto_is_unhackable_but_apparently_you_are_a_rael_hacker}",
        "excerpt": (
            "A custom HTTP/2-to-HTTP/1.1 proxy with request smuggling, then an XSS "
            "on the staff review flow to steal the real flag."
        ),
        "tags": ["http/2", "request smuggling", "xss", "path traversal"],
    },
    {
        "slug": "ghostline",
        "file": "ghostline.md",
        "title": "Ghostline",
        "category": "game",
        "points": 500,
        "difficulty": "Hard",
        "author": "4ym3nn",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{s1xt33n_b34r1ngs_0n3_s4f3_h4rb0ur}",
        "excerpt": (
            "A Godot driving game with 16 junctions. Unpack the PCK, recover the "
            "route table and write an autopilot that the dispatch server accepts."
        ),
        "tags": ["godot", "game hacking", "autopilot", "reverse engineering"],
    },
    {
        "slug": "ghostline-revenge",
        "file": "ghostline-revenge.md",
        "title": "Ghostline Revenge",
        "category": "game",
        "points": 500,
        "difficulty": "Hard",
        "author": "4ym3nn",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{night_dispatch_bb038ff552e561c2a6895d5f}",
        "excerpt": (
            "The sequel moves the route check into native code and changes the gates. "
            "Diff the exports, reverse the new logic, reuse the autopilot."
        ),
        "tags": ["godot", "native reversing", "autopilot", "reverse engineering"],
    },
    {
        "slug": "hidden",
        "file": "hidden.md",
        "title": "Hidden",
        "category": "web",
        "points": 500,
        "difficulty": "Medium",
        "author": "F0DH1L",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{LFI_to_RFI_like_a_real_hacker!!!!!!!!!!}",
        "excerpt": (
            "Path traversal in a notes app leaks the nginx config, which reveals a "
            "hidden PHP vhost reachable by spoofing X-Forwarded-For."
        ),
        "tags": ["lfi", "path traversal", "nginx", "php"],
    },
    {
        "slug": "whispers-in-the-air",
        "file": "whispers-in-the-air.md",
        "title": "Whispers in the air",
        "category": "web",
        "points": 500,
        "difficulty": "Medium",
        "author": "Denzeno",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{J0hn50n_Huang_W1sp3r_W1th_C1rcl3d_D1g1ts}",
        "excerpt": (
            "An SSRF endpoint blocks private addresses, but an IPv4-mapped IPv6 "
            "literal with a zone identifier walks straight past the filter."
        ),
        "tags": ["ssrf", "ipv6", "filter bypass"],
    },
    {
        "slug": "overcast",
        "file": "overcast.md",
        "title": "Overcast",
        "category": "misc",
        "points": 500,
        "difficulty": "Medium",
        "author": "kanyo",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{d1d_j00_3nj0y_th3_r1d3}",
        "excerpt": (
            "XSS in a PDF renderer leads to IMDS credentials, an AgentCore code "
            "interpreter, a golden-image hijack and a Secrets Manager flag."
        ),
        "tags": ["cloud", "aws", "imds", "privesc"],
    },
    {
        "slug": "alla-hassiba",
        "file": "alla-hassiba.md",
        "title": "alla hassiba",
        "category": "misc",
        "points": 500,
        "difficulty": "Easy",
        "author": "N0V4",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{gg_you_broke_up_the_calculator}",
        "excerpt": (
            "A Python AST calculator jail. Reach a dangerous subclass through "
            "allowed Call/Attribute/Subscript nodes and break out of the sandbox."
        ),
        "tags": ["python", "ast jail", "sandbox escape"],
    },
    {
        "slug": "1-2-switch",
        "file": "1-2-switch.md",
        "title": "1-2-Switch",
        "category": "crypto",
        "points": 362,
        "difficulty": "Medium",
        "author": "koyphshi",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{heeeeh_~~__~~__}",
        "excerpt": (
            "Singular elliptic curves turn point counting into a quadratic-character "
            "exercise, and the 16 counts become the AES key."
        ),
        "tags": ["elliptic curves", "singular curve", "aes", "sage"],
    },
    {
        "slug": "talit",
        "file": "talit.md",
        "title": "talit",
        "category": "crypto",
        "points": 458,
        "difficulty": "Medium",
        "author": "b4k1r0u",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{1ts_b33333n_4_l0ng_d4y_w1th0ut_y0u_my_fr13nd_???????chall_sahl_khyii_roh_7al_la_casa_de_cifrado}",
        "excerpt": (
            "Rabin with p and q handed over: four CRT square roots, one readable "
            "message and three decoys."
        ),
        "tags": ["rabin", "crt", "number theory"],
    },
    {
        "slug": "messabihis-dillema",
        "file": "messabihis-dillema.md",
        "title": "messabihi's dillema",
        "category": "crypto",
        "points": 458,
        "difficulty": "Medium",
        "author": "derrm",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{whos_jacob_anyways}",
        "excerpt": (
            "A repeated eigenvalue and a Jordan block turn the iteration counter "
            "into one linear equation."
        ),
        "tags": ["linear algebra", "jordan form", "eigenvalues"],
    },
    {
        "slug": "mekris-revenge",
        "file": "mekris-revenge.md",
        "title": "mekri's revenge",
        "category": "crypto",
        "points": 458,
        "difficulty": "Medium",
        "author": "derrm",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{lifting_cords_to_the_limit}",
        "excerpt": (
            "A projective transform with a double eigenvalue leaks the iteration "
            "count through its normalised coordinates."
        ),
        "tags": ["linear algebra", "jordan block", "projective"],
    },
    {
        "slug": "la-casa-de-cifrado",
        "file": "la-casa-de-cifrado.md",
        "title": "La Casa de Cifrado",
        "category": "crypto",
        "points": 415,
        "difficulty": "Medium",
        "author": "b4k1r0u",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{Th3_m0st_1mp0rt4nt_m0m3nts_4r3_wh3n_y0u_r34l1z3_th3r3_1s_n0_turn1ng_b4ck_y0u_h4v3_cr0ss3d_th3_1in3_4nd_th3r3_1s_n0_r3turn}",
        "excerpt": (
            "Four missions, four classic mistakes: common modulus, CTR reuse, "
            "small-exponent RSA and a shared prime."
        ),
        "tags": ["rsa", "aes-ctr", "common modulus", "shared prime"],
    },
    {
        "slug": "cinema",
        "file": "cinema.md",
        "title": "cinema",
        "category": "crypto",
        "points": 396,
        "difficulty": "Medium",
        "author": "b4k1r0u",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{4s_M4ch14v3ll1_s41d_Th3_3nd_just1f13s_th3_m34ns}",
        "excerpt": (
            "A RockYou password unlocks the first BMP, then a reused AES-CTR "
            "keystream reveals the second."
        ),
        "tags": ["aes-cbc", "aes-ctr", "known plaintext", "rockyou"],
    },
    {
        "slug": "crazy-encryptor",
        "file": "crazy-encryptor.md",
        "title": "Crazy Encryptor",
        "category": "rev",
        "points": 500,
        "difficulty": "Easy",
        "author": "",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{simple_and_sweet}",
        "excerpt": (
            "The custom encryptor is AES-128-ECB with a static 16-byte key sitting "
            "in the binary."
        ),
        "tags": ["aes", "static key", "reverse engineering"],
    },
    {
        "slug": "dead-letter",
        "file": "dead-letter.md",
        "title": "Dead Letter",
        "category": "rev",
        "points": 500,
        "difficulty": "Easy",
        "author": "",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{p0stm4rk_m1xup}",
        "excerpt": (
            "A four-byte postmark XOR key and a fixed permutation over 4-byte "
            "groups. Inverting it is the whole challenge."
        ),
        "tags": ["xor", "permutation", "reverse engineering"],
    },
    {
        "slug": "torn-ticket",
        "file": "torn-ticket.md",
        "title": "Torn Ticket",
        "category": "rev",
        "points": 500,
        "difficulty": "Medium",
        "author": "",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{t0rn_at_seat_17}",
        "excerpt": (
            "A core dump's return addresses reconstruct the lost 200-bit input, "
            "one branch target at a time."
        ),
        "tags": ["core dump", "return addresses", "bit reconstruction"],
    },
    {
        "slug": "maynsach",
        "file": "maynsach.md",
        "title": "maynsach",
        "category": "misc",
        "points": 378,
        "difficulty": "Medium",
        "author": "N0V4",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{git_m4_y3n5ach_w4l0u}",
        "excerpt": (
            "A deleted commit, a stash and a dangling blob each hold one fragment "
            "of the flag."
        ),
        "tags": ["git", "dangling blobs", "stash", "fsck"],
    },
    {
        "slug": "gtlk-maynsach",
        "file": "gtlk-maynsach.md",
        "title": "gtlk maynsach",
        "category": "misc",
        "points": 415,
        "difficulty": "Medium",
        "author": "N0V4",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{7sebt_kh14s?_g1t_m4_yns4ch}",
        "excerpt": (
            "git replace, a packfile, an encrypted ZIP and a dangling tree hide "
            "the flag pieces from normal Git commands."
        ),
        "tags": ["git", "git replace", "packfile", "zip"],
    },
    {
        "slug": "familiar-strangers",
        "file": "familiar-strangers.md",
        "title": "Familiar Strangers",
        "category": "osint",
        "points": 362,
        "difficulty": "Medium",
        "author": "BBT",
        "event": "AlphaCTF 2026",
        "status": "solved",
        "flag": "Alphactf{ghost_watchers_phasmophobia_106665_not_lonely_20180109}",
        "excerpt": (
            "Two games share an environment because both licensed the same "
            "abandoned-school asset. Find the asset, publisher and demo date."
        ),
        "tags": ["osint", "game assets", "phasmophobia", "ghost watchers"],
    },
    {
        "slug": "let-me-in",
        "file": "let-me-in.md",
        "title": "Let Me In",
        "category": "pwn",
        "points": 481,
        "difficulty": "Hard",
        "author": "derrm",
        "event": "AlphaCTF 2026",
        "status": "open",
        "flag_detail": (
            "A negative write offset underflows into the vault handle. The exploit "
            "was proposed and partially tested, but no remote flag was recovered."
        ),
        "excerpt": (
            "An unchecked negative offset turns a vault write into a buffer "
            "underwrite that reaches the TPM/NV handle."
        ),
        "tags": ["pwn", "buffer underwrite", "tpm", "nvram"],
    },
    {
        "slug": "bofmystery",
        "file": "bofmystery.md",
        "title": "bofmystery",
        "category": "pwn",
        "points": 458,
        "difficulty": "Medium",
        "author": "nothoudaifa",
        "event": "AlphaCTF 2026",
        "status": "open",
        "flag_detail": (
            "A 64-byte buffer read 80 bytes, RIP is reachable at +72, and the "
            "binary leaks an RWX page. Local shell obtained; no remote flag."
        ),
        "excerpt": (
            "A stack overflow with a leaked RWX page: classic ret2shellcode, "
            "mapped out step by step."
        ),
        "tags": ["pwn", "ret2shellcode", "stack overflow", "rwx"],
    },
    {
        "slug": "pwnpwnpwnpwnpwnpwnpwnpwn",
        "file": "pwnpwnpwnpwnpwnpwnpwnpwn.md",
        "title": "pwnpwnpwnpwnpwnpwnpwnpwn",
        "category": "pwn",
        "points": 481,
        "difficulty": "Hard",
        "author": "nothoudaifa",
        "event": "AlphaCTF 2026",
        "status": "open",
        "flag_detail": (
            "A 100-round canary-preserving ret2win. The automation passed 100/100 "
            "locally, but the remote host was unreachable."
        ),
        "excerpt": (
            "One hundred fresh ELF binaries, one protocol, and a per-round "
            "ret2win with the canary preserved."
        ),
        "tags": ["pwn", "ret2win", "canary", "automation"],
    },
    {
        "slug": "bhop",
        "file": "bhop.md",
        "title": "bhop",
        "category": "forensics",
        "points": 1000,
        "difficulty": "Insane",
        "author": "graychi",
        "event": "AlphaCTF 2026",
        "status": "partial",
        "flag": "",
        "flag_note": "Alphactf{<UNKNOWN FIRST PART>_4R3_4_KZ_Pl4y3r_0r_M4yB3_Bh0P!?!?!?_Pl4yer!}",
        "flag_detail": (
            "Parts 2 and 3 are confirmed. The first fragment was never recovered; "
            "the strongest remaining lead is the server’s welcome.wav easter egg."
        ),
        "excerpt": (
            "A live Counter-Strike 1.6 server hides flag fragments in A2S rules and "
            "scripted bot chat. Two fragments recovered, one still missing."
        ),
        "tags": ["counter-strike", "network", "a2s", "game server"],
    },
    {
        "slug": "agent-fares",
        "file": "agent-fares.md",
        "title": "agent-fares",
        "category": "misc",
        "points": 500,
        "difficulty": "Insane",
        "author": "F0DH1L",
        "event": "AlphaCTF 4.0",
        "status": "open",
        "flag": "",
        "flag_detail": (
            "No confirmed flag. This is an honest investigation log: the path, the "
            "misleading clues and the dead ends, written up while the last step is still open."
        ),
        "excerpt": (
            "A mail-like Flask app, an AI agent that reviews collaboration requests, and "
            "a password reused everywhere. A long investigation log — the final step is still open."
        ),
        "tags": ["ai agent", "flask", "prompt injection", "investigation"],
    },
]

# --------------------------------------------------------------------------- #
# Events
# --------------------------------------------------------------------------- #

EVENTS = {
    "alphactf-2026": {
        "slug": "alphactf-2026",
        "name": "AlphaCTF 2026",
        "aliases": ["AlphaCTF 2026", "AlphaCTF 4.0"],
        "year": "2026",
        "date": "2026",
        "color": "#ffb86b",
        "kicker": "Previous event",
        "blurb": "The first archive on the notebook: web, forensics, OSINT, pwn, reverse, crypto and game challenges from AlphaCTF 2026 (including the AlphaCTF 4.0 investigation log).",
    },
    "bsides-2k26": {
        "slug": "bsides-2k26",
        "name": "BSides Algiers 2k26",
        "aliases": ["BSides Algiers 2k26"],
        "year": "2026",
        "date": "17–19 December 2026",
        "color": "#5bd6ff",
        "kicker": "Latest event",
        "blurb": "The BSides Algiers 2k26 archive — warmup, crypto, pwn, reverse, web, forensics, blockchain and misc challenges, with Ghidra, tshark and hexdump captures.",
    },
}
EVENT_ORDER = ["bsides-2k26", "alphactf-2026"]


def event_slug(event_name: str) -> str:
    for key, ev in EVENTS.items():
        if event_name in ev["aliases"]:
            return key
    return "other"


def event_of(ch: dict) -> dict:
    return EVENTS.get(event_slug(ch.get("event", "")), EVENTS["alphactf-2026"])


def event_url(event_key: str, base: str = "") -> str:
    return f"{base}events/{event_key}.html"


def event_name(event_key: str) -> str:
    return EVENTS[event_key]["name"]


CHALLENGES += BSIDES_CHALLENGES

STATUS_LABELS = {
    "solved": ("Flag captured", "solved"),
    "partial": ("Partial solve", "partial"),
    "open": ("Investigation log", "open"),
}

DIFFICULTY_ORDER = ["Easy", "Medium", "Hard", "Insane"]

# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def points_label(points: int) -> str:
    return f"{points:,}"


def category_name(key: str) -> str:
    return CATEGORIES[key]["name"]


def category_color(key: str) -> str:
    return CATEGORIES[key]["color"]


ICONS = {
    "globe": (
        '<circle cx="12" cy="12" r="9"/>'
        '<path d="M3 12h18M12 3c2.5 2.4 3.8 5.5 3.8 9S14.5 18.6 12 21'
        'c-2.5-2.4-3.8-5.5-3.8-9S9.5 5.4 12 3Z"/>'
    ),
    "forensics": (
        '<path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3'
        'M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3"/>'
        '<circle cx="12" cy="12" r="3.2"/>'
        '<path d="M12 5.5v1M12 17.5v1M5.5 12h1M17.5 12h1"/>'
    ),
    "flask": (
        '<path d="M9 3h6M10 3v5.5L5.5 17A2.5 2.5 0 0 0 7.8 21h8.4'
        'a2.5 2.5 0 0 0 2.3-4L14 8.5V3"/><path d="M7.5 15h9"/>'
    ),
    "cpu": (
        '<rect x="7" y="7" width="10" height="10" rx="2"/>'
        '<rect x="10" y="10" width="4" height="4" rx="1"/>'
        '<path d="M9 3v4M15 3v4M9 17v4M15 17v4M3 9h4M3 15h4M17 9h4M17 15h4"/>'
    ),
    "eye": (
        '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/>'
        '<circle cx="12" cy="12" r="3"/>'
    ),
    "bug": (
        '<rect x="8" y="8" width="8" height="10" rx="4"/>'
        '<path d="M9 5.5 10.5 8M15 5.5 13.5 8M8 11H5M19 11h-3'
        'M8 15H5M19 15h-3M9 19l2-2M15 19l-2-2"/>'
    ),
    "gamepad": (
        '<rect x="2.5" y="7" width="19" height="10" rx="5"/>'
        '<path d="M7 10v4M5 12h4M16.5 11h.01M18.5 13h.01"/>'
    ),
    "lock": (
        '<rect x="4.5" y="10" width="15" height="10" rx="2"/>'
        '<path d="M8 10V7a4 4 0 0 1 8 0v3"/><path d="M12 14v2"/>'
    ),
    "search": '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
    "arrow": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "copy": (
        '<rect x="9" y="9" width="11" height="11" rx="2"/>'
        '<path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/>'
    ),
    "sun": (
        '<circle cx="12" cy="12" r="4"/>'
        '<path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4'
        'M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'
    ),
    "moon": '<path d="M21 12.8A8.5 8.5 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/>',
    "menu": '<path d="M4 7h16M4 12h16M4 17h16"/>',
    "close": '<path d="m6 6 12 12M18 6 6 18"/>',
    "up": '<path d="M12 19V5M6 11l6-6 6 6"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "check": '<path d="m5 12 4 4L19 6"/>',
    "coffee": (
        '<path d="M4 8h13v6a5 5 0 0 1-5 5H9a5 5 0 0 1-5-5V8Z"/>'
        '<path d="M17 9h1.5a2.5 2.5 0 0 1 0 5H17M7 4v1M11 3v2M15 4v1"/>'
    ),
    "chain": (
        '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.2 1.2"/>'
        '<path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.2-1.2"/>'
    ),
    "flag": (
        '<path d="M5 21V4M5 4h11l-1.8 3.5L16 11H5"/>'
    ),
}


def icon(name: str, cls: str = "") -> str:
    body = ICONS.get(name, "")
    klass = f' class="{cls}"' if cls else ""
    return (
        f'<svg{klass} viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        f'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" '
        f'aria-hidden="true">{body}</svg>'
    )


def badge_category(cat_key: str, linked: bool = False, base: str = "") -> str:
    cat = CATEGORIES[cat_key]
    inner = f'{icon(cat["icon"])}<span>{esc(cat["name"])}</span>'
    style = f' style="--cat:{cat["color"]}"'
    if linked:
        return (
            f'<a class="badge badge-cat" href="{base}categories/{cat_key}.html"{style}>'
            f'{inner}</a>'
        )
    return f'<span class="badge badge-cat"{style}>{inner}</span>'


def difficulty_badge(value: str) -> str:
    return f'<span class="badge badge-diff diff-{value.lower()}">{esc(value)}</span>'


def status_badge(status: str) -> str:
    label, klass = STATUS_LABELS[status]
    return f'<span class="status status-{klass}"><span class="status-dot"></span>{label}</span>'


def read_time(text: str) -> int:
    words = len(re.findall(r"[A-Za-z0-9_][A-Za-z0-9_\-']*", text))
    return max(1, math.ceil(words / 210))


def article_url(ch: dict, base: str = "") -> str:
    return f"{base}writeups/{ch['slug']}.html"


def category_url(key: str, base: str = "") -> str:
    return f"{base}categories/{key}.html"


# --------------------------------------------------------------------------- #
# Markdown rendering
# --------------------------------------------------------------------------- #

DUP_METADATA_KEYS = {
    "author",
    "category",
    "points",
    "difficulty",
    "status",
    "status at time of writing",
    "flag",
    "flag format",
    "challenge",
    "name",
    "solves",
    "solves at the time",
    "solves at the time of writing",
    "statut",
    "catégorie",
    "difficulté",
    "points",
    "auteur",
    "service",
    "connexion",
    "fichier fourni",
    "fichiers fournis",
}


def strip_duplicate_metadata(text: str) -> str:
    """Remove the challenge metadata block that the page header already shows.

    Only lines before the first level-2 heading are touched, so metadata that
    appears later in a writeup (usually the flag reveal) is preserved.
    """
    lines = text.splitlines()
    result: list[str] = []
    in_header = True

    for index, line in enumerate(lines):
        if in_header and re.match(r"^##\s", line):
            in_header = False

        if in_header and index < 80:
            match = re.match(r"^\s*(?:[-*]\s*)?\*\*([^*]+?):\*\*", line)
            if match and match.group(1).strip().lower() in DUP_METADATA_KEYS:
                continue

        result.append(line)

    cleaned = "\n".join(result)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    cleaned = re.sub(r"\A\s*(?:---\s*\n)+", "", cleaned)
    return cleaned


def render_markdown(raw: str) -> tuple[str, list[dict]]:
    body = re.sub(r"\A\s*#\s+.*?\n", "", raw, count=1)
    body = strip_duplicate_metadata(body)

    md = markdown.Markdown(
        extensions=[
            "extra",
            "toc",
            "sane_lists",
            "smarty",
        ],
        extension_configs={
            "toc": {"toc_depth": "2-3", "permalink": False},
        },
        output_format="html5",
    )
    content = md.convert(body)
    toc_tokens = getattr(md, "toc_tokens", []) or []

    def code_block(match: re.Match) -> str:
        lang = (match.group(1) or "text").lower()
        code = html.unescape(match.group(2))
        try:
            lexer = get_lexer_by_name(lang, stripall=False, startinline=True)
        except ClassNotFound:
            try:
                lexer = get_lexer_by_name(lang.replace(" ", ""), stripall=False)
            except ClassNotFound:
                lexer = get_lexer_by_name("text")
        highlighted = highlight(code, lexer, HtmlFormatter(nowrap=True)).rstrip("\n")
        return (
            f'<div class="code-block" data-lang="{esc(lang)}">'
            f'<div class="code-head"><span class="code-lang">{esc(lang)}</span>'
            f'<button class="code-copy" type="button" aria-label="Copy code">copy</button>'
            f'</div><pre class="highlight"><code>{highlighted}</code></pre></div>'
        )

    content = re.sub(
        r'<pre><code(?: class="language-([^"]+)")?>(.*?)</code></pre>',
        code_block,
        content,
        flags=re.S,
    )

    content = content.replace('src="img/', 'src="../assets/img/')
    content = content.replace("<img ", '<img loading="lazy" decoding="async" ')

    content = re.sub(
        r'(<table>.*?</table>)',
        r'<div class="table-wrap">\1</div>',
        content,
        flags=re.S,
    )
    content = re.sub(
        r'<a href="(https?://[^"]+)"',
        r'<a href="\1" target="_blank" rel="noopener noreferrer"',
        content,
    )

    return content, toc_tokens


def render_toc(tokens: list[dict]) -> str:
    if not tokens:
        return ""
    items = []
    for token in tokens:
        children = render_toc(token.get("children") or [])
        items.append(
            f'<li><a href="#{esc(token["id"])}">{token["name"]}</a>{children}</li>'
        )
    return '<ul class="toc-list">' + "".join(items) + "</ul>"


# --------------------------------------------------------------------------- #
# Layout
# --------------------------------------------------------------------------- #

THEME_INIT = """<script>
(function () {
  try {
    var stored = localStorage.getItem('c0ff33-theme');
    var theme = stored || 'dark';
    document.documentElement.setAttribute('data-theme', theme);
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', theme === 'light' ? '#f3f6f1' : '#07100c');
  } catch (e) {}
})();
</script>"""


def head(title: str, description: str, base: str, page_class: str, extra: str = "") -> str:
    image_url = f"{SITE_URL}/assets/img/og.png" if SITE_URL else f"{base}assets/img/og.png"
    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(description)}">
  <meta name="author" content="c0ff33">
  <meta name="theme-color" content="#07100c">
  <meta property="og:title" content="{esc(title)}">
  <meta property="og:description" content="{esc(description)}">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="c0ff33 — CTF Writeups">
  <meta property="og:image" content="{esc(image_url)}">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="{esc(title)}">
  <meta name="twitter:description" content="{esc(description)}">
  <meta name="twitter:image" content="{esc(image_url)}">
  <link rel="icon" type="image/svg+xml" href="{base}assets/img/favicon.svg">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap" rel="stylesheet">
  {THEME_INIT}
  <link rel="stylesheet" href="{base}assets/css/style.css">
  {extra}
</head>
<body id="top" class="{page_class}">
<a class="skip-link" href="#main">Skip to content</a>
"""


def header(base: str, active: str = "") -> str:
    def cls(name: str) -> str:
        return ' class="active"' if active == name else ""

    return f"""
<header class="site-header">
  <div class="container header-inner">
    <a class="brand" href="{base}index.html" aria-label="c0ff33 home">
      <span class="brand-prompt">~/</span><span class="brand-name">c0ff33</span><span class="brand-caret" aria-hidden="true">_</span>
    </a>
    <nav class="nav" id="site-nav" aria-label="Main navigation">
      <a href="{base}index.html#writeups"{cls("writeups")}>Writeups</a>
      <a href="{base}index.html#events"{cls("events")}>Events</a>
      <a href="{base}index.html#categories"{cls("categories")}>Categories</a>
      <a href="{base}index.html#about"{cls("about")}>About</a>
    </nav>
    <div class="header-actions">
      <a class="header-cta" href="{base}index.html#writeups">Browse archive</a>
      <div class="lang-switch" role="group" aria-label="Language / Langue">
        <button class="lang-btn" type="button" data-lang="fr" aria-pressed="false">FR</button>
        <button class="lang-btn is-active" type="button" data-lang="en" aria-pressed="true">EN</button>
      </div>
      <button class="icon-btn theme-toggle" id="theme-toggle" type="button" aria-label="Switch theme">
        {icon("sun", "icon-sun")}{icon("moon", "icon-moon")}
      </button>
      <button class="icon-btn menu-toggle" id="menu-toggle" type="button" aria-label="Open menu" aria-expanded="false" aria-controls="site-nav">
        {icon("menu", "icon-menu")}{icon("close", "icon-close")}
      </button>
    </div>
  </div>
</header>
"""


def footer(base: str) -> str:
    cat_links = "\n".join(
        f'        <a href="{base}categories/{key}.html">{esc(CATEGORIES[key]["name"])}</a>'
        for key in CATEGORY_ORDER
    )
    return f"""
<footer class="site-footer">
  <div class="container footer-inner">
    <div class="footer-brand">
      <a class="brand brand-sm" href="{base}index.html"><span class="brand-prompt">~/</span><span class="brand-name">c0ff33</span></a>
      <p>CTF writeups, lab notes and the occasional dead end.<br>Written by c0ff33, rendered for the web.</p>
    </div>
    <div class="footer-links">
      <div>
        <span class="footer-title">Explore</span>
        <a href="{base}index.html#writeups">All writeups</a>
        <a href="{base}index.html#events">Events</a>
        <a href="{base}index.html#categories">Categories</a>
        <a href="{base}index.html#about">About</a>
      </div>
      <div>
        <span class="footer-title">Categories</span>
{cat_links}
      </div>
    </div>
  </div>
  <div class="container footer-bottom">
    <span>© {SITE["year"]} c0ff33. All flags captured ethically.</span>
    <span class="footer-build">built with python + markdown <span class="accent">·</span> no trackers</span>
  </div>
</footer>
<button class="to-top" id="to-top" type="button" aria-label="Back to top">{icon("up")}</button>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
<script src="{base}assets/js/i18n.js" defer></script>
<script src="{base}assets/js/app.js" defer></script>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# Cards
# --------------------------------------------------------------------------- #

def challenge_card(ch: dict, base: str = "") -> str:
    cat = ch["category"]
    status_label, status_class = STATUS_LABELS[ch["status"]]
    minutes = ch.get("_minutes", 1)
    tags = "".join(f'<span class="tag">{esc(t)}</span>' for t in ch["tags"][:3])
    search_bits = " ".join(
        [
            ch["title"],
            category_name(cat),
            ch["difficulty"],
            ch["status"],
            ch["excerpt"],
            ch.get("excerpt_en", ""),
            " ".join(ch["tags"]),
            ch.get("flag", ""),
            ch.get("author", ""),
        ]
    ).lower()
    return f"""
<article class="card" data-card
  data-category="{cat}"
  data-event="{event_slug(ch['event'])}"
  data-difficulty="{ch["difficulty"].lower()}"
  data-title="{esc(ch["title"].lower())}"
  data-points="{ch["points"]}"
  data-search="{esc(search_bits)}"
  style="--cat:{category_color(cat)}">
  <a class="card-link" href="{article_url(ch, base)}" aria-label="Read {esc(ch["title"])} writeup">
    <div class="card-glow" aria-hidden="true"></div>
    <div class="card-top">
      {badge_category(cat)}
      <span class="card-points">{points_label(ch["points"])}<small>pts</small></span>
    </div>
    <div class="card-event">{esc(ch["event"])}</div>
    <h3 class="card-title">{esc(ch["title"])}</h3>
    <p class="card-excerpt" data-fr="{esc(ch['excerpt'])}" data-en="{esc(ch.get('excerpt_en') or ch['excerpt'])}">{esc(ch["excerpt"])}</p>
    <div class="card-tags">{tags}</div>
    <div class="card-foot">
      <span class="card-meta">{icon("clock", "meta-icon")}{minutes} min read</span>
      <span class="status status-{status_class}"><span class="status-dot"></span>{status_label}</span>
      <span class="card-arrow" aria-hidden="true">{icon("arrow")}</span>
    </div>
  </a>
</article>"""


def mini_card(ch: dict, base: str = "") -> str:
    cat = ch["category"]
    return f"""
<a class="mini-card" href="{article_url(ch, base)}" style="--cat:{category_color(cat)}">
  <span class="mini-cat">{esc(category_name(cat))}</span>
  <span class="mini-title">{esc(ch["title"])}</span>
  <span class="mini-foot">{points_label(ch["points"])} pts <span class="mini-arrow">→</span></span>
</a>"""


def category_card(key: str, base: str = "") -> str:
    cat = CATEGORIES[key]
    items = [c for c in CHALLENGES if c["category"] == key]
    pts = sum(c["points"] for c in items)
    return f"""
<a class="cat-card" href="{category_url(key, base)}" style="--cat:{cat["color"]}">
  <div class="cat-card-top">
    <span class="cat-icon">{icon(cat["icon"])}</span>
    <span class="cat-arrow" aria-hidden="true">{icon("arrow")}</span>
  </div>
  <h3>{esc(cat["name"])}</h3>
  <p>{esc(cat["blurb"])}</p>
  <div class="cat-meta">
    <span><strong>{len(items)}</strong> writeup{"s" if len(items) != 1 else ""}</span>
    <span><strong>{points_label(pts)}</strong> pts</span>
  </div>
</a>"""


def event_card(key: str, base: str = "") -> str:
    ev = EVENTS[key]
    items = [c for c in CHALLENGES if event_slug(c["event"]) == key]
    pts = sum(c["points"] for c in items)
    cats = []
    for c in items:
        if c["category"] not in cats:
            cats.append(c["category"])
    cat_names = " · ".join(CATEGORIES[c]["name"] for c in cats[:6])
    return f"""
<a class="event-card" href="{event_url(key, base)}" style="--ev:{ev["color"]}">
  <div class="event-card-top">
    <span class="event-kicker">{esc(ev["kicker"])}</span>
    <span class="event-arrow" aria-hidden="true">{icon("arrow")}</span>
  </div>
  <h3>{esc(ev["name"])}</h3>
  <p class="event-date">{esc(ev["date"])}</p>
  <p class="event-blurb">{esc(ev["blurb"])}</p>
  <div class="event-cats">{esc(cat_names)}</div>
  <div class="event-meta">
    <span><strong>{len(items)}</strong> writeups</span>
    <span><strong>{points_label(pts)}</strong> pts</span>
  </div>
</a>"""


def event_select() -> str:
    opts = ['<option value="all">All events</option>']
    for key in EVENT_ORDER:
        opts.append(f'<option value="{key}">{esc(EVENTS[key]["name"])}</option>')
    return f"""
          <label class="select-wrap">
            <span>Event</span>
            <select id="event-filter">
              {''.join(opts)}
            </select>
          </label>"""


# --------------------------------------------------------------------------- #
# Page builders
# --------------------------------------------------------------------------- #

def build_index() -> str:
    total_points = sum(c["points"] for c in CHALLENGES)
    flagged = sum(1 for c in CHALLENGES if c["status"] == "solved")
    cat_counts = {k: sum(1 for c in CHALLENGES if c["category"] == k) for k in CATEGORY_ORDER}

    filters = [
        f'<button class="chip is-active" type="button" data-filter="all" aria-pressed="true">'
        f'All <span>{len(CHALLENGES)}</span></button>'
    ]
    for key in CATEGORY_ORDER:
        cat = CATEGORIES[key]
        filters.append(
            f'<button class="chip" type="button" data-filter="{key}" aria-pressed="false" '
            f'style="--cat:{cat["color"]}">{esc(cat["name"])} <span>{cat_counts[key]}</span></button>'
        )

    cards = "".join(challenge_card(ch) for ch in CHALLENGES)
    cat_cards = "".join(category_card(key) for key in CATEGORY_ORDER)
    ev_cards = "".join(event_card(key) for key in EVENT_ORDER)

    terminal_lines = [
        ("cmd", "whoami"),
        ("out", "c0ff33 — CTF player & writeup author"),
        ("cmd", "ls ~/writeups"),
        ("out", "web/  forensics/  misc/  rev/  crypto/  pwn/  game/  osint/"),
        ("cmd", "cat mission.txt"),
        ("out", "Document every step. Dead ends included."),
    ]
    terminal_lines_fr = [
        ("cmd", "whoami"),
        ("out", "c0ff33 — joueur CTF & auteur de writeups"),
        ("cmd", "ls ~/writeups"),
        ("out", "web/  forensics/  misc/  rev/  crypto/  pwn/  game/  osint/"),
        ("cmd", "cat mission.txt"),
        ("out", "Documente chaque étape. Les impasses aussi."),
    ]
    # Store the script as JSON in a data attribute so the JS can type it out.
    terminal_attr = esc(json.dumps(terminal_lines))
    terminal_attr_fr = esc(json.dumps(terminal_lines_fr))
    static_rows = []
    for kind, value in terminal_lines:
        if kind == "cmd":
            static_rows.append(
                f'<div class="t-line"><span class="t-prompt">$</span>'
                f'<span class="t-cmd">{esc(value)}</span></div>'
            )
        else:
            static_rows.append(f'<div class="t-line t-out">{esc(value)}</div>')
    static_rows.append('<div class="t-line"><span class="t-prompt">$</span><span class="t-cursor"></span></div>')
    terminal_static = "".join(static_rows)

    html_doc = head(
        SITE["title"],
        SITE["description"],
        "",
        "home",
        extra='<meta name="theme-color" content="#07100c">',
    )
    html_doc += header("")
    html_doc += f"""
<main id="main">
  <section class="hero">
    <div class="container hero-grid">
      <div class="hero-copy">
        <div class="status-pill"><span class="pulse"></span> {esc(SITE["event"])} · writeups live</div>
        <h1>Breaking things,<br><span class="grad-text">writing them down.</span></h1>
        <p class="hero-sub">I’m <strong>c0ff33</strong>. This is my CTF notebook — the exploits, the memory dumps, the dead ends, and the flags waiting at the end. Read it like a walkthrough, or just steal the good bits.</p>
        <div class="hero-actions">
          <a class="btn btn-primary" href="#writeups">{icon("search")} Browse writeups</a>
          <a class="btn btn-ghost" href="#categories">Explore categories</a>
        </div>
        <div class="hero-note"><span class="mono">//</span> Every writeup documents the actual path taken — not the cleaned-up version.</div>
      </div>
      <div class="terminal-wrap">
        <div class="terminal" data-lines="{terminal_attr}" data-lines-fr="{terminal_attr_fr}" aria-hidden="true">
          <div class="terminal-bar">
            <span class="dots"><i></i><i></i><i></i></span>
            <span class="terminal-title">c0ff33@alpha: ~/writeups</span>
            <span class="terminal-badge">zsh</span>
          </div>
          <div class="terminal-body" id="terminal"><noscript>{terminal_static}</noscript></div>
        </div>
      </div>
    </div>
  </section>

  <section class="stats" aria-label="Site statistics">
    <div class="container stats-grid">
      <div class="stat">
        <span class="stat-value" data-count="{len(CHALLENGES)}">{len(CHALLENGES)}</span>
        <span class="stat-label">writeups</span>
      </div>
      <div class="stat">
        <span class="stat-value" data-count="{len(CATEGORIES)}">{len(CATEGORIES)}</span>
        <span class="stat-label">categories</span>
      </div>
    </div>
  </section>

  <section class="section events-section" id="events">
    <div class="container">
      <div class="section-head">
        <div>
          <span class="eyebrow">Event archives</span>
          <h2>Separated by competition</h2>
        </div>
        <p class="section-lead">Two CTFs, two separate archives. Pick an event to browse its writeups, or filter the global archive below.</p>
      </div>
      <div class="event-grid">
        {ev_cards}
      </div>
    </div>
  </section>

  <section class="section writeups-section" id="writeups">
    <div class="container">
      <div class="section-head">
        <div>
          <span class="eyebrow">The archive</span>
          <h2>All writeups</h2>
        </div>
        <p class="section-lead">Search by challenge, category, event, technique or flag. Filter it down until only the interesting stuff is left.</p>
      </div>

      <div class="toolbar">
        <label class="search-box" for="search">
          {icon("search")}
          <input id="search" type="search" placeholder="Search writeups, techniques, flags…" autocomplete="off" spellcheck="false">
          <kbd>/</kbd>
        </label>
        <div class="toolbar-selects">
          {event_select()}
          <label class="select-wrap">
            <span>Difficulty</span>
            <select id="difficulty-filter">
              <option value="all">All levels</option>
              <option value="easy">Easy</option>
              <option value="medium">Medium</option>
              <option value="hard">Hard</option>
              <option value="insane">Insane</option>
            </select>
          </label>
          <label class="select-wrap">
            <span>Sort</span>
            <select id="sort-select">
              <option value="curated">Curated</option>
              <option value="points">Points: high → low</option>
              <option value="title">Title A → Z</option>
            </select>
          </label>
        </div>
      </div>

      <div class="filters" id="filters" role="group" aria-label="Filter by category">
        {''.join(filters)}
      </div>

      <div class="results-line">
        <span id="results-count">{len(CHALLENGES)} writeups</span>
        <button class="clear-btn" id="clear-filters" type="button" hidden>Clear filters ×</button>
      </div>

      <div class="cards" id="cards">
        {cards}
      </div>

      <div class="empty-state" id="empty-state" hidden>
        <div class="empty-command">grep: no matching writeups</div>
        <p>Try a different keyword, or reset the filters and start again.</p>
        <button class="btn btn-ghost" type="button" data-reset>Reset filters</button>
      </div>
    </div>
  </section>

  <section class="section categories-section" id="categories">
    <div class="container">
      <div class="section-head">
        <div>
          <span class="eyebrow">Pick your battlefield</span>
          <h2>Categories</h2>
        </div>
        <p class="section-lead">{len(CATEGORIES)} disciplines, one notebook. Start with the layer you like breaking most.</p>
      </div>
      <div class="cat-grid">
        {cat_cards}
      </div>
    </div>
  </section>

  <section class="section about-section" id="about">
    <div class="container about-grid">
      <div class="about-visual">
        <div class="avatar-card">
          <div class="avatar-ring"></div>
          <div class="avatar-inner">
            <span class="avatar-brace">{{</span>
            <span class="avatar-name">c0ff33</span>
            <span class="avatar-brace">}}</span>
          </div>
          <div class="avatar-caption"><span class="pulse"></span> brewing exploits &amp; coffee</div>
        </div>
      </div>
      <div class="about-copy">
        <span class="eyebrow">whoami</span>
        <h2>Hey, I’m c0ff33.</h2>
        <p>CTF player, security enthusiast, and chronic note-taker. I spend my time breaking web apps, pulling secrets out of memory dumps, reversing Android apps, and occasionally staring at a redstone circuit until it makes sense.</p>
        <p>This site is where I keep the receipts. Each writeup is the real path — including the wrong turns — because the dead ends are usually the most useful part.</p>
        <div class="skill-row">
          <span>Web</span><span>Forensics</span><span>Reverse Engineering</span><span>OSINT</span><span>Python</span><span>Burp Suite</span><span>Volatility</span><span>Ghidra</span>
        </div>
        <div class="about-stats">
          <div><strong>{len(CHALLENGES)}</strong><span>writeups</span></div>
        </div>
        <a class="btn btn-primary" href="#writeups">Read the archive {icon("arrow")}</a>
      </div>
    </div>
  </section>
</main>
"""
    html_doc += footer("")
    return html_doc


def build_category_page(key: str) -> str:
    cat = CATEGORIES[key]
    items = [c for c in CHALLENGES if c["category"] == key]
    pts = sum(c["points"] for c in items)
    cards = "".join(challenge_card(ch, "../") for ch in items)
    title = f'{cat["name"]} writeups — c0ff33'
    desc = f'{cat["blurb"]} {len(items)} CTF writeups by c0ff33 across AlphaCTF 2026 and BSides Algiers 2k26.'
    html_doc = head(title, desc, "../", "category-page")
    html_doc += header("../", "categories")
    html_doc += f"""
<main id="main">
  <section class="cat-hero" style="--cat:{cat["color"]}">
    <div class="container cat-hero-inner">
      <a class="back-link" href="../index.html#categories">← All categories</a>
      <div class="cat-hero-icon">{icon(cat["icon"])}</div>
      <h1>{esc(cat["name"])}</h1>
      <p>{esc(cat["blurb"])}</p>
      <div class="cat-hero-meta">
        <span><strong>{len(items)}</strong> writeup{"s" if len(items) != 1 else ""}</span>
        <span class="dot">·</span>
        <span><strong>{points_label(pts)}</strong> points</span>
      </div>
    </div>
  </section>

  <section class="section">
    <div class="container">
      <div class="toolbar toolbar-slim">
        <label class="search-box" for="search">
          {icon("search")}
          <input id="search" type="search" placeholder="Search in {esc(cat["name"])}…" autocomplete="off" spellcheck="false">
          <kbd>/</kbd>
        </label>
        {event_select()}
        <label class="select-wrap">
          <span>Difficulty</span>
          <select id="difficulty-filter">
            <option value="all">All levels</option>
            <option value="easy">Easy</option>
            <option value="medium">Medium</option>
            <option value="hard">Hard</option>
            <option value="insane">Insane</option>
          </select>
        </label>
      </div>
      <div class="results-line">
        <span id="results-count">{len(items)} writeup{"s" if len(items) != 1 else ""}</span>
        <button class="clear-btn" id="clear-filters" type="button" hidden>Clear filters ×</button>
      </div>
      <div class="cards" id="cards">
        {cards}
      </div>
      <div class="empty-state" id="empty-state" hidden>
        <div class="empty-command">grep: no matching writeups</div>
        <p>Try a different keyword, or reset the search.</p>
        <button class="btn btn-ghost" type="button" data-reset>Reset filters</button>
      </div>
    </div>
  </section>
</main>
"""
    html_doc += footer("../")
    return html_doc


def build_event_page(key: str) -> str:
    ev = EVENTS[key]
    items = [c for c in CHALLENGES if event_slug(c.get("event", "")) == key]
    pts = sum(c["points"] for c in items)
    cards = "".join(challenge_card(ch, "../") for ch in items)
    other_links = "".join(
        f'<a class="text-link" href="{other}.html">{esc(EVENTS[other]["name"])} {icon("arrow")}</a>'
        for other in EVENT_ORDER if other != key
    )
    title = f'{ev["name"]} writeups — c0ff33'
    desc = f'{ev["blurb"]} {len(items)} writeups by c0ff33.'
    # Filtres par categorie specifiques a cet evenement.
    ev_cat_counts = {k: sum(1 for c in items if c["category"] == k) for k in CATEGORY_ORDER}
    ev_filters = [
        f'<button class="chip is-active" type="button" data-filter="all" aria-pressed="true">'
        f'All <span>{len(items)}</span></button>'
    ]
    for cat_key in CATEGORY_ORDER:
        if ev_cat_counts.get(cat_key, 0) == 0:
            continue
        cat = CATEGORIES[cat_key]
        ev_filters.append(
            f'<button class="chip" type="button" data-filter="{cat_key}" aria-pressed="false" '
            f'style="--cat:{cat["color"]}">{esc(cat["name"])} <span>{ev_cat_counts[cat_key]}</span></button>'
        )
    html_doc = head(title, desc, "../", "event-page")
    html_doc += header("../", "events")
    html_doc += f"""
<main id="main">
  <section class="cat-hero" style="--cat:{ev["color"]}">
    <div class="container cat-hero-inner">
      <a class="back-link" href="../index.html#events">← All events</a>
      <div class="cat-hero-icon">{icon("flag")}</div>
      <span class="event-kicker">{esc(ev["kicker"])}</span>
      <h1>{esc(ev["name"])}</h1>
      <p>{esc(ev["blurb"])}</p>
      <div class="cat-hero-meta">
        <span><strong>{len(items)}</strong> writeup{"s" if len(items) != 1 else ""}</span>
        <span class="dot">·</span>
        <span><strong>{points_label(pts)}</strong> points</span>
        <span class="dot">·</span>
        <span>{esc(ev["date"])}</span>
      </div>
      <div class="event-other">{other_links}</div>
    </div>
  </section>

  <section class="section">
    <div class="container">
      <div class="toolbar toolbar-slim">
        <label class="search-box" for="search">
          {icon("search")}
          <input id="search" type="search" placeholder="Search in {esc(ev["name"])}…" autocomplete="off" spellcheck="false">
          <kbd>/</kbd>
        </label>
        <label class="select-wrap">
          <span>Difficulty</span>
          <select id="difficulty-filter">
            <option value="all">All levels</option>
            <option value="easy">Easy</option>
            <option value="medium">Medium</option>
            <option value="hard">Hard</option>
            <option value="insane">Insane</option>
          </select>
        </label>
      </div>
      <div class="filters" id="filters" role="group" aria-label="Filter by category">
        {''.join(ev_filters)}
      </div>
      <div class="results-line">
        <span id="results-count">{len(items)} writeup{"s" if len(items) != 1 else ""}</span>
        <button class="clear-btn" id="clear-filters" type="button" hidden>Clear filters ×</button>
      </div>
      <div class="cards" id="cards">
        {cards}
      </div>
      <div class="empty-state" id="empty-state" hidden>
        <div class="empty-command">grep: no matching writeups</div>
        <p>Try a different keyword, or reset the search.</p>
        <button class="btn btn-ghost" type="button" data-reset>Reset filters</button>
      </div>
    </div>
  </section>
</main>
"""
    html_doc += footer("../")
    return html_doc


def build_article(ch: dict, index: int) -> str:
    raw = (CONTENT_DIR / ch["file"]).read_text(encoding="utf-8")
    content, toc_tokens = render_markdown(raw)
    toc_html = render_toc(toc_tokens)
    raw_en = None
    if ch.get("file_en") and (CONTENT_DIR / ch["file_en"]).exists():
        raw_en = (CONTENT_DIR / ch["file_en"]).read_text(encoding="utf-8")
        content_en, toc_tokens_en = render_markdown(raw_en)
        content_en = re.sub(r'(<h[1-6][^>]*\bid=")([^"]+)(")', r'\1en-\2\3', content_en)

        def _prefix_toc(tokens, prefix="en-"):
            out = []
            for tok in tokens:
                tok = dict(tok)
                tok["id"] = prefix + tok.get("id", "")
                tok["children"] = _prefix_toc(tok.get("children") or [], prefix)
                out.append(tok)
            return out

        toc_tokens_en = _prefix_toc(toc_tokens_en)
        toc_html_en = render_toc(toc_tokens_en)
    else:
        content_en = None
        toc_html_en = ""
    ch["_minutes"] = read_time(raw)
    cat = CATEGORIES[ch["category"]]
    status_label, status_class = STATUS_LABELS[ch["status"]]

    if ch["status"] == "solved":
        flag_panel = f"""
<div class="flag-panel is-solved">
  <div class="flag-head"><span class="flag-icon">{icon("check")}</span><span>FLAG</span><span class="flag-tag">captured</span></div>
  <div class="flag-value">
    <code>{esc(ch["flag"])}</code>
    <button class="flag-copy" type="button" data-copy="{esc(ch["flag"])}">{icon("copy")} copy</button>
  </div>
</div>"""
    elif ch["status"] == "partial":
        flag_panel = f"""
<div class="flag-panel is-partial">
  <div class="flag-head"><span class="flag-icon">!</span><span>PARTIAL FLAG</span><span class="flag-tag">2 of 3 parts</span></div>
  <div class="flag-value">
    <code>{esc(ch.get("flag_note", ""))}</code>
    <button class="flag-copy" type="button" data-copy="{esc(ch.get("flag_note", ""))}">{icon("copy")} copy</button>
  </div>
  <p class="flag-detail">{esc(ch.get("flag_detail", ""))}</p>
</div>"""
    else:
        flag_panel = f"""
<div class="flag-panel is-open">
  <div class="flag-head"><span class="flag-icon">?</span><span>NO FLAG YET</span><span class="flag-tag">investigation log</span></div>
  <p class="flag-detail">{esc(ch.get("flag_detail", ""))}</p>
</div>"""

    author_bit = (
        f'<span class="meta-item">challenge by <strong>{esc(ch["author"])}</strong></span>'
        if ch.get("author")
        else ""
    )

    same_event = [
        c for c in CHALLENGES if event_slug(c.get("event", "")) == event_slug(ch.get("event", ""))
    ]
    ev_index = same_event.index(ch) if ch in same_event else index
    prev_ch = same_event[ev_index - 1] if ev_index > 0 else None
    next_ch = same_event[ev_index + 1] if ev_index + 1 < len(same_event) else None

    def nav_card(item: dict | None, direction: str) -> str:
        if not item:
            return '<span class="post-nav-empty"></span>'
        label = "Previous writeup" if direction == "prev" else "Next writeup"
        arrow = "←" if direction == "prev" else "→"
        cat_color = category_color(item["category"])
        return (
            f'<a class="post-nav-link {direction}" href="{item["slug"]}.html" style="--cat:{cat_color}">'
            f'<span class="post-nav-label">{arrow} {label}</span>'
            f'<strong>{esc(item["title"])}</strong>'
            f'<span class="post-nav-cat">{esc(category_name(item["category"]))}</span></a>'
        )

    related = [
        c for c in same_event if c["category"] == ch["category"] and c["slug"] != ch["slug"]
    ][:3]
    related_title = f'More in {cat["name"]}'
    related_cta_url = category_url(ch["category"], "../")
    related_cta_label = "View category"
    if not related:
        related = [
            c for c in CHALLENGES if c["category"] == ch["category"] and c["slug"] != ch["slug"]
        ][:3]
    if not related:
        related = [c for c in same_event if c["slug"] != ch["slug"]][:3]
        related_title = "More writeups"
        related_cta_url = event_url(event_slug(ch.get("event", "")), "../")
        related_cta_label = "View event"
    related_html = "".join(mini_card(c, "../") for c in related)

    if toc_html and raw_en and toc_html_en:
        toc_mobile_inner = (
            f'<div class="toc-block" data-lang-toc="fr">{toc_html}</div>'
            f'<div class="toc-block" data-lang-toc="en" hidden>{toc_html_en}</div>'
        )
    elif toc_html:
        toc_mobile_inner = toc_html
    else:
        toc_mobile_inner = ""
    toc_mobile = (
        f"""
<details class="toc-mobile">
  <summary>{icon("menu")} On this page</summary>
  {toc_mobile_inner}
</details>"""
        if toc_mobile_inner
        else ""
    )

    if toc_html and raw_en and toc_html_en:
        toc_aside_inner = (
            f'<div class="toc-block" data-lang-toc="fr">{toc_html}<a class="toc-top" href="#top">Back to top ↑</a></div>'
            f'<div class="toc-block" data-lang-toc="en" hidden>{toc_html_en}<a class="toc-top" href="#top">Back to top ↑</a></div>'
        )
    elif toc_html:
        toc_aside_inner = f'{toc_html}<a class="toc-top" href="#top">Back to top ↑</a>'
    else:
        toc_aside_inner = ""
    toc_aside = (
        f"""
<aside class="article-side" aria-label="Table of contents">
  <div class="toc-card">
    <div class="toc-head"><span class="toc-dot"></span> On this page</div>
    {toc_aside_inner}
  </div>
</aside>"""
        if toc_aside_inner
        else '<aside class="article-side"></aside>'
    )

    if raw_en and content_en is not None:
        article_bodies = (
            f'<div class="article-body" data-lang-body="fr">\n{content}\n      </div>\n'
            f'      <div class="article-body" data-lang-body="en" hidden>\n{content_en}\n      </div>'
        )
    else:
        article_bodies = f'<div class="article-body">\n{content}\n      </div>'

    excerpt_en = ch.get("excerpt_en") or ch["excerpt"]
    if raw_en and excerpt_en != ch["excerpt"]:
        deck_html = (
            f'<p class="article-deck" data-lang-deck="fr">{esc(ch["excerpt"])}</p>\n'
            f'      <p class="article-deck" data-lang-deck="en" hidden>{esc(excerpt_en)}</p>'
        )
    else:
        deck_html = f'<p class="article-deck">{esc(ch["excerpt"])}</p>'

    title = f'{ch["title"]} — {cat["name"]} writeup | c0ff33'
    html_doc = head(title, ch["excerpt"], "../", "article-page")
    html_doc += header("../", "writeups")
    html_doc += f"""
<div class="reading-progress" id="reading-progress" aria-hidden="true"></div>
<main id="main">
  <header class="article-hero" style="--cat:{cat["color"]}">
    <div class="article-hero-grid" aria-hidden="true"></div>
    <div class="container">
      <a class="back-link" href="../index.html#writeups">← All writeups</a>
      <div class="article-kicker">
        {badge_category(ch["category"], linked=True, base="../")}
        <span class="kicker-pill">{points_label(ch["points"])} pts</span>
        {difficulty_badge(ch["difficulty"])}
        <a class="kicker-pill event-pill" href="../events/{event_slug(ch['event'])}.html">{esc(ch["event"])}</a>
      </div>
      <h1>{esc(ch["title"])}</h1>
      {deck_html}
      <div class="article-meta">
        <span class="meta-item">{icon("clock", "meta-icon")}{ch["_minutes"]} min read</span>
        {author_bit}
        <span class="status status-{status_class}"><span class="status-dot"></span>{status_label}</span>
      </div>
    </div>
  </header>

  <div class="container article-layout">
    {toc_aside}
    <article class="prose" id="article">
      {toc_mobile}
      {flag_panel}
      {article_bodies}

      <div class="article-end">
        <div class="article-end-line"></div>
        <span class="mono">// end of writeup</span>
      </div>

      <nav class="post-nav" aria-label="Writeup navigation">
        {nav_card(prev_ch, "prev")}
        {nav_card(next_ch, "next")}
      </nav>
    </article>
  </div>

  <section class="section related-section">
    <div class="container">
      <div class="section-head related-head">
        <div>
          <span class="eyebrow">Keep reading</span>
          <h2>{esc(related_title)}</h2>
        </div>
        <a class="text-link" href="{related_cta_url}">{related_cta_label} {icon("arrow")}</a>
      </div>
      <div class="mini-grid">
        {related_html if related_html else '<p class="muted">No other writeups in this category yet.</p>'}
      </div>
    </div>
  </section>
</main>
"""
    html_doc += footer("../")
    return html_doc


def build_404() -> str:
    html_doc = head("404 — c0ff33", "This page does not exist. The flag might, though.", "", "error-page")
    html_doc += header("")
    html_doc += """
<main id="main" class="error-main">
  <div class="container error-inner">
    <div class="error-code">404</div>
    <div class="error-command">$ locate /this/page<span class="caret">_</span></div>
    <h1>Segfault in the URL.</h1>
    <p>The page you’re looking for doesn’t exist, moved, or was never part of the challenge. Try the archive instead.</p>
    <div class="hero-actions">
      <a class="btn btn-primary" href="index.html">Back to writeups</a>
      <a class="btn btn-ghost" href="index.html#categories">Browse categories</a>
    </div>
  </div>
</main>
"""
    html_doc += footer("")
    return html_doc


# --------------------------------------------------------------------------- #
# Build
# --------------------------------------------------------------------------- #

def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(f"  wrote {path.relative_to(ROOT)}")


def main() -> None:
    print("Building c0ff33 writeups site…")
    missing = [c["file"] for c in CHALLENGES if not (CONTENT_DIR / c["file"]).exists()]
    if missing:
        raise SystemExit(f"Missing markdown files: {', '.join(missing)}")

    # Compute reading times before rendering cards.
    for ch in CHALLENGES:
        raw = (CONTENT_DIR / ch["file"]).read_text(encoding="utf-8")
        ch["_minutes"] = read_time(raw)

    write(ROOT / "index.html", build_index())
    for key in CATEGORY_ORDER:
        write(ROOT / "categories" / f"{key}.html", build_category_page(key))
    for key in EVENT_ORDER:
        write(ROOT / "events" / f"{key}.html", build_event_page(key))
    for i, ch in enumerate(CHALLENGES):
        write(ROOT / "writeups" / f"{ch['slug']}.html", build_article(ch, i))
    write(ROOT / "404.html", build_404())

    # Sanity check: the generated pages reference these static assets.
    if not (ROOT / "assets").exists():
        raise SystemExit("assets/ directory is missing")

    total = sum(c["points"] for c in CHALLENGES)
    print(f"Done. {len(CHALLENGES)} writeups, {total:,} points, {len(CATEGORIES)} categories.")


if __name__ == "__main__":
    main()
