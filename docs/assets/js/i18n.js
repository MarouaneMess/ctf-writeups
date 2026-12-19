/* c0ff33 — client-side FR/EN chrome translation.
   The writeup prose stays in its original language (FR for BSides, EN for AlphaCTF).
   The site chrome (nav, cards metadata, events, categories, article controls, footer)
   switches between English and French without reloading the page. */
(function () {
  "use strict";

  var STORAGE_KEY = "c0ff33-lang";
  var currentLang = "en";

  var CAT_FR = {
    "Web": "Web",
    "Forensics": "Forensics",
    "Misc": "Divers",
    "Reverse Engineering": "Rétro-ingénierie",
    "OSINT": "OSINT",
    "Cryptography": "Cryptographie",
    "Binary Exploitation": "Exploitation binaire",
    "Game": "Jeu",
    "Blockchain": "Blockchain"
  };

  var EXACT_FR = {
    // Header / nav / common controls
    "Writeups": "Writeups",
    "Events": "Événements",
    "Categories": "Catégories",
    "About": "À propos",
    "Browse archive": "Parcourir l’archive",
    "Skip to content": "Aller au contenu",
    "Main navigation": "Navigation principale",
    "Open menu": "Ouvrir le menu",
    "Close menu": "Fermer le menu",
    "Back to top": "Retour en haut",
    "Back to top ↑": "Retour en haut ↑",
    "Switch theme": "Changer de thème",
    "Switch to dark theme": "Passer au thème sombre",
    "Switch to light theme": "Passer au thème clair",
    "c0ff33 home": "Accueil c0ff33",
    "Language": "Langue",
    "Image preview": "Aperçu de l’image",
    "Close image preview": "Fermer l’aperçu de l’image",
    "click anywhere or press Esc to close": "clique n’importe où ou appuie sur Échap pour fermer",
    "Writeup image": "Image du writeup",
    "writeup image": "image du writeup",

    // Hero
    "Breaking things,": "Je casse des choses,",
    "writing them down.": "je les documente.",
    "Browse writeups": "Voir les writeups",
    "Explore categories": "Explorer les catégories",
    "// Every writeup documents the actual path taken — not the cleaned-up version.":
      "// Chaque writeup documente le chemin réel — pas la version nettoyée.",
    "Every writeup documents the actual path taken — not the cleaned-up version.":
      "Chaque writeup documente le chemin réel — pas la version nettoyée.",
    "AlphaCTF 2026 · BSides Algiers 2k26 · writeups live":
      "AlphaCTF 2026 · BSides Algiers 2k26 · writeups en ligne",
    "c0ff33 — CTF player & writeup author": "c0ff33 — joueur CTF & auteur de writeups",
    "Document every step. Dead ends included.": "Documente chaque étape. Les impasses aussi.",

    // Stats
    "points documented": "points documentés",
    "categories": "catégories",
    "flags captured": "flags capturés",
    "writeup": "writeup",
    "writeups": "writeups",
    "points": "points",

    // Events section
    "Event archives": "Archives des événements",
    "Separated by competition": "Séparés par compétition",
    "Two CTFs, two separate archives. Pick an event to browse its writeups, or filter the global archive below.":
      "Deux CTF, deux archives distinctes. Choisis un événement pour parcourir ses writeups, ou filtre l’archive globale ci-dessous.",
    "Latest event": "Dernier événement",
    "Previous event": "Événement précédent",
    "17–19 December 2026": "17–19 décembre 2026",
    "The first archive on the notebook: web, forensics, OSINT, pwn, reverse, crypto and game challenges from AlphaCTF 2026 (including the AlphaCTF 4.0 investigation log).":
      "La première archive du carnet : web, forensics, OSINT, pwn, reverse, crypto et game issus d’AlphaCTF 2026 (y compris le journal d’investigation AlphaCTF 4.0).",
    "The BSides Algiers 2k26 archive — warmup, crypto, pwn, reverse, web, forensics, blockchain and misc challenges, with Ghidra, tshark and hexdump captures.":
      "L’archive BSides Algiers 2k26 — challenges warmup, crypto, pwn, reverse, web, forensics, blockchain et misc, avec captures Ghidra, tshark et hexdump.",
    "The BSides Algiers 2k26 archive — 33 writeups across warmup, crypto, pwn, reverse, web, forensics, blockchain and misc, with Ghidra and hexdump captures.":
      "L’archive BSides Algiers 2k26 — 33 writeups couvrant warmup, crypto, pwn, reverse, web, forensics, blockchain et misc, avec captures Ghidra et hexdump.",
    "Blockchain · Cryptography · Forensics · Misc · Binary Exploitation · Reverse Engineering":
      "Blockchain · Cryptographie · Forensics · Divers · Exploitation binaire · Rétro-ingénierie",
    "Forensics · OSINT · Reverse Engineering · Web · Misc · Binary Exploitation":
      "Forensics · OSINT · Rétro-ingénierie · Web · Divers · Exploitation binaire",

    // Archive toolbar & empty states
    "The archive": "L’archive",
    "All writeups": "Tous les writeups",
    "Search by challenge, category, event, technique or flag. Filter it down until only the interesting stuff is left.":
      "Cherche par challenge, catégorie, événement, technique ou flag. Filtre jusqu’à ne garder que ce qui t’intéresse.",
    "Search writeups, techniques, flags…": "Rechercher writeups, techniques, flags…",
    "Search": "Rechercher",
    "Event": "Événement",
    "All events": "Tous les événements",
    "Difficulty": "Difficulté",
    "All levels": "Tous les niveaux",
    "Sort": "Trier",
    "Curated": "Sélection",
    "Points: high → low": "Points : décroissant",
    "Title A → Z": "Titre A → Z",
    "All": "Tous",
    "Clear filters ×": "Effacer les filtres ×",
    "Reset filters": "Réinitialiser les filtres",
    "grep: no matching writeups": "grep : aucun writeup correspondant",
    "Try a different keyword, or reset the filters and start again.":
      "Essaie un autre mot-clé, ou réinitialise les filtres et recommence.",
    "Try a different keyword, or reset the search.":
      "Essaie un autre mot-clé, ou réinitialise la recherche.",
    "Filter by category": "Filtrer par catégorie",
    "Site statistics": "Statistiques du site",

    // Categories section
    "Pick your battlefield": "Choisis ton terrain de jeu",
    "Custom engines, driving puzzles and automation — breaking games at their own rules.":
      "Moteurs maison, puzzles de conduite et automatisation — casser les jeux selon leurs propres règles.",
    "Auth bypasses, injection and trust issues in the browser-facing layer.":
      "Contournements d’auth, injections et problèmes de confiance dans la couche web.",
    "Memory dumps, registry hives, packet captures and the artifacts attackers leave behind.":
      "Dumps mémoire, ruches de registre, captures réseau et les artefacts laissés par les attaquants.",
    "Jails, agents, weird logic and everything that refuses to fit a box.":
      "Jails, agents, logiques tordues et tout ce qui rentre difficilement dans une case.",
    "APKs, binaries and Minecraft redstone — taking things apart to see how they think.":
      "APK, binaires et redstone Minecraft — démonter les choses pour voir comment elles pensent.",
    "Following public footprints to the one thing that was never meant to be public.":
      "Suivre des traces publiques jusqu’à la seule chose qui n’aurait jamais dû être publique.",
    "RSA, AES, elliptic curves and the number theory behind the locks.":
      "RSA, AES, courbes elliptiques et la théorie des nombres derrière les cadenas.",
    "Memory corruption, logic bugs and container escapes — getting code to run where it should not.":
      "Corruption mémoire, bugs logiques et évasions de conteneurs — exécuter du code là où il ne devrait pas.",
    "Smart contracts, local EVMs, proof-of-work and on-chain secrets.":
      "Smart contracts, EVM locales, proof-of-work et secrets on-chain.",
    "View category": "Voir la catégorie",
    "View event": "Voir l’événement",
    "More writeups": "Plus de writeups",
    "No other writeups in this category yet.": "Aucun autre writeup dans cette catégorie pour le moment.",
    "Keep reading": "Continuer la lecture",
    "← All categories": "← Toutes les catégories",
    "← All events": "← Tous les événements",

    // About section
    "whoami": "whoami",
    "Hey, I’m c0ff33.": "Salut, moi c’est c0ff33.",
    "CTF player, security enthusiast, and chronic note-taker. I spend my time breaking web apps, pulling secrets out of memory dumps, reversing Android apps, and occasionally staring at a redstone circuit until it makes sense.":
      "Joueur de CTF, passionné de sécurité et preneur de notes chronique. Je passe mon temps à casser des applis web, extraire des secrets de dumps mémoire, reverser des applis Android, et parfois fixer un circuit de redstone jusqu’à ce que ça ait un sens.",
    "This site is where I keep the receipts. Each writeup is the real path — including the wrong turns — because the dead ends are usually the most useful part.":
      "Ce site, c’est là que je garde les reçus. Chaque writeup montre le vrai chemin — erreurs comprises — parce que les impasses sont souvent la partie la plus utile.",
    "brewing exploits & coffee": "je brasse des exploits & du café",
    "Read the archive": "Lire l’archive",
    "Web": "Web",
    "Forensics": "Forensics",
    "Reverse Engineering": "Rétro-ingénierie",
    "OSINT": "OSINT",
    "Cryptography": "Cryptographie",
    "Binary Exploitation": "Exploitation binaire",
    "Game": "Jeu",
    "Misc": "Divers",
    "Blockchain": "Blockchain",

    // Footer
    "CTF writeups, lab notes and the occasional dead end.": "Writeups CTF, notes de labo et quelques impasses.",
    "Written by c0ff33, rendered for the web.": "Écrit par c0ff33, rendu pour le web.",
    "Explore": "Explorer",
    "built with python + markdown": "construit avec python + markdown",
    "no trackers": "sans trackers",
    "© 2026 c0ff33. All flags captured ethically.": "© 2026 c0ff33. Tous les flags capturés éthiquement.",

    // Difficulty badges / options
    "Easy": "Facile",
    "Medium": "Moyen",
    "Hard": "Difficile",
    "Insane": "Extrême",

    // Status
    "Flag captured": "Flag capturé",
    "Partial solve": "Résolution partielle",
    "Investigation log": "Journal d’investigation",
    "FLAG": "FLAG",
    "captured": "capturé",
    "copy": "copier",
    "PARTIAL FLAG": "FLAG PARTIEL",
    "2 of 3 parts": "2 parties sur 3",
    "NO FLAG YET": "PAS ENCORE DE FLAG",
    "investigation log": "journal d’investigation",

    // Article chrome
    "← All writeups": "← Tous les writeups",
    "On this page": "Sur cette page",
    "Table of contents": "Table des matières",
    "challenge by": "challenge par",
    "// end of writeup": "// fin du writeup",
    "← Previous writeup": "← Writeup précédent",
    "→ Next writeup": "Writeup suivant →",
    "Writeup navigation": "Navigation entre writeups",
    "Back to writeups": "Retour aux writeups",
    "Browse categories": "Voir les catégories",
    "Segfault in the URL.": "Segfault dans l’URL.",
    "The page you’re looking for doesn’t exist, moved, or was never part of the challenge. Try the archive instead.":
      "La page que tu cherches n’existe pas, a été déplacée, ou n’a jamais fait partie du challenge. Essaie plutôt l’archive.",
    "Copy code": "Copier le code",
    "copied": "copié",
    "Copy failed — select the code manually": "Échec de la copie — sélectionne le code manuellement",
    "Code copied to clipboard": "Code copié dans le presse-papiers",
    "Copy failed — select the flag manually": "Échec de la copie — sélectionne le flag manuellement",
    "Flag copied to clipboard": "Flag copié dans le presse-papiers",
    "Open image: writeup image": "Ouvrir l’image : image du writeup"
  };

  var PATTERNS_FR = [
    [/^(\d[\d,]*) min read$/, function (m) { return m[1] + " min de lecture"; }],
    [/^Read (.+) writeup$/, function (m) { return "Lire le writeup " + m[1]; }],
    [/^Search in (.+)…$/, function (m) { return "Rechercher dans " + (CAT_FR[m[1]] || m[1]) + "…"; }],
    [/^More in (.+)$/, function (m) { return "Plus dans " + (CAT_FR[m[1]] || m[1]); }],
    [/^Open image: (.+)$/, function (m) { return "Ouvrir l’image : " + m[1]; }],
    [/^(\d[\d,]*) disciplines, one notebook\. Start with the layer you like breaking most\.$/,
      function (m) { return m[1] + " disciplines, un seul carnet. Commence par la couche que tu préfères casser."; }],
    [/^(\d[\d,]*) writeups?$/, function (m) { return m[1] + (m[1] === "1" ? " writeup" : " writeups"); }],
    [/^(\d[\d,]*) categories$/, function (m) { return m[1] + " catégories"; }],
    [/^(\d[\d,]*) flags captured$/, function (m) { return m[1] + " flags capturés"; }],
    [/^(\d[\d,]*) writeup$/, function (m) { return m[1] + " writeup"; }],
    [/^(\d[\d,]*) points$/, function (m) { return m[1] + " points"; }]
  ];

  var COMPLEX_FR = {
    ".hero h1": 'Je casse des choses,<br><span class="grad-text">je les documente.</span>',
    ".hero-sub": 'Je suis <strong>c0ff33</strong>. Voici mon carnet de CTF — les exploits, les dumps mémoire, les impasses, et les flags qui se cachent au bout. Lis-le comme un walkthrough, ou vole juste les bons morceaux.'
  };

  var SKIP_SELECTOR = "script,style,noscript,code,pre,textarea,svg,.toc-list,.terminal";

  var origText = new WeakMap();
  var origAttrs = new WeakMap();
  var origHtml = new WeakMap();
  var origTitle = null;
  var storedTextNodes = [];
  var storedAttrEls = [];
  var storedHtmlEls = [];

  function translateTitle(lang) {
    if (!origTitle) origTitle = document.title;
    if (lang !== "fr") {
      document.title = origTitle;
      return;
    }
    var t = origTitle;
    var m;
    if (t === "c0ff33 — CTF Writeups") {
      document.title = "c0ff33 — Writeups CTF";
    } else if ((m = t.match(/^(.+) writeups — c0ff33$/))) {
      document.title = "Writeups " + (CAT_FR[m[1]] || m[1]) + " — c0ff33";
    } else if ((m = t.match(/^(.+) — (.+) writeup \| c0ff33$/))) {
      document.title = m[1] + " — " + (CAT_FR[m[2]] || m[2]) + " writeup | c0ff33";
    } else {
      document.title = t;
    }
  }

  function lookup(str) {
    if (Object.prototype.hasOwnProperty.call(EXACT_FR, str)) return EXACT_FR[str];
    for (var i = 0; i < PATTERNS_FR.length; i++) {
      var m = str.match(PATTERNS_FR[i][0]);
      if (m) return PATTERNS_FR[i][1](m);
    }
    return null;
  }

  function translateString(str) {
    var m = str.match(/^(\s*)([\s\S]*?)(\s*)$/);
    if (!m) return null;
    var core = m[2];
    if (!core) return null;
    var out = lookup(core);
    if (out === null) return null;
    return m[1] + out + m[3];
  }

  function isSkipped(node) {
    var el = node.nodeType === 1 ? node : node.parentElement;
    if (!el) return true;
    if (el.closest && el.closest(".article-body") && !(el.closest && el.closest(".code-copy"))) return true;
    if (el.closest && el.closest(SKIP_SELECTOR)) return true;
    return false;
  }

  function walkText(node) {
    if (isSkipped(node)) return;
    if (node.nodeType === 3) {
      var out = translateString(node.nodeValue || "");
      if (out !== null) {
        if (!origText.has(node)) {
          origText.set(node, node.nodeValue);
          storedTextNodes.push(node);
        }
        node.nodeValue = out;
      }
      return;
    }
    if (node.nodeType !== 1) return;
    var children = node.childNodes;
    for (var i = 0; i < children.length; i++) walkText(children[i]);
  }

  function translateAttrs() {
    var attrs = ["placeholder", "aria-label", "title"];
    var els = document.querySelectorAll("[placeholder],[aria-label],[title]");
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      if (isSkipped(el)) continue;
      for (var j = 0; j < attrs.length; j++) {
        var name = attrs[j];
        if (!el.hasAttribute(name)) continue;
        var val = el.getAttribute(name);
        var out = translateString(val);
        if (out === null) continue;
        if (!origAttrs.has(el)) origAttrs.set(el, {});
        var rec = origAttrs.get(el);
        if (!Object.prototype.hasOwnProperty.call(rec, name)) {
          rec[name] = val;
          if (storedAttrEls.indexOf(el) === -1) storedAttrEls.push(el);
        }
        el.setAttribute(name, out);
      }
    }
  }

  function prepareComplex() {
    Object.keys(COMPLEX_FR).forEach(function (selector) {
      var el = document.querySelector(selector);
      if (!el) return;
      if (!origHtml.has(el)) {
        origHtml.set(el, el.innerHTML);
        storedHtmlEls.push(el);
      }
    });
  }

  function applyComplex() {
    Object.keys(COMPLEX_FR).forEach(function (selector) {
      var el = document.querySelector(selector);
      if (!el) return;
      el.innerHTML = COMPLEX_FR[selector];
    });
  }

  function restoreEnglish() {
    for (var i = 0; i < storedTextNodes.length; i++) {
      var n = storedTextNodes[i];
      if (origText.has(n)) n.nodeValue = origText.get(n);
    }
    for (var j = 0; j < storedAttrEls.length; j++) {
      var el = storedAttrEls[j];
      var rec = origAttrs.get(el);
      if (!rec) continue;
      Object.keys(rec).forEach(function (name) { el.setAttribute(name, rec[name]); });
    }
    for (var k = 0; k < storedHtmlEls.length; k++) {
      var hEl = storedHtmlEls[k];
      if (origHtml.has(hEl)) hEl.innerHTML = origHtml.get(hEl);
    }
    storedTextNodes = [];
    storedAttrEls = [];
    storedHtmlEls = [];
  }

  function translatePage() {
    if (isSkipped(document.body)) return;
    prepareComplex();
    walkText(document.body);
    // Les boutons "copy" des blocs de code dans le corps du writeup restent traduisibles.
    var copyButtons = document.querySelectorAll(".article-body .code-copy");
    for (var i = 0; i < copyButtons.length; i++) {
      var btn = copyButtons[i];
      var children = btn.childNodes;
      for (var j = 0; j < children.length; j++) {
        if (children[j].nodeType === 3) {
          var out = translateString(children[j].nodeValue || "");
          if (out !== null) {
            if (!origText.has(children[j])) {
              origText.set(children[j], children[j].nodeValue);
              storedTextNodes.push(children[j]);
            }
            children[j].nodeValue = out;
          }
        }
      }
    }
    translateAttrs();
    applyComplex();
  }

  function updateBilingual(lang) {
    var bodies = document.querySelectorAll("[data-lang-body]");
    for (var i = 0; i < bodies.length; i++) {
      bodies[i].hidden = bodies[i].getAttribute("data-lang-body") !== lang;
    }
    var tocs = document.querySelectorAll("[data-lang-toc]");
    for (var j = 0; j < tocs.length; j++) {
      tocs[j].hidden = tocs[j].getAttribute("data-lang-toc") !== lang;
    }
    var decks = document.querySelectorAll("[data-lang-deck]");
    for (var k = 0; k < decks.length; k++) {
      decks[k].hidden = decks[k].getAttribute("data-lang-deck") !== lang;
    }
    var excerpts = document.querySelectorAll(".card-excerpt[data-fr][data-en]");
    for (var m = 0; m < excerpts.length; m++) {
      excerpts[m].textContent = excerpts[m].getAttribute(lang === "fr" ? "data-fr" : "data-en");
    }
  }

  function updateButtons() {
    var btns = document.querySelectorAll(".lang-btn");
    for (var i = 0; i < btns.length; i++) {
      var active = btns[i].getAttribute("data-lang") === currentLang;
      btns[i].classList.toggle("is-active", active);
      btns[i].setAttribute("aria-pressed", active ? "true" : "false");
    }
  }

  function applyLang(lang) {
    if (lang !== "fr" && lang !== "en") lang = "en";
    if (lang === currentLang && document.documentElement.getAttribute("lang") === lang) {
      updateButtons();
      return;
    }
    if (currentLang === "fr" && lang === "en") {
      restoreEnglish();
    }
    currentLang = lang;
    document.documentElement.setAttribute("lang", lang);
    translateTitle(lang);
    if (lang === "fr") translatePage();
    updateButtons();
    updateBilingual(lang);
    try { localStorage.setItem(STORAGE_KEY, lang); } catch (e) {}
    document.dispatchEvent(new CustomEvent("c0ff33:langchange", { detail: { lang: lang } }));
  }

  function detectInitialLang() {
    try {
      var params = new URLSearchParams(window.location.search);
      var q = params.get("lang");
      if (q === "fr" || q === "en") return q;
    } catch (e) {}
    try {
      var stored = localStorage.getItem(STORAGE_KEY);
      if (stored === "fr" || stored === "en") return stored;
    } catch (e) {}
    try {
      if (navigator.language && navigator.language.toLowerCase().indexOf("fr") === 0) return "fr";
    } catch (e) {}
    return "en";
  }

  function init() {
    currentLang = "en";
    document.documentElement.setAttribute("lang", "en");
    var btns = document.querySelectorAll(".lang-btn");
    for (var i = 0; i < btns.length; i++) {
      btns[i].addEventListener("click", function () {
        applyLang(this.getAttribute("data-lang"));
      });
    }
    var initial = detectInitialLang();
    if (initial === "fr") applyLang("fr");
    else { updateButtons(); updateBilingual("en"); }
  }

  window.c0ff33I18n = {
    get lang() { return currentLang; },
    apply: applyLang,
    lookup: lookup,
    translate: translateString,
    catFr: function (name) { return CAT_FR[name] || name; }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
