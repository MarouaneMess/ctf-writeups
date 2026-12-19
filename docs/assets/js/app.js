/* c0ff33 — site interactions
   Vanilla JS, no dependencies. Everything degrades gracefully. */

(function () {
  "use strict";

  var root = document.documentElement;
  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  root.classList.add("js");

  function uiLang() {
    return (window.c0ff33I18n && window.c0ff33I18n.lang) || "en";
  }

  function tr(en, fr) {
    return uiLang() === "fr" ? fr : en;
  }

  /* ------------------------------------------------------------------------
     Theme
     ------------------------------------------------------------------------ */

  var themeToggle = document.getElementById("theme-toggle");
  var themeMeta = document.querySelector('meta[name="theme-color"]');

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    if (themeMeta) {
      themeMeta.setAttribute("content", theme === "light" ? "#f3f6f1" : "#07100c");
    }
    if (themeToggle) {
      var themeLabel = theme === "light"
        ? tr("Switch to dark theme", "Passer au thème sombre")
        : tr("Switch to light theme", "Passer au thème clair");
      themeToggle.setAttribute("aria-label", themeLabel);
      themeToggle.setAttribute("title", themeLabel);
    }
    try {
      localStorage.setItem("c0ff33-theme", theme);
    } catch (e) {}
  }

  if (themeToggle) {
    applyTheme(root.getAttribute("data-theme") || "dark");
    themeToggle.addEventListener("click", function () {
      applyTheme(root.getAttribute("data-theme") === "light" ? "dark" : "light");
    });
  }

  /* ------------------------------------------------------------------------
     Mobile navigation
     ------------------------------------------------------------------------ */

  var menuToggle = document.getElementById("menu-toggle");
  var siteNav = document.getElementById("site-nav");

  function closeMenu() {
    if (!siteNav || !menuToggle) return;
    siteNav.classList.remove("open");
    document.body.classList.remove("menu-open");
    menuToggle.setAttribute("aria-expanded", "false");
    menuToggle.setAttribute("aria-label", tr("Open menu", "Ouvrir le menu"));
  }

  if (menuToggle && siteNav) {
    menuToggle.addEventListener("click", function () {
      var open = siteNav.classList.toggle("open");
      document.body.classList.toggle("menu-open", open);
      menuToggle.setAttribute("aria-expanded", open ? "true" : "false");
      menuToggle.setAttribute("aria-label", open ? tr("Close menu", "Fermer le menu") : tr("Open menu", "Ouvrir le menu"));
    });

    siteNav.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", closeMenu);
    });

    document.addEventListener("click", function (event) {
      if (!siteNav.classList.contains("open")) return;
      if (siteNav.contains(event.target) || menuToggle.contains(event.target)) return;
      closeMenu();
    });

    window.addEventListener("resize", function () {
      if (window.innerWidth > 900) closeMenu();
    });
  }

  /* ------------------------------------------------------------------------
     Terminal typing
     ------------------------------------------------------------------------ */

  var terminal = document.getElementById("terminal");
  var terminalHost = document.querySelector(".terminal[data-lines]");

  function sleep(ms) {
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  }

  function renderTerminalStatic(lines) {
    if (!terminal) return;
    terminal.innerHTML = "";
    lines.forEach(function (line) {
      var row = document.createElement("div");
      if (line[0] === "cmd") {
        row.className = "t-line";
        row.innerHTML = '<span class="t-prompt">$</span>';
        var cmd = document.createElement("span");
        cmd.className = "t-cmd";
        cmd.textContent = line[1];
        row.appendChild(cmd);
      } else {
        row.className = "t-line t-out";
        row.textContent = line[1];
      }
      terminal.appendChild(row);
    });
    var cursorRow = document.createElement("div");
    cursorRow.className = "t-line";
    cursorRow.innerHTML = '<span class="t-prompt">$</span><span class="t-cursor"></span>';
    terminal.appendChild(cursorRow);
  }

  async function typeTerminal(lines) {
    if (!terminal) return;
    terminal.innerHTML = "";

    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (line[0] === "cmd") {
        var row = document.createElement("div");
        row.className = "t-line";
        var prompt = document.createElement("span");
        prompt.className = "t-prompt";
        prompt.textContent = "$";
        var cmd = document.createElement("span");
        cmd.className = "t-cmd";
        row.appendChild(prompt);
        row.appendChild(cmd);
        terminal.appendChild(row);

        var text = line[1];
        for (var c = 0; c < text.length; c++) {
          cmd.textContent += text.charAt(c);
          await sleep(34 + Math.random() * 42);
        }
        await sleep(320);
      } else {
        var out = document.createElement("div");
        out.className = "t-line t-out";
        out.textContent = line[1];
        terminal.appendChild(out);
        await sleep(240);
      }
    }

    var cursorRow = document.createElement("div");
    cursorRow.className = "t-line";
    cursorRow.innerHTML = '<span class="t-prompt">$</span><span class="t-cursor"></span>';
    terminal.appendChild(cursorRow);
  }

  function terminalLines() {
    if (!terminalHost) return [];
    var raw = uiLang() === "fr" ? terminalHost.getAttribute("data-lines-fr") : null;
    if (!raw) raw = terminalHost.getAttribute("data-lines") || "[]";
    try { return JSON.parse(raw); } catch (e) { return []; }
  }

  if (terminal && terminalHost) {
    var lines = terminalLines();
    if (lines.length) {
      if (reduceMotion) {
        renderTerminalStatic(lines);
      } else {
        setTimeout(function () {
          typeTerminal(lines);
        }, 120);
      }
    }
    document.addEventListener("c0ff33:langchange", function () {
      var refreshed = terminalLines();
      if (refreshed.length) renderTerminalStatic(refreshed);
    });
  }

  /* ------------------------------------------------------------------------
     Reveal on scroll
     ------------------------------------------------------------------------ */

  var revealTargets = Array.prototype.slice.call(
    document.querySelectorAll(
      ".section-head, .card, .cat-card, .stat, .about-copy, .about-visual, .mini-card, .flag-panel, .post-nav, .article-kicker, .article-hero h1, .article-deck, .article-meta, .article-side"
    )
  );

  revealTargets.forEach(function (element, index) {
    element.classList.add("reveal");
    element.style.setProperty("--delay", Math.min(index % 6, 5) * 45 + "ms");
  });

  function revealAll() {
    revealTargets.forEach(function (element) {
      element.classList.add("is-visible");
    });
  }

  if ("IntersectionObserver" in window && !reduceMotion) {
    var revealObserver = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            revealObserver.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.08, rootMargin: "0px 0px -30px 0px" }
    );

    revealTargets.forEach(function (element) {
      revealObserver.observe(element);
    });
  } else {
    revealAll();
  }

  /* ------------------------------------------------------------------------
     Count-up statistics
     ------------------------------------------------------------------------ */

  var counters = Array.prototype.slice.call(document.querySelectorAll("[data-count]"));

  function animateCounter(element) {
    if (element.dataset.counted === "true") return;
    element.dataset.counted = "true";

    var target = parseInt(element.getAttribute("data-count"), 10) || 0;
    var comma = element.getAttribute("data-format") === "comma";
    var duration = 1100;
    var start = null;

    function format(value) {
      return comma ? value.toLocaleString("en-US") : String(value);
    }

    if (reduceMotion) {
      element.textContent = format(target);
      return;
    }

    function frame(timestamp) {
      if (!start) start = timestamp;
      var elapsed = timestamp - start;
      var progress = Math.min(elapsed / duration, 1);
      var eased = 1 - Math.pow(1 - progress, 3);
      element.textContent = format(Math.round(target * eased));
      if (progress < 1) {
        requestAnimationFrame(frame);
      } else {
        element.textContent = format(target);
      }
    }

    requestAnimationFrame(frame);
  }

  if (counters.length) {
    if ("IntersectionObserver" in window) {
      var counterObserver = new IntersectionObserver(
        function (entries) {
          entries.forEach(function (entry) {
            if (entry.isIntersecting) {
              animateCounter(entry.target);
              counterObserver.unobserve(entry.target);
            }
          });
        },
        { threshold: 0.4 }
      );
      counters.forEach(function (counter) {
        counterObserver.observe(counter);
      });
    } else {
      counters.forEach(animateCounter);
    }
  }

  /* ------------------------------------------------------------------------
     Search, filters, sorting
     ------------------------------------------------------------------------ */

  var searchInput = document.getElementById("search");
  var cardsContainer = document.getElementById("cards");
  var resultCount = document.getElementById("results-count");
  var emptyState = document.getElementById("empty-state");
  var clearButton = document.getElementById("clear-filters");
  var difficultySelect = document.getElementById("difficulty-filter");
  var eventSelect = document.getElementById("event-filter");
  var sortSelect = document.getElementById("sort-select");
  var chips = Array.prototype.slice.call(document.querySelectorAll("[data-filter]"));
  var cards = Array.prototype.slice.call(document.querySelectorAll("[data-card]"));
  var activeCategory = "all";
  var activeEvent = "all";
  var originalCards = cards.slice();

  function plural(count, singular, pluralWord) {
    return count + " " + (count === 1 ? singular : pluralWord || singular + "s");
  }

  function filterCards() {
    if (!cardsContainer) return;

    var query = searchInput ? searchInput.value.trim().toLowerCase() : "";
    var difficulty = difficultySelect ? difficultySelect.value : "all";
    var eventValue = eventSelect ? eventSelect.value : activeEvent;
    activeEvent = eventValue;
    var shown = 0;

    cards.forEach(function (card) {
      var matchesQuery = !query || (card.getAttribute("data-search") || "").indexOf(query) !== -1;
      var matchesCategory = activeCategory === "all" || card.getAttribute("data-category") === activeCategory;
      var matchesDifficulty = difficulty === "all" || card.getAttribute("data-difficulty") === difficulty;
      var matchesEvent = eventValue === "all" || card.getAttribute("data-event") === eventValue;
      var visible = matchesQuery && matchesCategory && matchesDifficulty && matchesEvent;

      card.hidden = !visible;
      if (visible) {
        shown += 1;
        card.classList.add("is-visible");
      }
    });

    if (resultCount) {
      resultCount.textContent = plural(shown, "writeup");
    }

    if (emptyState) {
      emptyState.hidden = shown !== 0;
    }

    if (clearButton) {
      clearButton.hidden = !(query || activeCategory !== "all" || difficulty !== "all" || eventValue !== "all");
    }

    updateUrl(query, difficulty);
  }

  function updateUrl(query, difficulty) {
    if (!window.history || !window.history.replaceState) return;
    var url = new URL(window.location.href);
    if (query) url.searchParams.set("q", query);
    else url.searchParams.delete("q");

    if (activeCategory !== "all" && chips.length) url.searchParams.set("cat", activeCategory);
    else url.searchParams.delete("cat");

    if (difficulty !== "all") url.searchParams.set("diff", difficulty);
    else url.searchParams.delete("diff");

    if (eventValue !== "all") url.searchParams.set("event", eventValue);
    else url.searchParams.delete("event");

    try {
      history.replaceState(null, "", url.toString());
    } catch (e) {
      // file:// or a sandboxed preview may reject history updates.
    }
  }

  function setCategory(category) {
    activeCategory = category;
    chips.forEach(function (chip) {
      var active = chip.getAttribute("data-filter") === category;
      chip.classList.toggle("is-active", active);
      chip.setAttribute("aria-pressed", active ? "true" : "false");
    });
    filterCards();
  }

  function sortCards(mode) {
    if (!cardsContainer) return;
    var ordered = originalCards.slice();

    if (mode === "points") {
      ordered.sort(function (a, b) {
        return (
          (parseInt(b.getAttribute("data-points"), 10) || 0) -
            (parseInt(a.getAttribute("data-points"), 10) || 0) ||
          a.getAttribute("data-title").localeCompare(b.getAttribute("data-title"))
        );
      });
    } else if (mode === "title") {
      ordered.sort(function (a, b) {
        return a.getAttribute("data-title").localeCompare(b.getAttribute("data-title"));
      });
    }

    ordered.forEach(function (card) {
      cardsContainer.appendChild(card);
    });

    cards = ordered;
    filterCards();
  }

  if (cardsContainer && cards.length) {
    chips.forEach(function (chip) {
      chip.addEventListener("click", function () {
        setCategory(chip.getAttribute("data-filter"));
      });
    });

    if (searchInput) {
      searchInput.addEventListener("input", filterCards);
    }

    if (difficultySelect) {
      difficultySelect.addEventListener("change", filterCards);
    }

    if (eventSelect) {
      eventSelect.addEventListener("change", function () {
        activeEvent = eventSelect.value;
        filterCards();
      });
    }

    if (sortSelect) {
      sortSelect.addEventListener("change", function () {
        sortCards(sortSelect.value);
      });
    }

    if (clearButton) {
      clearButton.addEventListener("click", function () {
        if (searchInput) searchInput.value = "";
        activeCategory = "all";
        chips.forEach(function (chip) {
          var active = chip.getAttribute("data-filter") === "all";
          chip.classList.toggle("is-active", active);
          chip.setAttribute("aria-pressed", active ? "true" : "false");
        });
        if (difficultySelect) difficultySelect.value = "all";
        if (eventSelect) eventSelect.value = "all";
        activeEvent = "all";
        filterCards();
        if (searchInput) searchInput.focus();
      });
    }

    document.querySelectorAll("[data-reset]").forEach(function (button) {
      button.addEventListener("click", function () {
        if (searchInput) searchInput.value = "";
        activeCategory = "all";
        chips.forEach(function (chip) {
          var active = chip.getAttribute("data-filter") === "all";
          chip.classList.toggle("is-active", active);
          chip.setAttribute("aria-pressed", active ? "true" : "false");
        });
        if (difficultySelect) difficultySelect.value = "all";
        if (eventSelect) eventSelect.value = "all";
        activeEvent = "all";
        filterCards();
      });
    });

    // Restore state from ?q=, ?cat=, ?diff= and ?event=
    var params = new URLSearchParams(window.location.search);
    var initialQuery = params.get("q");
    var initialCategory = params.get("cat");
    var initialDifficulty = params.get("diff");
    var initialEvent = params.get("event");

    if (initialQuery && searchInput) searchInput.value = initialQuery;
    if (initialEvent && eventSelect) {
      var knownEvent = Array.prototype.some.call(
        eventSelect.options,
        function (option) {
          return option.value === initialEvent;
        }
      );
      if (knownEvent) {
        eventSelect.value = initialEvent;
        activeEvent = initialEvent;
      }
    }
    if (initialDifficulty && difficultySelect) {
      var knownDifficulty = Array.prototype.some.call(
        difficultySelect.options,
        function (option) {
          return option.value === initialDifficulty;
        }
      );
      if (knownDifficulty) difficultySelect.value = initialDifficulty;
    }
    if (initialCategory && chips.some(function (chip) { return chip.getAttribute("data-filter") === initialCategory; })) {
      activeCategory = initialCategory;
      chips.forEach(function (chip) {
        var active = chip.getAttribute("data-filter") === initialCategory;
        chip.classList.toggle("is-active", active);
        chip.setAttribute("aria-pressed", active ? "true" : "false");
      });
    }

    filterCards();
  }

  /* ------------------------------------------------------------------------
     Copy buttons and toasts
     ------------------------------------------------------------------------ */

  var toast = document.getElementById("toast");
  var toastTimer = null;

  function showToast(message) {
    if (!toast) return;
    toast.textContent = message;
    toast.classList.add("show");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      toast.classList.remove("show");
    }, 1800);
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-1000px";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (e) {
      ok = false;
    }
    document.body.removeChild(area);
    return ok;
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).catch(function () {
        return fallbackCopy(text);
      });
    }
    return Promise.resolve(fallbackCopy(text));
  }

  function flashButton(button, label) {
    var original = button.innerHTML;
    button.innerHTML = label;
    button.classList.add("is-copied");
    setTimeout(function () {
      button.innerHTML = original;
      button.classList.remove("is-copied");
    }, 1500);
  }

  document.querySelectorAll(".code-copy").forEach(function (button) {
    button.addEventListener("click", function () {
      var block = button.closest(".code-block");
      var code = block ? block.querySelector("pre code") : null;
      if (!code) return;
      copyText(code.textContent).then(function (ok) {
        if (ok === false) {
          showToast(tr("Copy failed — select the code manually", "Échec de la copie — sélectionne le code manuellement"));
          return;
        }
        flashButton(button, tr("copied", "copié"));
        showToast(tr("Code copied to clipboard", "Code copié dans le presse-papiers"));
      });
    });
  });

  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var text = button.getAttribute("data-copy") || "";
      copyText(text).then(function (ok) {
        if (ok === false) {
          showToast(tr("Copy failed — select the flag manually", "Échec de la copie — sélectionne le flag manuellement"));
          return;
        }
        flashButton(button, tr("copied", "copié"));
        showToast(tr("Flag copied to clipboard", "Flag copié dans le presse-papiers"));
      });
    });
  });

  /* ------------------------------------------------------------------------
     Image lightbox
     ------------------------------------------------------------------------ */

  var contentImages = Array.prototype.slice.call(document.querySelectorAll(".prose img"));

  if (contentImages.length) {
    var lightbox = document.createElement("div");
    lightbox.className = "lightbox";
    lightbox.setAttribute("role", "dialog");
    lightbox.setAttribute("aria-modal", "true");
    lightbox.setAttribute("aria-label", tr("Image preview", "Aperçu de l’image"));
    lightbox.innerHTML =
      '<button class="lightbox-close" type="button" aria-label="' + tr("Close image preview", "Fermer l’aperçu de l’image") + '">×</button>' +
      '<img alt="">' +
      '<span class="lightbox-hint">' + tr("click anywhere or press Esc to close", "clique n’importe où ou appuie sur Échap pour fermer") + '</span>';
    document.body.appendChild(lightbox);

    var lightboxImage = lightbox.querySelector("img");
    var lightboxClose = lightbox.querySelector(".lightbox-close");
    var lightboxHint = lightbox.querySelector(".lightbox-hint");
    var lastFocused = null;

    function openLightbox(image) {
      lastFocused = document.activeElement;
      lightboxImage.src = image.currentSrc || image.src;
      lightboxImage.alt = image.alt || tr("Writeup image", "Image du writeup");
      lightbox.classList.add("open");
      document.body.classList.add("lightbox-open");
      lightboxClose.focus();
    }

    function closeLightbox() {
      lightbox.classList.remove("open");
      document.body.classList.remove("lightbox-open");
      lightboxImage.removeAttribute("src");
      if (lastFocused && typeof lastFocused.focus === "function") {
        lastFocused.focus();
      }
    }

    function refreshLightboxLabels() {
      lightbox.setAttribute("aria-label", tr("Image preview", "Aperçu de l’image"));
      lightboxClose.setAttribute("aria-label", tr("Close image preview", "Fermer l’aperçu de l’image"));
      lightboxHint.textContent = tr("click anywhere or press Esc to close", "clique n’importe où ou appuie sur Échap pour fermer");
      contentImages.forEach(function (image) {
        image.setAttribute("aria-label", tr("Open image: ", "Ouvrir l’image : ") + (image.alt || tr("writeup image", "image du writeup")));
      });
    }

    contentImages.forEach(function (image) {
      image.classList.add("is-zoomable");
      image.tabIndex = 0;
      image.setAttribute("role", "button");
      image.setAttribute("aria-label", tr("Open image: ", "Ouvrir l’image : ") + (image.alt || tr("writeup image", "image du writeup")));

      image.addEventListener("click", function () {
        openLightbox(image);
      });

      image.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          openLightbox(image);
        }
      });
    });

    lightboxClose.addEventListener("click", closeLightbox);
    lightbox.addEventListener("click", function (event) {
      if (event.target === lightbox) closeLightbox();
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && lightbox.classList.contains("open")) {
        closeLightbox();
      }
    });
    document.addEventListener("c0ff33:langchange", refreshLightboxLabels);
  }

  document.addEventListener("c0ff33:langchange", function () {
    applyTheme(root.getAttribute("data-theme") || "dark");
    if (menuToggle && siteNav) {
      menuToggle.setAttribute(
        "aria-label",
        siteNav.classList.contains("open") ? tr("Close menu", "Fermer le menu") : tr("Open menu", "Ouvrir le menu")
      );
    }
  });

  /* ------------------------------------------------------------------------
     Article: TOC scrollspy, reading progress, heading anchors
     ------------------------------------------------------------------------ */

  var article = document.getElementById("article");
  var progressBar = document.getElementById("reading-progress");

  if (article) {
    function activeLang() {
      return (window.c0ff33I18n && window.c0ff33I18n.lang) || "en";
    }

    function activeBody() {
      var body = article.querySelector('.article-body[data-lang-body="' + activeLang() + '"]');
      return body || article.querySelector(".article-body") || article;
    }

    var headings = Array.prototype.slice.call(
      article.querySelectorAll("h2[id], h3[id]")
    );
    var tocLinks = [];
    var tocMap = {};
    var activeHeadings = [];

    function refreshTocData() {
      activeHeadings = Array.prototype.slice.call(activeBody().querySelectorAll("h2[id], h3[id]"));
      tocLinks = Array.prototype.slice.call(document.querySelectorAll(".toc-list a")).filter(function (link) {
        var block = link.closest("[data-lang-toc]");
        return !block || !block.hidden;
      });
      tocMap = {};
      tocLinks.forEach(function (link) {
        var href = link.getAttribute("href") || "";
        if (href.charAt(0) === "#") {
          tocMap[href.slice(1)] = link;
        }
      });
    }

    refreshTocData();

    function updateToc() {
      if (!activeHeadings.length) return;
      var current = activeHeadings[0];
      var offset = 130;

      activeHeadings.forEach(function (heading) {
        if (heading.getBoundingClientRect().top <= offset) {
          current = heading;
        }
      });

      tocLinks.forEach(function (link) {
        link.classList.remove("is-active");
      });

      var active = tocMap[current.id];
      if (active) active.classList.add("is-active");

      var details = document.querySelector(".toc-mobile");
      if (details && window.innerWidth <= 1080) {
        // Keep the mobile summary useful without a persistent active state.
      }
    }

    var scrollTicking = false;

    function onArticleScroll() {
      if (scrollTicking) return;
      scrollTicking = true;
      requestAnimationFrame(function () {
        scrollTicking = false;
        updateToc();

        if (progressBar) {
          var rect = article.getBoundingClientRect();
          var total = rect.height - window.innerHeight;
          var progress = total > 0 ? -rect.top / total : 0;
          progress = Math.max(0, Math.min(1, progress));
          progressBar.style.width = (progress * 100).toFixed(2) + "%";
        }
      });
    }

    window.addEventListener("scroll", onArticleScroll, { passive: true });
    window.addEventListener("resize", onArticleScroll);
    updateToc();
    onArticleScroll();

    // Clickable heading anchors
    headings.forEach(function (heading) {
      var anchor = document.createElement("a");
      anchor.className = "heading-anchor";
      anchor.href = "#" + heading.id;
      anchor.setAttribute("aria-label", "Link to this section");
      anchor.textContent = "¶";
      heading.appendChild(anchor);
    });

    document.querySelectorAll(".toc-mobile a").forEach(function (link) {
      link.addEventListener("click", function () {
        var details = link.closest("details");
        if (details) details.removeAttribute("open");
      });
    });

    document.addEventListener("c0ff33:langchange", function () {
      refreshTocData();
      updateToc();
      onArticleScroll();
    });
  }

  /* ------------------------------------------------------------------------
     Back to top + keyboard shortcuts
     ------------------------------------------------------------------------ */

  var toTop = document.getElementById("to-top");

  if (toTop) {
    window.addEventListener(
      "scroll",
      function () {
        toTop.classList.toggle("show", window.scrollY > 620);
      },
      { passive: true }
    );

    toTop.addEventListener("click", function () {
      window.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" });
    });
  }

  document.addEventListener("keydown", function (event) {
    var target = event.target;
    var typing =
      target &&
      (target.tagName === "INPUT" ||
        target.tagName === "TEXTAREA" ||
        target.tagName === "SELECT" ||
        target.isContentEditable);

    if (event.key === "/" && !typing) {
      if (searchInput) {
        event.preventDefault();
        searchInput.focus();
        searchInput.select();
      } else {
        event.preventDefault();
        window.location.href = document.body.classList.contains("article-page") ||
          document.body.classList.contains("category-page")
          ? "../index.html#writeups"
          : "index.html#writeups";
      }
    }

    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      if (searchInput) {
        event.preventDefault();
        searchInput.focus();
        searchInput.select();
      }
    }

    if (event.key === "Escape") {
      closeMenu();
      if (searchInput && document.activeElement === searchInput) {
        if (searchInput.value) {
          searchInput.value = "";
          filterCards();
        } else {
          searchInput.blur();
        }
      }
    }
  });

  /* ------------------------------------------------------------------------
     Small console easter egg
     ------------------------------------------------------------------------ */

  try {
    console.log(
      "%c c0ff33 ",
      "background:#5ef2b2;color:#04120c;font-weight:700;border-radius:4px;padding:2px 6px;"
    );
    console.log(
      "%cYou opened devtools. Nice. The archive is more interesting: /writeups/unsaved-masterpiece.html",
      "color:#9ab0a7;font-family:monospace;"
    );
  } catch (e) {}
})();
