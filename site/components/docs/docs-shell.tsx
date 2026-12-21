"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState } from "react";
import { DocsContent } from "@/components/docs/docs-content";
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  CheckIcon,
  ClockIcon,
  CloseIcon,
  CopyIcon,
  ListIcon,
  MenuIcon,
  SearchIcon,
} from "@/components/icons";
import type { DocNavSection, DocPage, DocSearchEntry } from "@/lib/docs";

type DocsShellProps = {
  page: DocPage;
  nav: readonly DocNavSection[];
  searchIndex: DocSearchEntry[];
};

export function DocsShell({ page, nav, searchIndex }: DocsShellProps) {
  const router = useRouter();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [activeHeading, setActiveHeading] = useState<string>(page.headings[0]?.id ?? "");
  const [scrollProgress, setScrollProgress] = useState(0);
  const [copiedPage, setCopiedPage] = useState(false);
  const [copiedLlmsUrl, setCopiedLlmsUrl] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const searchModalRef = useRef<HTMLDivElement>(null);
  const lastFocusedRef = useRef<HTMLElement | null>(null);

  // Reading progress indicator across article scroll
  useEffect(() => {
    let raf = 0;
    const updateProgress = () => {
      raf = 0;
      const docEl = document.documentElement;
      const maxScroll = docEl.scrollHeight - window.innerHeight;
      if (maxScroll <= 0) {
        setScrollProgress(0);
        return;
      }
      const ratio = Math.min(1, Math.max(0, window.scrollY / maxScroll));
      setScrollProgress(ratio);
    };

    const onScroll = () => {
      if (!raf) {
        raf = window.requestAnimationFrame(updateProgress);
      }
    };

    updateProgress();
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll, { passive: true });
    return () => {
      if (raf) window.cancelAnimationFrame(raf);
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onScroll);
    };
  }, [page.slug]);

  // Sync active heading with scroll position
  useEffect(() => {
    const ids = page.headings.map((h) => h.id);
    if (ids.length === 0) return;

    const elements = ids
      .map((id) => document.getElementById(id))
      .filter((el): el is HTMLElement => el !== null);
    if (elements.length === 0) return;

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible[0]?.target.id) {
          setActiveHeading(visible[0].target.id);
        }
      },
      {
        rootMargin: "-88px 0px -68% 0px",
        threshold: 0,
      },
    );

    elements.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, [page.headings]);

  // Global Cmd/Ctrl+K or "/" shortcut for docs search
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const inField =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setSearchOpen((prev) => !prev);
        return;
      }

      if (!inField && (event.altKey && event.shiftKey) && event.key === "/" && !event.metaKey && !event.ctrlKey) {
        event.preventDefault();
        lastFocusedRef.current = document.activeElement as HTMLElement | null;
        setSearchOpen(true);
        return;
      }

      if (event.key === "Escape") {
        setSearchOpen(false);
        setMobileNavOpen(false);
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Trap focus inside search modal and restore trigger focus on close
  useEffect(() => {
    if (!searchOpen) {
      if (lastFocusedRef.current) {
        lastFocusedRef.current.focus();
        lastFocusedRef.current = null;
      }
      return;
    }
    const onTrap = (event: KeyboardEvent) => {
      if (event.key !== "Tab" || !searchModalRef.current) return;
      const items = searchModalRef.current.querySelectorAll<HTMLElement>(
        'a[href], button:not(:disabled), input:not(:disabled), [tabindex]:not([tabindex="-1"])',
      );
      if (items.length === 0) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onTrap);
    return () => window.removeEventListener("keydown", onTrap);
  }, [searchOpen]);

  // Focus search input when modal opens
  useEffect(() => {
    if (!searchOpen) return;
    const frame = window.requestAnimationFrame(() => {
      searchInputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(frame);
  }, [searchOpen]);

  const searchResults = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) {
      return searchIndex.map((entry) => ({
        entry,
        matchedHeadings: entry.headings.slice(0, 3),
        score: 0,
      }));
    }

    const terms = trimmed.split(/\s+/).filter(Boolean);
    const scored: Array<{ entry: DocSearchEntry; matchedHeadings: string[]; score: number }> = [];

    for (const entry of searchIndex) {
      const titleLower = entry.title.toLowerCase();
      const descLower = entry.description.toLowerCase();
      const bodyLower = entry.body.toLowerCase();
      const headingsLower = entry.headings.map((h) => h.toLowerCase());

      let score = 0;
      let allMatched = true;
      for (const term of terms) {
        let termScore = 0;
        if (titleLower.includes(term)) termScore += 10;
        if (descLower.includes(term)) termScore += 5;
        if (headingsLower.some((h) => h.includes(term))) termScore += 6;
        if (bodyLower.includes(term)) termScore += 2;
        if (termScore === 0) {
          allMatched = false;
          break;
        }
        score += termScore;
      }

      if (!allMatched) continue;
      const matchedHeadings = entry.headings.filter((h) =>
        terms.some((term) => h.toLowerCase().includes(term)),
      );
      scored.push({
        entry,
        matchedHeadings: matchedHeadings.length > 0 ? matchedHeadings.slice(0, 3) : entry.headings.slice(0, 2),
        score,
      });
    }

    scored.sort((a, b) => b.score - a.score);
    return scored;
  }, [query, searchIndex]);

  const safeSelectedIndex =
    searchResults.length === 0 ? 0 : Math.min(selectedIndex, searchResults.length - 1);

  const openSearch = () => {
    setQuery("");
    setSelectedIndex(0);
    setSearchOpen(true);
  };

  const navigateToResult = (href: string) => {
    setSearchOpen(false);
    setMobileNavOpen(false);
    router.push(href);
  };

  const handleCopyMarkdown = async () => {
    try {
      await navigator.clipboard.writeText(`# ${page.title}\n\n${page.rawMarkdown}\n`);
      setCopiedPage(true);
      window.setTimeout(() => setCopiedPage(false), 1800);
    } catch {
      setCopiedPage(false);
    }
  };

  const handleCopyLlmsUrl = async () => {
    try {
      const url = `${window.location.origin}/llms-full.txt`;
      await navigator.clipboard.writeText(url);
      setCopiedLlmsUrl(true);
      window.setTimeout(() => setCopiedLlmsUrl(false), 1800);
    } catch {
      setCopiedLlmsUrl(false);
    }
  };

  return (
    <div className="docs-root">
      {/* Reading progress bar */}
      <div className="docs-progress-track" aria-hidden="true">
        <div
          className="docs-progress-fill"
          style={{ transform: `scaleX(${scrollProgress})` }}
        />
      </div>

      {/* Mobile controls bar */}
      <div className="docs-mobile-bar">
        <button
          type="button"
          className="docs-mobile-btn"
          aria-expanded={mobileNavOpen}
          aria-controls="docs-sidebar-nav"
          onClick={() => setMobileNavOpen((prev) => !prev)}
        >
          {mobileNavOpen ? <CloseIcon /> : <MenuIcon />}
          <span>{mobileNavOpen ? "Close menu" : "Docs menu"}</span>
        </button>
        <span className="docs-mobile-crumb">{page.section}</span>
        <button type="button" className="docs-mobile-btn" onClick={openSearch}>
          <SearchIcon />
          <span>Search</span>
        </button>
      </div>

      <div className="docs-grid">
        {/* Left sidebar */}
        <aside
          id="docs-sidebar-nav"
          className={`docs-sidebar${mobileNavOpen ? " is-open" : ""}`}
          aria-label="Documentation navigation"
        >
          <div className="docs-sidebar-inner">
            <button
              type="button"
              className="docs-search-trigger"
              onClick={() => {
                lastFocusedRef.current = document.activeElement as HTMLElement | null;
                openSearch();
              }}
            >
              <span className="docs-search-trigger-left">
                <SearchIcon />
                <span className="docs-search-label">Search docs…</span>
              </span>
              <kbd className="docs-kbd">Ctrl K</kbd>
            </button>

            <nav className="docs-nav" aria-label="Documentation pages">
              {nav.map((section) => (
                <div key={section.id} className="docs-nav-group">
                  <p className="docs-nav-heading">{section.title}</p>
                  <ul className="docs-nav-list">
                    {section.items.map((item) => {
                      const active = item.slug === page.slug;
                      return (
                        <li key={item.slug}>
                          <Link
                            href={item.href}
                            className={`docs-nav-link${active ? " is-active" : ""}`}
                            aria-current={active ? "page" : undefined}
                            onClick={() => setMobileNavOpen(false)}
                          >
                            <span>{item.shortTitle || item.title}</span>
                            {item.badge ? (
                              <span
                                className={`docs-nav-badge${
                                  item.badge === "New"
                                    ? " is-new"
                                    : item.badge === "Fastest"
                                      ? " is-accent"
                                      : ""
                                }`}
                              >
                                {item.badge}
                              </span>
                            ) : null}
                          </Link>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              ))}
            </nav>

            <div className="docs-sidebar-foot">
              <p className="docs-nav-heading">Machine-readable</p>
              <div className="docs-llms-links">
                <a href="/llms.txt" className="docs-llms-link">
                  /llms.txt
                </a>
                <a href="/llms-full.txt" className="docs-llms-link">
                  /llms-full.txt
                </a>
                <a href="/openapi.json" className="docs-llms-link">
                  /openapi.json
                </a>
              </div>
            </div>
          </div>
        </aside>

        {/* Main article */}
        <article className="docs-article">
          <header className="docs-article-head">
            <div className="docs-article-topline">
              <p className="docs-breadcrumb">
                <Link href="/docs">Docs</Link>
                <span aria-hidden="true">/</span>
                <span>{page.eyebrow}</span>
              </p>
              <div className="docs-article-actions">
                <span className="docs-reading-time">
                  <ClockIcon />
                  <span>{page.readingMinutes} min read</span>
                </span>
                <button
                  type="button"
                  className="doc-copy-btn"
                  onClick={handleCopyMarkdown}
                  data-copied={copiedPage ? "true" : undefined}
                >
                  {copiedPage ? <CheckIcon /> : <CopyIcon />}
                  <span>{copiedPage ? "Copied Markdown" : "Copy Markdown"}</span>
                </button>
              </div>
            </div>

            <div className="docs-title-row">
              <h1>{page.title}</h1>
              {page.badge ? <span className="docs-title-badge">{page.badge}</span> : null}
            </div>
            {page.description ? <p className="docs-lede">{page.description}</p> : null}
          </header>

          {page.headings.length > 0 ? (
            <details className="docs-mobile-toc">
              <summary className="docs-mobile-toc-summary">
                <ListIcon />
                <span>On this page ({page.headings.length})</span>
              </summary>
              <ul className="docs-mobile-toc-list">
                {page.headings.map((heading) => (
                  <li
                    key={heading.id}
                    className={heading.level === 3 ? "docs-toc-item-sub" : undefined}
                  >
                    <a href={`#${heading.id}`} className="docs-toc-link">
                      {heading.text}
                    </a>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}

          <hr className="docs-rule" />

          <DocsContent html={page.html} />

          <nav className="docs-pager" aria-label="Adjacent documentation pages">
            {page.prev ? (
              <Link href={page.prev.href} className="docs-pager-card">
                <span className="docs-pager-dir">
                  <ArrowLeftIcon />
                  <span>Previous</span>
                </span>
                <strong className="docs-pager-title">{page.prev.title}</strong>
              </Link>
            ) : (
              <span />
            )}
            {page.next ? (
              <Link href={page.next.href} className="docs-pager-card docs-pager-next">
                <span className="docs-pager-dir">
                  <span>Next</span>
                  <ArrowRightIcon />
                </span>
                <strong className="docs-pager-title">{page.next.title}</strong>
              </Link>
            ) : null}
          </nav>
        </article>

        {/* Right Table of Contents */}
        <aside className="docs-toc" aria-label="On this page">
          <div className="docs-toc-inner">
            <p className="docs-toc-title">On this page</p>
            {page.headings.length > 0 ? (
              <ul className="docs-toc-list">
                {page.headings.map((heading) => (
                  <li
                    key={heading.id}
                    className={heading.level === 3 ? "docs-toc-item-sub" : undefined}
                  >
                    <a
                      href={`#${heading.id}`}
                      className={`docs-toc-link${activeHeading === heading.id ? " is-active" : ""}`}
                    >
                      {heading.text}
                    </a>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="docs-toc-empty">Top of page</p>
            )}

            <div className="docs-toc-cta">
              <span className="docs-toc-cta-badge">Recommended</span>
              <p className="docs-toc-cta-title">Use a coding agent to integrate</p>
              <p className="docs-toc-cta-copy">
                Let Claude Code, Codex, Cursor, or Antigravity wire up your backend and{" "}
                <code>&lt;WormholeFrame&gt;</code> in one shot.
              </p>
              <div className="docs-toc-cta-actions">
                <Link href="/docs/agent-prompts" className="docs-toc-cta-link">
                  <span>Open AI Agent Setup</span>
                  <ArrowRightIcon />
                </Link>
                <button
                  type="button"
                  className="doc-copy-btn"
                  onClick={handleCopyLlmsUrl}
                  data-copied={copiedLlmsUrl ? "true" : undefined}
                >
                  {copiedLlmsUrl ? <CheckIcon /> : <CopyIcon />}
                  <span>
                    {copiedLlmsUrl ? "Copied /llms-full.txt URL" : "Copy /llms-full.txt URL"}
                  </span>
                </button>
              </div>
            </div>
          </div>
        </aside>
      </div>

      {/* Search modal */}
      {searchOpen ? (
        <div
          className="docs-search-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Search documentation"
          onClick={(event) => {
            if (event.target === event.currentTarget) setSearchOpen(false);
          }}
        >
          <div className="docs-search-modal" ref={searchModalRef}>
            <div className="docs-search-input-row">
              <span className="docs-search-input-icon" aria-hidden="true">
                <SearchIcon />
              </span>
              <input
                ref={searchInputRef}
                type="search"
                className="docs-search-input"
                aria-label="Search documentation"
                aria-controls="docs-search-listbox"
                aria-activedescendant={
                  searchResults[safeSelectedIndex]
                    ? `docs-search-opt-${searchResults[safeSelectedIndex].entry.slug}`
                    : undefined
                }
                placeholder="Search setup guides, API endpoints, code examples, prompts…"
                value={query}
                onChange={(event) => {
                  setQuery(event.target.value);
                  setSelectedIndex(0);
                }}
                onKeyDown={(event) => {
                  if (event.key === "ArrowDown" && searchResults.length > 0) {
                    event.preventDefault();
                    setSelectedIndex((prev) => (prev + 1) % searchResults.length);
                  } else if (event.key === "ArrowUp" && searchResults.length > 0) {
                    event.preventDefault();
                    setSelectedIndex((prev) => (prev - 1 + searchResults.length) % searchResults.length);
                  } else if (event.key === "Enter" && searchResults[safeSelectedIndex]) {
                    event.preventDefault();
                    navigateToResult(searchResults[safeSelectedIndex].entry.href);
                  }
                }}
              />
              {query ? (
                <button
                  type="button"
                  className="docs-search-clear"
                  onClick={() => {
                    setQuery("");
                    setSelectedIndex(0);
                    searchInputRef.current?.focus();
                  }}
                >
                  Clear
                </button>
              ) : null}
              <button
                type="button"
                className="docs-search-close"
                onClick={() => setSearchOpen(false)}
              >
                Esc
              </button>
            </div>

            <div className="docs-search-results" id="docs-search-listbox" role="listbox">
              {searchResults.length === 0 ? (
                <p className="docs-search-empty">No matching documentation pages for “{query}”.</p>
              ) : (
                searchResults.map(({ entry, matchedHeadings }, idx) => (
                  <button
                    key={entry.slug}
                    id={`docs-search-opt-${entry.slug}`}
                    type="button"
                    role="option"
                    aria-selected={idx === safeSelectedIndex}
                    className={`docs-search-item${idx === safeSelectedIndex ? " is-selected" : ""}`}
                    onMouseEnter={() => setSelectedIndex(idx)}
                    onClick={() => navigateToResult(entry.href)}
                  >
                    <div className="docs-search-item-head">
                      <span className="docs-search-item-section">{entry.section}</span>
                      <span className="docs-search-item-arrow" aria-hidden="true">
                        <ArrowRightIcon />
                      </span>
                    </div>
                    <strong className="docs-search-item-title">{entry.title}</strong>
                    {entry.description ? (
                      <span className="docs-search-item-desc">{entry.description}</span>
                    ) : null}
                    {matchedHeadings.length > 0 ? (
                      <span className="docs-search-item-chips">
                        {matchedHeadings.map((h) => (
                          <span key={h} className="docs-search-chip">
                            # {h}
                          </span>
                        ))}
                      </span>
                    ) : null}
                  </button>
                ))
              )}
            </div>

            <div className="docs-search-foot">
              <span className="docs-search-foot-count">
                {searchResults.length} {searchResults.length === 1 ? "page" : "pages"}
              </span>
              <div className="docs-search-foot-hints">
                <span>
                  <kbd className="docs-kbd">↑↓</kbd> Navigate
                </span>
                <span>
                  <kbd className="docs-kbd">↵</kbd> Open
                </span>
                <span>
                  <kbd className="docs-kbd">Esc</kbd> Close
                </span>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
