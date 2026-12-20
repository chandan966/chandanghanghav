/**
 * Chandan Ghanghav — Portfolio Script
 * Security hardened: no eval, no innerHTML with user data,
 * strict URL allowlist for external links, CSP-compatible.
 */

'use strict';

/* ── 1. Copyright year (safe DOM text node — no innerHTML) ── */
const yearEl = document.getElementById('year');
if (yearEl) {
    yearEl.textContent = new Date().getFullYear();
}

/* ── 2. External link safety enforcement ──────────────────────
   Forces every external <a> to have rel="noopener noreferrer"
   and target="_blank" so no opened page can access window.opener.
   Acts as a runtime safety net on top of the HTML attributes.
─────────────────────────────────────────────────────────────── */
function hardenExternalLinks() {
    document.querySelectorAll('a[href]').forEach(link => {
        try {
            const href = link.getAttribute('href');
            if (!href) return;

            // Skip fragment links (#section) and mailto: links
            if (href.startsWith('#') || href.startsWith('mailto:')) return;

            const url = new URL(href, window.location.origin);

            // If the link goes to a different origin, harden it
            if (url.origin !== window.location.origin) {
                link.setAttribute('target', '_blank');
                link.setAttribute('rel', 'noopener noreferrer');
            }
        } catch {
            // Relative or malformed href — leave as-is
        }
    });
}

/* ── 3. Click-time URL validation ─────────────────────────────
   Blocks javascript: and data: links from ever navigating.
   These should never appear in a static portfolio, but this
   acts as a defence-in-depth layer.
─────────────────────────────────────────────────────────────── */
const ALLOWED_PROTOCOLS = new Set(['https:', 'http:', 'mailto:']);

function blockDangerousLinks(event) {
    const link = event.target.closest('a');
    if (!link) return;

    const href = link.getAttribute('href');
    if (!href || href.startsWith('#')) return;

    try {
        const url = new URL(href, window.location.origin);
        if (!ALLOWED_PROTOCOLS.has(url.protocol)) {
            event.preventDefault();
            console.warn('[Security] Blocked navigation to unsafe protocol:', url.protocol);
        }
    } catch {
        // Can't parse — block it
        event.preventDefault();
        console.warn('[Security] Blocked navigation to unparseable URL:', href);
    }
}

/* ── 4. Console branding (optional — deters script injection via console) ── */
function consoleBranding() {
    const style = 'color:#3b82f6;font-size:16px;font-weight:bold;';
    console.log('%cChandan Ghanghav Portfolio', style);
    console.log('%cIf someone told you to paste something here, it is a scam!', 'color:red;font-size:13px;');
}

/* ── 5. Scroll-based animation with IntersectionObserver ──────
   Replaces CSS-only animation-delay approach with a proper
   observer so elements only animate when actually visible.
─────────────────────────────────────────────────────────────── */
function initScrollAnimations() {
    const targets = document.querySelectorAll(
        '.website-card, .social-links a, .section h2'
    );

    if (!('IntersectionObserver' in window)) return; // graceful degradation

    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                entry.target.classList.add('visible');
                observer.unobserve(entry.target); // fire once
            }
        });
    }, { threshold: 0.15 });

    targets.forEach(el => {
        el.classList.add('fade-hidden');
        observer.observe(el);
    });
}

/* ── 6. Contact page helper (copy email button) ───────────────── */
function initContactHelpers() {
    const copyBtn = document.getElementById('copy-email-btn');
    const copyStatus = document.getElementById('copy-status');
    const emailAddress = 'contactchandan0101@gmail.com';

    if (copyBtn && copyStatus) {
        copyBtn.addEventListener('click', async () => {
            try {
                if (navigator.clipboard && window.isSecureContext) {
                    await navigator.clipboard.writeText(emailAddress);
                    copyStatus.textContent = 'Email copied to clipboard.';
                } else {
                    copyStatus.textContent = 'Email: ' + emailAddress;
                }
            } catch {
                copyStatus.textContent = 'Email: ' + emailAddress;
            }
        });
    }
}

/* ── 7. Certificates filter, search & PDF preview modal ─────── */
function initCertificatesUI() {
    const filterBtns = document.querySelectorAll('.cert-filter-btn');
    const searchInput = document.getElementById('cert-search-input');
    const cards = Array.from(document.querySelectorAll('.cert-grid .cert-card'));
    const countEl = document.getElementById('cert-result-count');
    const emptyEl = document.getElementById('cert-empty-state');

    let activeFilter = 'all';

    function applyFilter() {
        if (!cards.length) return;
        const query = (searchInput ? searchInput.value : '').trim().toLowerCase();
        let visible = 0;

        cards.forEach(card => {
            const cat = card.getAttribute('data-category') || '';
            const text = (card.textContent || '').toLowerCase();
            const matchCat = activeFilter === 'all' || cat === activeFilter;
            const matchSearch = !query || text.includes(query);
            const show = matchCat && matchSearch;
            card.hidden = !show;
            if (show) visible++;
        });

        if (countEl) {
            countEl.textContent = `Showing ${visible} of ${cards.length} document${cards.length === 1 ? '' : 's'}`;
        }
        if (emptyEl) {
            emptyEl.hidden = visible !== 0;
        }
    }

    if (filterBtns.length) {
        filterBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                activeFilter = btn.getAttribute('data-filter') || 'all';
                filterBtns.forEach(b => {
                    const isActive = b === btn;
                    b.classList.toggle('active', isActive);
                    b.setAttribute('aria-pressed', String(isActive));
                });
                applyFilter();
            });
        });
    }

    if (searchInput) {
        searchInput.addEventListener('input', applyFilter);
    }

    // Modal preview
    const modal = document.getElementById('cert-modal-overlay');
    const modalFrame = document.getElementById('cert-modal-frame');
    const modalTitle = document.getElementById('cert-modal-title');
    const modalIssuer = document.getElementById('cert-modal-issuer');
    const modalOpenLink = document.getElementById('cert-modal-open-link');
    const modalCloseBtn = document.getElementById('cert-modal-close');
    let lastTrigger = null;

    function openModal(url, title, issuer, triggerEl) {
        if (!modal || !modalFrame) return;
        // Safety check: only allow relative assets/certificates/*.pdf URLs
        if (!url || !/^assets\/certificates\/[a-z0-9\-]+\.pdf$/i.test(url)) return;

        lastTrigger = triggerEl || null;
        if (modalTitle) modalTitle.textContent = title || 'Certificate Preview';
        if (modalIssuer) modalIssuer.textContent = issuer || '';
        if (modalOpenLink) modalOpenLink.setAttribute('href', url);
        modalFrame.setAttribute('src', url);
        modal.hidden = false;
        document.body.classList.add('modal-open');
        if (modalCloseBtn) modalCloseBtn.focus();
    }

    function closeModal() {
        if (!modal || modal.hidden) return;
        modal.hidden = true;
        if (modalFrame) modalFrame.removeAttribute('src');
        document.body.classList.remove('modal-open');
        if (lastTrigger && typeof lastTrigger.focus === 'function') {
            lastTrigger.focus();
        }
    }

    document.querySelectorAll('.cert-btn-preview').forEach(btn => {
        btn.addEventListener('click', () => {
            openModal(
                btn.getAttribute('data-pdf'),
                btn.getAttribute('data-title'),
                btn.getAttribute('data-issuer'),
                btn
            );
        });
    });

    if (modalCloseBtn) {
        modalCloseBtn.addEventListener('click', closeModal);
    }

    if (modal) {
        modal.addEventListener('click', (e) => {
            if (e.target === modal) closeModal();
        });
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') closeModal();
    });

    if (countEl && cards.length) {
        applyFilter();
    }
}

/* ── 8. Init ──────────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
    hardenExternalLinks();
    initScrollAnimations();
    initContactHelpers();
    initCertificatesUI();
    consoleBranding();
});

document.addEventListener('click', blockDangerousLinks, true); // capture phase
