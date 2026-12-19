import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { X, Menu, ChevronDown, Search, ArrowRight, ExternalLink } from 'lucide-react';

// ─── Navigation data ────────────────────────────────────────────────────────

const NAV = [
  {
    id: 'products',
    label: 'Products',
    columns: [
      {
        heading: 'Flagship Platform',
        links: [
          { name: 'NOVA7 Overview',          desc: 'Integrated mineral intelligence platform',      href: '/nova7' },
          { name: 'Mineral Assessment',       desc: 'Prospectivity and assessment workflows',       href: '/nova7/assessment' },
          { name: 'Enterprise Solutions',     desc: 'Scale for institutional operations',           href: '/nova7/enterprise' },
        ],
      },
      {
        heading: 'Intelligence & AI',
        links: [
          { name: 'XELTIS AI',               desc: 'AI-powered resources analysis',               href: '/xeltis-ai' },
          { name: 'XELTIS GeoAI',            desc: 'Geospatial intelligence and analytics',        href: '/geo-ai' },
          { name: 'Satellite Mapping',        desc: 'Earth observation and monitoring',             href: '/satellite-mapping' },
        ],
      },
      {
        heading: 'Assessment & Reporting',
        links: [
          { name: 'XELTIS STANDARD',         desc: 'Comprehensive mineral assessment framework',   href: '/xeltis-standard' },
          { name: 'JORC Reporting Support',   desc: 'Structured documentation workflows',          href: '/jorc-reporting' },
          { name: 'NI 43-101 Support',        desc: 'Canadian reporting workflows',                href: '/ni43101' },
          { name: 'Evidence Chain',           desc: 'Traceable assessment records',                href: '/chain' },
        ],
      },
      {
        heading: 'Connected Technologies',
        links: [
          { name: 'Field Intelligence',       desc: 'Connected field data management',             href: '/field' },
          { name: 'Digital Twins',            desc: 'Spatial data visualisation',                  href: '/twin' },
          { name: 'XELTIS Marketplace',       desc: 'Mineral assets and opportunities',            href: '/marketplace' },
          { name: 'Device Dashboard',         desc: 'Instrument connectivity',                     href: '/devices' },
        ],
      },
    ],
    featured: {
      tag: 'Flagship Platform',
      title: 'NOVA7',
      desc: 'Connecting exploration intelligence, geospatial analysis and professional assessment workflows in one integrated platform.',
      href: '/nova7',
      cta: 'Explore NOVA7',
    },
    bottomLinks: [
      { name: 'All Products', href: '/products' },
      { name: 'Pricing & Plans', href: '/pricing' },
      { name: 'Request a Demo', href: '/demo' },
    ],
  },
  {
    id: 'capabilities',
    label: 'Capabilities',
    columns: [
      {
        heading: 'Exploration & Geology',
        links: [
          { name: 'Mineral Prospectivity',    href: '/mineral-exploration' },
          { name: 'Geological Intelligence',  href: '/mineral-exploration' },
          { name: 'Geospatial Analysis',      href: '/satellite-mapping' },
          { name: 'Earth Observation',        href: '/satellite-mapping' },
        ],
      },
      {
        heading: 'Field & Operations',
        links: [
          { name: 'Field Data Collection',    href: '/field' },
          { name: 'Instrument Integration',   href: '/devices' },
          { name: 'Digital Twin Visualisation', href: '/twin' },
          { name: 'Stockpile Monitoring',     href: '/stockpile' },
        ],
      },
      {
        heading: 'Intelligence & Analytics',
        links: [
          { name: 'Artificial Intelligence',  href: '/xeltis-ai' },
          { name: 'GeoAI Analytics',          href: '/geo-ai' },
          { name: 'Investment Intelligence',  href: '/investment' },
          { name: 'Carbon & Climate',         href: '/carbon' },
        ],
      },
      {
        heading: 'Governance & Responsibility',
        links: [
          { name: 'Evidence Integrity',       href: '/chain' },
          { name: 'Environmental Intelligence', href: '/satellite-mapping' },
          { name: 'Responsible Sourcing',     href: '/xeltis-standard' },
          { name: 'Land Intelligence',        href: '/land-intel' },
        ],
      },
    ],
  },
  {
    id: 'industries',
    label: 'Industries',
    columns: [
      {
        heading: 'Natural Resources',
        links: [
          { name: 'Mining & Exploration',            href: '/industries/mining',                desc: 'Prospectivity, target generation and reporting' },
          { name: 'Critical Minerals',               href: '/industries/critical-minerals',     desc: 'Strategic mineral identification at national scale' },
          { name: 'Mineral Processing',              href: '/industries/processing',            desc: 'Ore characterisation and stockpile monitoring' },
          { name: 'Artisanal & Small-Scale Mining',  href: '/industries/asm',                  desc: 'Formalisation, traceability and community tools' },
        ],
      },
      {
        heading: 'Finance & Investment',
        links: [
          { name: 'Investment & Finance',            href: '/industries/investment',            desc: 'Asset due diligence and portfolio screening' },
          { name: 'Mineral Asset Due Diligence',     href: '/industries/due-diligence',         desc: 'Independent satellite verification before commitment' },
          { name: 'Commodity Intelligence',          href: '/industries/commodities',           desc: 'Live pricing integrated with prospectivity data' },
        ],
      },
      {
        heading: 'Government & Research',
        links: [
          { name: 'Government & Institutions',       href: '/industries/government',            desc: 'Policy, licensing and national resource intelligence' },
          { name: 'International Development',       href: '/industries/development',           desc: 'Mineral intelligence for responsible development' },
          { name: 'Research & Education',            href: '/industries/research',              desc: 'Open methodology and capacity development' },
        ],
      },
      {
        heading: 'Sustainability',
        links: [
          { name: 'Environmental Management',        href: '/industries/environment',           desc: 'Land cover, climate and ESG-aware assessment' },
          { name: 'Responsible Sourcing',            href: '/industries/responsible-sourcing',  desc: 'Supply chain traceability and due diligence' },
          { name: 'Energy Transition',               href: '/industries/energy',               desc: 'Critical metals for clean energy infrastructure' },
        ],
      },
    ],
  },
  {
    id: 'resources',
    label: 'Resources',
    columns: [
      {
        heading: 'Learn',
        links: [
          { name: 'Customer Stories & Impact',     href: '/stories',      desc: 'International Alert × XELTIS and programme outcomes' },
          { name: 'Scientific Methodology',        href: '/methodology',  desc: 'MCDA, evidence classification, calibration' },
          { name: 'Research & Publications',       href: '/research' },
          { name: 'Application Scenarios',         href: '/scenarios' },
        ],
      },
      {
        heading: 'Engage',
        links: [
          { name: 'Events & Webinars',             href: '/events' },
          { name: 'Professional Training',         href: '/training' },
          { name: 'Video Demonstrations',          href: '/demos' },
          { name: 'Frequently Asked Questions',    href: '/faq' },
        ],
      },
      {
        heading: 'Developer',
        links: [
          { name: 'Documentation',                 href: '/docs' },
          { name: 'Release Notes',                 href: '/releases' },
          { name: 'Glossary',                      href: '/glossary' },
          { name: 'Community',                     href: '/community' },
        ],
      },
    ],
  },
  {
    id: 'support',
    label: 'Support & Services',
    columns: [
      {
        heading: 'Professional Services',
        links: [
          { name: 'Enterprise Consulting',         href: '/services/consulting' },
          { name: 'Mineral Intelligence Services', href: '/services/intelligence' },
          { name: 'Reporting Support',             href: '/services/reporting' },
          { name: 'Capacity Development',          href: '/training' },
        ],
      },
      {
        heading: 'Technical Support',
        links: [
          { name: 'Customer Support',              href: '/support' },
          { name: 'Developer Documentation',       href: '/docs' },
          { name: 'Technical Assessment Support',  href: '/services/technical' },
          { name: 'Contact Sales',                 href: '/contact-sales' },
        ],
      },
    ],
  },
  {
    id: 'about',
    label: 'About',
    columns: [
      {
        heading: 'Company',
        links: [
          { name: 'About XELTIS',                  href: '/about' },
          { name: 'Founder — Sapiens Ndatabaye',   href: '/founder' },
          { name: 'Mission & Vision',              href: '/about/mission' },
          { name: 'Research & Innovation',         href: '/about/research' },
          { name: 'Scientific Integrity',          href: '/methodology' },
          { name: 'Responsible Development',       href: '/about/responsibility' },
        ],
      },
      {
        heading: 'Connect',
        links: [
          { name: 'Newsroom',                      href: '/news' },
          { name: 'Events',                        href: '/events' },
          { name: 'Careers',                       href: '/careers' },
          { name: 'Partnerships',                  href: '/about/partnerships' },
          { name: 'Become a Representative',       href: '/representative/apply' },
          { name: 'Contact',                       href: '/contact' },
          { name: 'Legal & Compliance',            href: '/legal' },
        ],
      },
    ],
  },
];

// ─── Mega Menu panel ─────────────────────────────────────────────────────────

function MegaMenu({ item, onClose }) {
  return (
    <div
      role="region"
      aria-label={`${item.label} menu`}
      className="absolute top-full left-0 right-0 z-50 bg-white border-t border-gray-200 shadow-2xl"
    >
      <div className="max-w-editorial mx-auto px-6 py-8">
        <div className={`grid gap-8 ${item.featured ? 'grid-cols-5' : 'grid-cols-4'}`}>

          {/* Content columns */}
          <div className={`${item.featured ? 'col-span-4' : 'col-span-4'} grid grid-cols-${item.columns.length <= 3 ? item.columns.length : 4} gap-6`}>
            {item.columns.map((col) => (
              <div key={col.heading}>
                <h3 className="text-xs font-semibold uppercase tracking-widest text-corp-muted mb-3 pb-2 border-b border-gray-100">
                  {col.heading}
                </h3>
                <ul className="space-y-1">
                  {col.links.map((link) => (
                    <li key={link.name}>
                      <Link
                        to={link.href}
                        onClick={onClose}
                        className="group block py-1.5"
                      >
                        <span className="text-sm font-medium text-corp-text group-hover:text-corp-blue-700 transition-colors leading-tight block">
                          {link.name}
                        </span>
                        {link.desc && (
                          <span className="text-xs text-corp-muted leading-snug block mt-0.5">
                            {link.desc}
                          </span>
                        )}
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>

          {/* Featured panel */}
          {item.featured && (
            <div className="col-span-1 bg-corp-off rounded-xl p-5 flex flex-col justify-between border border-corp-border">
              <div>
                <span className="text-xs font-semibold uppercase tracking-wider text-corp-blue-700">
                  {item.featured.tag}
                </span>
                <h3 className="font-heading font-black text-2xl text-corp-navy mt-1 mb-2">
                  {item.featured.title}
                </h3>
                <p className="text-sm text-corp-sub leading-relaxed">
                  {item.featured.desc}
                </p>
              </div>
              <Link
                to={item.featured.href}
                onClick={onClose}
                className="mt-4 inline-flex items-center gap-1.5 text-sm font-semibold text-corp-blue-700 hover:gap-2.5 transition-all"
              >
                {item.featured.cta} <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          )}
        </div>

        {/* Bottom links */}
        {item.bottomLinks && (
          <div className="mt-6 pt-5 border-t border-gray-100 flex items-center gap-6">
            {item.bottomLinks.map((link) => (
              <Link
                key={link.name}
                to={link.href}
                onClick={onClose}
                className="text-sm font-medium text-corp-blue-700 hover:underline flex items-center gap-1"
              >
                {link.name} <ArrowRight className="w-3 h-3" />
              </Link>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

// ─── Mobile nav item ──────────────────────────────────────────────────────────

function MobileNavSection({ item, onClose }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-b border-white/10">
      <button
        onClick={() => setOpen(!open)}
        className="w-full flex items-center justify-between px-5 py-4 text-white font-medium text-base"
        aria-expanded={open}
      >
        {item.label}
        <ChevronDown className={`w-4 h-4 transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && (
        <div className="pb-4 px-5 space-y-5">
          {item.columns.map((col) => (
            <div key={col.heading}>
              <p className="text-xs font-semibold uppercase tracking-wider text-nova7-gold/60 mb-2">
                {col.heading}
              </p>
              <ul className="space-y-2">
                {col.links.map((link) => (
                  <li key={link.name}>
                    <Link
                      to={link.href}
                      onClick={onClose}
                      className="text-sm text-white/80 hover:text-nova7-gold transition-colors block py-0.5"
                    >
                      {link.name}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ─── Main EnterpriseNav ───────────────────────────────────────────────────────

export default function EnterpriseNav({ transparent = false, announcement = null }) {
  const [activeMenu, setActiveMenu]       = useState(null);
  const [mobileOpen, setMobileOpen]       = useState(false);
  const [scrolled, setScrolled]           = useState(false);
  const [announcementDismissed, setDismissed] = useState(false);
  const [searchOpen, setSearchOpen]       = useState(false);
  const [searchQuery, setSearchQuery]     = useState('');
  const navRef  = useRef(null);
  const timerRef = useRef(null);
  const navigate = useNavigate();

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 10);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  // Keyboard: Escape closes menus
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') {
        setActiveMenu(null);
        setMobileOpen(false);
        setSearchOpen(false);
      }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);

  // Click outside closes mega menu
  useEffect(() => {
    const onClick = (e) => {
      if (navRef.current && !navRef.current.contains(e.target)) {
        setActiveMenu(null);
      }
    };
    document.addEventListener('mousedown', onClick);
    return () => document.removeEventListener('mousedown', onClick);
  }, []);

  const handleMenuEnter = useCallback((id) => {
    clearTimeout(timerRef.current);
    setActiveMenu(id);
  }, []);

  const handleMenuLeave = useCallback(() => {
    timerRef.current = setTimeout(() => setActiveMenu(null), 150);
  }, []);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    if (searchQuery.trim()) {
      navigate(`/search?q=${encodeURIComponent(searchQuery.trim())}`);
      setSearchOpen(false);
      setSearchQuery('');
    }
  };

  const navBg = transparent && !scrolled && !activeMenu
    ? 'bg-transparent'
    : 'bg-corp-navy';

  return (
    <header className="relative z-40" ref={navRef}>
      {/* Announcement banner */}
      {announcement && !announcementDismissed && (
        <div className="bg-corp-blue-700 text-white text-sm text-center px-6 py-2.5 flex items-center justify-center gap-4 relative">
          <span>{announcement.text}</span>
          {announcement.href && (
            <a href={announcement.href} className="font-semibold underline hover:no-underline whitespace-nowrap">
              {announcement.cta || 'Learn more'} →
            </a>
          )}
          <button
            onClick={() => setDismissed(true)}
            aria-label="Dismiss announcement"
            className="absolute right-4 top-1/2 -translate-y-1/2 p-1 hover:opacity-70"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Main nav bar */}
      <nav
        className={`${navBg} transition-colors duration-200 ${scrolled ? 'shadow-lg' : ''}`}
        aria-label="Main navigation"
      >
        <div className="max-w-editorial mx-auto px-6 h-[72px] flex items-center justify-between gap-6">

          {/* Logo */}
          <Link to="/" className="flex-shrink-0 flex items-center" aria-label="XELTIS home">
            <img
              src="/xeltis-logo.png"
              alt="XELTIS"
              className="h-9 w-auto"
              style={{ filter: 'brightness(0) invert(1)' }}
            />
          </Link>

          {/* Desktop nav links */}
          <ul className="hidden lg:flex items-center gap-1 flex-1 mx-4" role="menubar">
            {NAV.map((item) => (
              <li key={item.id} role="none">
                <button
                  role="menuitem"
                  aria-haspopup="true"
                  aria-expanded={activeMenu === item.id}
                  onMouseEnter={() => handleMenuEnter(item.id)}
                  onMouseLeave={handleMenuLeave}
                  onClick={() => setActiveMenu(activeMenu === item.id ? null : item.id)}
                  className={`flex items-center gap-1 px-3 py-2 rounded text-sm font-medium transition-colors whitespace-nowrap
                    ${activeMenu === item.id
                      ? 'text-nova7-gold bg-white/5'
                      : 'text-white/85 hover:text-white hover:bg-white/5'
                    }`}
                >
                  {item.label}
                  <ChevronDown className={`w-3.5 h-3.5 transition-transform duration-200 ${activeMenu === item.id ? 'rotate-180' : ''}`} />
                </button>
              </li>
            ))}
          </ul>

          {/* Desktop actions */}
          <div className="hidden lg:flex items-center gap-2 flex-shrink-0">
            <button
              onClick={() => setSearchOpen(!searchOpen)}
              aria-label="Search"
              className="p-2 text-white/70 hover:text-white transition-colors rounded"
            >
              <Search className="w-4.5 h-4.5" />
            </button>

            <Link
              to="/login"
              className="px-4 py-2 text-sm font-medium text-white/85 hover:text-white transition-colors rounded"
            >
              Sign In
            </Link>

            <Link
              to="/demo"
              className="px-5 py-2 bg-nova7-gold text-corp-navy text-sm font-semibold rounded hover:brightness-110 transition-all whitespace-nowrap"
            >
              Request a Demo
            </Link>
          </div>

          {/* Mobile hamburger */}
          <button
            onClick={() => setMobileOpen(!mobileOpen)}
            aria-label={mobileOpen ? 'Close menu' : 'Open menu'}
            aria-expanded={mobileOpen}
            className="lg:hidden p-2 text-white rounded"
          >
            {mobileOpen ? <X className="w-6 h-6" /> : <Menu className="w-6 h-6" />}
          </button>
        </div>

        {/* Search bar */}
        {searchOpen && (
          <div className="border-t border-white/10 bg-corp-navy-800 px-6 py-4">
            <form onSubmit={handleSearchSubmit} className="max-w-2xl mx-auto flex gap-3">
              <div className="flex-1 relative">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" />
                <input
                  autoFocus
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search products, capabilities, industries…"
                  className="w-full bg-white/10 border border-white/20 text-white placeholder-gray-400 rounded-lg pl-10 pr-4 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-nova7-gold"
                />
              </div>
              <button
                type="submit"
                className="px-5 py-2.5 bg-nova7-gold text-corp-navy text-sm font-semibold rounded-lg hover:brightness-110"
              >
                Search
              </button>
            </form>
          </div>
        )}

        {/* Mega menu panels */}
        {NAV.map((item) => (
          activeMenu === item.id && (
            <div
              key={item.id}
              onMouseEnter={() => handleMenuEnter(item.id)}
              onMouseLeave={handleMenuLeave}
            >
              <MegaMenu item={item} onClose={() => setActiveMenu(null)} />
            </div>
          )
        ))}
      </nav>

      {/* Mobile menu drawer */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex flex-col bg-corp-navy overflow-y-auto">
          {/* Mobile header */}
          <div className="flex items-center justify-between px-5 h-[72px] flex-shrink-0 border-b border-white/10">
            <Link to="/" onClick={() => setMobileOpen(false)} aria-label="XELTIS home">
              <img
                src="/xeltis-logo.png"
                alt="XELTIS"
                className="h-8 w-auto"
                style={{ filter: 'brightness(0) invert(1)' }}
              />
            </Link>
            <button
              onClick={() => setMobileOpen(false)}
              aria-label="Close menu"
              className="p-2 text-white"
            >
              <X className="w-6 h-6" />
            </button>
          </div>

          {/* Mobile search */}
          <div className="px-5 py-4 border-b border-white/10">
            <form onSubmit={handleSearchSubmit} className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search…"
                className="w-full bg-white/10 border border-white/20 text-white placeholder-gray-400 rounded-lg pl-10 pr-4 py-2.5 text-sm"
              />
            </form>
          </div>

          {/* Mobile nav sections */}
          <div className="flex-1 overflow-y-auto">
            {NAV.map((item) => (
              <MobileNavSection
                key={item.id}
                item={item}
                onClose={() => setMobileOpen(false)}
              />
            ))}
          </div>

          {/* Mobile CTA bar */}
          <div className="flex-shrink-0 p-5 border-t border-white/10 flex flex-col gap-3">
            <Link
              to="/demo"
              onClick={() => setMobileOpen(false)}
              className="w-full text-center px-5 py-3 bg-nova7-gold text-corp-navy text-sm font-bold rounded-lg"
            >
              Request a Demo
            </Link>
            <Link
              to="/login"
              onClick={() => setMobileOpen(false)}
              className="w-full text-center px-5 py-3 border border-white/30 text-white text-sm font-medium rounded-lg"
            >
              Sign In
            </Link>
          </div>
        </div>
      )}
    </header>
  );
}
