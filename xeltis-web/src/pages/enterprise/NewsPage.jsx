import React from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Calendar } from 'lucide-react';
import EnterpriseNav from '../../components/enterprise/EnterpriseNav';
import SEO from '../../components/SEO';

// ─── News items ───────────────────────────────────────────────────────────────
const NEWS = [
  {
    id: 'calibration-2026',
    title: 'XELTIS Advances Scientific Accuracy in Mineral Prospectivity Assessment',
    date: 'December 2026',
    category: 'Science & Methodology',
    categoryColor: 'bg-corp-blue/10 text-corp-blue-700',
    summary: 'XELTIS is conducting a systematic MCDA calibration programme to improve the scientific accuracy of the NOVA7 mineral prospectivity model. The programme has identified and addressed several spectral indicator issues including hydrox vegetation attenuation, dense-vegetation confidence penalties, and hyperarid environment thresholds — with ongoing validation against known deposit and control locations.',
    readMoreHref: '/methodology',
    featured: true,
  },
  {
    id: 'africa-workshop-2026',
    title: 'XELTIS Training Workshop Supports Natural Resources Intelligence in Africa',
    date: 'November 2026',
    category: 'Training & Capacity',
    categoryColor: 'bg-green-100 text-green-700',
    summary: 'A XELTIS-supported training workshop on natural resources intelligence, delivered in partnership with International Alert and the BEST-RDC NGO, reached more than 53 natural resources professionals. The workshop introduced satellite mineral assessment methodology, evidence classification, and responsible resource governance practices.',
    readMoreHref: '/methodology',
    featured: false,
  },
  {
    id: 'xeltis-standard-2026',
    title: 'XELTIS STANDARD: A Comprehensive Framework for Responsible Mineral Assessment',
    date: 'November 2026',
    category: 'Framework',
    categoryColor: 'bg-amber-100 text-amber-700',
    summary: 'XELTIS has published the XELTIS STANDARD — a 90-chapter framework for responsible mineral assessment covering evidence classification (E0–E5), asset maturity (AM0–AM5), reporting protocols, and scientific disclosure standards. The framework is designed to support geologists, investors, and regulatory bodies in applying consistent, transparent mineral assessment practices.',
    readMoreHref: '/methodology',
    featured: false,
  },
  {
    id: 'nova7-capabilities-2026',
    title: 'NOVA7 Platform: Expanded Intelligence Capabilities',
    date: 'October 2026',
    category: 'Product',
    categoryColor: 'bg-purple-100 text-purple-700',
    summary: 'NOVA7 has expanded its satellite intelligence capabilities with the addition of Topographic Wetness Index (TWI) derived from MERIT Hydro, ESA WorldCover 2021 land cover integration, and an enhanced feature schema supporting 24 input variables for the MCDA model. Parallel Earth Engine query optimisation has reduced warm-instance scan times to under 33 seconds at P95.',
    readMoreHref: '/nova7',
    featured: false,
  },
];

// ─── Featured card ────────────────────────────────────────────────────────────
function FeaturedCard({ item }) {
  return (
    <div className="bg-corp-navy rounded-2xl overflow-hidden shadow-lg">
      <div className="p-8 sm:p-10">
        <div className="flex flex-wrap gap-3 mb-5">
          <span className={`text-xs font-semibold px-2.5 py-1 rounded-full bg-nova7-gold/15 text-nova7-gold`}>
            {item.category}
          </span>
          <span className="inline-flex items-center gap-1.5 text-xs text-white/50">
            <Calendar className="w-3 h-3" /> {item.date}
          </span>
        </div>
        <h2 className="font-heading font-black text-2xl sm:text-3xl text-white mb-5 leading-tight">
          {item.title}
        </h2>
        <p className="text-white/70 leading-relaxed mb-8 max-w-2xl">
          {item.summary}
        </p>
        <Link
          to={item.readMoreHref}
          className="inline-flex items-center gap-2 bg-nova7-gold text-corp-navy font-bold px-6 py-3 rounded-lg hover:brightness-110 transition-all"
        >
          Read more <ArrowRight className="w-4 h-4" />
        </Link>
      </div>
    </div>
  );
}

// ─── Standard news card ───────────────────────────────────────────────────────
function NewsCard({ item }) {
  return (
    <div className="bg-white border border-corp-border rounded-2xl p-6 shadow-sm hover:shadow-md transition-shadow flex flex-col">
      <div className="flex flex-wrap gap-2 mb-4">
        <span className={`text-xs font-semibold px-2.5 py-1 rounded-full ${item.categoryColor}`}>
          {item.category}
        </span>
        <span className="inline-flex items-center gap-1.5 text-xs text-corp-muted">
          <Calendar className="w-3 h-3" /> {item.date}
        </span>
      </div>
      <h3 className="font-heading font-bold text-corp-navy text-lg mb-3 leading-snug flex-1">
        {item.title}
      </h3>
      <p className="text-corp-sub text-sm leading-relaxed mb-5">
        {item.summary}
      </p>
      <Link
        to={item.readMoreHref}
        className="inline-flex items-center gap-1.5 text-corp-blue-700 text-sm font-semibold hover:underline mt-auto"
      >
        Read more <ArrowRight className="w-3.5 h-3.5" />
      </Link>
    </div>
  );
}

// ─── Page component ───────────────────────────────────────────────────────────
export default function NewsPage() {
  const featured = NEWS.find(n => n.featured);
  const rest = NEWS.filter(n => !n.featured);

  return (
    <div className="bg-white font-body text-corp-text">
      <SEO
        canonical="/news"
        title="Newsroom"
        description="Latest news, announcements and updates from XELTIS on mineral intelligence technology, platform developments and industry partnerships."
      />
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* Hero */}
      <section className="bg-corp-navy py-20 px-6">
        <div className="max-w-editorial mx-auto">
          <span className="text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-4 block">Newsroom</span>
          <h1 className="font-heading font-black text-display text-white mb-5 leading-none max-w-3xl">
            News and Announcements from XELTIS
          </h1>
          <p className="text-xl text-white/70 max-w-2xl leading-relaxed">
            Updates on XELTIS platform development, scientific methodology, training programmes, and
            natural resources intelligence initiatives.
          </p>
        </div>
      </section>

      {/* News content */}
      <section className="py-20 px-6 bg-corp-off">
        <div className="max-w-editorial mx-auto space-y-10">
          {/* Featured */}
          {featured && <FeaturedCard item={featured} />}

          {/* Grid of remaining items */}
          <div className="grid md:grid-cols-3 gap-6">
            {rest.map(item => (
              <NewsCard key={item.id} item={item} />
            ))}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="py-16 px-6 bg-white border-t border-corp-border">
        <div className="max-w-editorial mx-auto flex flex-col sm:flex-row sm:items-center sm:justify-between gap-6">
          <div>
            <h2 className="font-heading font-bold text-corp-navy text-h3 mb-2">Stay current with XELTIS</h2>
            <p className="text-corp-sub">Contact us to discuss collaboration, media enquiries, or partnership opportunities.</p>
          </div>
          <div className="flex flex-col sm:flex-row gap-3 shrink-0">
            <Link
              to="/demo"
              className="inline-flex items-center gap-2 bg-corp-navy text-white font-semibold px-6 py-3 rounded-lg hover:bg-corp-navy/90 transition-colors"
            >
              Contact XELTIS <ArrowRight className="w-4 h-4" />
            </Link>
            <Link
              to="/methodology"
              className="inline-flex items-center gap-2 border border-corp-border text-corp-navy font-semibold px-6 py-3 rounded-lg hover:border-corp-blue transition-colors"
            >
              Our Methodology
            </Link>
          </div>
        </div>
      </section>

      <div className="bg-corp-off border-t border-corp-border px-6 py-6 text-center">
        <Link to="/" className="text-sm text-corp-muted hover:text-corp-blue-700 transition-colors">← Back to XELTIS</Link>
      </div>
    </div>
  );
}
