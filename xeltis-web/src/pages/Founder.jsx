import React from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight, Globe2, Satellite, Brain, Shield, Users, Mail, Linkedin,
  Award, GraduationCap, MapPin, Star, Mic, BookOpen, Zap,
} from 'lucide-react';
import EnterpriseNav from '../components/enterprise/EnterpriseNav';
import SEO from '../components/SEO';

const TIMELINE = [
  {
    year: '2008–2020',
    event: 'Humanitarian Intelligence — 130+ Countries',
    detail: 'Over 12 years, Sapiens deployed geospatial intelligence in humanitarian response across 24 African countries for UN OCHA, the World Bank, WFP and USAID — mapping displacement, infrastructure damage, disease outbreak corridors and natural resource access in active conflict zones. This field experience across 130+ countries built the technical foundation and design philosophy that shapes XELTIS today.',
  },
  {
    year: '2021',
    event: 'Nyiragongo Eruption Response — DRC',
    detail: 'Led rapid-response geospatial mapping during the Mount Nyiragongo volcanic eruption in eastern DRC — one of the most dangerous volcanoes in the world. Real-time satellite analysis supported evacuation route planning, infrastructure damage assessment and humanitarian access coordination across North Kivu province.',
  },
  {
    year: '2020–2022',
    event: 'Mineral Intelligence Research & NOVA7 Origins',
    detail: 'Began developing spectral band analysis methodologies for mineral prospectivity assessment using open satellite data, motivated by the lack of accessible tools for African exploration professionals. The first version of the NOVA7 AI engine combined Google Earth Engine, spectral indices, SAR data and MCDA scoring into a single scan workflow.',
  },
  {
    year: '2022',
    event: 'DRC Mineral Mapping Mission',
    detail: '200 km² assessed across Katanga, Maniema and South Kivu — producing the first AI-assisted mineral prospectivity assessments for the region using open Sentinel-2, Sentinel-1 and SRTM data. Validated against known mineralised zones in the Central African Copperbelt.',
  },
  {
    year: '2023',
    event: 'MozGIS & International Expansion',
    detail: 'Launched MozGIS — delivering satellite intelligence for mining in Cabo Delgado, agriculture in Zambezia and flood risk in Sofala, Mozambique. Expanded partnerships with International Alert and regional NGOs. Presented at Esri User Conference as a spatial data science practitioner.',
  },
  {
    year: '2024',
    event: 'XELTIS Ltd Incorporated — UNGA79 Speaker',
    detail: 'Formally incorporated XELTIS Ltd in the United Kingdom. Launched the XELTIS STANDARD — a 90-chapter regulatory assessment framework with JORC 2012 and NI 43-101 report generation. Selected as a speaker at the United Nations General Assembly 79th Session (UNGA79) on the role of AI and geospatial technology in sustainable resource governance.',
  },
  {
    year: '2025',
    event: 'NSIP GeoTrace · $756K Delivered · Geospatial World Rising Stars',
    detail: 'NSIP GeoTrace programme advances NOVA7 from TRL 3 to TRL 4, targeting £5M in UK contracts. $756K in contracts delivered across active programmes. 28 mining professionals trained and certified. 100% client recommendation rate. Named among the Geospatial World 50 Rising Stars 2025 and Top 20 Dynamic CEOs of Canada.',
  },
  {
    year: '2026',
    event: 'Mining Indaba Top 10 Champion · Scientific Calibration Launch',
    detail: 'Recognised among the Top 10 Champions at the Investing in African Mining Indaba in Cape Town — Africa\'s largest mining investment conference. Received Mining Indaba Community Voices Award. Launched the XELTIS scientific calibration programme with open MCDA validation, ML model development and feature schema v2.1.',
  },
];

const CREDENTIALS = [
  {
    icon: GraduationCap,
    category: 'Education',
    items: [
      'PhD — Digital & Analytical Sciences, Paris-Lodron University Salzburg',
      '2× Masters degrees — Geospatial Intelligence & Information Systems',
      'BA Geography — Foundation in physical geography and spatial analysis',
      'Esri Spatial Data Science Certificate — MOOC · 2023',
    ],
  },
  {
    icon: Globe2,
    category: 'Field Operations',
    items: [
      '15+ years · 130+ countries · Operational deployment',
      'UN OCHA — Humanitarian geospatial intelligence, 24 African countries',
      'World Bank — Natural resource assessment and infrastructure mapping',
      'WFP & USAID — Food security and livelihood monitoring',
      'ESA CLIMB Project — Earth observation for climate-linked applications',
    ],
  },
  {
    icon: Mic,
    category: 'Speaking & Recognition',
    items: [
      'UNGA79 — United Nations General Assembly 79th Session speaker',
      'Esri User Conference — Spatial data science speaker',
      'UNFCCC Champion — Climate and responsible resource governance',
      'Geospatial World 50 Rising Stars 2025',
      'Top 20 Dynamic CEOs of Canada — Innovation & leadership',
      'Mining Indaba 2026 Community Voices Award — Cape Town',
      'Rising Star 2024 — People Matters',
    ],
  },
];

const FOCUS_AREAS = [
  { icon: Satellite, title: 'Earth Observation', desc: 'Multi-spectral and SAR satellite data analysis for geological and mineral prospectivity assessment across any geography.' },
  { icon: Brain,     title: 'AI & Machine Learning', desc: 'Spectral index computation, MCDA scoring, and ML models trained on African geological ground truth data.' },
  { icon: Globe2,    title: 'African Resources', desc: 'Deep focus on Sub-Saharan Africa — where mineral wealth and technology access gaps intersect most urgently.' },
  { icon: Shield,    title: 'Responsible Development', desc: 'Technology designed to support transparent, evidence-based and environmentally responsible resource governance.' },
  { icon: Users,     title: 'Capacity Building', desc: 'Training programmes for geologists, government officials and investment professionals across the continent.' },
  { icon: BookOpen,  title: 'Scientific Rigour', desc: 'Open methodology, published model limitations and evidence classification framework underpinning every XELTIS output.' },
];

export default function Founder() {
  return (
    <div className="bg-white font-body text-corp-text">
      <SEO
        canonical="/founder"
        title="Sapiens Ndatabaye — Founder & CEO, XELTIS International | AI Mineral Intelligence"
        description="Dr. Sapiens Ndatabaye: PhD (Digital & Analytical Sciences, Paris-Lodron University Salzburg), 15+ years across 130+ countries with UN OCHA, World Bank, WFP and USAID. Geospatial World 50 Rising Stars 2025, UNGA79 speaker, UNFCCC Champion, Mining Indaba 2026 Top 10 Champion. Founder & CEO of XELTIS International Ltd."
        ogImage="/sapiens-portrait.jpg"
        keywords="Sapiens Ndatabaye, XELTIS founder, XELTIS CEO, mineral intelligence founder, AI mining Africa founder, Geospatial World Rising Stars 2025, Mining Indaba 2026 champion, UNGA79 speaker, UNFCCC champion, humanitarian geospatial intelligence, UN OCHA geospatial, World Bank mineral intelligence, earth observation Africa, Sapiens Ndatabaye XELTIS, NOVA7 founder, mineral AI entrepreneur Africa, geospatial rising star Africa, PhD digital analytical sciences, Paris-Lodron University, XELTIS International founder, mining technology leader Africa, satellite intelligence Africa"
      />
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* ── HERO ─────────────────────────────────────────────────────────────── */}
      <section className="bg-corp-navy py-24 px-6" aria-labelledby="founder-hero-h">
        <div className="max-w-editorial mx-auto grid grid-cols-1 lg:grid-cols-2 gap-16 items-center">
          <div>
            <span className="inline-block text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-4">Founder & CEO — XELTIS International Ltd</span>
            <h1 id="founder-hero-h" className="font-heading font-black text-display text-white mb-4 leading-none">
              Sapiens<br />Ndatabaye
            </h1>
            <p className="text-base text-nova7-gold/80 font-medium mb-6">
              Doctor of Digital & Analytical Sciences · Earth Observation Scientist · Humanitarian Intelligence Veteran
            </p>
            <p className="text-xl text-white/70 leading-relaxed mb-8">
              Building the world's most accessible mineral intelligence platform — from satellite orbit to regulatory report, in under 60 seconds.
            </p>
            <div className="flex flex-wrap gap-4 mb-10">
              <Link
                to="/contact"
                className="inline-flex items-center gap-2 px-6 py-3 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all text-sm"
              >
                Contact Sapiens <ArrowRight className="w-4 h-4" />
              </Link>
              <a
                href="https://www.linkedin.com/in/sapiensndatabaye"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 px-6 py-3 border border-white/30 text-white font-semibold rounded-lg hover:bg-white/10 transition-all text-sm"
              >
                <Linkedin className="w-4 h-4" /> LinkedIn
              </a>
            </div>
            {/* Quick stat chips */}
            <div className="flex flex-wrap gap-3">
              {[
                '130+ Countries',
                '15+ Years Experience',
                'UNGA79 Speaker',
                'PhD — Paris-Lodron University',
                'Mining Indaba 2026 Champion',
              ].map(c => (
                <span key={c} className="text-xs font-semibold bg-white/8 border border-white/15 text-white/80 px-3 py-1.5 rounded-full">
                  {c}
                </span>
              ))}
            </div>
          </div>

          {/* Portrait */}
          <div className="flex justify-center lg:justify-end">
            <div className="relative">
              <div className="w-80 h-96 lg:w-96 lg:h-[480px] rounded-3xl overflow-hidden border-2 border-nova7-gold/30 shadow-2xl">
                <img
                  src="/sapiens-portrait.jpg"
                  alt="Sapiens Ndatabaye — Founder & CEO of XELTIS International"
                  className="w-full h-full object-cover object-top"
                />
              </div>
              {/* floating badge */}
              <div className="absolute -bottom-4 -left-4 bg-nova7-gold rounded-2xl px-5 py-3 shadow-xl">
                <div className="font-heading font-black text-lg text-corp-navy leading-none">Top 10</div>
                <div className="text-xs text-corp-navy/70 mt-0.5 font-medium">Mining Indaba 2026</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ── VIDEO ────────────────────────────────────────────────────────────── */}
      <section className="bg-[#030B1A] py-16 px-6" aria-label="Sapiens Ndatabaye — video">
        <div className="max-w-reading mx-auto">
          <div className="text-center mb-8">
            <span className="text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-2 block">Watch</span>
            <h2 className="font-heading font-black text-h2 text-white">
              Hear from Sapiens directly.
            </h2>
          </div>
          <div className="rounded-2xl overflow-hidden border border-white/10 shadow-2xl aspect-video">
            <iframe
              src="https://www.youtube.com/embed/2MbCC0FfwUs?autoplay=1&mute=1&loop=1&playlist=2MbCC0FfwUs&rel=0&modestbranding=1"
              title="Sapiens Ndatabaye — XELTIS Founder"
              allow="autoplay; encrypted-media; picture-in-picture"
              allowFullScreen
              className="w-full h-full"
              loading="lazy"
            />
          </div>
        </div>
      </section>

      {/* ── BIO ──────────────────────────────────────────────────────────────── */}
      <section className="py-20 px-6 bg-corp-off" aria-labelledby="bio-h">
        <div className="max-w-reading mx-auto">
          <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Background</span>
          <h2 id="bio-h" className="font-heading font-black text-h1 text-corp-navy mb-8">
            From humanitarian response<br className="hidden sm:block" /> to mineral intelligence.
          </h2>
          <div className="space-y-5 text-lg text-corp-sub leading-relaxed">
            <p>
              Sapiens Ndatabaye is the founder and CEO of XELTIS International Ltd and the principal architect of the NOVA7 AI mineral intelligence platform. His career spans over 15 years and 130 countries — beginning as a humanitarian geospatial intelligence practitioner before converging on mineral resource technology as the definitive frontier for responsible development in Africa.
            </p>
            <p>
              Trained in geography, geospatial intelligence and digital analytical sciences — including a PhD candidacy at Paris-Lodron University Salzburg — Sapiens built his professional foundation in some of the world's most challenging environments. For over a decade, he deployed satellite analysis for UN OCHA across 24 African countries, supporting emergency response, displacement mapping, disease outbreak monitoring and infrastructure damage assessment. He also delivered programmes for the World Bank, WFP, USAID, and the ESA CLIMB project.
            </p>
            <p>
              The pivot to mineral intelligence came from direct observation in conflict-affected regions: Sapiens watched vast mineral wealth pass through communities that had no accessible tools to understand, assess, or benefit from what lay beneath their land. The 2021 Mount Nyiragongo eruption in eastern DRC — which he helped map in real time — crystallised the connection between earth science, geospatial technology and life-or-death consequences. NOVA7 was built to close the gap between what satellites can see and what professionals on the ground can act on.
            </p>
            <p>
              Today XELTIS serves mineral exploration professionals, investment analysts and regulatory bodies across Sub-Saharan Africa and beyond — generating JORC 2012 and NI 43-101 compliant assessments from raw satellite data in under 60 seconds. Sapiens is a certified Esri Spatial Data Science practitioner, an Esri conference speaker, a UNGA79 session speaker on AI governance in natural resources, and a designated UNFCCC Champion on climate-linked resource development.
            </p>
            <p>
              His awards include Geospatial World 50 Rising Stars 2025, Top 20 Dynamic CEOs of Canada, the Mining Indaba 2026 Community Voices Award, People Matters Rising Star 2024, and Top 10 Champion at the Investing in African Mining Indaba in Cape Town — Africa's largest mining investment conference.
            </p>
          </div>
        </div>
      </section>

      {/* ── CREDENTIALS ──────────────────────────────────────────────────────── */}
      <section className="py-20 px-6 bg-white" aria-labelledby="creds-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-14">
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Credentials & Experience</span>
            <h2 id="creds-h" className="font-heading font-black text-h1 text-corp-navy">
              Built from the field up.
            </h2>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
            {CREDENTIALS.map(({ icon: Icon, category, items }) => (
              <div key={category} className="bg-corp-off rounded-2xl p-7 border border-corp-border">
                <div className="flex items-center gap-3 mb-5">
                  <div className="w-10 h-10 rounded-lg bg-corp-navy flex items-center justify-center flex-shrink-0">
                    <Icon className="w-5 h-5 text-nova7-gold" />
                  </div>
                  <h3 className="font-heading font-bold text-base text-corp-navy">{category}</h3>
                </div>
                <ul className="space-y-3">
                  {items.map(item => (
                    <li key={item} className="flex gap-2 text-sm text-corp-muted leading-relaxed">
                      <span className="text-corp-blue-700 mt-0.5 flex-shrink-0">•</span>
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── AWARDS ───────────────────────────────────────────────────────────── */}
      <section className="py-20 px-6 bg-corp-navy" aria-labelledby="awards-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-14">
            <span className="text-xs font-semibold uppercase tracking-widest text-nova7-gold mb-3 block">Recognition</span>
            <h2 id="awards-h" className="font-heading font-black text-h1 text-white">
              Awards & recognition.
            </h2>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5">
            {[
              {
                award: 'Geospatial World 50 Rising Stars',
                year: '2025',
                body: 'Selected among the global top 50 rising professionals in geospatial science and technology.',
                icon: Star,
              },
              {
                award: 'Top 10 Champion',
                year: 'Mining Indaba 2026',
                body: 'Recognised at the Investing in African Mining Indaba in Cape Town — Africa\'s largest mining investment conference.',
                icon: Award,
              },
              {
                award: 'Community Voices Award',
                year: 'Mining Indaba 2026',
                body: 'Awarded for outstanding contribution to community-centred mineral intelligence and responsible development across Africa.',
                icon: Users,
              },
              {
                award: 'Top 20 Dynamic CEOs of Canada',
                year: '2024',
                body: 'Recognised for innovation, leadership and global impact in the technology and natural resources sectors.',
                icon: Zap,
              },
              {
                award: 'UNGA79 — UN Speaker',
                year: '2024',
                body: 'Addressed the United Nations General Assembly 79th Session on AI and geospatial technology in sustainable resource governance.',
                icon: Mic,
              },
              {
                award: 'UNFCCC Champion',
                year: 'Ongoing',
                body: 'Designated UNFCCC Champion for the intersection of climate science, earth observation and responsible natural resource development.',
                icon: Globe2,
              },
              {
                award: 'People Matters Rising Star',
                year: '2024',
                body: 'Awarded for exceptional early-stage impact and leadership innovation in technology and international development.',
                icon: Star,
              },
              {
                award: 'Esri Conference Speaker',
                year: '2023',
                body: 'Presented spatial data science and Earth observation methodology at the global Esri User Conference.',
                icon: Mic,
              },
              {
                award: 'Smart Africa Alliance Endorsed',
                year: '2024',
                body: 'XELTIS STANDARD endorsed by the Smart Africa Alliance across 55 member states for mineral intelligence and technology capacity.',
                icon: Globe2,
              },
            ].map(({ award, year, body, icon: Icon }) => (
              <div key={award} className="bg-white/5 border border-white/10 rounded-xl p-6 hover:bg-white/10 transition-colors">
                <div className="flex items-start gap-3 mb-3">
                  <div className="w-9 h-9 rounded-lg bg-nova7-gold/10 border border-nova7-gold/30 flex items-center justify-center flex-shrink-0">
                    <Icon className="w-4 h-4 text-nova7-gold" />
                  </div>
                  <div>
                    <div className="text-xs font-bold uppercase tracking-widest text-nova7-gold mb-0.5">{year}</div>
                    <h3 className="font-heading font-bold text-sm text-white">{award}</h3>
                  </div>
                </div>
                <p className="text-white/55 text-xs leading-relaxed">{body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── WHAT PUSHED ME TO BUILD XELTIS ───────────────────────────────────── */}
      <section className="py-20 px-6 bg-corp-off" aria-labelledby="origin-h">
        <div className="max-w-reading mx-auto">
          <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Origin Story</span>
          <h2 id="origin-h" className="font-heading font-black text-h1 text-corp-navy mb-8">
            Why I built XELTIS.
          </h2>
          <div className="space-y-5 text-lg text-corp-sub leading-relaxed">
            <p>
              In 2021, standing at the edge of a lava flow in eastern DRC — mapping the destruction from Mount Nyiragongo's eruption using satellites — I noticed something that had been in front of me for years: the same technology I was using to map human disaster was equally powerful for reading the earth's mineral composition. The same spectral signatures that showed me where buildings had collapsed could identify iron oxide anomalies, silicification patterns, and structural lineaments that geologists spend months looking for on the ground.
            </p>
            <p>
              But there was a gap. The exploration industry — especially in Africa — was using tools designed for Northern hemisphere geologies, priced for multinational budgets, and incompatible with the regulatory standards that junior miners and government agencies actually needed. A geologist in Katanga or Cabo Delgado couldn't walk into a tool and generate a JORC-compliant assessment from open satellite data. That was a problem I knew how to solve.
            </p>
            <p>
              NOVA7 is the answer to that gap. It was designed from the beginning to work where geology is complex, internet is unreliable, and regulatory clarity is not a luxury — it's a survival advantage. The XELTIS STANDARD was built not to replicate what large consulting firms already do, but to give the thousands of geologists, investors and government officials who can't afford those firms a credible, evidence-based starting point.
            </p>
            <p>
              The goal has never changed: satellite orbit to regulatory report, in under 60 seconds, for anyone on Earth.
            </p>
          </div>
        </div>
      </section>

      {/* ── FOCUS AREAS ──────────────────────────────────────────────────────── */}
      <section className="py-20 px-6 bg-white" aria-labelledby="focus-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-12">
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Expertise</span>
            <h2 id="focus-h" className="font-heading font-black text-h1 text-corp-navy">
              Areas of focus.
            </h2>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
            {FOCUS_AREAS.map(({ icon: Icon, title, desc }) => (
              <div key={title} className="bg-corp-off rounded-xl p-7 border border-corp-border">
                <div className="w-10 h-10 rounded-lg bg-corp-navy/5 flex items-center justify-center mb-4">
                  <Icon className="w-5 h-5 text-corp-blue-700" />
                </div>
                <h3 className="font-heading font-bold text-base text-corp-navy mb-2">{title}</h3>
                <p className="text-corp-muted text-sm leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── TIMELINE ─────────────────────────────────────────────────────────── */}
      <section className="py-20 px-6 bg-corp-off" aria-labelledby="timeline-h">
        <div className="max-w-editorial mx-auto">
          <div className="text-center mb-14">
            <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Journey</span>
            <h2 id="timeline-h" className="font-heading font-black text-h1 text-corp-navy">
              Building XELTIS.
            </h2>
          </div>
          <div className="relative">
            <div className="absolute left-0 top-0 bottom-0 w-px bg-corp-border ml-[11px] hidden sm:block" aria-hidden="true" />
            <div className="space-y-10">
              {TIMELINE.map(({ year, event, detail }) => (
                <div key={year} className="sm:pl-10 relative">
                  <div className="hidden sm:block absolute left-0 top-1 w-6 h-6 rounded-full bg-corp-navy border-2 border-nova7-gold" aria-hidden="true" />
                  <div className="flex flex-wrap items-baseline gap-3 mb-2">
                    <span className="text-xs font-bold uppercase tracking-widest text-nova7-gold">{year}</span>
                    <h3 className="font-heading font-bold text-base text-corp-navy">{event}</h3>
                  </div>
                  <p className="text-corp-muted text-sm leading-relaxed">{detail}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* ── CONTACT CTA ──────────────────────────────────────────────────────── */}
      <section className="bg-corp-navy py-16 px-6 text-center">
        <div className="max-w-reading mx-auto">
          <h2 className="font-heading font-black text-h1 text-white mb-4">Get in touch.</h2>
          <p className="text-white/60 text-lg mb-8">
            For partnership enquiries, investment discussions, media requests or platform demonstrations.
          </p>
          <div className="flex flex-wrap gap-4 justify-center">
            <Link to="/contact" className="inline-flex items-center gap-2 px-8 py-4 bg-nova7-gold text-corp-navy font-bold rounded-lg hover:brightness-110 transition-all">
              Request a Meeting <ArrowRight className="w-4 h-4" />
            </Link>
            <a href="mailto:sapiens@xeltis.org" className="inline-flex items-center gap-2 px-8 py-4 border border-white/30 text-white font-semibold rounded-lg hover:bg-white/10 transition-all">
              <Mail className="w-4 h-4" /> sapiens@xeltis.org
            </a>
          </div>
        </div>
      </section>

      <div className="bg-corp-off border-t border-corp-border px-6 py-6 text-center">
        <Link to="/about" className="text-sm text-corp-muted hover:text-corp-blue-700 transition-colors">← Back to About XELTIS</Link>
      </div>
    </div>
  );
}
