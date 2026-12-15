import React from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  ArrowRight, BarChart2, Globe, Shield, Leaf, GraduationCap,
  TrendingUp, FileText, Satellite, Users, Building2, Microscope,
  Map, AlertTriangle, Database, BookOpen, FlaskConical, Layers,
} from 'lucide-react';
import EnterpriseNav from '../../components/enterprise/EnterpriseNav';

// ─── Icon map (lucide name → component) ─────────────────────────────────────
const ICONS = {
  BarChart2, Globe, Shield, Leaf, GraduationCap, TrendingUp, FileText,
  Satellite, Users, Building2, Microscope, Map, AlertTriangle,
  Database, BookOpen, FlaskConical, Layers,
};

// ─── Industry data ───────────────────────────────────────────────────────────
const INDUSTRIES = {
  mining: {
    label: 'Mining & Exploration',
    hero: {
      image: 'https://images.unsplash.com/photo-1565688534245-05d6b5be184a?w=1600&q=85&fit=crop',
      headline: 'Satellite Intelligence for Mining & Exploration',
      sub: 'Reduce exploration costs, accelerate target generation, and produce investor-grade reports aligned to JORC 2012 and NI 43-101 — from orbit, in under 60 seconds.',
    },
    showQualBar: true,
    challenges: [
      {
        title: 'High Cost of Early-Stage Exploration',
        desc: 'Traditional field campaigns to screen greenfield targets require months of mobilisation, expensive geophysics, and laboratory assays before identifying viable prospects.',
      },
      {
        title: 'Investor Reporting Requirements',
        desc: 'Producing JORC or NI 43-101 compliant exploration reports requires structured data, competent person review, and transparent evidence class disclosure — a time-intensive process.',
      },
      {
        title: 'Portfolio-Scale Target Management',
        desc: 'Managing dozens of exploration licences across multiple jurisdictions demands consistent ranking methodologies and reproducible assessments that hold up to due diligence.',
      },
    ],
    solutions: [
      {
        icon: 'Satellite',
        title: 'E0 Satellite Screening',
        desc: 'NOVA7 queries Sentinel-2, SAR, ASTER, and SRTM in a single call, computing 14 spectral mineral indicators via MCDA. Any prospect on Earth screened in under 60 seconds.',
      },
      {
        icon: 'FileText',
        title: 'AI-Assisted JORC / NI 43-101 Reports',
        desc: 'Structured exploration reports auto-populated from real satellite data. E0 evidence class clearly disclosed. Ready for Competent Person or QP review.',
      },
      {
        icon: 'BarChart2',
        title: 'Portfolio Prospectivity Ranking',
        desc: 'Score and rank multiple concessions using consistent MCDA methodology. Compare iron oxide, silicification, structural complexity, and TWI across your licence portfolio.',
      },
    ],
    products: [
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Integrated mineral intelligence — satellite scan to report in one workflow.' },
      { name: 'JORC Report Generator', href: '/jorc-reporting', desc: 'AI-generated JORC 2012 Sections 1–3 from real spectral data.' },
      { name: 'XELTIS STANDARD', href: '/methodology', desc: '90-chapter framework for responsible mineral assessment and evidence classification.' },
      { name: 'Field Intelligence', href: '/demo', desc: 'GPS field observations and assay data integrated with satellite E0 evidence.' },
    ],
    cta: {
      headline: 'Start Screening Your Exploration Portfolio',
      href: '/demo',
      label: 'Request a Demonstration',
    },
  },

  investment: {
    label: 'Investment & Finance',
    hero: {
      image: 'https://images.unsplash.com/photo-1611974789855-9c2a0a7236a3?w=1600&q=85&fit=crop',
      headline: 'Natural Resources Intelligence for Investors',
      sub: 'Independent satellite-based due diligence, prospectivity verification, and portfolio intelligence for mining investors, funds, and financial institutions.',
    },
    showQualBar: false,
    challenges: [
      {
        title: 'Dependence on Operator-Provided Data',
        desc: 'Investment decisions often rely exclusively on data provided by the project operator — without independent verification of geological claims or exploration results.',
      },
      {
        title: 'Speed of Due Diligence',
        desc: 'Traditional verification of mineral projects requires expensive consultants and weeks of field work. Early-stage screening often lacks the rigour needed for investment committees.',
      },
      {
        title: 'Portfolio-Level Consistency',
        desc: 'Comparing prospectivity across multiple investment targets in different jurisdictions using inconsistent data sources makes portfolio ranking unreliable.',
      },
    ],
    solutions: [
      {
        icon: 'Shield',
        title: 'Independent Prospectivity Verification',
        desc: 'NOVA7 provides satellite-independent spectral analysis of any mineral project — reproducible, transparent, and not reliant on operator-supplied data.',
      },
      {
        icon: 'TrendingUp',
        title: 'Portfolio Screening at Scale',
        desc: 'Screen dozens of investment targets using consistent MCDA methodology. Iron oxide, silicification, structural complexity and terrain indicators compared across projects.',
      },
      {
        icon: 'Database',
        title: 'Investment-Grade Reporting',
        desc: 'XELTIS STANDARD reports with explicit evidence class (E0–E5) disclosure, asset maturity classification (AM0–AM5), and geological interpretation for investment committees.',
      },
    ],
    products: [
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Independent satellite verification for any mineral project, globally.' },
      { name: 'XELTIS STANDARD', href: '/methodology', desc: 'Structured evidence framework for investment-grade mineral assessment.' },
      { name: 'Enterprise Access', href: '/demo', desc: 'API and batch screening for portfolio-scale investment due diligence.' },
    ],
    cta: {
      headline: 'Independent Mineral Intelligence for Your Investment Process',
      href: '/demo',
      label: 'Speak with a Specialist',
    },
  },

  government: {
    label: 'Government & Institutions',
    hero: {
      image: 'https://images.unsplash.com/photo-1486325212027-8081e485255e?w=1600&q=85&fit=crop',
      headline: 'Natural Resources Intelligence for Government',
      sub: 'Support strategic mineral policy, national resource assessment, and regulatory oversight with independent satellite-based intelligence — independent of commercial operator data.',
    },
    showQualBar: false,
    challenges: [
      {
        title: 'National Resource Assessment Gaps',
        desc: 'Many governments lack affordable tools to conduct systematic mineral prospectivity assessments across large territories — leaving strategic resources unidentified.',
      },
      {
        title: 'Verification of Licence Applications',
        desc: 'Regulatory bodies receive exploration licence applications with geological claims that are difficult to independently verify without commissioning costly surveys.',
      },
      {
        title: 'Critical Minerals Strategy',
        desc: 'Identifying and prioritising critical mineral potential for national strategic planning requires independent, reproducible data that can withstand policy scrutiny.',
      },
    ],
    solutions: [
      {
        icon: 'Map',
        title: 'National Prospectivity Mapping',
        desc: 'Systematic satellite-based screening of exploration territories for mineral prospectivity — affordable, scalable, and updated with fresh satellite data annually.',
      },
      {
        icon: 'Shield',
        title: 'Regulatory Intelligence',
        desc: 'Independent verification of exploration results reported by licence holders, using NOVA7 satellite analysis cross-referenced against operator claims.',
      },
      {
        icon: 'Globe',
        title: 'Critical Minerals Identification',
        desc: 'Target-commodity screening for lithium, cobalt, rare earth elements, copper, and other critical minerals to support national resource strategy development.',
      },
    ],
    products: [
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Territory-scale satellite mineral prospectivity mapping.' },
      { name: 'Enterprise Solutions', href: '/demo', desc: 'Government and institutional licensing with custom deployment options.' },
      { name: 'Capacity Development', href: '/events', desc: 'Training programmes for government geoscience agencies and regulators.' },
    ],
    cta: {
      headline: 'Strategic Natural Resources Intelligence for Your Ministry',
      href: '/demo',
      label: 'Enquire About Government Access',
    },
  },

  environment: {
    label: 'Environment & Sustainability',
    hero: {
      image: 'https://images.unsplash.com/photo-1500534314209-a25ddb2bd429?w=1600&q=85&fit=crop',
      headline: 'Responsible Mineral Assessment for a Sustainable Future',
      sub: 'XELTIS integrates environmental intelligence with mineral assessment — identifying mineral potential while systematically accounting for ecosystem sensitivity, land cover, and conservation constraints.',
    },
    showQualBar: false,
    challenges: [
      {
        title: 'Balancing Mineral Development and Conservation',
        desc: 'Identifying mineral potential without adequate environmental context risks exploration in sensitive ecosystems, protected areas, or critical habitat corridors.',
      },
      {
        title: 'Environmental Baseline Without Field Surveys',
        desc: 'Conducting environmental baseline studies for every exploration licence at the screening stage is prohibitively expensive and logistically impractical.',
      },
      {
        title: 'ESG Reporting for Mining Operations',
        desc: 'Investors and regulators increasingly require quantified environmental context — land cover type, vegetation condition, hydrological risk — integrated with mineral assessment.',
      },
    ],
    solutions: [
      {
        icon: 'Leaf',
        title: 'Land Cover Integration',
        desc: 'NOVA7 integrates ESA WorldCover 2021 land cover in every scan — identifying tropical forest, wetland, agricultural, and urban constraints alongside mineral indicators.',
      },
      {
        icon: 'Layers',
        title: 'Hydrological Sensitivity',
        desc: 'MERIT Hydro-derived Topographic Wetness Index (TWI) flags drainage convergence and hydrological sensitivity zones as part of the standard prospectivity assessment.',
      },
      {
        icon: 'BarChart2',
        title: 'ESG-Aware Prospectivity Scoring',
        desc: 'Vegetation attenuation and dense-vegetation confidence penalties are built into the MCDA model — ensuring mineral scores account for the environmental signal-masking context.',
      },
    ],
    products: [
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Mineral prospectivity assessment with integrated environmental layers.' },
      { name: 'XELTIS STANDARD', href: '/methodology', desc: 'Evidence framework with explicit environmental disclosure requirements.' },
      { name: 'Methodology', href: '/methodology', desc: 'Transparent scientific documentation of environmental integration in MCDA.' },
    ],
    cta: {
      headline: 'Mineral Intelligence That Takes Environmental Responsibility Seriously',
      href: '/demo',
      label: 'Learn More',
    },
  },

  research: {
    label: 'Research & Education',
    hero: {
      image: 'https://images.unsplash.com/photo-1530026186672-2cd00ffc50fe?w=1600&q=85&fit=crop',
      headline: 'Satellite Geoscience for Research and Education',
      sub: 'XELTIS supports academic researchers, geoscience educators, and development organisations with transparent, reproducible satellite mineral assessment — with open methodology and training programmes.',
    },
    showQualBar: false,
    challenges: [
      {
        title: 'Access to Earth Observation Tools',
        desc: 'Academic researchers often lack affordable access to integrated satellite mineral assessment tools — forced to build workflows from scratch using raw Google Earth Engine APIs.',
      },
      {
        title: 'Reproducibility and Transparency',
        desc: 'Research-grade mineral prospectivity requires fully documented, reproducible methodology. Black-box commercial tools are unsuitable for peer-reviewed research.',
      },
      {
        title: 'Capacity Development in Emerging Markets',
        desc: 'Geoscience professionals in Africa and other resource-rich regions often lack access to training in modern satellite mineral intelligence methods.',
      },
    ],
    solutions: [
      {
        icon: 'BookOpen',
        title: 'Open Methodology',
        desc: 'XELTIS STANDARD and NOVA7 methodology are fully documented — indicator formulas, MCDA weights, evidence classification framework, and calibration datasets.',
      },
      {
        icon: 'FlaskConical',
        title: 'Research-Grade Outputs',
        desc: 'All NOVA7 outputs include explicit evidence class labelling, confidence intervals, and indicator-level breakdown — enabling peer-reviewable mineral assessment research.',
      },
      {
        icon: 'GraduationCap',
        title: 'Capacity Development',
        desc: 'XELTIS training workshops have supported 53+ natural resources professionals in Africa. Online training modules available via /training for academic and professional development.',
      },
    ],
    products: [
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Research-grade satellite mineral assessment with full indicator transparency.' },
      { name: 'Methodology', href: '/methodology', desc: 'Complete scientific documentation — MCDA, evidence framework, calibration.' },
      { name: 'Training', href: '/training', desc: 'Natural resources intelligence training for geoscience professionals.' },
      { name: 'XELTIS STANDARD', href: '/methodology', desc: '90-chapter assessment framework for academic and professional reference.' },
    ],
    cta: {
      headline: 'Supporting the Next Generation of Natural Resources Intelligence',
      href: '/demo',
      label: 'Contact the XELTIS Team',
    },
  },
};

// ─── Page component ───────────────────────────────────────────────────────────
export default function IndustryPage() {
  const { slug } = useParams();
  const industry = INDUSTRIES[slug];

  if (!industry) {
    return (
      <div className="bg-white font-body text-corp-text min-h-screen">
        <div className="fixed top-0 left-0 right-0 z-40">
          <EnterpriseNav />
        </div>
        <div className="h-[72px]" aria-hidden="true" />
        <div className="flex flex-col items-center justify-center min-h-[70vh] text-center px-6">
          <h1 className="font-heading font-black text-3xl text-corp-navy mb-4">Industry Page Coming Soon</h1>
          <p className="text-corp-sub mb-8 max-w-md">
            We are expanding our industry coverage. In the meantime, explore our platform or contact us to discuss your requirements.
          </p>
          <div className="flex flex-col sm:flex-row gap-3">
            <Link to="/" className="inline-flex items-center gap-2 bg-corp-navy text-white font-semibold px-6 py-3 rounded-lg hover:bg-corp-navy/90 transition-colors">
              Back to XELTIS <ArrowRight className="w-4 h-4" />
            </Link>
            <Link to="/demo" className="inline-flex items-center gap-2 border border-corp-border text-corp-navy font-semibold px-6 py-3 rounded-lg hover:border-corp-blue transition-colors">
              Contact Us
            </Link>
          </div>
        </div>
      </div>
    );
  }

  const { hero, showQualBar, challenges, solutions, products, cta } = industry;

  return (
    <div className="bg-white font-body text-corp-text">
      <div className="fixed top-0 left-0 right-0 z-40">
        <EnterpriseNav />
      </div>
      <div className="h-[72px]" aria-hidden="true" />

      {/* Hero */}
      <section className="relative min-h-[500px] flex items-end overflow-hidden">
        <div
          className="absolute inset-0 bg-cover bg-center bg-no-repeat"
          style={{ backgroundImage: `url('${hero.image}')` }}
          aria-hidden="true"
        />
        <div className="absolute inset-0 bg-corp-navy/80" aria-hidden="true" />
        <div className="relative z-10 max-w-editorial mx-auto px-6 py-20 w-full">
          <span className="inline-block text-xs font-semibold uppercase tracking-widest text-nova7-gold bg-nova7-gold/15 border border-nova7-gold/30 px-3 py-1 rounded-full mb-5">
            {industry.label}
          </span>
          <h1 className="font-heading font-black text-display text-white leading-none mb-5 max-w-3xl">
            {hero.headline}
          </h1>
          <p className="text-xl text-white/70 max-w-2xl leading-relaxed mb-8">
            {hero.sub}
          </p>
          <div className="flex flex-col sm:flex-row gap-3">
            <Link
              to={cta.href}
              className="inline-flex items-center gap-2 bg-nova7-gold text-corp-navy font-bold px-7 py-3.5 rounded-lg hover:brightness-110 transition-all"
            >
              {cta.label} <ArrowRight className="w-4 h-4" />
            </Link>
            <Link
              to="/nova7"
              className="inline-flex items-center gap-2 border border-white/30 text-white font-semibold px-7 py-3.5 rounded-lg hover:border-white/60 transition-colors"
            >
              Explore NOVA7
            </Link>
          </div>
        </div>
      </section>

      {/* Qualification bar — mining only */}
      {showQualBar && (
        <section className="bg-corp-blue py-5 px-6">
          <div className="max-w-editorial mx-auto flex flex-wrap items-center gap-8 justify-center sm:justify-start">
            {[
              { value: '<60s', label: 'Satellite scan time' },
              { value: '14+', label: 'Spectral indicators' },
              { value: 'E0–E5', label: 'Evidence classes' },
              { value: '16+', label: 'Commodities covered' },
              { value: 'JORC + NI 43-101', label: 'Report standards' },
            ].map(({ value, label }) => (
              <div key={label} className="flex items-center gap-3">
                <span className="font-heading font-black text-white text-xl">{value}</span>
                <span className="text-white/60 text-xs uppercase tracking-wide">{label}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Challenges */}
      <section className="bg-white py-20 px-6">
        <div className="max-w-editorial mx-auto">
          <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue mb-3 block">Industry Challenges</span>
          <h2 className="font-heading font-black text-h2 text-corp-navy mb-12 max-w-2xl">
            The challenges facing {industry.label.toLowerCase()} professionals
          </h2>
          <div className="grid md:grid-cols-3 gap-8">
            {challenges.map(({ title, desc }, i) => (
              <div key={i} className="border-t-2 border-corp-blue pt-6">
                <h3 className="font-heading font-bold text-corp-navy text-lg mb-3">{title}</h3>
                <p className="text-corp-sub text-sm leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* XELTIS Solutions */}
      <section className="bg-corp-off py-20 px-6">
        <div className="max-w-editorial mx-auto">
          <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue mb-3 block">XELTIS Solutions</span>
          <h2 className="font-heading font-black text-h2 text-corp-navy mb-12 max-w-2xl">
            How XELTIS addresses these challenges
          </h2>
          <div className="grid md:grid-cols-3 gap-8">
            {solutions.map(({ icon, title, desc }, i) => {
              const Icon = ICONS[icon] || Database;
              return (
                <div key={i} className="bg-white rounded-2xl border border-corp-border p-7 shadow-sm hover:shadow-md transition-shadow">
                  <div className="w-12 h-12 rounded-xl bg-corp-blue/10 flex items-center justify-center mb-5">
                    <Icon className="w-6 h-6 text-corp-blue" />
                  </div>
                  <h3 className="font-heading font-bold text-corp-navy text-lg mb-3">{title}</h3>
                  <p className="text-corp-sub text-sm leading-relaxed">{desc}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Recommended Products */}
      <section className="bg-corp-warm py-20 px-6">
        <div className="max-w-editorial mx-auto">
          <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue mb-3 block">Recommended</span>
          <h2 className="font-heading font-black text-h2 text-corp-navy mb-12">
            Products for {industry.label}
          </h2>
          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
            {products.map(({ name, href, desc }) => (
              <Link
                key={name}
                to={href}
                className="bg-white rounded-2xl border border-corp-border p-6 hover:border-corp-blue hover:shadow-md transition-all group"
              >
                <h3 className="font-heading font-bold text-corp-navy mb-2 group-hover:text-corp-blue transition-colors">
                  {name}
                </h3>
                <p className="text-corp-sub text-sm leading-relaxed mb-4">{desc}</p>
                <span className="inline-flex items-center gap-1 text-corp-blue text-xs font-semibold">
                  Learn more <ArrowRight className="w-3 h-3" />
                </span>
              </Link>
            ))}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="bg-corp-navy py-20 px-6">
        <div className="max-w-editorial mx-auto text-center">
          <h2 className="font-heading font-black text-h2 text-white mb-6 max-w-2xl mx-auto">
            {cta.headline}
          </h2>
          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <Link
              to={cta.href}
              className="inline-flex items-center justify-center gap-2 bg-nova7-gold text-corp-navy font-bold px-8 py-4 rounded-lg hover:brightness-110 transition-all"
            >
              {cta.label} <ArrowRight className="w-4 h-4" />
            </Link>
            <Link
              to="/"
              className="inline-flex items-center justify-center gap-2 border border-white/30 text-white font-semibold px-8 py-4 rounded-lg hover:border-white/60 transition-colors"
            >
              Back to XELTIS
            </Link>
          </div>
        </div>
      </section>

      <div className="bg-corp-off border-t border-corp-border px-6 py-6 text-center">
        <Link to="/" className="text-sm text-corp-muted hover:text-corp-blue transition-colors">← Back to XELTIS</Link>
      </div>
    </div>
  );
}
