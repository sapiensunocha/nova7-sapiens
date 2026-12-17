import React from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  ArrowRight, BarChart2, Globe, Shield, Leaf, GraduationCap,
  TrendingUp, FileText, Satellite, Users, Building2, Microscope,
  Map, AlertTriangle, Database, BookOpen, FlaskConical, Layers,
} from 'lucide-react';
import EnterpriseNav from '../../components/enterprise/EnterpriseNav';
import SEO from '../../components/SEO';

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
      label: 'Request a Demonstration',
    },
  },

  'critical-minerals': {
    label: 'Critical Minerals',
    hero: {
      image: 'https://images.unsplash.com/photo-1565688534245-05d6b5be184a?w=1600&q=85&fit=crop',
      headline: 'Critical Minerals Intelligence from Orbit',
      sub: 'Identify lithium, cobalt, rare earth elements, copper, nickel and other strategic minerals using satellite spectral analysis — across any jurisdiction, at national or portfolio scale.',
    },
    showQualBar: true,
    challenges: [
      { title: 'Strategic Supply Chain Risk', desc: 'Governments and industry face increasing pressure to identify and secure domestic critical mineral supplies — but systematic prospectivity data is expensive and slow to produce.' },
      { title: 'Multi-Commodity Screening', desc: 'Screening territory for multiple critical minerals simultaneously requires consistent methodology and comparable scoring across different target commodities.' },
      { title: 'Speed to Policy Decision', desc: 'National critical minerals strategies require rapid, evidence-based prospectivity data to identify priority areas before competing interests are established.' },
    ],
    solutions: [
      { icon: 'Satellite', title: 'Commodity-Targeted Spectral Screening', desc: 'NOVA7 applies commodity-specific spectral indicator weightings for lithium (clay alteration), cobalt (mafic spectral), REE (carbonatite proxies) and copper (iron oxide + silicification).' },
      { icon: 'Globe', title: 'Territory-Scale Assessment', desc: 'Grid-based satellite screening across entire national territories or large licence portfolios — consistent MCDA scoring enabling cross-border comparison.' },
      { icon: 'FileText', title: 'Strategic Reporting', desc: 'Assessment outputs structured for strategic policy documents, investor briefings and international development frameworks — with explicit evidence class disclosure.' },
    ],
    products: [
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Satellite mineral assessment covering 16+ critical commodities.' },
      { name: 'Enterprise Solutions', href: '/demo', desc: 'Government and institutional API access for national-scale screening.' },
      { name: 'JORC Reporting', href: '/jorc-reporting', desc: 'Investor-grade preliminary prospectivity reports for critical mineral projects.' },
    ],
    cta: { headline: 'Map Your Critical Mineral Portfolio from Orbit', href: '/demo', label: 'Request a Demonstration' },
  },

  asm: {
    label: 'Artisanal & Small-Scale Mining',
    hero: {
      image: 'https://images.unsplash.com/photo-1500534314209-a25ddb2bd429?w=1600&q=85&fit=crop',
      headline: 'Supporting Responsible Artisanal Mining Communities',
      sub: 'XELTIS provides mineral intelligence tools designed to support formalisation, traceability and responsible development in artisanal and small-scale mining — with community-centred design.',
    },
    showQualBar: false,
    challenges: [
      { title: 'Formalisation and Traceability', desc: 'ASM operations often lack the documentation infrastructure to meet responsible sourcing requirements — blocking access to legitimate markets and development finance.' },
      { title: 'Safety and Environmental Risk', desc: 'Without geological information, artisanal miners operate blind — unable to assess depth constraints, structural stability, hydrological hazards or environmental sensitivities.' },
      { title: 'Market Access and Governance', desc: 'Connecting ASM production to legitimate supply chains requires traceable provenance documentation that most small-scale operations cannot currently produce.' },
    ],
    solutions: [
      { icon: 'Shield', title: 'Evidence-Based Traceability', desc: 'XELTIS STANDARD evidence classification supports provenance documentation from geological E0 screening through E3 field validation — structured for responsible sourcing due diligence.' },
      { icon: 'Map', title: 'Site Safety Intelligence', desc: 'Satellite-derived hydrological sensitivity (TWI), terrain analysis and land cover integration provide accessible safety context for ASM site assessment.' },
      { icon: 'Users', title: 'Community-Centred Design', desc: 'The MADINI programme (International Alert × XELTIS) demonstrates community-integrated mineral intelligence — multi-stakeholder governance, real-time reporting, conflict-sensitive design.' },
    ],
    products: [
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Accessible satellite mineral assessment for ASM site evaluation.' },
      { name: 'Customer Stories', href: '/stories', desc: 'International Alert × XELTIS MADINI programme case study.' },
      { name: 'XELTIS STANDARD', href: '/methodology', desc: 'Evidence classification framework for responsible sourcing documentation.' },
    ],
    cta: { headline: 'Responsible Mineral Intelligence for Every Scale of Operation', href: '/demo', label: 'Contact XELTIS' },
  },

  processing: {
    label: 'Mineral Processing',
    hero: {
      image: 'https://images.unsplash.com/photo-1563720223185-11003d516935?w=1600&q=85&fit=crop',
      headline: 'From Ore Characterisation to Processing Intelligence',
      sub: 'XELTIS supports mineral processors with satellite-derived ore characterisation, stockpile monitoring and feed quality intelligence — reducing laboratory dependency in early-stage assessment.',
    },
    showQualBar: false,
    challenges: [
      { title: 'Feed Grade Variability', desc: 'Processing plant performance is significantly affected by feed grade variability that is difficult to predict from limited drill-hole data alone.' },
      { title: 'Stockpile Management', desc: 'Managing ore stockpiles across large surface areas without real-time grade intelligence creates blending inefficiencies and processing cost overruns.' },
      { title: 'Ore Characterisation at Exploration Stage', desc: 'Understanding mineralogical character before drilling investment is typically impossible — NOVA7 spectral analysis provides preliminary ore type indicators from satellite data.' },
    ],
    solutions: [
      { icon: 'Layers', title: 'Spectral Ore Characterisation', desc: 'Iron oxide (Fe), silicification (Si), clay mineral indices and alteration intensity from Sentinel-2 and ASTER — preliminary ore type characterisation before drilling.' },
      { icon: 'BarChart2', title: 'Stockpile Monitoring', desc: 'NOVA7 Stockpile Monitoring Engine uses multitemporal satellite imagery to track surface area, volume change and spectral grade indicators across active stockpiles.' },
      { icon: 'Database', title: 'Digital Twin Integration', desc: 'Processing data integrated into the NOVA7 Digital Twin — connecting satellite ore characterisation with plant performance data for operational intelligence.' },
    ],
    products: [
      { name: 'Stockpile Monitoring', href: '/stockpile', desc: 'Satellite-based stockpile volume and spectral grade monitoring.' },
      { name: 'Digital Twins', href: '/twin', desc: '3D operational data visualisation for processing plant integration.' },
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Spectral mineral characterisation for feed ore assessment.' },
    ],
    cta: { headline: 'Satellite Intelligence for Every Stage of the Processing Workflow', href: '/demo', label: 'Request a Demonstration' },
  },

  development: {
    label: 'International Development',
    hero: {
      image: 'https://images.unsplash.com/photo-1486325212027-8081e485255e?w=1600&q=85&fit=crop',
      headline: 'Mineral Intelligence for Sustainable Development',
      sub: 'XELTIS supports development organisations, NGOs and multilateral institutions with mineral intelligence tools designed for responsible natural resources governance and community benefit.',
    },
    showQualBar: false,
    challenges: [
      { title: 'Linking Minerals to Development Outcomes', desc: 'Development organisations working in resource-rich countries struggle to access independent mineral data to inform sustainable development programming and community benefit mechanisms.' },
      { title: 'Conflict-Sensitive Mineral Governance', desc: 'In fragile or conflict-affected settings, mineral exploitation governance requires transparent, verifiable data to build trust between governments, communities and international partners.' },
      { title: 'Capacity in Resource-Rich Nations', desc: 'Geoscience capacity in many resource-rich developing countries is limited — requiring accessible tools and training that do not depend on expensive specialist hardware or software.' },
    ],
    solutions: [
      { icon: 'Globe', title: 'Independent Mineral Assessment', desc: 'Satellite-based mineral intelligence independent of government or operator data — providing development organisations with verified prospectivity context for programming decisions.' },
      { icon: 'Users', title: 'Community-Integrated Platforms', desc: 'The MADINI programme demonstrates XELTIS tools deployed in a community-centred development context — real-time dashboards, multi-stakeholder governance, conflict-sensitive design.' },
      { icon: 'GraduationCap', title: 'Capacity Development', desc: 'XELTIS training programmes have supported 53+ natural resources professionals in Africa. Curriculum spans satellite mineral assessment, evidence classification and responsible sourcing.' },
    ],
    products: [
      { name: 'Customer Stories', href: '/stories', desc: 'International Alert × XELTIS MADINI programme — minerals for peace and development.' },
      { name: 'Training', href: '/training', desc: 'Natural resources intelligence training for development sector professionals.' },
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Accessible satellite mineral assessment deployable in any jurisdiction.' },
    ],
    cta: { headline: 'Mineral Intelligence That Serves Communities', href: '/demo', label: 'Discuss a Partnership' },
  },

  'responsible-sourcing': {
    label: 'Responsible Sourcing',
    hero: {
      image: 'https://images.unsplash.com/photo-1500534314209-a25ddb2bd429?w=1600&q=85&fit=crop',
      headline: 'Traceable, Verifiable Responsible Sourcing Intelligence',
      sub: 'XELTIS STANDARD provides the evidence classification framework for mineral supply chain traceability — from satellite E0 screening through field-verified E3 chain of custody documentation.',
    },
    showQualBar: false,
    challenges: [
      { title: 'Supply Chain Due Diligence Complexity', desc: 'EU CSRD, OECD Due Diligence Guidance and US Dodd-Frank Section 1502 require documented provenance of minerals from origin — but supply chain data is fragmented, inconsistent and often unverifiable.' },
      { title: 'Conflict Mineral Risk', desc: 'Identifying and managing conflict mineral risk requires traceable, site-specific data that connects geological origin with processing and export chain — rarely available in practice.' },
      { title: 'ESG Disclosure Requirements', desc: 'Growing investor and regulatory demand for quantified ESG mineral context — biodiversity impact, land cover disruption, community benefit — requires systematic data collection frameworks.' },
    ],
    solutions: [
      { icon: 'Shield', title: 'XELTIS STANDARD Evidence Framework', desc: '90-chapter assessment framework with explicit E0–E5 evidence classification, AM0–AM5 asset maturity and documented chain of custody — structured for responsible sourcing due diligence.' },
      { icon: 'Database', title: 'Evidence Chain', desc: 'Digital chain of custody tracking from satellite scan through field verification, assay data and export documentation — immutable audit trail for responsible sourcing compliance.' },
      { icon: 'Leaf', title: 'Environmental Integration', desc: 'WorldCover land cover, TWI hydrological sensitivity and vegetation condition integrated in every assessment — providing ESG environmental context for responsible sourcing disclosure.' },
    ],
    products: [
      { name: 'Evidence Chain', href: '/chain', desc: 'Digital chain of custody for mineral supply chain traceability.' },
      { name: 'XELTIS STANDARD', href: '/methodology', desc: '90-chapter responsible mineral assessment framework.' },
      { name: 'JORC Reporting', href: '/jorc-reporting', desc: 'Structured reporting with explicit evidence class disclosure.' },
    ],
    cta: { headline: 'Build a Defensible Responsible Sourcing Programme', href: '/demo', label: 'Speak with a Specialist' },
  },

  'due-diligence': {
    label: 'Mineral Asset Due Diligence',
    hero: {
      image: 'https://images.unsplash.com/photo-1611974789855-9c2a0a7236a3?w=1600&q=85&fit=crop',
      headline: 'Independent Mineral Asset Due Diligence',
      sub: 'Verify mineral project claims independently before investment commitment — using satellite spectral analysis cross-referenced against operator-reported geology.',
    },
    showQualBar: false,
    challenges: [
      { title: 'Operator Data Reliability', desc: 'Mineral project vendors have clear incentives to present favourable geological interpretation. Independent satellite verification provides a check on claimed mineral endowment.' },
      { title: 'Time Pressure in Transactions', desc: 'Acquisition timelines rarely allow for field verification campaigns. NOVA7 delivers satellite-based preliminary verification in under 60 seconds for any global location.' },
      { title: 'Portfolio Consistency', desc: 'Investment portfolios spanning multiple jurisdictions and commodity types need consistent, comparable scoring methodology — not qualitative assessments from different consultants.' },
    ],
    solutions: [
      { icon: 'Shield', title: 'Independent Spectral Verification', desc: 'NOVA7 satellite analysis is fully independent of operator-provided data. Sentinel-2 spectral indices, SAR structural analysis and terrain derivatives computed fresh for every assessment.' },
      { icon: 'FileText', title: 'Investment-Grade Documentation', desc: 'XELTIS STANDARD reports provide explicit E0 evidence class disclosure, AM asset maturity rating, and structured geological interpretation suitable for investment committee review.' },
      { icon: 'TrendingUp', title: 'Portfolio Comparison', desc: 'Score and compare multiple acquisition targets using identical MCDA methodology — producing defensible rankings for portfolio allocation decisions.' },
    ],
    products: [
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Independent satellite mineral verification for any global asset.' },
      { name: 'XELTIS STANDARD', href: '/methodology', desc: 'Investment-grade evidence classification and reporting framework.' },
      { name: 'Enterprise Access', href: '/demo', desc: 'API and batch access for portfolio-scale due diligence programmes.' },
    ],
    cta: { headline: 'Verify Before You Invest', href: '/demo', label: 'Request a Due Diligence Demo' },
  },

  commodities: {
    label: 'Commodity Intelligence',
    hero: {
      image: 'https://images.unsplash.com/photo-1611974789855-9c2a0a7236a3?w=1600&q=85&fit=crop',
      headline: 'Live Commodity Intelligence for Natural Resources Decisions',
      sub: 'NOVA7 tracks 29 commodity prices in real time, combined with satellite mineral prospectivity data — connecting market signals to exploration and investment decisions.',
    },
    showQualBar: false,
    challenges: [
      { title: 'Connecting Price to Prospectivity', desc: 'Exploration and investment decisions require simultaneous assessment of market price signals and geological prospectivity — typically managed in separate disconnected workflows.' },
      { title: 'Critical Mineral Price Volatility', desc: 'Lithium, cobalt, nickel, and rare earth prices have shown extreme volatility. Exploration capital allocation decisions require integrated market context.' },
      { title: 'Commodity-Specific Exploration Targeting', desc: 'Different commodity price environments require re-prioritising exploration pipelines — but most tools cannot rapidly re-weight prospectivity scoring for different target commodities.' },
    ],
    solutions: [
      { icon: 'TrendingUp', title: 'Live Commodity Pricing', desc: 'NOVA7 integrates live prices for 29 commodities via Trading Economics / IMF data — gold, copper, lithium, cobalt, rare earths and industrial metals updated continuously.' },
      { icon: 'Satellite', title: 'Commodity-Weighted Prospectivity', desc: 'NOVA7 MCDA supports commodity-specific indicator weighting — re-prioritising iron oxide, silicification, clay alteration and structural complexity based on target commodity.' },
      { icon: 'BarChart2', title: 'Commodity Deals Intelligence', desc: 'NOVA7 Commodity Deals Engine provides structured commodity transaction screening, deal matching and pricing benchmarking for buyers and sellers.' },
    ],
    products: [
      { name: 'Commodity Deals', href: '/deals', desc: 'Structured commodity deal screening and transaction intelligence.' },
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Live commodity prices integrated with satellite mineral prospectivity.' },
      { name: 'Investment Intelligence', href: '/investment', desc: 'Portfolio screening combining market and geological intelligence.' },
    ],
    cta: { headline: 'Connect Market Intelligence to Geological Reality', href: '/demo', label: 'Explore Commodity Intelligence' },
  },

  energy: {
    label: 'Energy & Natural Resources',
    hero: {
      image: 'https://images.unsplash.com/photo-1446776653964-20c1d3a81b06?w=1600&q=85&fit=crop',
      headline: 'Satellite Intelligence for Energy Transition Minerals',
      sub: 'The energy transition depends on critical mineral supply. XELTIS provides satellite-based prospectivity intelligence for lithium, cobalt, nickel, copper and rare earth elements essential to clean energy technology.',
    },
    showQualBar: false,
    challenges: [
      { title: 'Energy Transition Mineral Demand', desc: 'Solar panels, wind turbines, EV batteries and grid storage require unprecedented volumes of copper, lithium, cobalt, nickel and rare earths — driving urgent need for new supply.' },
      { title: 'Geological Data Gaps', desc: 'Many regions critical to energy transition mineral supply — Africa, Central Asia, South America — lack comprehensive geological datasets accessible to international developers.' },
      { title: 'ESG Requirements for Clean Energy Supply Chains', desc: 'Clean energy companies face investor and regulatory scrutiny of their mineral supply chains — requiring traceable, environmentally verified sourcing documentation.' },
    ],
    solutions: [
      { icon: 'Satellite', title: 'Energy Metal Prospectivity', desc: 'Commodity-targeted spectral screening for lithium (clay alteration, Li-bearing pegmatites), cobalt (mafic ultramafic), copper (iron oxide-copper-gold) and rare earth (carbonatite) environments.' },
      { icon: 'Leaf', title: 'ESG-Integrated Assessment', desc: 'NOVA7 environmental layers (WorldCover, TWI, vegetation) provide clean energy supply chain ESG context — identifying mineral potential alongside environmental sensitivity.' },
      { icon: 'Shield', title: 'Responsible Sourcing Documentation', desc: 'XELTIS STANDARD evidence classification supports clean energy company supply chain due diligence — from E0 satellite screen through E3 field-verified chain of custody.' },
    ],
    products: [
      { name: 'NOVA7 Platform', href: '/nova7', desc: 'Energy transition mineral prospectivity for any global jurisdiction.' },
      { name: 'Responsible Sourcing', href: '/industries/responsible-sourcing', desc: 'Supply chain documentation for clean energy ESG compliance.' },
      { name: 'Critical Minerals', href: '/industries/critical-minerals', desc: 'Strategic critical mineral screening for energy transition planning.' },
    ],
    cta: { headline: 'Accelerate Energy Transition Mineral Discovery', href: '/demo', label: 'Request a Demonstration' },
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
        <SEO canonical="/industries" title="Industries | XELTIS" description="XELTIS serves mining, investment, government and environment sectors with satellite mineral intelligence." />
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
      <SEO
        canonical={`/industries/${slug}`}
        title={`${industry.label} | XELTIS`}
        description={hero.sub}
      />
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
        <section className="bg-corp-navy py-5 px-6">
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
                <span className="text-white/70 text-xs uppercase tracking-wide">{label}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Challenges */}
      <section className="bg-white py-20 px-6">
        <div className="max-w-editorial mx-auto">
          <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Industry Challenges</span>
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
          <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">XELTIS Solutions</span>
          <h2 className="font-heading font-black text-h2 text-corp-navy mb-12 max-w-2xl">
            How XELTIS addresses these challenges
          </h2>
          <div className="grid md:grid-cols-3 gap-8">
            {solutions.map(({ icon, title, desc }, i) => {
              const Icon = ICONS[icon] || Database;
              return (
                <div key={i} className="bg-white rounded-2xl border border-corp-border p-7 shadow-sm hover:shadow-md transition-shadow">
                  <div className="w-12 h-12 rounded-xl bg-corp-blue/10 flex items-center justify-center mb-5">
                    <Icon className="w-6 h-6 text-corp-blue-700" />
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
          <span className="text-xs font-semibold uppercase tracking-widest text-corp-blue-700 mb-3 block">Recommended</span>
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
                <h3 className="font-heading font-bold text-corp-navy mb-2 group-hover:text-corp-blue-700 transition-colors">
                  {name}
                </h3>
                <p className="text-corp-sub text-sm leading-relaxed mb-4">{desc}</p>
                <span className="inline-flex items-center gap-1 text-corp-blue-700 text-xs font-semibold">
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
        <Link to="/" className="text-sm text-corp-muted hover:text-corp-blue-700 transition-colors">← Back to XELTIS</Link>
      </div>
    </div>
  );
}
