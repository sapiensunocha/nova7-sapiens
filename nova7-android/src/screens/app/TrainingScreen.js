import React, { useState, useEffect, useCallback } from 'react';
import {
  View, Text, StyleSheet, ScrollView, FlatList,
  TouchableOpacity, Share, Alert, SafeAreaView,
  StatusBar, Animated, Platform,
} from 'react-native';
import * as SecureStore from 'expo-secure-store';
import { Ionicons } from '@expo/vector-icons';
import { colors, spacing, radius } from '../../config/theme';

/* ─────────────────────────────────────────────
   STORAGE KEY
───────────────────────────────────────────── */
const STORAGE_KEY = 'xeltis_training_progress_mobile';

/* ─────────────────────────────────────────────
   MODULE & LESSON DATA
───────────────────────────────────────────── */
const MODULES = [
  {
    id: 1,
    title: 'Welcome to Xeltis Nova7',
    icon: '🌍',
    color: '#F59E0B',
    lessons: [
      {
        title: 'What is the Xeltis Platform?',
        duration: '4 min',
        content: `Xeltis Nova7 is an AI-powered Earth Intelligence Platform purpose-built for the modern mining industry. At its core, Nova7 aggregates satellite imagery, geological survey data, commodity market feeds, environmental sensors, and geospatial databases into a single unified intelligence layer.

The platform is organized around twelve specialized intelligence engines, each one a domain expert system trained on decades of mining science, geotechnical literature, regulatory frameworks, and real-world project data. These engines span the full lifecycle of a mining asset — from early-stage exploration through feasibility, environmental permitting, operations optimization, and ultimately to marketplace trading.

Geographically, the platform was designed first for the Democratic Republic of Congo — one of the world's most resource-rich and logistically complex mining jurisdictions. The DRC database covers 90 mineral occurrence points across eight provinces, with particular depth in the Copperbelt provinces of Haut-Katanga and Lualaba.

Users include mining engineers, exploration geologists, environmental consultants, mine financiers, commodity traders, government regulators, and development economists. The platform operates as a mobile-first Progressive Web App supplemented by a native Android application for offline field use.`,
      },
      {
        title: 'Your Dashboard & Profile',
        duration: '3 min',
        content: `Your Xeltis profile is the identity layer that connects your work across all twelve intelligence engines. Setting it up correctly ensures that reports are attributed to the right professional and that your verification badge is displayed to marketplace counterparties.

To set up your profile, navigate to the Profile section. Enter your display name and professional role — select from Exploration Geologist, Mining Engineer, Environmental Consultant, Investment Analyst, Government Official, or Commodity Trader. The platform uses your stated role to weight certain intelligence engine outputs.

The verified badge is earned by submitting a government-issued ID and a professional credential. The Xeltis compliance team reviews submissions within 24-48 hours. Verified sellers in the marketplace command statistically higher buyer trust and close transactions at a 34% higher rate than unverified accounts.`,
      },
      {
        title: 'Navigation & Key Features',
        duration: '3 min',
        content: `The Xeltis Nova7 interface is organized into six primary zones: Map, Dashboard, Community, Marketplace, Resources, and Settings. On mobile, the bottom tab bar provides quick access to the five most-used zones: Map, Analyze, Dashboard, Market, and Community.

The Map zone is your spatial workspace — it presents a dark-mode interactive map over which you can overlay the platform's twelve intelligence layers. The Dashboard provides a summary of all analyses conducted, organized by date and location. The Community zone connects you with the Mining Intelligence Network.

The Marketplace is where you list and trade mineral products, negotiate contracts, and track order fulfillment. The Resources zone provides access to the DRC Geology Database, regulatory documents, and archived intelligence reports. A hamburger menu in the top-right of mobile reveals the full navigation including Settings, Profile, and Reports.`,
      },
      {
        title: 'Account Settings & Security',
        duration: '2 min',
        content: `Securing your Xeltis account is critical because it holds access to sensitive geological analysis results, marketplace transaction records, and proprietary investment intelligence reports.

Password management follows modern best practices: passwords must be at least 12 characters and include a mix of uppercase, lowercase, digits, and special characters. Two-factor authentication (2FA) via TOTP authenticator apps is strongly recommended for all users.

Offline mode is a key capability for field geologists working in remote DRC provinces. When enabled in Settings → Offline Mode, the platform downloads the DRC Geology Database, your last 20 analysis results, and saved map bookmarks to local device storage.`,
      },
    ],
  },
  {
    id: 2,
    title: 'Map & Satellite Intelligence',
    icon: '🛰️',
    color: '#6366F1',
    lessons: [
      {
        title: 'The Smart Grid Map',
        duration: '5 min',
        content: `The Smart Grid Map is the primary spatial interface of the Xeltis Nova7 platform. Unlike a conventional GIS viewer, the Smart Grid Map is an active intelligence layer — it continuously computes and renders AI-generated analysis overlays in response to user interaction.

The map is divided into an invisible intelligence grid of one-kilometer cells. Each cell is a discrete analysis unit that can be queried independently or as part of a larger polygon selection. When you tap any cell, the platform cross-references the coordinates against twelve intelligence engine databases, returning results in under three seconds.

Basemap options include standard satellite imagery (Sentinel-2, 10m resolution), true-color Landsat-8 (30m resolution), terrain elevation with hillshade, and a dark-mode OpenStreetMap overlay. The terrain elevation layer is particularly valuable for assessing access routes to mining sites.`,
      },
      {
        title: 'Selecting Analysis Locations',
        duration: '4 min',
        content: `Selecting the right analysis location is the most consequential step in any Xeltis workflow. A poorly chosen analysis point will produce misleading intelligence results regardless of the underlying AI model sophistication.

The most reliable method is direct coordinate entry in decimal degrees (for example, -10.6512, 25.3821 for a point in the Copperbelt province of Haut-Katanga). The map will fly to that location and place a pin. The location search function also accepts place names, mining license numbers (using DRC CAMI nomenclature), river names, and landmark descriptions.

A best practice for systematic exploration surveys is to establish a grid of analysis points using the Grid Tool. Define a rectangular bounding box and grid spacing (for example, 500m × 500m) and automatically create evenly spaced analysis pins for batch analysis.`,
      },
      {
        title: 'Satellite Imagery Layers',
        duration: '5 min',
        content: `The platform's primary satellite source is the European Space Agency's Sentinel-2 MultiSpectral Instrument (MSI), which captures imagery in 13 spectral bands at 10-60 meter resolution. Sentinel-2 has a 5-day revisit cycle globally, meaning cloud-free imagery is typically available every 10-20 days for most DRC locations.

Landsat-8/9 OLI imagery (30m resolution, 16-day revisit) provides a longer historical archive back to 1972, enabling temporal change analysis. The platform's Change Detection layer uses multi-temporal Landsat stacks to identify land cover changes — for example, detecting unauthorized artisanal mining encroachment on a licensed concession.

For high-resolution assessments, the platform integrates commercial Maxar WorldView-3 imagery (31cm panchromatic resolution). This is used for detailed infrastructure mapping, stockpile volume estimation, and the RockScanner engine's spectral mineral identification module.`,
      },
      {
        title: 'Saving & Exporting Results',
        duration: '3 min',
        content: `Every analysis run on the Xeltis platform is automatically saved to your account's analysis history. The platform also provides options for exporting results to external systems, sharing with colleagues, and generating professional reports.

The PDF Intelligence Report is the most common export format. It includes the analysis location map, the satellite imagery used, engine-by-engine results with confidence scores, the raw data table, and an attribution block with your name, professional role, and the Xeltis platform watermark. GeoJSON and CSV exports are available for integration with QGIS, ArcGIS, or spreadsheet analysis.

To share results with colleagues who have Xeltis accounts, use the "Share" function, which generates a read-only link. For external parties, you can generate a time-limited public link that expires after 7 or 30 days, optionally password-protected.`,
      },
    ],
  },
  {
    id: 3,
    title: 'The 12 Intelligence Engines',
    icon: '⛏️',
    color: '#10B981',
    lessons: [
      {
        title: 'Mining Intelligence',
        duration: '5 min',
        content: `The Mining Intelligence Engine is the flagship capability of Xeltis Nova7. It synthesizes geological survey data, spectral satellite analysis, regional geochemistry databases, historical production records, and structural geology models to produce a quantitative assessment of mineral potential.

For each analysis point, the engine returns confidence scores for up to fourteen mineral types: gold, copper, cobalt, coltan, cassiterite, wolframite, lithium, manganese, bauxite, diamond kimberlite indicators, iron ore, nickel, chromite, and REE. Scores above 70% are high-confidence indications warranting field sampling; 40-70% indicates moderate potential; below 40% is low priority.

For copper, the engine distinguishes between oxide and sulphide mineralogy — oxide ores are amenable to heap leach with SX-EW (solvent extraction-electrowinning) to produce cathode copper; sulphide ores require flotation concentration followed by smelting. This mineralogy classification directly informs the processing cost assumptions in the Strategic Investment Engine's ROI model.`,
      },
      {
        title: 'JORC Report & Compliance',
        duration: '6 min',
        content: `The JORC (Joint Ore Reserves Committee) Code is the internationally recognized standard for public reporting of mineral exploration results, mineral resources, and ore reserves. The JORC 2012 Code defines the terminology, classification system, and materiality standards governing how mining companies communicate resource estimates to investors and regulators.

The JORC 2012 classification system places mineral resources into three categories: Inferred Resources (lowest confidence), Indicated Resources (moderate confidence), and Measured Resources (highest confidence). A critical principle is that resource classifications must be supported by a Competent Person — a geologist or mining engineer with at least five years of relevant experience.

The Xeltis JORC Engine accelerates report preparation by automatically structuring geological data in JORC Table 1 format. The engine pulls your analysis data and prompts you to complete each criteria field, flagging any fields where available data may be insufficient for JORC 2012 minimum reporting standards.`,
      },
      {
        title: 'Environmental & Green Intel',
        duration: '4 min',
        content: `The Environmental Intelligence Engine provides a multi-dimensional assessment of the ecological status and environmental sensitivity of any analysis location. It is critical for mining projects that must comply with environmental and social impact assessment requirements, IFC Performance Standards, or Equator Principles.

The engine's primary metric is the Normalized Difference Vegetation Index (NDVI), derived from Sentinel-2 near-infrared and red bands. NDVI ranges from -1.0 (open water or barren soil) to +1.0 (dense, healthy vegetation). In the DRC Copperbelt, background copper concentrations in surface soils can naturally reach 500-2,000 ppm, which complicates attribution of soil contamination to mining versus natural processes.

Water quality assessment uses satellite-derived turbidity indices, proximity analysis to artisanal mining sites, and watershed modelling to estimate the risk of acid mine drainage and heavy metal leaching into surface water systems. The engine identifies the primary drainage catchment and flags downstream communities and protected water bodies that could be affected.`,
      },
      {
        title: 'Disaster Risk Assessment',
        duration: '4 min',
        content: `The Disaster Risk Assessment Engine evaluates natural hazard exposure across three primary categories: seismic risk, flood risk, and mass movement (landslide and slope failure) risk. For mining projects, natural hazard risk is both a physical safety concern and a financial risk.

Seismic hazard assessment is based on peak ground acceleration (PGA) data from global seismic hazard models. The engine returns a seismic hazard rating (Low/Moderate/High/Very High) along with the estimated 475-year return period PGA — the standard design earthquake for most infrastructure. In the DRC, seismic hazard is elevated in eastern provinces (North Kivu, South Kivu) due to the East African Rift System.

Flood hazard assessment integrates terrain elevation models, river network data, historical precipitation records, and hydraulic modeling to produce a flood inundation probability map for three return periods: 10-year, 100-year, and 500-year floods. Mine infrastructure siting should reference the 100-year flood depth as a minimum freeboard requirement.`,
      },
      {
        title: 'Strategic & Investment Intel',
        duration: '5 min',
        content: `The Strategic Investment Intelligence Engine transforms raw geological and environmental analysis data into a format directly useful for investment decision-making. It is designed for mining finance professionals, DFIs, private equity investors, and mining company board members.

The engine's primary output is the ESG Score, a composite rating aggregating environmental impact (30%), social impact (30%), governance quality (20%), and economic development contribution (20%) into a single score from 0 to 100. The ROI Model provides a preliminary DCF financial analysis computing NPV at 10% discount rate and IRR over a 15-year mine life, with user-adjustable assumptions.

The Investment Committee Brief is the engine's signature output: a five-page structured document including executive summary, geological highlights, key financial metrics (NPV, IRR, capex estimate, payback period), ESG risk summary, and a risk matrix table. Generating a complete Investment Committee Brief takes under five minutes on the Xeltis platform.`,
      },
      {
        title: 'Agriculture Intelligence',
        duration: '4 min',
        content: `The Agriculture Intelligence Engine extends Xeltis's analytical scope beyond mining to address food security, land use planning, and sustainable co-existence of agricultural and mining activities in mineral-rich regions.

Crop suitability assessment evaluates whether a location's soil type, rainfall pattern, temperature range, elevation, and terrain slope are suitable for cultivating any of 24 major crops, including maize, cassava, beans, groundnuts, rice, sorghum, banana, coffee, cocoa, palm oil, and soybeans. Suitability ratings range from 0% (unsuitable) to 100% (highly suitable).

Food security analysis estimates the impact of a proposed mining development on local food production capacity. By combining crop suitability maps, estimated subsistence farmer populations, and caloric yield factors, the engine calculates the caloric production loss associated with converting agricultural land to mining use — a direct input to Social Impact Assessment documentation.`,
      },
    ],
  },
  {
    id: 4,
    title: 'Marketplace & Trading',
    icon: '🏪',
    color: '#F97316',
    lessons: [
      {
        title: 'Browsing Mineral Listings',
        duration: '3 min',
        content: `The Xeltis Marketplace is a B2B trading platform designed specifically for the mineral and mining products sector. It connects verified mineral sellers — including licensed artisanal miners, small and medium mining operations, and processing plants — with qualified buyers including commodity traders, smelters, off-takers, and end-users.

Browsing listings begins on the Marketplace landing page, which presents a filterable grid of active mineral offers. You can filter by mineral type (copper cathode, copper concentrate, cobalt hydroxide, gold dore, coltan, cassiterite), by province of origin, by minimum and maximum quantity, by price range, and by seller verification status.

Each listing card shows the mineral type, quantity available, asking price per unit (in USD), seller display name and verification badge, province of origin, and the listing's associated intelligence score — a composite rating reflecting geological quality, environmental compliance, and seller transaction track record.`,
      },
      {
        title: 'Creating a Listing',
        duration: '4 min',
        content: `Creating a mineral listing requires a verified seller account. Verification is a prerequisite because the platform's trust model is built on assuring buyers about the legal provenance of minerals — a critical concern given international regulations including the OECD Due Diligence Guidance, the EU Conflict Minerals Regulation, and the US Dodd-Frank Section 1502.

The listing creation form has four sections. First: mineral product specifications (mineral type, product form, purity or grade, quantity, unit of measure). Second: commercial terms (asking price, minimum order quantity, price negotiability, payment method, delivery terms). Third: provenance documentation (mining license number in DRC CAMI format, mine location GPS coordinates, license certificate, mineral export certificate, assay results). Fourth: images and linked Xeltis Intelligence Analysis.

Once submitted, the listing undergoes compliance review (typically 2-4 hours during business hours) before being published. Listings that fail the compliance check are returned with specific feedback on what documentation is missing.`,
      },
      {
        title: 'Order Tracking',
        duration: '3 min',
        content: `The Xeltis order tracking system provides end-to-end visibility over the lifecycle of a mineral trade from initial negotiation through final delivery and settlement, with a tamper-evident record of each transaction milestone.

Orders progress through structured stages: Inquiry Submitted → Terms Negotiated → Purchase Order Issued → Production/Readiness Confirmed → Quality Inspection → Shipment Dispatched → Documents Submitted → Payment Completed → Order Closed. The platform maintains a timestamped, immutable log of all stage transitions, document uploads, and communications.

For buyers conducting supply chain due diligence under the EU Conflict Minerals Regulation or Dodd-Frank, the Xeltis order record constitutes a structured compliance record satisfying OECD Due Diligence Guidance chain-of-custody requirements. Dispute resolution is facilitated through an escrow mechanism available for orders above USD 10,000.`,
      },
      {
        title: 'Seller Verification & Trust',
        duration: '3 min',
        content: `Seller verification is the cornerstone of the Xeltis Marketplace's trust architecture. The verification system has three tiers. Tier 1 (Basic Verification) requires a government-issued photo ID and valid mining license — 24-48 hours to complete, unlocks listings up to 10 metric tonnes. Tier 2 (Operational Verification) adds a site visit or video call confirmation, tax clearance certificate, and reference checks — 3-5 business days, no quantity cap.

Tier 3 (Premium Verified) requires an audit of the operation's Environmental and Social Management System against IFC Performance Standards. Tier 3 sellers receive a gold "Premium Verified" badge and preferential ranking in marketplace search results.

The seller rating system complements formal verification with peer-based trust signals. After each completed transaction, buyers rate sellers on product quality, documentation completeness, communication, and delivery timeliness. Sellers with ratings below 3.5 stars receive a performance warning.`,
      },
    ],
  },
  {
    id: 5,
    title: 'Community & Networking',
    icon: '💬',
    color: '#8B5CF6',
    lessons: [
      {
        title: 'The Mining Intelligence Network',
        duration: '3 min',
        content: `The Xeltis Community is a professional knowledge-sharing network embedded directly within the platform, designed to facilitate peer learning and professional connection among the global community of mining engineers, exploration geologists, environmental scientists, commodity traders, investors, and government officials.

The Community is organized around a discussion feed showing posts from professionals you follow and categories you subscribe to. Posts can include text, images, file attachments, and embedded Xeltis Intelligence analysis cards — live links to specific analysis results that other community members can interact with.

The Community feed supports technical questions, market intelligence posts, job postings, project partnership opportunities, regulatory updates, and event announcements. The ranking algorithm prioritizes posts from verified professionals in your field and from geographic regions most relevant to your work location.`,
      },
      {
        title: 'Creating Posts & Categories',
        duration: '2 min',
        content: `When creating a post, select the primary category from: Technical Discussion, Market Intelligence, Project Opportunities, Regulatory & Policy, Environmental & ESG, Research & Publications, or Community & Events. Selecting the correct category ensures your post reaches community members who subscribe to that category.

After selecting a category, add up to five tags from the curated taxonomy (for example, "copper-cathode", "SX-EW", "Copperbelt", "JORC-compliant", "artisanal-mining"). You can attach an analysis from your Xeltis account — this embeds a live card showing the analysis location on a map with key intelligence results.

Posts support rich text formatting including bold, italic, bullet lists, numbered lists, and LaTeX notation for equations. The most engaged posts pose a specific question with sufficient technical context, or share a concrete finding that peers can comment on with their own experience.`,
      },
      {
        title: 'Professional Networking',
        duration: '3 min',
        content: `The professional networking features help mining and minerals industry professionals build a relevant, high-quality professional network. The platform's network discovery algorithms prioritize expertise match, geographic relevance, and mutual connections over simple follower counts.

You can find professionals through People Search (by name, company, professional role, or expertise area), the Discover tab (surfaces suggested profiles based on your role, engines used, and geographic regions analyzed), and automatic suggestions when multiple users have analyzed the same location.

For structured project collaboration, the platform offers shared Project Spaces — private workspaces where a defined team can share analyses, documents, and discussions with role-based access control (project owner, editor, viewer). The endorsement system allows community members to endorse connections for specific technical skills, contributing to the endorsed person's expertise score.`,
      },
    ],
  },
  {
    id: 6,
    title: 'Offline Mode & Field Use',
    icon: '📡',
    color: '#EC4899',
    lessons: [
      {
        title: 'Offline Caching & Sync',
        duration: '4 min',
        content: `One of the defining design requirements of Xeltis Nova7 is its ability to function reliably in low-connectivity environments. Field geologists conducting exploration surveys in DRC interior provinces — Maniema, Tanganyika, Bas-Uélé — routinely work where connectivity is intermittent and interruptions can last hours or days.

Offline mode is activated from Settings → Offline Mode → Enable Offline Cache. It pre-downloads the DRC Geology Database (90 mineral occurrence points, geological formation maps, mining license boundaries), your last 50 analysis results, and map tiles for specified geographic regions.

When you conduct an analysis in offline mode, the platform applies locally cached geological models to return an offline confidence estimate (clearly labeled "OFFLINE ESTIMATE"). All offline analyses are queued and automatically submitted to live AI servers when connectivity is restored. Data sync uses delta synchronization — only changes since the last sync are transmitted, minimizing data transfer.`,
      },
      {
        title: 'DRC Geology Database',
        duration: '4 min',
        content: `The DRC Geology Database is the foundational geological reference layer underlying all of the platform's analysis capabilities for DRC locations. It covers 90 mineral occurrence points across eight provinces: Haut-Katanga, Lualaba, Maniema, Tanganyika, Sud-Kivu, Nord-Kivu, Ituri, and Haut-Lomami.

For each mineral occurrence point, the database records mineral type (primary and secondary), estimated grade range, deposit type classification (porphyry copper, sediment-hosted stratiform copper, gold in greenstone, alluvial diamond, pegmatite lithium), associated geological formation, historical production status, and applicable CAMI mining licenses.

A specialized dataset is the SX-EW Cathode Production Registry, tracking all DRC operations producing copper cathode via solvent extraction-electrowinning. SX-EW is the process by which copper oxide ore is dissolved in dilute sulfuric acid, the copper-bearing solution (PLS — pregnant leach solution) is processed through solvent extraction to produce a purified copper electrolyte, and copper is plated onto stainless steel blanks in an electrowinning cell to produce LME Grade A copper cathode.`,
      },
      {
        title: 'Field Best Practices',
        duration: '3 min',
        content: `Effective field use of Xeltis Nova7 requires combining the platform's digital intelligence capabilities with sound geological field methods. The platform is a decision-support tool, not a replacement for field observation, sampling, and professional geological judgment.

Before departing for a field campaign: enable offline mode and pre-download map tiles for the target region; run online analyses for all planned drill or sample locations; download relevant DRC Geology Database sections; and print or save PDF copies of critical intelligence reports. This preparation typically takes 15-30 minutes.

In the field, use the Xeltis mobile app as a GPS-referenced field notebook. When you observe a geological outcrop, tap your current GPS location to create a field observation point, attach photos, record observations, and link to the nearest pre-run Xeltis analysis. The RockScanner engine can be invoked directly from the field observation screen by tapping "Analyze Rock" and pointing your phone camera at the outcrop for a preliminary rock type and mineralogy assessment.`,
      },
    ],
  },
];

const TOTAL_LESSONS = MODULES.reduce((acc, m) => acc + m.lessons.length, 0);

/* ─────────────────────────────────────────────
   QUIZ DATA
───────────────────────────────────────────── */
const QUIZ = [
  {
    q: 'What does SX-EW stand for in copper cathode production?',
    options: ['Solvent Extraction – Electrowinning', 'Surface Extraction – Electrowashing', 'Spectral Exchange – Energy Weighting', 'Selective Extraction – Electroplating'],
    answer: 0,
  },
  {
    q: 'Which satellite provides primary imagery for Xeltis with a 5-day revisit cycle?',
    options: ['Landsat-8', 'WorldView-3', 'Sentinel-2', 'MODIS Terra'],
    answer: 2,
  },
  {
    q: 'The JORC Code classifies mineral resources into three categories. Which is NOT one of them?',
    options: ['Inferred', 'Indicated', 'Measured', 'Certified'],
    answer: 3,
  },
  {
    q: 'What does NDVI measure in the Environmental Intelligence Engine?',
    options: ['Normalized Drilling Value Index', 'Normalized Difference Vegetation Index', 'Net Direct Value Impact', 'Normalized Data Validity Index'],
    answer: 1,
  },
  {
    q: 'How many mineral occurrence points are tracked in the DRC Geology Database?',
    options: ['45', '72', '90', '120'],
    answer: 2,
  },
  {
    q: 'Which processing route produces LME Grade A copper cathode from oxide copper ores?',
    options: ['Flotation followed by smelting', 'Cyanide leach with carbon-in-pulp', 'Heap leach with SX-EW', 'Gravity separation followed by electrorefining'],
    answer: 2,
  },
  {
    q: 'What is the minimum passing score for the Xeltis Nova7 certification assessment?',
    options: ['5 out of 10', '6 out of 10', '7 out of 10', '9 out of 10'],
    answer: 2,
  },
  {
    q: 'Which JORC resource category requires the highest level of geological confidence?',
    options: ['Inferred Resource', 'Indicated Resource', 'Measured Resource', 'Probable Reserve'],
    answer: 2,
  },
  {
    q: 'What return period PGA is the standard design earthquake for most mining infrastructure?',
    options: ['50-year', '100-year', '475-year', '1000-year'],
    answer: 2,
  },
  {
    q: "What does the Xeltis Strategic Investment Engine's ESG Score measure?",
    options: ['Equipment Safety Grading', 'Environmental, Social, Governance & Economic factors', 'Estimated Stockpile Grade', 'Extraction Speed and Grade'],
    answer: 1,
  },
];

/* ─────────────────────────────────────────────
   HELPERS
───────────────────────────────────────────── */
function lessonKey(mIdx, lIdx) {
  return `${mIdx}-${lIdx}`;
}

/* ─────────────────────────────────────────────
   MAIN COMPONENT
───────────────────────────────────────────── */
export default function TrainingScreen({ navigation }) {
  const [progress, setProgress] = useState({});
  const [screen, setScreen] = useState('modules'); // modules | lesson | quiz | result | cert
  const [activeModule, setActiveModule] = useState(null);
  const [activeLesson, setActiveLesson] = useState(null);
  const [quizIndex, setQuizIndex] = useState(0);
  const [quizAnswers, setQuizAnswers] = useState({});
  const [quizScore, setQuizScore] = useState(0);
  const [certNo] = useState(`XELTIS-${Date.now()}`);
  const [certName, setCertName] = useState('');
  const fadeAnim = useState(new Animated.Value(0))[0];

  /* Load progress from SecureStore */
  useEffect(() => {
    SecureStore.getItemAsync(STORAGE_KEY).then((raw) => {
      if (raw) {
        try { setProgress(JSON.parse(raw)); } catch {}
      }
    }).catch(() => {});
  }, []);

  const saveProgress = useCallback((p) => {
    setProgress(p);
    SecureStore.setItemAsync(STORAGE_KEY, JSON.stringify(p)).catch(() => {});
  }, []);

  const fadeIn = () => {
    fadeAnim.setValue(0);
    Animated.timing(fadeAnim, { toValue: 1, duration: 300, useNativeDriver: true }).start();
  };

  useEffect(() => { fadeIn(); }, [screen]);

  const completedCount = Object.keys(progress).length;
  const overallPct = Math.round((completedCount / TOTAL_LESSONS) * 100);
  const allDone = completedCount >= TOTAL_LESSONS;

  const isLessonDone = (mIdx, lIdx) => !!progress[lessonKey(mIdx, lIdx)];

  const moduleProgress = (mIdx) => {
    const total = MODULES[mIdx].lessons.length;
    const done = MODULES[mIdx].lessons.filter((_, li) => isLessonDone(mIdx, li)).length;
    return { done, total, pct: done / total };
  };

  const markDone = (mIdx, lIdx) => {
    const key = lessonKey(mIdx, lIdx);
    if (!progress[key]) {
      saveProgress({ ...progress, [key]: true });
    }
  };

  /* ── QUIZ ── */
  const handleQuizAnswer = (optIdx) => {
    if (quizAnswers[quizIndex] !== undefined) return;
    const updated = { ...quizAnswers, [quizIndex]: optIdx };
    setQuizAnswers(updated);
    setTimeout(() => {
      if (quizIndex < QUIZ.length - 1) {
        setQuizIndex(quizIndex + 1);
      } else {
        const score = QUIZ.reduce((acc, q, i) => acc + (updated[i] === q.answer ? 1 : 0), 0);
        setQuizScore(score);
        setScreen('result');
      }
    }, 600);
  };

  /* ── SHARE CERTIFICATE ── */
  const shareCertificate = async () => {
    const dateStr = new Date().toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
    const msg = `🏆 I just earned the Xeltis Nova7 Mining Intelligence Platform Certification!\n\nScore: ${quizScore}/10\nDate: ${dateStr}\nCertificate No: ${certNo}\n\nCertified by Sapiens Ndatabaye, Chief Engineering Officer, Xeltis Intelligence\n\nhttps://xeltis.io/training`;
    try {
      await Share.share({ message: msg, title: 'Xeltis Nova7 Certification' });
    } catch {}
  };

  /* ─────────────────────────────────────────────
     SCREEN: MODULE LIST
  ───────────────────────────────────────────── */
  if (screen === 'modules') {
    return (
      <SafeAreaView style={styles.safe}>
        <StatusBar barStyle="light-content" backgroundColor={colors.bg} />
        <Animated.View style={[styles.flex1, { opacity: fadeAnim }]}>
          {/* Header */}
          <View style={styles.header}>
            <TouchableOpacity onPress={() => navigation.goBack()} style={styles.backBtn}>
              <Ionicons name="arrow-back" size={22} color={colors.accent} />
            </TouchableOpacity>
            <View style={styles.flex1}>
              <Text style={styles.headerTitle}>Nova7 Training</Text>
              <Text style={styles.headerSub}>6 modules · {TOTAL_LESSONS} lessons</Text>
            </View>
            <View style={styles.headerProgress}>
              <Text style={styles.headerProgressText}>{overallPct}%</Text>
            </View>
          </View>

          {/* Overall progress bar */}
          <View style={styles.progressBarContainer}>
            <View style={styles.progressBarTrack}>
              <View style={[styles.progressBarFill, { width: `${overallPct}%`, backgroundColor: colors.accent }]} />
            </View>
            <Text style={styles.progressLabel}>{completedCount}/{TOTAL_LESSONS} lessons completed</Text>
          </View>

          <ScrollView showsVerticalScrollIndicator={false} contentContainerStyle={styles.scrollContent}>

            {/* Start Assessment CTA */}
            {allDone && (
              <TouchableOpacity
                style={styles.assessmentCTA}
                onPress={() => { setQuizIndex(0); setQuizAnswers({}); setScreen('quiz'); }}
              >
                <Text style={styles.assessmentCTAIcon}>🏆</Text>
                <View style={styles.flex1}>
                  <Text style={styles.assessmentCTATitle}>Take Final Assessment</Text>
                  <Text style={styles.assessmentCTASub}>10 questions · Certificate on passing</Text>
                </View>
                <Ionicons name="chevron-forward" size={20} color={colors.accent} />
              </TouchableOpacity>
            )}

            {/* Module cards */}
            {MODULES.map((mod, mIdx) => {
              const mp = moduleProgress(mIdx);
              return (
                <TouchableOpacity
                  key={mod.id}
                  style={styles.moduleCard}
                  onPress={() => { setActiveModule(mIdx); setScreen('lesson'); setActiveLesson(0); }}
                >
                  <View style={[styles.moduleIcon, { backgroundColor: `${mod.color}20` }]}>
                    <Text style={styles.moduleIconText}>{mod.icon}</Text>
                  </View>
                  <View style={styles.moduleInfo}>
                    <Text style={styles.moduleTitle}>{mod.title}</Text>
                    <Text style={styles.moduleSub}>{mod.lessons.length} lessons · {mp.done}/{mod.lessons.length} done</Text>
                    <View style={styles.moduleProgressTrack}>
                      <View
                        style={[styles.moduleProgressFill, { width: `${mp.pct * 100}%`, backgroundColor: mod.color }]}
                      />
                    </View>
                  </View>
                  <Ionicons name="chevron-forward" size={18} color={colors.textMuted} />
                </TouchableOpacity>
              );
            })}

            {!allDone && (
              <View style={styles.quizLock}>
                <Ionicons name="lock-closed" size={20} color={colors.textMuted} />
                <Text style={styles.quizLockText}>Complete all {TOTAL_LESSONS} lessons to unlock the Final Assessment</Text>
              </View>
            )}
          </ScrollView>
        </Animated.View>
      </SafeAreaView>
    );
  }

  /* ─────────────────────────────────────────────
     SCREEN: LESSON
  ───────────────────────────────────────────── */
  if (screen === 'lesson' && activeModule !== null) {
    const mod = MODULES[activeModule];

    return (
      <SafeAreaView style={styles.safe}>
        <StatusBar barStyle="light-content" backgroundColor={colors.bg} />
        <Animated.View style={[styles.flex1, { opacity: fadeAnim }]}>
          {/* Header */}
          <View style={styles.header}>
            <TouchableOpacity onPress={() => setScreen('modules')} style={styles.backBtn}>
              <Ionicons name="arrow-back" size={22} color={colors.accent} />
            </TouchableOpacity>
            <View style={styles.flex1}>
              <Text style={styles.headerTitle} numberOfLines={1}>{mod.icon} {mod.title}</Text>
            </View>
          </View>

          {/* Lesson list */}
          <FlatList
            data={mod.lessons}
            keyExtractor={(_, i) => i.toString()}
            contentContainerStyle={styles.scrollContent}
            ListHeaderComponent={
              <View style={{ marginBottom: spacing.md }}>
                <View style={[styles.moduleProgressTrack, { marginBottom: spacing.xs }]}>
                  <View style={[styles.moduleProgressFill, {
                    width: `${moduleProgress(activeModule).pct * 100}%`,
                    backgroundColor: mod.color,
                  }]} />
                </View>
                <Text style={styles.progressLabel}>
                  {moduleProgress(activeModule).done}/{mod.lessons.length} lessons completed
                </Text>
              </View>
            }
            renderItem={({ item: les, index: lIdx }) => {
              const done = isLessonDone(activeModule, lIdx);
              const isCurr = activeLesson === lIdx;
              return (
                <TouchableOpacity
                  style={[styles.lessonRow, isCurr && { borderColor: mod.color, borderWidth: 1.5 }]}
                  onPress={() => setActiveLesson(lIdx)}
                >
                  <View style={[
                    styles.lessonCheck,
                    { borderColor: done ? mod.color : colors.border, backgroundColor: done ? mod.color : 'transparent' }
                  ]}>
                    {done && <Ionicons name="checkmark" size={12} color="#000" />}
                  </View>
                  <View style={styles.flex1}>
                    <Text style={[styles.lessonTitle, done && { color: colors.textSub }]}>{les.title}</Text>
                    <Text style={styles.lessonDuration}>{les.duration}</Text>
                  </View>
                  {isCurr && <Ionicons name="play-circle" size={22} color={mod.color} />}
                </TouchableOpacity>
              );
            }}
            ListFooterComponent={
              activeLesson !== null ? (
                <View style={styles.lessonContent}>
                  <Text style={[styles.lessonContentTitle, { color: mod.color }]}>
                    {mod.lessons[activeLesson].title}
                  </Text>
                  <ScrollView nestedScrollEnabled>
                    {mod.lessons[activeLesson].content.trim().split('\n\n').map((para, i) => (
                      <Text key={i} style={styles.lessonPara}>{para}</Text>
                    ))}
                  </ScrollView>
                  <TouchableOpacity
                    style={[styles.markDoneBtn, { backgroundColor: mod.color }]}
                    onPress={() => {
                      markDone(activeModule, activeLesson);
                      if (activeLesson < mod.lessons.length - 1) {
                        setActiveLesson(activeLesson + 1);
                      } else {
                        setScreen('modules');
                      }
                    }}
                  >
                    <Text style={styles.markDoneBtnText}>
                      {isLessonDone(activeModule, activeLesson)
                        ? (activeLesson < mod.lessons.length - 1 ? 'Next Lesson →' : 'Back to Modules')
                        : 'Mark Complete & Continue →'}
                    </Text>
                  </TouchableOpacity>
                </View>
              ) : null
            }
          />
        </Animated.View>
      </SafeAreaView>
    );
  }

  /* ─────────────────────────────────────────────
     SCREEN: QUIZ
  ───────────────────────────────────────────── */
  if (screen === 'quiz') {
    const q = QUIZ[quizIndex];
    const answered = quizAnswers[quizIndex] !== undefined;
    return (
      <SafeAreaView style={styles.safe}>
        <StatusBar barStyle="light-content" backgroundColor={colors.bg} />
        <Animated.View style={[styles.flex1, { opacity: fadeAnim }]}>
          <View style={styles.header}>
            <TouchableOpacity onPress={() => setScreen('modules')} style={styles.backBtn}>
              <Ionicons name="close" size={22} color={colors.textMuted} />
            </TouchableOpacity>
            <View style={styles.flex1}>
              <Text style={styles.headerTitle}>Final Assessment</Text>
            </View>
            <Text style={styles.quizCounter}>{quizIndex + 1}/{QUIZ.length}</Text>
          </View>

          {/* Quiz progress */}
          <View style={styles.progressBarContainer}>
            <View style={styles.progressBarTrack}>
              <View style={[styles.progressBarFill, {
                width: `${(quizIndex / QUIZ.length) * 100}%`,
                backgroundColor: colors.accent,
              }]} />
            </View>
          </View>

          <ScrollView contentContainerStyle={styles.quizContent}>
            <Text style={styles.quizLabel}>Question {quizIndex + 1} of {QUIZ.length}</Text>
            <Text style={styles.quizQuestion}>{q.q}</Text>
            <View style={styles.optionsList}>
              {q.options.map((opt, oi) => {
                const isSelected = quizAnswers[quizIndex] === oi;
                const isCorrect = q.answer === oi;
                let borderColor = colors.border;
                let bgColor = colors.bgCard;
                let textColor = colors.text;
                if (answered) {
                  if (isCorrect) { borderColor = colors.success; bgColor = 'rgba(16,185,129,0.15)'; textColor = colors.success; }
                  else if (isSelected) { borderColor = colors.error; bgColor = 'rgba(239,68,68,0.15)'; textColor = colors.error; }
                  else { borderColor = colors.border; textColor = colors.textMuted; }
                }
                return (
                  <TouchableOpacity
                    key={oi}
                    style={[styles.option, { borderColor, backgroundColor: bgColor }]}
                    onPress={() => handleQuizAnswer(oi)}
                    disabled={answered}
                  >
                    <Text style={[styles.optionLetter, { color: colors.accent }]}>
                      {String.fromCharCode(65 + oi)}.
                    </Text>
                    <Text style={[styles.optionText, { color: textColor }]}>{opt}</Text>
                  </TouchableOpacity>
                );
              })}
            </View>
          </ScrollView>
        </Animated.View>
      </SafeAreaView>
    );
  }

  /* ─────────────────────────────────────────────
     SCREEN: RESULT
  ───────────────────────────────────────────── */
  if (screen === 'result') {
    const passed = quizScore >= 7;
    return (
      <SafeAreaView style={styles.safe}>
        <StatusBar barStyle="light-content" backgroundColor={colors.bg} />
        <ScrollView contentContainerStyle={styles.resultContent}>
          <Text style={styles.resultEmoji}>{passed ? '🏆' : '📚'}</Text>
          <Text style={styles.resultTitle}>{passed ? 'You Passed!' : 'Keep Learning!'}</Text>
          <Text style={[styles.resultScore, { color: passed ? colors.accent : colors.error }]}>
            {quizScore}/10
          </Text>
          <Text style={styles.resultSub}>
            {passed
              ? `Excellent work! You scored ${quizScore}/10. Your certificate is ready.`
              : `You scored ${quizScore}/10. You need 7/10 to pass. Review the material and try again.`}
          </Text>

          {/* Per-question review */}
          <View style={styles.reviewContainer}>
            {QUIZ.map((q, i) => {
              const correct = quizAnswers[i] === q.answer;
              return (
                <View key={i} style={[styles.reviewRow, { borderColor: correct ? colors.success + '55' : colors.error + '55', backgroundColor: correct ? 'rgba(16,185,129,0.07)' : 'rgba(239,68,68,0.07)' }]}>
                  <Ionicons name={correct ? 'checkmark-circle' : 'close-circle'} size={16} color={correct ? colors.success : colors.error} style={{ marginTop: 2 }} />
                  <View style={styles.flex1}>
                    <Text style={styles.reviewQ} numberOfLines={2}>Q{i + 1}: {q.q}</Text>
                    {!correct && (
                      <Text style={styles.reviewAns}>Correct: {q.options[q.answer]}</Text>
                    )}
                  </View>
                </View>
              );
            })}
          </View>

          {passed ? (
            <TouchableOpacity
              style={styles.primaryBtn}
              onPress={() => setScreen('cert')}
            >
              <Text style={styles.primaryBtnText}>View Certificate →</Text>
            </TouchableOpacity>
          ) : (
            <>
              <TouchableOpacity
                style={styles.primaryBtn}
                onPress={() => { setQuizIndex(0); setQuizAnswers({}); setScreen('quiz'); }}
              >
                <Text style={styles.primaryBtnText}>Retake Assessment</Text>
              </TouchableOpacity>
              <TouchableOpacity
                style={styles.secondaryBtn}
                onPress={() => setScreen('modules')}
              >
                <Text style={styles.secondaryBtnText}>Review Course Material</Text>
              </TouchableOpacity>
            </>
          )}
        </ScrollView>
      </SafeAreaView>
    );
  }

  /* ─────────────────────────────────────────────
     SCREEN: CERTIFICATE
  ───────────────────────────────────────────── */
  if (screen === 'cert') {
    const dateStr = new Date().toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
    return (
      <SafeAreaView style={styles.safe}>
        <StatusBar barStyle="light-content" backgroundColor={colors.bg} />
        <ScrollView contentContainerStyle={styles.certScroll}>

          {/* Certificate card */}
          <View style={styles.certOuter}>
            <View style={styles.certInner}>

              {/* Top decorative line + seal */}
              <View style={styles.certSealRow}>
                <View style={styles.certLine} />
                <View style={styles.certSeal}>
                  <Text style={styles.certSealX}>X</Text>
                  <Text style={styles.certSealText}>XELTIS</Text>
                </View>
                <View style={styles.certLine} />
              </View>

              {/* Subtitle */}
              <Text style={styles.certSubtitle}>XELTIS INTELLIGENCE PLATFORM</Text>

              {/* Title */}
              <Text style={styles.certTitle}>CERTIFICATE{'\n'}OF COMPLETION</Text>

              <View style={styles.certTitleDivider} />

              <Text style={styles.certBody}>This certifies that</Text>
              <Text style={styles.certName}>{certName || 'Xeltis Professional'}</Text>
              <Text style={styles.certBody}>has successfully completed the</Text>
              <Text style={styles.certProgram}>
                Xeltis Nova7 Mining Intelligence{'\n'}Platform Certification
              </Text>

              <Text style={styles.certDesc}>
                A comprehensive training program covering satellite intelligence, the 12 AI engines, JORC compliance, marketplace operations, environmental assessment, and field methodology.
              </Text>

              {/* Metrics */}
              <View style={styles.certMetrics}>
                <View style={styles.certMetric}>
                  <Text style={styles.certMetricLabel}>Score</Text>
                  <Text style={styles.certMetricValue}>{quizScore}/10</Text>
                </View>
                <View style={styles.certMetric}>
                  <Text style={styles.certMetricLabel}>Date Issued</Text>
                  <Text style={styles.certMetricValue}>{dateStr}</Text>
                </View>
                <View style={styles.certMetric}>
                  <Text style={styles.certMetricLabel}>Cert No</Text>
                  <Text style={[styles.certMetricValue, { fontSize: 9 }]}>{certNo}</Text>
                </View>
              </View>

              <View style={styles.certDivider} />

              {/* Signature */}
              <View style={styles.certSigBlock}>
                <View style={styles.certSigLine} />
                <Text style={styles.certSigName}>Sapiens Ndatabaye</Text>
                <Text style={styles.certSigRole}>Chief Engineering Officer</Text>
                <Text style={styles.certSigOrg}>Xeltis Intelligence</Text>
              </View>

              <Text style={styles.certFooter}>xeltis.io · Nova7 Mining Platform</Text>
            </View>
          </View>

          {/* Action buttons */}
          <TouchableOpacity style={styles.primaryBtn} onPress={shareCertificate}>
            <Ionicons name="share-social-outline" size={18} color="#000" style={{ marginRight: spacing.xs }} />
            <Text style={styles.primaryBtnText}>Share Certificate</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.secondaryBtn, { marginTop: spacing.sm }]}
            onPress={() => setScreen('modules')}
          >
            <Text style={styles.secondaryBtnText}>Back to Training</Text>
          </TouchableOpacity>

          <TouchableOpacity
            style={[styles.secondaryBtn, { marginTop: spacing.xs }]}
            onPress={() => navigation.goBack()}
          >
            <Text style={styles.secondaryBtnText}>Return to App</Text>
          </TouchableOpacity>

        </ScrollView>
      </SafeAreaView>
    );
  }

  return null;
}

/* ─────────────────────────────────────────────
   STYLES
───────────────────────────────────────────── */
const styles = StyleSheet.create({
  safe: {
    flex: 1,
    backgroundColor: colors.bg,
  },
  flex1: {
    flex: 1,
  },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    paddingHorizontal: spacing.md,
    paddingVertical: spacing.sm + 2,
    backgroundColor: colors.bgCard,
    borderBottomWidth: 0.5,
    borderBottomColor: colors.border,
    gap: spacing.sm,
  },
  backBtn: {
    width: 36,
    height: 36,
    borderRadius: radius.full,
    alignItems: 'center',
    justifyContent: 'center',
    backgroundColor: colors.bgCard2,
  },
  headerTitle: {
    color: colors.text,
    fontSize: 15,
    fontWeight: '700',
  },
  headerSub: {
    color: colors.textMuted,
    fontSize: 11,
    marginTop: 1,
  },
  headerProgress: {
    backgroundColor: colors.accent + '20',
    borderRadius: radius.sm,
    paddingHorizontal: 8,
    paddingVertical: 4,
  },
  headerProgressText: {
    color: colors.accent,
    fontSize: 12,
    fontWeight: '700',
  },
  progressBarContainer: {
    paddingHorizontal: spacing.md,
    paddingTop: spacing.sm,
    paddingBottom: spacing.xs,
    backgroundColor: colors.bgCard,
  },
  progressBarTrack: {
    height: 4,
    backgroundColor: colors.bgCard3,
    borderRadius: radius.full,
    overflow: 'hidden',
  },
  progressBarFill: {
    height: '100%',
    borderRadius: radius.full,
  },
  progressLabel: {
    color: colors.textMuted,
    fontSize: 10,
    marginTop: 4,
  },
  scrollContent: {
    padding: spacing.md,
    paddingBottom: spacing.xxl,
  },
  assessmentCTA: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: spacing.sm,
    backgroundColor: colors.accent + '15',
    borderRadius: radius.lg,
    borderWidth: 1.5,
    borderColor: colors.accent + '60',
    padding: spacing.md,
    marginBottom: spacing.md,
  },
  assessmentCTAIcon: {
    fontSize: 28,
  },
  assessmentCTATitle: {
    color: colors.accent,
    fontSize: 15,
    fontWeight: '700',
  },
  assessmentCTASub: {
    color: colors.textMuted,
    fontSize: 11,
    marginTop: 2,
  },
  moduleCard: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: spacing.sm,
    backgroundColor: colors.bgCard,
    borderRadius: radius.lg,
    borderWidth: 0.5,
    borderColor: colors.border,
    padding: spacing.md,
    marginBottom: spacing.sm,
  },
  moduleIcon: {
    width: 48,
    height: 48,
    borderRadius: radius.md,
    alignItems: 'center',
    justifyContent: 'center',
  },
  moduleIconText: {
    fontSize: 22,
  },
  moduleInfo: {
    flex: 1,
  },
  moduleTitle: {
    color: colors.text,
    fontSize: 14,
    fontWeight: '700',
    marginBottom: 2,
  },
  moduleSub: {
    color: colors.textMuted,
    fontSize: 11,
    marginBottom: spacing.xs,
  },
  moduleProgressTrack: {
    height: 4,
    backgroundColor: colors.bgCard3,
    borderRadius: radius.full,
    overflow: 'hidden',
    marginTop: 2,
  },
  moduleProgressFill: {
    height: '100%',
    borderRadius: radius.full,
  },
  quizLock: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: spacing.sm,
    backgroundColor: colors.bgCard,
    borderRadius: radius.lg,
    padding: spacing.md,
    marginTop: spacing.xs,
    borderWidth: 0.5,
    borderColor: colors.border,
    borderStyle: 'dashed',
  },
  quizLockText: {
    color: colors.textMuted,
    fontSize: 12,
    flex: 1,
  },
  lessonRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: spacing.sm,
    backgroundColor: colors.bgCard,
    borderRadius: radius.md,
    borderWidth: 0.5,
    borderColor: colors.border,
    padding: spacing.sm + 4,
    marginBottom: spacing.xs,
  },
  lessonCheck: {
    width: 22,
    height: 22,
    borderRadius: radius.full,
    borderWidth: 1.5,
    alignItems: 'center',
    justifyContent: 'center',
  },
  lessonTitle: {
    color: colors.text,
    fontSize: 13,
    fontWeight: '600',
  },
  lessonDuration: {
    color: colors.textMuted,
    fontSize: 10,
    marginTop: 2,
  },
  lessonContent: {
    backgroundColor: colors.bgCard,
    borderRadius: radius.lg,
    padding: spacing.md,
    marginTop: spacing.md,
    borderWidth: 0.5,
    borderColor: colors.border,
  },
  lessonContentTitle: {
    fontSize: 16,
    fontWeight: '700',
    marginBottom: spacing.md,
    lineHeight: 22,
  },
  lessonPara: {
    color: colors.textSub,
    fontSize: 14,
    lineHeight: 22,
    marginBottom: spacing.md,
  },
  markDoneBtn: {
    borderRadius: radius.lg,
    padding: spacing.md,
    alignItems: 'center',
    marginTop: spacing.sm,
  },
  markDoneBtnText: {
    color: '#000',
    fontWeight: '700',
    fontSize: 14,
  },
  quizContent: {
    padding: spacing.md,
    paddingBottom: spacing.xxl,
  },
  quizLabel: {
    color: colors.accent,
    fontSize: 11,
    fontWeight: '700',
    letterSpacing: 1.5,
    textTransform: 'uppercase',
    marginBottom: spacing.md,
  },
  quizQuestion: {
    color: colors.text,
    fontSize: 18,
    fontWeight: '700',
    lineHeight: 26,
    marginBottom: spacing.lg,
  },
  quizCounter: {
    color: colors.textMuted,
    fontSize: 13,
    fontWeight: '700',
  },
  optionsList: {
    gap: spacing.sm,
  },
  option: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: spacing.sm,
    borderWidth: 1,
    borderRadius: radius.lg,
    padding: spacing.md,
  },
  optionLetter: {
    fontSize: 14,
    fontWeight: '700',
    width: 24,
  },
  optionText: {
    fontSize: 14,
    flex: 1,
    lineHeight: 20,
  },
  resultContent: {
    padding: spacing.lg,
    alignItems: 'center',
    paddingBottom: spacing.xxl,
  },
  resultEmoji: {
    fontSize: 64,
    marginBottom: spacing.md,
    marginTop: spacing.lg,
  },
  resultTitle: {
    color: colors.text,
    fontSize: 24,
    fontWeight: '700',
    marginBottom: spacing.sm,
  },
  resultScore: {
    fontSize: 52,
    fontWeight: '900',
    marginBottom: spacing.sm,
  },
  resultSub: {
    color: colors.textSub,
    fontSize: 14,
    textAlign: 'center',
    lineHeight: 20,
    marginBottom: spacing.lg,
  },
  reviewContainer: {
    width: '100%',
    gap: spacing.xs,
    marginBottom: spacing.lg,
  },
  reviewRow: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: spacing.xs,
    borderWidth: 1,
    borderRadius: radius.md,
    padding: spacing.sm,
  },
  reviewQ: {
    color: colors.text,
    fontSize: 11,
    fontWeight: '500',
  },
  reviewAns: {
    color: colors.error,
    fontSize: 10,
    marginTop: 2,
  },
  primaryBtn: {
    width: '100%',
    backgroundColor: colors.accent,
    borderRadius: radius.lg,
    padding: spacing.md,
    alignItems: 'center',
    flexDirection: 'row',
    justifyContent: 'center',
    marginTop: spacing.sm,
  },
  primaryBtnText: {
    color: '#000',
    fontWeight: '700',
    fontSize: 15,
  },
  secondaryBtn: {
    width: '100%',
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: radius.lg,
    padding: spacing.md,
    alignItems: 'center',
  },
  secondaryBtnText: {
    color: colors.textSub,
    fontWeight: '600',
    fontSize: 14,
  },
  certScroll: {
    padding: spacing.md,
    paddingBottom: spacing.xxl,
    alignItems: 'center',
  },
  certOuter: {
    width: '100%',
    borderWidth: 2,
    borderColor: colors.accent,
    borderRadius: radius.lg,
    padding: 3,
    marginBottom: spacing.lg,
    backgroundColor: '#0a0a0a',
  },
  certInner: {
    borderWidth: 1,
    borderColor: colors.accent + '40',
    borderRadius: radius.md,
    padding: spacing.lg,
    alignItems: 'center',
  },
  certSealRow: {
    flexDirection: 'row',
    alignItems: 'center',
    width: '100%',
    marginBottom: spacing.md,
  },
  certLine: {
    flex: 1,
    height: 1,
    backgroundColor: colors.accent + '60',
  },
  certSeal: {
    width: 60,
    height: 60,
    borderRadius: 30,
    borderWidth: 2,
    borderColor: colors.accent,
    backgroundColor: '#1a1200',
    alignItems: 'center',
    justifyContent: 'center',
    marginHorizontal: spacing.sm,
  },
  certSealX: {
    color: colors.accent,
    fontSize: 20,
    fontWeight: '900',
    lineHeight: 22,
  },
  certSealText: {
    color: colors.accent,
    fontSize: 6,
    fontWeight: '700',
    letterSpacing: 2,
  },
  certSubtitle: {
    color: colors.accent + 'AA',
    fontSize: 8,
    letterSpacing: 3,
    fontWeight: '700',
    marginBottom: spacing.sm,
  },
  certTitle: {
    color: colors.accent,
    fontSize: 20,
    fontWeight: '900',
    letterSpacing: 3,
    textAlign: 'center',
    lineHeight: 26,
    marginBottom: spacing.xs,
  },
  certTitleDivider: {
    height: 2,
    width: '60%',
    backgroundColor: colors.accent,
    marginVertical: spacing.md,
  },
  certBody: {
    color: colors.textSub,
    fontSize: 12,
    marginBottom: spacing.xs,
  },
  certName: {
    color: colors.accentLight,
    fontSize: 22,
    fontStyle: 'italic',
    fontWeight: '700',
    marginBottom: spacing.xs,
    textAlign: 'center',
  },
  certProgram: {
    color: colors.text,
    fontSize: 14,
    fontWeight: '700',
    textAlign: 'center',
    lineHeight: 20,
    marginBottom: spacing.sm,
  },
  certDesc: {
    color: colors.textMuted,
    fontSize: 10,
    textAlign: 'center',
    lineHeight: 16,
    marginBottom: spacing.md,
  },
  certMetrics: {
    flexDirection: 'row',
    gap: spacing.md,
    marginBottom: spacing.md,
  },
  certMetric: {
    alignItems: 'center',
  },
  certMetricLabel: {
    color: colors.accent + '99',
    fontSize: 8,
    letterSpacing: 1,
    textTransform: 'uppercase',
    marginBottom: 2,
  },
  certMetricValue: {
    color: colors.accentLight,
    fontSize: 11,
    fontWeight: '700',
    textAlign: 'center',
  },
  certDivider: {
    height: 1,
    width: '100%',
    backgroundColor: colors.accent + '30',
    marginBottom: spacing.md,
  },
  certSigBlock: {
    alignItems: 'center',
  },
  certSigLine: {
    width: 140,
    height: 1,
    backgroundColor: colors.accent,
    marginBottom: spacing.xs,
  },
  certSigName: {
    color: colors.accentLight,
    fontSize: 16,
    fontStyle: 'italic',
    fontWeight: '700',
  },
  certSigRole: {
    color: colors.textMuted,
    fontSize: 10,
    marginTop: 2,
  },
  certSigOrg: {
    color: colors.textMuted,
    fontSize: 10,
  },
  certFooter: {
    color: colors.border,
    fontSize: 8,
    letterSpacing: 2,
    textTransform: 'uppercase',
    marginTop: spacing.md,
  },
});
