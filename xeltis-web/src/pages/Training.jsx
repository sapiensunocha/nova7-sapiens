import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';

/* ─────────────────────────────────────────────
   PRINT STYLES (injected once into <head>)
───────────────────────────────────────────── */
const PRINT_STYLE = `
@media print {
  body * { visibility: hidden !important; }
  #xeltis-certificate, #xeltis-certificate * { visibility: visible !important; }
  #xeltis-certificate {
    position: fixed !important;
    top: 0 !important; left: 0 !important;
    width: 100vw !important; height: 100vh !important;
    background: #000 !important;
    display: flex !important;
    align-items: center !important;
    justify-content: center !important;
    z-index: 99999 !important;
  }
}
`;

/* ─────────────────────────────────────────────
   MODULE CONTENT DATA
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
        content: `Xeltis Nova7 is an AI-powered Earth Intelligence Platform purpose-built for the modern mining industry. At its core, Nova7 aggregates satellite imagery, geological survey data, commodity market feeds, environmental sensors, and geospatial databases into a single unified intelligence layer. The result is a decision-support ecosystem that dramatically reduces the time and cost required to evaluate a mineral prospect, monitor active operations, assess environmental impact, or structure an investment thesis.

The platform is organized around twelve specialized intelligence engines, each one a domain expert system trained on decades of mining science, geotechnical literature, regulatory frameworks, and real-world project data. These engines span the full lifecycle of a mining asset — from early-stage exploration and resource estimation, through feasibility, environmental permitting, operations optimization, and ultimately to marketplace trading and investor reporting. Whether you are a geologist scanning a new concession block for copper anomalies or a fund manager building a JORC-compliant investment memo, Nova7 provides the specific intelligence layer you need.

Geographically, the platform was designed first for the Democratic Republic of Congo — one of the world's most resource-rich and logistically complex mining jurisdictions. The DRC database embedded in Nova7 covers 90 mineral occurrence points across eight provinces, with particular depth in the Copperbelt provinces of Haut-Katanga and Lualaba. Mineral types covered include copper, cobalt, gold, coltan, cassiterite, wolframite, lithium, manganese, and bauxite. The platform's geological models are calibrated against historical production records from major DRC operations, including the Tenke Fungurume copper-cobalt mine and the Kamoa-Kakula copper complex. While the DRC anchors the platform's most detailed datasets, Nova7's AI engines are jurisdiction-agnostic and can be applied to mining prospects in West Africa, Southern Africa, South America, and Central Asia.

Users of Xeltis Nova7 include mining engineers, exploration geologists, environmental consultants, mine financiers, commodity traders, government regulators, and development economists. The platform operates as a mobile-first Progressive Web App supplemented by a native Android application for offline field use. All analysis results are stored in a cloud database with role-based access control, allowing project teams to collaborate securely across time zones and connectivity environments.`
      },
      {
        title: 'Your Dashboard & Profile',
        duration: '3 min',
        content: `Your Xeltis profile is the identity layer that connects your work across all twelve intelligence engines. Setting it up correctly ensures that reports are attributed to the right professional, that your verification badge is displayed to marketplace counterparties, and that your analysis history is preserved and searchable across sessions.

To set up your profile, navigate to the Profile section from the left sidebar on web or the bottom navigation bar on mobile. Enter your display name — this is the name that will appear on generated JORC reports, investment briefs, and marketplace listings. Your professional role is equally important: select from options such as Exploration Geologist, Mining Engineer, Environmental Consultant, Investment Analyst, Government Official, or Commodity Trader. The platform uses your stated role to weight certain intelligence engine outputs and to suggest relevant analysis templates.

The verified badge is a trust signal displayed prominently on your profile and on all marketplace listings you create. To earn verification, you must submit a government-issued ID and a professional credential (for example, a mining engineering license or a geological society membership card). The Xeltis compliance team reviews submissions within 24-48 hours. Once verified, a gold checkmark appears beside your display name across the platform. Verified sellers in the marketplace command statistically higher buyer trust and close transactions at a 34% higher rate than unverified accounts, based on internal platform data.

Your avatar can be set by uploading a photo or by using one of the platform's professional avatar illustrations. In professional contexts — particularly when sharing reports with investors or government officials — a clear, professional photo is strongly recommended. Complete all profile fields before conducting your first analysis so that the AI-generated reports automatically embed the correct attribution metadata.`
      },
      {
        title: 'Navigation & Key Features',
        duration: '3 min',
        content: `The Xeltis Nova7 interface is organized into six primary zones accessible from the left sidebar on the web application and the bottom navigation tabs on the mobile app. Understanding the purpose of each zone will help you move efficiently between exploration tasks, analysis workflows, and business activities.

The Map zone is your spatial workspace. It presents a dark-mode interactive map powered by satellite basemaps, over which you can overlay the platform's twelve intelligence layers. You select a geographic point of interest — either by clicking on the map, entering coordinates, or searching by location name — and then invoke any combination of the intelligence engines to analyze that point. The map supports multiple simultaneous analysis layers, allowing you to compare, for example, the mining confidence score of a prospect against its environmental sensitivity index in a single view.

The Dashboard zone provides a summary of all analyses you have conducted, organized by date and location. It displays key metrics including the number of analyses run, minerals identified, total area studied, and marketplace activity. The Dashboard is particularly useful for project managers who oversee multiple concurrent exploration programs and need a bird's-eye view of team productivity. The Community zone connects you with the Mining Intelligence Network — a professional discussion platform where engineers, geologists, and investors post insights, ask technical questions, and share market intelligence. The Marketplace zone is where you list and trade mineral products, negotiate contracts, and track order fulfillment. The Resources zone provides access to the DRC Geology Database, regulatory documents, and archived intelligence reports.

On mobile, the bottom tab bar replicates the most-used five zones: Map, Analyze, Dashboard, Market, and Community. Tapping any icon navigates to that zone. A hamburger menu in the top-right corner of mobile reveals the full navigation including Settings, Profile, and Reports.`
      },
      {
        title: 'Account Settings & Security',
        duration: '2 min',
        content: `Securing your Xeltis account is critical because your account holds access to sensitive geological analysis results, marketplace transaction records, and proprietary investment intelligence reports. The platform enforces strong security defaults and provides granular controls over notification behavior, data sharing, and offline caching.

Password management follows modern best practices: passwords must be at least 12 characters and include a mix of uppercase, lowercase, digits, and special characters. The platform supports two-factor authentication (2FA) via TOTP authenticator apps (Google Authenticator, Authy, or similar). Enabling 2FA is strongly recommended for all users, and it is mandatory for accounts with marketplace seller status or with access to confidential government project data. To change your password or enable 2FA, navigate to Settings → Security.

Notifications can be configured at a granular level. You can choose to receive push notifications for marketplace activity (new bids, order status updates), community mentions, and intelligence report completions. You can also subscribe to commodity price alerts for specific minerals — the platform will push a notification whenever gold, copper, or cobalt prices move beyond a threshold you define.

Offline mode is a key capability for field geologists working in remote DRC provinces where cellular connectivity is unreliable. When enabled in Settings → Offline Mode, the platform downloads the DRC Geology Database, your last 20 analysis results, and your saved map bookmarks to local device storage. Field analyses conducted in offline mode are queued and automatically synchronized to the cloud server as soon as connectivity is restored. Toggle offline mode on before departing for field work to ensure all data is pre-cached.`
      },
    ]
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
        content: `The Smart Grid Map is the primary spatial interface of the Xeltis Nova7 platform. Unlike a conventional GIS viewer, the Smart Grid Map is an active intelligence layer — it does not merely display geographic data but continuously computes and renders AI-generated analysis overlays in response to user interaction. The map is built on a high-performance WebGL rendering engine that sustains smooth 60fps pan and zoom performance even when multiple satellite and analytical layers are simultaneously active.

The map is divided into an invisible intelligence grid of one-kilometer cells. Each cell is a discrete analysis unit that can be queried independently or as part of a larger polygon selection. When you tap or click any cell, the platform reads the cell's coordinates and immediately cross-references them against the twelve intelligence engine databases, geological survey archives, remote sensing indices, and commodity market data. The response is returned in under three seconds for most locations, and is displayed as a multi-engine intelligence card on the right panel.

Basemap options include standard satellite imagery (10m Sentinel-2, updated every 5 days), true-color Landsat-8 (30m resolution, updated every 16 days), terrain elevation with hillshade, and a dark-mode OpenStreetMap overlay that highlights roads, rivers, settlements, and administrative boundaries. The terrain elevation layer is particularly valuable for assessing access routes to potential mining sites and for understanding the drainage patterns that affect acid mine drainage risk. Toggle between basemaps using the layer switcher icon in the top-right corner of the map.

The Smart Grid also supports polygon drawing for area-selection analyses. You can draw a free-form polygon around a concession block, and the platform will compute aggregate statistics for the entire area — for example, the mean vegetation health index (NDVI), the dominant geological formation type, the estimated mineral endowment, and the composite environmental sensitivity score. Polygon analyses are computationally heavier and typically complete within 10-30 seconds depending on polygon size.`
      },
      {
        title: 'Selecting Analysis Locations',
        duration: '4 min',
        content: `Selecting the right analysis location is the most consequential step in any Xeltis workflow. A poorly chosen analysis point — for example, a point placed on a river instead of the target rock formation, or a point in the wrong province — will produce misleading intelligence results regardless of how sophisticated the underlying AI models are. This lesson covers the correct techniques for location selection.

The most reliable method is direct coordinate entry. Navigate to the search bar at the top of the map and enter coordinates in decimal degrees (for example, -10.6512, 25.3821 for a point in the Copperbelt province of Haut-Katanga). The map will fly to that location and place a pin. You can then visually confirm that the pin is on the intended geological feature before invoking analysis. The platform also accepts coordinates in degrees-minutes-seconds format and in the WGS84 UTM system.

For users who are not working from known coordinates, the location search function accepts place names, mining license numbers (using the DRC's CAMI licensing nomenclature), river names, and landmark descriptions. The search engine is trained on DRC administrative geography and will correctly resolve ambiguous queries like "Kolwezi copper belt" or "Kibali gold mine watershed." After resolving a place name search, always zoom into satellite imagery to visually confirm that the returned location matches your intended target before running an analysis.

A best practice for systematic exploration surveys is to establish a grid of analysis points over a concession area using the Grid Tool. This tool, accessible from the map toolbar, lets you define a rectangular bounding box and a grid spacing (for example, 500m × 500m) and automatically creates a set of evenly spaced analysis pins. You can then run batch analyses across all pins and compare results in a tabular view to identify the highest-priority targets within the concession. This systematic approach reduces the risk of missing mineralized zones that are not visible in satellite imagery but are detectable through geochemical and geophysical anomaly analysis.`
      },
      {
        title: 'Satellite Imagery Layers',
        duration: '5 min',
        content: `Satellite imagery is the primary raw data input that feeds many of the Xeltis intelligence engines. Understanding the characteristics of different satellite data sources — their spatial resolution, spectral bands, temporal cadence, and best-use applications — will help you interpret analysis results more accurately and select the appropriate imagery layer for each task.

The platform's primary satellite source is the European Space Agency's Sentinel-2 MultiSpectral Instrument (MSI), which captures imagery in 13 spectral bands at resolutions ranging from 10 meters (visible and near-infrared bands) to 60 meters (atmospheric correction bands). Sentinel-2 imagery is available globally with a 5-day revisit cycle, meaning cloud-free imagery is typically available for most DRC locations every 10-20 days when accounting for cloud cover. The Xeltis platform automatically selects the most recent cloud-free Sentinel-2 scene for any analysis location. Sentinel-2 data is particularly valuable for vegetation analysis (NDVI), mineral alteration mapping using shortwave infrared bands, and water quality assessment.

Landsat-8/9 OLI imagery, provided by NASA/USGS, offers a 30-meter resolution with a 16-day revisit cycle. While lower in spatial resolution than Sentinel-2, Landsat's longer historical archive (going back to 1972 for earlier Landsat missions) enables temporal change analysis. The platform's Change Detection layer uses multi-temporal Landsat stacks to identify areas where land cover has changed over time — for example, detecting unauthorized artisanal mining encroachment on a licensed concession, or monitoring the progression of acid mine drainage across a tailings facility.

For high-resolution assessments, the platform integrates commercial satellite imagery from Maxar WorldView-3 (31cm resolution for panchromatic, 1.24m for multispectral). This imagery is available on-demand and is accessed on a per-analysis basis for users with Premium subscriptions. WorldView-3 is primarily used for detailed infrastructure mapping, stockpile volume estimation, and the RockScanner engine's spectral mineral identification module, which requires the sensor's shortwave infrared bands for clay mineral and oxide discrimination.`
      },
      {
        title: 'Saving & Exporting Results',
        duration: '3 min',
        content: `Every analysis you run on the Xeltis platform is automatically saved to your account's analysis history, accessible from the Dashboard. However, the platform also provides several options for exporting results to external systems, sharing with colleagues, and generating print-ready professional reports.

The most common export format is the PDF Intelligence Report. To generate a PDF, open any completed analysis result, click the "Export Report" button, and select "PDF Intelligence Report" from the dropdown. The platform generates a multi-page PDF document that includes the analysis location map, the satellite imagery used, the engine-by-engine results with confidence scores, the raw data table, and the attribution block with your name, professional role, and the Xeltis platform watermark. PDF reports are designed to meet professional presentation standards and are suitable for submission to mining finance committees, environmental regulators, and investment due diligence processes.

GeoJSON and CSV exports are available for users who need to integrate Xeltis results into external GIS software (QGIS, ArcGIS) or spreadsheet-based analysis workflows. The GeoJSON export includes the analysis point geometry plus all numerical intelligence scores as feature properties. The CSV export is a flat table of all analysis parameters, suitable for statistical analysis in Excel or R.

To share results with colleagues who also have Xeltis accounts, use the "Share" function, which generates a read-only link to the analysis result. Shared links respect the platform's privacy settings — if you have marked an analysis as private, the link will require the recipient to be logged in to your project team. For sharing with external parties who do not have Xeltis accounts (for example, a bank's technical due diligence team), you can generate a time-limited public link that expires after 7 or 30 days and can optionally be password-protected.`
      },
    ]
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
        content: `The Mining Intelligence Engine is the flagship capability of the Xeltis Nova7 platform and the one that distinguishes it most clearly from conventional GIS or remote sensing tools. This engine synthesizes geological survey data, spectral analysis of satellite imagery, regional geochemistry databases, historical production records, and structural geology models to produce a quantitative assessment of mineral potential for any analysis location.

For each analysis point, the Mining Intelligence Engine returns confidence scores for up to fourteen mineral types: gold, copper, cobalt, coltan (columbite-tantalite), cassiterite (tin), wolframite (tungsten), lithium, manganese, bauxite, diamond kimberlite indicator minerals, iron ore (hematite/magnetite), nickel, chromite, and REE (rare earth elements). Confidence scores are expressed as percentages and represent the engine's estimated probability that economic concentrations of each mineral type are present within a 500-meter radius of the analysis point. A score above 70% is considered a high-confidence indication warranting field sampling; scores between 40-70% indicate moderate potential warranting further remote sensing analysis; scores below 40% indicate low priority.

Beyond binary presence/absence confidence scores, the engine also provides grade estimates for the primary mineral at each location. Grade estimates are expressed in conventional mining units: gold in grams per tonne (g/t), copper in percentage grade (%), cobalt in percentage or parts per million (ppm), and coltan in grams per tonne. These estimates are derived from regional regression models calibrated against historical drill hole assay databases and should be treated as first-pass screening estimates, not as JORC-compliant resource estimates, which require physical sampling and laboratory analysis.

For copper specifically, the engine distinguishes between oxide and sulphide mineralogy based on spectral indices and geological formation type, which is critical for determining the appropriate processing route. Oxide copper ores are amenable to heap leach with solvent extraction-electrowinning (SX-EW) to produce cathode copper. Sulphide ores require flotation concentration followed by smelting. The engine's mineralogy classification flag directly informs the processing cost assumptions in the Strategic Investment Engine's ROI model, ensuring that capital expenditure estimates reflect the actual processing pathway.`
      },
      {
        title: 'JORC Report & Compliance',
        duration: '6 min',
        content: `The JORC (Joint Ore Reserves Committee) Code is the internationally recognized standard for public reporting of mineral exploration results, mineral resources, and ore reserves. Established in Australia and now accepted by stock exchanges and mining finance institutions globally, the JORC 2012 Code defines the terminology, classification system, and materiality standards that govern how mining companies communicate their resource estimates to investors, regulators, and the public. The Xeltis JORC Engine helps mineral explorers and mining companies structure their data and generate JORC-compliant report frameworks.

The JORC 2012 classification system places mineral resources into three categories based on the level of geological confidence: Inferred Resources (lowest confidence, based on limited but credible data), Indicated Resources (moderate confidence, sufficient for preliminary economic evaluation), and Measured Resources (highest confidence, sufficient for detailed mine planning). Mineral Reserves — which represent the economically mineable portion of a Measured or Indicated Resource — are classified as Probable Reserves (from Indicated Resources) or Proved Reserves (from Measured Resources). A critical principle of JORC is that resource classifications must be supported by a Competent Person — a geologist or mining engineer with at least five years of relevant experience who takes professional responsibility for the report.

The Xeltis JORC Engine does not replace the Competent Person's professional judgment, but it significantly accelerates the report preparation process by automatically structuring the geological data in JORC Table 1 format. JORC Table 1 is a standardized disclosure checklist of reporting criteria covering sampling techniques, drilling methods, sample preparation, laboratory quality control, geological interpretation, resource estimation methodology, and cut-off grade assumptions. The engine pulls your analysis data and prompts you to complete each criteria field, flagging any fields where the available data may be insufficient to meet the JORC 2012 minimum reporting standards.

The generated JORC report framework is exported as a structured Word document with section headings, table templates, and placeholder text that indicates where the Competent Person must insert their professional narrative. The resource estimate tables are pre-populated with the tonnage, grade, and classification data from the Mining Intelligence Engine's output. The report includes a mandatory disclaimer stating that the resource estimate is based on AI-assisted screening analysis and must be validated by physical drilling and laboratory assay results before it can be classified as a JORC-compliant resource estimate. This workflow is designed to reduce report preparation time from weeks to days for preliminary assessment reports.`
      },
      {
        title: 'Environmental & Green Intel',
        duration: '4 min',
        content: `The Environmental Intelligence Engine provides a multi-dimensional assessment of the ecological status and environmental sensitivity of any analysis location. This engine is critical for mining projects that must comply with environmental and social impact assessment (ESIA) requirements, IFC Performance Standards, Equator Principles, or national environmental regulations. It is equally valuable for ESG-focused investors who need to screen potential investments for environmental risk.

The engine's primary metric is the Normalized Difference Vegetation Index (NDVI), derived from Sentinel-2 near-infrared and red bands. NDVI ranges from -1.0 (open water or barren soil) to +1.0 (dense, healthy vegetation). For mining projects, the pre-disturbance NDVI baseline at the project site is an important input to rehabilitation planning — it defines the target vegetation state for post-closure land restoration. The engine tracks NDVI change over time using historical Landsat archives, allowing detection of vegetation degradation that may already have occurred from artisanal mining, deforestation, or agricultural clearing before formal project development begins.

Soil toxicity assessment is performed using a combination of spectral mineral mapping (which identifies heavy metal oxide surface expression) and correlation with the platform's database of regional geochemical surveys. In the DRC Copperbelt, background copper concentrations in surface soils can naturally reach 500-2,000 ppm — far above global background levels of 20-30 ppm — which complicates the attribution of soil contamination to mining versus natural processes. The engine provides natural background concentration benchmarks for major metals by province and geological formation, enabling more defensible assessments of mining-attributable contamination.

Water quality assessment uses a combination of satellite-derived turbidity indices, proximity analysis to identified artisanal and small-scale mining (ASM) sites, and watershed modelling to estimate the risk of acid mine drainage (AMD) and heavy metal leaching into surface water systems. The engine identifies the primary drainage catchment for any analysis point and flags downstream communities and protected water bodies within the catchment that could be affected by mining-related water quality changes. This information feeds directly into the ESIA scoping process and helps identify where water quality monitoring stations should be established.`
      },
      {
        title: 'Disaster Risk Assessment',
        duration: '4 min',
        content: `The Disaster Risk Assessment Engine evaluates the natural hazard exposure of any location across three primary hazard categories: seismic risk, flood risk, and mass movement (landslide and slope failure) risk. For mining projects, natural hazard risk is both a physical safety concern and a financial risk — a mine site in a high flood-hazard zone may experience repeated production disruptions, while a site in an area of seismic activity faces higher capital costs for structure design and greater liability exposure in the event of a tailings dam failure.

Seismic hazard assessment is based on peak ground acceleration (PGA) data derived from global seismic hazard models (GSHAP, GEM Global Earthquake Hazard Map). The engine returns a seismic hazard rating (Low / Moderate / High / Very High) along with the estimated 475-year return period PGA — the shaking intensity that has a 10% probability of exceedance in 50 years, which is the standard design earthquake for most infrastructure. In the DRC context, seismic hazard is elevated in the eastern provinces (North Kivu, South Kivu, Maniema) due to proximity to the East African Rift System, where shallow crustal earthquakes with magnitudes up to M6.5 have been recorded. The Copperbelt provinces of Haut-Katanga and Lualaba have lower seismic hazard.

Flood hazard assessment integrates terrain elevation models (SRTM 30m DEM), river network data, historical precipitation records, and hydraulic modeling outputs to produce a flood inundation probability map. The engine returns the estimated flood depth at the analysis location for three return periods: 10-year, 100-year, and 500-year floods. Mine infrastructure siting decisions — particularly the placement of processing plants, tailings storage facilities, and accommodation camps — should reference the 100-year flood depth as a minimum freeboard requirement. The engine also identifies whether the analysis location is within the defined 100-year floodplain of any mapped river.

Landslide and slope failure hazard is assessed using the Slope Stability Index, computed from terrain slope angle, lithology, soil type, precipitation intensity, and vegetation cover. Areas with steep slopes (>25°), weak geological formations (for example, weathered schists or unconsolidated colluvium), high seasonal rainfall, and low vegetation cover have the highest landslide susceptibility. The engine highlights the historical landslide inventory within 10km of the analysis point, giving context for the frequency and scale of mass movement events in the area.`
      },
      {
        title: 'Strategic & Investment Intel',
        duration: '5 min',
        content: `The Strategic Investment Intelligence Engine transforms the raw geological and environmental analysis data from the other eleven engines into a format that is directly useful for investment decision-making. This engine is designed for mining finance professionals, development finance institutions (DFIs), private equity investors, and mining company board members who need a structured, defensible basis for capital allocation decisions.

The engine's primary output is the ESG Score, a composite rating that aggregates environmental impact (30%), social impact (30%), governance quality (20%), and economic development contribution (20%) into a single score from 0 to 100. The environmental sub-score draws from the Environmental Intelligence Engine's NDVI baseline, water risk assessment, and biodiversity sensitivity rating. The social sub-score incorporates proximity to communities, estimated employment generation, and artisanal miner displacement risk. The governance sub-score reflects the quality of the applicable regulatory framework, the presence of anti-corruption controls in the concession licensing process, and the operator's compliance history. The economic development sub-score captures local content requirements, infrastructure co-investment, and revenue transparency commitments.

The ROI Model provides a preliminary financial analysis based on the Mining Intelligence Engine's grade estimates, the platform's proprietary DRC capital cost database, and current London Metal Exchange (LME) commodity prices. The model structure follows a standard discounted cash flow (DCF) framework, computing Net Present Value (NPV) at a 10% discount rate and Internal Rate of Return (IRR) over a 15-year mine life. Key assumptions — including processing route (SX-EW cathode vs. flotation concentrate), mining method (open pit vs. underground), and revenue assumptions (100% LME spot price less payability) — are all user-adjustable, allowing sensitivity analysis on the key value drivers.

The Investment Committee Brief is the engine's signature output: a five-page structured document in the format expected by institutional mining investment committees. It includes an executive summary, a project location and title summary, geological highlights, key financial metrics (NPV, IRR, capex estimate, payback period), ESG risk summary, and a risk matrix table. The brief is formatted to be read in 10-15 minutes and is designed to trigger a go/no-go decision on whether to commission a full technical study. Generating a complete Investment Committee Brief from a new analysis location takes under five minutes on the Xeltis platform, compared to the 2-4 weeks typically required for a manually prepared equivalent.`
      },
      {
        title: 'Agriculture Intelligence',
        duration: '4 min',
        content: `The Agriculture Intelligence Engine extends the Xeltis platform's analytical scope beyond mining to address food security, land use planning, and the sustainable co-existence of agricultural and mining activities in mineral-rich regions. This engine is particularly relevant in DRC provinces where subsistence farming communities live in close proximity to mining concessions, and where the expansion of mining activities can displace agricultural land and threaten local food supply chains.

Crop suitability assessment is the engine's core function. It evaluates whether a given location's soil type, rainfall pattern, temperature range, elevation, and terrain slope are suitable for cultivating any of 24 major food and cash crops, including maize, cassava, beans, groundnuts, rice, sorghum, banana, coffee, cocoa, palm oil, and soybeans. The suitability rating for each crop is expressed as a percentage from 0% (unsuitable) to 100% (highly suitable), derived from the FAO GAEZ (Global Agro-Ecological Zones) model parameters applied to the specific location's biophysical conditions. For mining feasibility assessments, the crop suitability map is used to quantify the agricultural value of land within the proposed mining footprint, which feeds into the compensation and resettlement planning process.

Soil quality assessment provides a composite Soil Health Index that integrates soil organic carbon content (estimated from spectral indices), soil pH, texture (sand/silt/clay ratio), cation exchange capacity, and nutrient status. In mining regions, the soil health baseline is critical for two reasons: first, it establishes the pre-disturbance agricultural productivity that must be compensated to displaced farmers; second, it sets the rehabilitation target that the mining company must achieve during post-closure land reclamation. The engine provides province-level soil health benchmarks for the DRC to contextualize site-specific readings.

Food security analysis uses the engine's outputs to estimate the impact of a proposed mining development on local food production capacity. By combining the crop suitability map, the estimated population of subsistence farmers in the affected area, and standard caloric yield factors for DRC's primary food crops, the engine calculates the caloric production loss associated with converting agricultural land to mining use. This metric is a direct input to the Social Impact Assessment chapter of an ESIA and to the Food Security chapter of IFC Performance Standard 5 compliance documentation for projects involving involuntary resettlement.`
      },
    ]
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
        content: `The Xeltis Marketplace is a B2B trading platform designed specifically for the mineral and mining products sector. It connects verified mineral sellers — including licensed artisanal miners, small and medium mining operations, and processing plants — with qualified buyers, including commodity traders, smelters, off-takers, and end-users. Unlike generic commodity exchanges, the Xeltis Marketplace integrates intelligence data from the platform's analytical engines directly into listings, allowing buyers to evaluate not just price and quantity but also the geological context, environmental compliance status, and regulatory provenance of the mineral product being offered.

Browsing listings begins on the Marketplace landing page, which presents a filterable grid of active mineral offers. You can filter by mineral type (copper cathode, copper concentrate, cobalt hydroxide, gold dore, coltan, cassiterite, and others), by province of origin, by minimum and maximum quantity, by price range, and by seller verification status. Filtering by verified sellers is strongly recommended for first-time buyers — the verified badge indicates that the seller's identity, mining license, and operational status have been reviewed by the Xeltis compliance team.

Each listing card shows the mineral type, quantity available, asking price per unit (in USD), seller display name and verification badge, province of origin, and the listing's associated intelligence score — a composite rating that reflects the geological quality of the source location (from the Mining Intelligence Engine), the environmental compliance rating of the operation (from the Environmental Engine), and the seller's transaction track record. Clicking on a listing card opens the full listing detail page, which includes product specifications, assay results (where available), seller profile, negotiation history, and the full intelligence report for the source location.

The Marketplace also features a Price Index section that displays current and historical indicative prices for each mineral type traded on the platform, benchmarked against LME spot prices. This helps buyers assess whether listed prices are competitive and helps sellers price their products appropriately relative to market conditions.`
      },
      {
        title: 'Creating a Listing',
        duration: '4 min',
        content: `Creating a mineral listing on the Xeltis Marketplace requires you to have a verified seller account. Verification is a prerequisite because the platform's trust model is built on the principle that buyers need assurance about the legal provenance of the minerals they purchase — a critical concern in the DRC context, where due diligence on conflict mineral sourcing is required by international regulations including the OECD Due Diligence Guidance, the EU Conflict Minerals Regulation, and the US Dodd-Frank Section 1502.

To create a new listing, navigate to Marketplace → Create Listing. The listing creation form is organized into four sections. The first section captures the mineral product specifications: mineral type, product form (for example, copper cathode vs. copper concentrate vs. copper ore), purity or grade (for example, "LME Grade A cathode, 99.99% Cu"), quantity available in metric tonnes, and the unit of measure for pricing (per tonne, per kilogram, or per troy ounce for precious metals). The second section captures commercial terms: asking price per unit in USD, minimum order quantity, price negotiability (firm price vs. indicative price open to negotiation), preferred payment method (T/T wire transfer, letter of credit, escrow), and preferred delivery terms (ex-works, FOB Durban, CIF destination port).

The third section captures provenance documentation: mining license number (using the DRC CAMI format, e.g., PE 12345-KAT), mine location (GPS coordinates or site name), and uploads for supporting documents including the mining license certificate, the most recent mineral export certificate from the DRC Ministry of Mines, and assay results from an accredited laboratory. The fourth section allows you to attach images of the product (photos of cathode plates, concentrate bags, or ore samples) and link the listing to a Xeltis Intelligence Analysis for the source location, which will display the Mining Engine's confidence scores and the Environmental Engine's compliance rating directly on the listing page.

Once submitted, the listing undergoes a compliance review (typically 2-4 hours during business hours) before being published on the Marketplace. Listings that fail the compliance check are returned with specific feedback on what documentation is missing or non-conforming.`
      },
      {
        title: 'Order Tracking',
        duration: '3 min',
        content: `The Xeltis order tracking system provides end-to-end visibility over the lifecycle of a mineral trade from initial negotiation through final delivery and settlement. The system is designed to give both buyers and sellers a shared, tamper-evident record of each transaction milestone, reducing disputes and providing an audit trail for due diligence and compliance purposes.

Orders progress through a structured sequence of stages, each triggered by a specific action from either the buyer or seller. The stages are: Inquiry Submitted (buyer expresses interest and sends an initial message), Terms Negotiated (buyer and seller agree on price, quantity, and commercial terms via the in-platform messaging system), Purchase Order Issued (buyer formally submits a purchase order document via the platform), Production / Readiness Confirmed (seller confirms product is available and ready for inspection or dispatch), Quality Inspection (where applicable — for large orders, an independent assayer or inspection company is engaged to verify grade and quantity), Shipment Dispatched (seller uploads the bill of lading or transport documentation), Documents Submitted (seller submits the full set of trade documents — commercial invoice, packing list, certificate of origin, quality certificate — to the buyer via the platform), Payment Completed (buyer confirms payment has been made), and Order Closed (both parties confirm the transaction is complete).

The platform maintains a timestamped, immutable log of all stage transitions, document uploads, and communications. This log is exportable as a PDF due diligence record. For buyers conducting supply chain due diligence under the EU Conflict Minerals Regulation or Dodd-Frank, the Xeltis order record — combined with the provenance documentation attached to the listing — constitutes a structured compliance record that satisfies the OECD Due Diligence Guidance's chain-of-custody documentation requirements.

Dispute resolution is facilitated through an escrow mechanism available for orders above USD 10,000. When escrow is selected, the buyer's payment is held by the platform's payment partner until both parties confirm the transaction milestones have been completed satisfactorily, at which point funds are released to the seller.`
      },
      {
        title: 'Seller Verification & Trust',
        duration: '3 min',
        content: `Seller verification is the cornerstone of the Xeltis Marketplace's trust architecture. In the mineral trading industry — particularly for DRC-origin minerals — the risk of purchasing conflict minerals, fraudulently represented products, or minerals from unlicensed operations is a significant legal and reputational exposure for buyers. The Xeltis verification system is designed to substantially mitigate this risk through a structured identity and compliance review process.

The verification process has three tiers. Tier 1 (Basic Verification) requires submission of a government-issued photo ID and a valid mining or trading license. This tier takes 24-48 hours to complete and unlocks the ability to create listings for quantities up to 10 metric tonnes. Tier 2 (Operational Verification) adds a site visit or video call confirmation of the physical operation, submission of the most recent tax clearance certificate, and a reference check with two existing trade counterparties. This tier takes 3-5 business days and removes the quantity cap on listings. Tier 3 (Premium Verified) is the highest trust tier, requiring an audit of the operation's environmental and social management system (ESMS) against IFC Performance Standards. Tier 3 sellers are displayed with a gold "Premium Verified" badge and receive preferential ranking in marketplace search results.

The seller rating system complements formal verification with peer-based trust signals. After each completed transaction, the buyer can rate the seller on four dimensions: product quality (did the assay match the listing?), documentation completeness (were all trade documents provided accurately and on time?), communication (was the seller responsive and professional?), and delivery timeliness (was the product available when promised?). Ratings are aggregated into a 5-star overall score displayed on the seller's profile. Sellers with ratings below 3.5 stars receive a performance warning, and sellers with sustained poor ratings may have their selling privileges suspended pending a compliance review.

For buyers, the practical guidance is straightforward: always prefer Tier 2 or Tier 3 verified sellers for significant purchases, verify that the mining license number on the listing matches the license database maintained by the DRC's CAMI agency (accessible via the Resources section of the platform), and for purchases above USD 50,000, request independent quality inspection before releasing payment.`
      },
    ]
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
        content: `The Xeltis Community is a professional knowledge-sharing network embedded directly within the platform, designed to facilitate peer learning and professional connection among the global community of mining engineers, exploration geologists, environmental scientists, commodity traders, investors, and government officials who use Nova7. Unlike general-purpose social media platforms, the Xeltis Community is purpose-built for the extractive industries sector and is moderated to maintain professional standards and technical accuracy.

The Community is organized around a discussion feed that shows posts from professionals you follow and from the categories you subscribe to. Posts can include text, images, file attachments (for example, a shared drill section or a geological cross-section), and embedded Xeltis Intelligence analysis cards — live links to specific analysis results within the platform, allowing community members to share and discuss real geological data with their network. This integration between discussion and data is a distinctive feature of the Xeltis Community that is not available on LinkedIn or other general professional networks.

The Community feed supports several types of content: technical questions (for example, "Has anyone worked with the SX-EW circuit at the Kinsevere plant? Looking for advice on raffinate recycle ratios"), market intelligence posts (for example, "Cobalt hydroxide spot prices in Durban this week — seeing a premium of USD 0.50/lb above LME"), job postings, project partnership opportunities, regulatory updates, and event announcements. The feed's ranking algorithm prioritizes posts from verified professionals in your field and from the geographic regions most relevant to your stated work location.

To maintain signal-to-noise quality, all posts are subject to community moderation. Members can flag posts that contain misinformation, promotional spam, or content that violates professional standards. Repeat violators of community standards receive posting restrictions. The moderation team includes Xeltis staff and elected community moderators — senior verified professionals who volunteer their time to maintain the quality of discourse.`
      },
      {
        title: 'Creating Posts & Categories',
        duration: '2 min',
        content: `Creating posts in the Xeltis Community is straightforward, but doing it effectively requires understanding how the platform's categorization and tagging system works. Well-categorized posts reach the right audience, generate more meaningful engagement, and contribute more effectively to the collective knowledge base.

When creating a post, the first step is to select the primary category from the available options: Technical Discussion (for engineering and geological questions), Market Intelligence (for commodity price and trade information), Project Opportunities (for joint venture proposals, partnership requests, and service provider searches), Regulatory & Policy (for updates on mining law, environmental regulation, and government policy), Environmental & ESG (for sustainability discussions), Research & Publications (for sharing academic papers, technical reports, and platform-generated analyses), and Community & Events (for networking events, conferences, and training). Selecting the correct primary category ensures your post is distributed to the community members who subscribe to that category.

After selecting a category, you can add up to five tags from a curated taxonomy of technical terms (for example, "copper-cathode", "SX-EW", "Copperbelt", "JORC-compliant", "artisanal-mining"). Tags expand the discoverability of your post beyond your direct network. You can also attach an analysis from your Xeltis account — this embeds a live card showing the analysis location on a map and the key intelligence results, which other community members can interact with (they see the data but cannot modify your analysis). When your post includes a specific geographic reference, adding a location pin helps community members who are filtering content by geographic region find your contribution.

Posts support rich text formatting including bold, italic, bullet lists, and numbered lists. For technical posts involving equations or chemical formulas, the platform supports LaTeX notation. Keep in mind that the most engaged posts in the Xeltis Community are those that pose a specific question with sufficient technical context, or that share a concrete finding (for example, a surprising geology result from an analysis) that peers can comment on with their own experience.`
      },
      {
        title: 'Professional Networking',
        duration: '3 min',
        content: `The professional networking features of the Xeltis Community are designed to help mining and minerals industry professionals build a relevant, high-quality professional network — not a large general network, but a focused one of peers whose expertise is directly relevant to their work. The platform's network discovery algorithms prioritize expertise match, geographic relevance, and mutual connections over simple follower counts.

You can find professionals to connect with through several mechanisms. The People Search function allows you to search by name, company, professional role, or area of expertise (for example, "cobalt processing" or "DRC environmental law"). The Discover tab surfaces suggested profiles based on your stated professional role, the intelligence engines you use most frequently, the geographic regions you have analyzed, and the community categories you engage with. The platform also suggests connections when multiple users have analyzed the same geographic area or the same concession block — this is often a signal that they may be working on competing or complementary projects, and a professional introduction may be mutually valuable.

When you send a connection request, you can include a brief personalized message. The platform supports direct messaging between connected members, which is the primary channel for initiating business conversations, arranging introductions, or discussing potential collaborations. For structured project collaboration, the platform also offers shared Project Spaces — private workspaces where a defined team of professionals can share analyses, documents, and discussions related to a specific project, with role-based access control (project owner, editor, viewer). Project Spaces are used by joint venture teams, due diligence working groups, and government technical committees.

The endorsement system allows community members to endorse their connections for specific technical skills (for example, "resource estimation", "tailings management", "ESIA scoping"). Endorsements are visible on the endorsed person's profile and contribute to their expertise score, which influences how the platform recommends them to others seeking a professional with that skill set. Building a credible set of endorsements takes time but is a valuable professional asset, particularly for independent consultants who rely on the platform for client discovery.`
      },
    ]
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
        content: `One of the defining design requirements of the Xeltis Nova7 platform is its ability to function reliably in low-connectivity environments. Field geologists conducting exploration surveys in the DRC's interior provinces — areas like Maniema, Tanganyika, or Bas-Uélé — routinely work in locations where cellular coverage is intermittent, bandwidth is severely constrained, and connectivity interruptions can last hours or even days. The offline mode is the platform's response to this operational reality, enabling productive field use even when completely disconnected from the internet.

Offline mode is activated from Settings → Offline Mode → Enable Offline Cache. When enabled, the platform performs a pre-sync that downloads several categories of data to local device storage. The first category is the DRC Geology Database — the platform's complete offline geological reference, including 90 mineral occurrence points across eight DRC provinces, geological formation maps, known mining license boundaries, and the historical mineral production database. The second category is your personal analysis history — the last 50 analyses you have conducted, including the full intelligence report for each, are stored locally so you can reference them without connectivity. The third category is map tiles — satellite imagery tiles for the geographic regions you specify are pre-downloaded at multiple zoom levels, enabling map navigation without an internet connection.

When you conduct an analysis in offline mode, the platform operates in degraded mode: instead of running live AI inference on remote servers, it applies the locally cached geological models to return an offline confidence estimate. Offline estimates are clearly labeled with a "OFFLINE ESTIMATE" watermark and are lower in precision than live online analyses, but provide sufficient guidance for field decision-making — for example, identifying which of three potential drilling locations is geologically most favorable. All offline analyses are queued locally and are automatically submitted to the live AI servers for full processing as soon as connectivity is restored, at which point the offline estimates are replaced with the full-precision results.

Data sync is handled automatically whenever connectivity is detected. The sync process uses delta synchronization — only the changes made since the last sync are transmitted, minimizing data transfer. For users with very limited mobile data budgets, the platform also supports manual sync (sync only when on Wi-Fi) and a compressed mode that reduces the data footprint of sync operations by approximately 60% through data compression and selective field synchronization.`
      },
      {
        title: 'DRC Geology Database',
        duration: '4 min',
        content: `The DRC Geology Database is the foundational geological reference layer that underlies all of the Xeltis platform's analysis capabilities for Democratic Republic of Congo locations. It represents a synthesis of decades of geological survey work, mining history, and remote sensing analysis, compiled and continuously updated by the Xeltis geological team in partnership with research institutions and government geological survey agencies.

The database covers 90 mineral occurrence points across eight DRC provinces: Haut-Katanga, Lualaba (the two primary Copperbelt provinces), Maniema, Tanganyika, Sud-Kivu, Nord-Kivu, Ituri, and Haut-Lomami. For each mineral occurrence point, the database records the mineral type (with primary and secondary minerals), estimated grade range based on historical samples, deposit type classification (porphyry copper, sediment-hosted stratiform copper, gold in greenstone, alluvial diamond, pegmatite lithium, etc.), associated geological formation, geochemical anomaly data, historical production status (producing, past-producing, advanced exploration, early-stage exploration), and the names of any applicable mining licenses from the CAMI database.

A particularly specialized dataset within the DRC Geology Database is the SX-EW Cathode Production Registry. This registry tracks all known current and historical operations in the DRC that produce copper cathode via the solvent extraction-electrowinning process — the hydrometallurgical route that is dominant for treating oxide copper ores in the Copperbelt. SX-EW is the process by which copper oxide ore (malachite, azurite, chrysocolla) is dissolved in dilute sulfuric acid (heap leach solution), the copper-bearing solution (PLS — pregnant leach solution) is processed through a solvent extraction circuit to concentrate and purify the copper into an electrolyte, and the copper is then plated from the electrolyte onto stainless steel blanks in an electrowinning cell to produce LME Grade A copper cathode. The registry records the name, location, operator, design capacity, and operational status of every SX-EW plant in the DRC, from large commercial operations like the SICOMINES SX-EW complex near Kolwezi, to small artisanal semi-commercial SX-EW units operating in Haut-Katanga.

The database is updated on a quarterly basis with new exploration results, license transfers, production status changes, and updated geological interpretations. Users can browse the database directly from the Resources section of the platform, or access it implicitly whenever they run an analysis on a DRC location — the intelligence engines automatically query the database to contextualize their results with the known mineral endowment of the surrounding region.`
      },
      {
        title: 'Field Best Practices',
        duration: '3 min',
        content: `Effective field use of the Xeltis Nova7 platform requires combining the platform's digital intelligence capabilities with sound geological field methods. The platform is a decision-support tool, not a replacement for field observation, sampling, and the professional judgment of an experienced geologist. This lesson covers the practical workflow for integrating Xeltis with physical field work.

Before departing for a field campaign, the recommended preparation workflow is: enable offline mode and pre-download map tiles for the target region; run online analyses for all planned drill or sample locations and save the results; download the relevant sections of the DRC Geology Database for the target province; print or save PDF copies of the most critical intelligence reports; and ensure that your analysis location bookmarks are synchronized so they are accessible from the field. This preparation typically takes 15-30 minutes and ensures that you have all the intelligence context you need regardless of connectivity.

In the field, use the Xeltis mobile app as a GPS-referenced field notebook. When you observe a geological outcrop, you can tap your current GPS location on the map to create a field observation point, attach photos of the outcrop, record your observations in the notes field (rock type, mineralogy, structure, alteration), and link the observation to the nearest pre-run Xeltis analysis point. These field observations are synchronized to your project's cloud workspace and become part of the permanent geological record for the site. The RockScanner engine can be invoked directly from the field observation screen by tapping "Analyze Rock" and pointing your phone camera at the outcrop — the phone's camera image is processed by the AI to provide a preliminary rock type and mineralogy assessment.

Sample management is supported through QR code-based sample labeling. From the field observation screen, you can generate a unique QR code for each sample collected, which is printed on a waterproof sample label using a paired Bluetooth printer. The QR code links the physical sample to the digital field record, ensuring that when assay results come back from the laboratory weeks later, they are automatically associated with the correct location, outcrop description, and intelligence analysis context.`
      },
    ]
  },
];

/* Total lesson count */
const TOTAL_LESSONS = MODULES.reduce((acc, m) => acc + m.lessons.length, 0);

/* ─────────────────────────────────────────────
   QUIZ DATA
───────────────────────────────────────────── */
const QUIZ = [
  {
    q: 'What does SX-EW stand for in copper cathode production?',
    options: [
      'Solvent Extraction – Electrowinning',
      'Surface Extraction – Electrowashing',
      'Spectral Exchange – Energy Weighting',
      'Selective Extraction – Electroplating'
    ],
    answer: 0
  },
  {
    q: 'Which satellite provides the primary imagery for the Xeltis platform with a 5-day revisit cycle?',
    options: ['Landsat-8', 'WorldView-3', 'Sentinel-2', 'MODIS Terra'],
    answer: 2
  },
  {
    q: 'The JORC Code classifies mineral resources into three categories. Which of the following is NOT one of them?',
    options: ['Inferred', 'Indicated', 'Measured', 'Certified'],
    answer: 3
  },
  {
    q: 'What does NDVI measure in the Environmental Intelligence Engine?',
    options: [
      'Normalized Drilling Value Index — the efficiency of drill programs',
      'Normalized Difference Vegetation Index — a measure of plant health',
      'Net Direct Value Impact — economic impact on communities',
      'Normalized Data Validity Index — AI confidence calibration'
    ],
    answer: 1
  },
  {
    q: 'In the DRC Geology Database, how many mineral occurrence points are tracked across eight provinces?',
    options: ['45', '72', '90', '120'],
    answer: 2
  },
  {
    q: 'Which processing route is used for oxide copper ores in the DRC Copperbelt to produce LME Grade A copper cathode?',
    options: [
      'Flotation concentration followed by smelting',
      'Cyanide leach circuit followed by carbon-in-pulp',
      'Heap leach with SX-EW (solvent extraction–electrowinning)',
      'Gravity separation followed by electrorefining'
    ],
    answer: 2
  },
  {
    q: 'What is the minimum passing score (correct answers out of 10) for the Xeltis Nova7 certification assessment?',
    options: ['5', '6', '7', '9'],
    answer: 2
  },
  {
    q: 'In the JORC classification system, which resource category requires the highest level of geological confidence?',
    options: ['Inferred Resource', 'Indicated Resource', 'Measured Resource', 'Probable Reserve'],
    answer: 2
  },
  {
    q: 'What return period peak ground acceleration (PGA) value is the standard design earthquake for most mining infrastructure?',
    options: ['50-year return period', '100-year return period', '475-year return period', '1000-year return period'],
    answer: 2
  },
  {
    q: 'Which of the following best describes what the Xeltis Strategic Investment Engine\'s ESG Score measures?',
    options: [
      'Equipment Safety Grading — rating drill rig safety records',
      'A composite rating of Environmental, Social, Governance, and Economic development factors',
      'Estimated Stockpile Grade — the purity of mineral products',
      'Extraction Speed and Grade — the efficiency of the mining operation'
    ],
    answer: 1
  },
];

/* ─────────────────────────────────────────────
   STORAGE HELPERS
───────────────────────────────────────────── */
const STORAGE_KEY = 'xeltis_training_progress';

function loadProgress() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

function saveProgress(prog) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(prog));
  } catch {}
}

/* ─────────────────────────────────────────────
   CERTIFICATE COMPONENT
───────────────────────────────────────────── */
function Certificate({ score, onClose }) {
  const [recipientName, setRecipientName] = useState('');
  const certNo = `XELTIS-${Date.now()}`;
  const dateStr = new Date().toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });

  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/95 p-4 overflow-y-auto print:bg-black">
      <div id="xeltis-certificate" className="w-full max-w-3xl">
        {/* Ornate certificate */}
        <div
          className="relative bg-black text-white p-2 print:p-0"
          style={{ border: '3px solid #F59E0B' }}
        >
          {/* Inner border */}
          <div className="relative p-8" style={{ border: '1px solid rgba(245,158,11,0.4)', margin: '6px' }}>
            {/* Corner decorations */}
            {['top-0 left-0', 'top-0 right-0', 'bottom-0 left-0', 'bottom-0 right-0'].map((pos, i) => (
              <div key={i} className={`absolute ${pos} w-8 h-8 flex items-center justify-center`}>
                <div style={{ width: 24, height: 24, border: '2px solid #F59E0B', transform: 'rotate(45deg)' }} />
              </div>
            ))}

            {/* Header line */}
            <div className="flex items-center justify-center gap-4 mb-6">
              <div style={{ flex: 1, height: 1, background: 'linear-gradient(to right, transparent, #F59E0B)' }} />
              {/* Xeltis Seal */}
              <div
                className="flex flex-col items-center justify-center flex-shrink-0"
                style={{
                  width: 72, height: 72, borderRadius: '50%',
                  border: '3px solid #F59E0B',
                  background: 'radial-gradient(circle, #1a1200, #000)',
                  boxShadow: '0 0 20px rgba(245,158,11,0.4)'
                }}
              >
                <span style={{ fontSize: 22, fontWeight: 900, color: '#F59E0B', lineHeight: 1 }}>X</span>
                <span style={{ fontSize: 7, color: '#F59E0B', letterSpacing: 2, fontWeight: 700 }}>XELTIS</span>
              </div>
              <div style={{ flex: 1, height: 1, background: 'linear-gradient(to left, transparent, #F59E0B)' }} />
            </div>

            {/* Title */}
            <div className="text-center mb-6">
              <p className="text-xs tracking-[0.3em] text-yellow-400/70 uppercase mb-2">Xeltis Intelligence Platform</p>
              <h1
                className="text-3xl font-bold tracking-widest uppercase mb-1"
                style={{ color: '#F59E0B', textShadow: '0 0 30px rgba(245,158,11,0.3)' }}
              >
                Certificate of Completion
              </h1>
              <div style={{ height: 2, background: 'linear-gradient(to right, transparent, #F59E0B, transparent)', margin: '12px auto', width: '60%' }} />
            </div>

            {/* Body */}
            <div className="text-center mb-6 space-y-3">
              <p className="text-gray-300 text-sm">This certifies that</p>

              {/* Recipient name input or display */}
              {recipientName ? (
                <p className="text-2xl font-serif italic text-white" style={{ color: '#FCD34D' }}>
                  {recipientName}
                </p>
              ) : (
                <input
                  type="text"
                  placeholder="Enter your full name"
                  className="bg-transparent border-b-2 text-center text-xl text-yellow-300 placeholder-yellow-800 outline-none w-72 pb-1"
                  style={{ borderColor: '#F59E0B' }}
                  onChange={(e) => setRecipientName(e.target.value)}
                />
              )}

              <p className="text-gray-300 text-sm">has successfully completed the</p>
              <p className="text-lg font-bold text-white">
                Xeltis Nova7 Mining Intelligence Platform Certification
              </p>
              <p className="text-gray-400 text-xs max-w-md mx-auto">
                A comprehensive training program covering satellite intelligence, the 12 AI engines, JORC compliance, marketplace operations, environmental assessment, and field methodology.
              </p>
            </div>

            {/* Score / Date / Cert No */}
            <div className="flex justify-center gap-8 mb-8 flex-wrap">
              {[
                { label: 'Assessment Score', value: `${score}/10` },
                { label: 'Date Issued', value: dateStr },
                { label: 'Certificate No', value: certNo },
              ].map(({ label, value }) => (
                <div key={label} className="text-center">
                  <p className="text-[10px] text-yellow-400/60 uppercase tracking-widest">{label}</p>
                  <p className="text-sm font-bold text-yellow-300">{value}</p>
                </div>
              ))}
            </div>

            {/* Divider */}
            <div style={{ height: 1, background: 'rgba(245,158,11,0.25)', marginBottom: 24 }} />

            {/* Signature block */}
            <div className="flex justify-center">
              <div className="text-center">
                <div style={{ width: 180, height: 1, background: '#F59E0B', margin: '0 auto 8px' }} />
                <p className="font-serif italic text-lg text-yellow-200">Sapiens Ndatabaye</p>
                <p className="text-xs text-gray-400">Chief Engineering Officer</p>
                <p className="text-xs text-gray-500">Xeltis Intelligence</p>
              </div>
            </div>

            {/* Footer */}
            <p className="text-center text-[9px] text-gray-600 mt-6 tracking-widest uppercase">
              Xeltis Intelligence · Nova7 Mining Platform · xeltis.io
            </p>
          </div>
        </div>

        {/* Action buttons — hidden on print */}
        <div className="flex gap-3 mt-6 print:hidden flex-wrap justify-center">
          <button
            onClick={handlePrint}
            className="flex-1 max-w-xs bg-yellow-400 text-black font-bold py-3 px-6 rounded-xl hover:bg-yellow-300 transition-colors text-sm"
          >
            Download Certificate (PDF)
          </button>
          <button
            onClick={onClose}
            className="flex-1 max-w-xs border border-yellow-400/50 text-yellow-400 font-bold py-3 px-6 rounded-xl hover:bg-yellow-400/10 transition-colors text-sm"
          >
            Return to App
          </button>
        </div>
        <p className="text-center text-xs text-gray-600 mt-2 print:hidden">
          Use your browser's Print dialog (Ctrl+P / Cmd+P) → Save as PDF
        </p>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────
   MAIN TRAINING COMPONENT
───────────────────────────────────────────── */
export default function Training() {
  const [progress, setProgress] = useState(loadProgress);
  const [activeModule, setActiveModule] = useState(0);
  const [activeLesson, setActiveLesson] = useState(0);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [quizMode, setQuizMode] = useState(false);
  const [quizQuestion, setQuizQuestion] = useState(0);
  const [quizAnswers, setQuizAnswers] = useState({});
  const [quizDone, setQuizDone] = useState(false);
  const [showCert, setShowCert] = useState(false);

  /* Inject print styles once */
  useEffect(() => {
    const styleId = 'xeltis-cert-print';
    if (!document.getElementById(styleId)) {
      const style = document.createElement('style');
      style.id = styleId;
      style.textContent = PRINT_STYLE;
      document.head.appendChild(style);
    }
  }, []);

  /* Persist progress */
  useEffect(() => {
    saveProgress(progress);
  }, [progress]);

  /* Compute totals */
  const completedCount = Object.keys(progress).length;
  const overallPct = Math.round((completedCount / TOTAL_LESSONS) * 100);
  const allLessonsDone = completedCount >= TOTAL_LESSONS;

  /* Auto-trigger quiz when all lessons done */
  useEffect(() => {
    if (allLessonsDone && !quizDone) {
      setQuizMode(true);
    }
  }, [allLessonsDone, quizDone]);

  const lessonKey = (mIdx, lIdx) => `${mIdx}-${lIdx}`;
  const isLessonDone = (mIdx, lIdx) => !!progress[lessonKey(mIdx, lIdx)];

  const markLessonDone = (mIdx, lIdx) => {
    const key = lessonKey(mIdx, lIdx);
    if (!progress[key]) {
      const next = { ...progress, [key]: true };
      setProgress(next);
    }
  };

  /* Module progress */
  const moduleProgress = (mIdx) => {
    const total = MODULES[mIdx].lessons.length;
    const done = MODULES[mIdx].lessons.filter((_, li) => isLessonDone(mIdx, li)).length;
    return { done, total, pct: Math.round((done / total) * 100) };
  };

  const currentModule = MODULES[activeModule];
  const currentLesson = currentModule.lessons[activeLesson];

  /* Navigate lessons */
  const goNext = () => {
    markLessonDone(activeModule, activeLesson);
    if (activeLesson < currentModule.lessons.length - 1) {
      setActiveLesson(activeLesson + 1);
    } else if (activeModule < MODULES.length - 1) {
      setActiveModule(activeModule + 1);
      setActiveLesson(0);
    } else {
      // All done — quiz
      setQuizMode(true);
    }
  };

  const goPrev = () => {
    if (activeLesson > 0) {
      setActiveLesson(activeLesson - 1);
    } else if (activeModule > 0) {
      setActiveModule(activeModule - 1);
      setActiveLesson(MODULES[activeModule - 1].lessons.length - 1);
    }
  };

  /* Quiz logic */
  const quizScore = QUIZ.reduce((acc, q, i) => acc + (quizAnswers[i] === q.answer ? 1 : 0), 0);
  const passed = quizScore >= 7;

  const handleQuizAnswer = (optIdx) => {
    if (quizAnswers[quizQuestion] !== undefined) return; // already answered
    const updated = { ...quizAnswers, [quizQuestion]: optIdx };
    setQuizAnswers(updated);
    setTimeout(() => {
      if (quizQuestion < QUIZ.length - 1) {
        setQuizQuestion(quizQuestion + 1);
      } else {
        setQuizDone(true);
      }
    }, 700);
  };

  const resetQuiz = () => {
    setQuizAnswers({});
    setQuizQuestion(0);
    setQuizDone(false);
    setQuizMode(true);
  };

  /* ── RENDER QUIZ ── */
  if (showCert) {
    return <Certificate score={quizScore} onClose={() => { setShowCert(false); setQuizMode(false); }} />;
  }

  if (quizMode) {
    return (
      <div className="min-h-screen bg-black text-white flex flex-col">
        <div className="bg-gray-900 border-b border-gray-800 px-6 py-4 flex items-center gap-4">
          <Link to="/login" className="text-yellow-400 text-sm hover:underline">← Back to Login</Link>
          <div className="flex-1" />
          <span className="text-xs text-gray-400">Final Assessment</span>
        </div>

        <div className="flex-1 flex items-center justify-center p-6">
          <div className="w-full max-w-2xl">

            {quizDone ? (
              /* Results */
              <div className="bg-gray-900 border border-gray-700 rounded-2xl p-8 text-center">
                <div className="text-6xl mb-4">{passed ? '🏆' : '📚'}</div>
                <h2 className="text-2xl font-bold mb-2">
                  {passed ? 'Congratulations! You Passed!' : 'Keep Learning!'}
                </h2>
                <p className="text-gray-400 mb-2">Your score:</p>
                <p className={`text-5xl font-black mb-4 ${passed ? 'text-yellow-400' : 'text-red-400'}`}>
                  {quizScore}/10
                </p>
                <p className="text-gray-400 text-sm mb-8">
                  {passed
                    ? 'You scored ' + quizScore + '/10 — minimum passing score is 7/10. Your certificate is ready!'
                    : `You scored ${quizScore}/10. You need 7/10 to pass. Review the material and try again.`
                  }
                </p>
                {passed ? (
                  <button
                    onClick={() => setShowCert(true)}
                    className="w-full bg-yellow-400 text-black font-bold py-4 rounded-xl hover:bg-yellow-300 transition-colors text-lg"
                  >
                    View & Download Certificate →
                  </button>
                ) : (
                  <div className="space-y-3">
                    <button
                      onClick={resetQuiz}
                      className="w-full bg-yellow-400 text-black font-bold py-4 rounded-xl hover:bg-yellow-300 transition-colors"
                    >
                      Retake Assessment
                    </button>
                    <button
                      onClick={() => { setQuizMode(false); setQuizDone(false); setQuizAnswers({}); setQuizQuestion(0); }}
                      className="w-full border border-gray-600 text-gray-300 font-bold py-3 rounded-xl hover:bg-gray-800 transition-colors"
                    >
                      Review Course Material
                    </button>
                  </div>
                )}

                {/* Per-question review */}
                <div className="mt-8 text-left space-y-3">
                  <p className="text-sm font-bold text-gray-400 mb-3">Question Review:</p>
                  {QUIZ.map((q, i) => {
                    const userAns = quizAnswers[i];
                    const correct = userAns === q.answer;
                    return (
                      <div key={i} className={`rounded-lg p-3 border text-sm ${correct ? 'border-green-500/30 bg-green-900/20' : 'border-red-500/30 bg-red-900/20'}`}>
                        <p className="font-medium text-white mb-1">Q{i + 1}: {q.q}</p>
                        <p className={`text-xs ${correct ? 'text-green-400' : 'text-red-400'}`}>
                          {correct ? '✓ Correct' : `✗ Your answer: ${q.options[userAns]} | Correct: ${q.options[q.answer]}`}
                        </p>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : (
              /* Active question */
              <div>
                {/* Progress bar */}
                <div className="mb-6">
                  <div className="flex justify-between text-xs text-gray-400 mb-2">
                    <span>Question {quizQuestion + 1} of {QUIZ.length}</span>
                    <span>{Math.round(((quizQuestion) / QUIZ.length) * 100)}% complete</span>
                  </div>
                  <div className="h-2 bg-gray-800 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-yellow-400 rounded-full transition-all duration-300"
                      style={{ width: `${(quizQuestion / QUIZ.length) * 100}%` }}
                    />
                  </div>
                </div>

                <div className="bg-gray-900 border border-gray-700 rounded-2xl p-8">
                  <p className="text-xs text-yellow-400 font-bold tracking-widest uppercase mb-4">
                    Xeltis Nova7 Certification Assessment
                  </p>
                  <h3 className="text-xl font-bold text-white mb-8 leading-snug">
                    {QUIZ[quizQuestion].q}
                  </h3>

                  <div className="space-y-3">
                    {QUIZ[quizQuestion].options.map((opt, oi) => {
                      const answered = quizAnswers[quizQuestion] !== undefined;
                      const isSelected = quizAnswers[quizQuestion] === oi;
                      const isCorrect = QUIZ[quizQuestion].answer === oi;
                      let cls = 'border-gray-700 bg-gray-800 hover:border-yellow-400 hover:bg-gray-700 cursor-pointer';
                      if (answered) {
                        if (isCorrect) cls = 'border-green-500 bg-green-900/30 cursor-default';
                        else if (isSelected) cls = 'border-red-500 bg-red-900/30 cursor-default';
                        else cls = 'border-gray-700 bg-gray-800 opacity-50 cursor-default';
                      }
                      return (
                        <button
                          key={oi}
                          onClick={() => handleQuizAnswer(oi)}
                          disabled={answered}
                          className={`w-full text-left border rounded-xl px-5 py-4 transition-all duration-200 ${cls}`}
                        >
                          <span className="text-yellow-400 font-bold mr-3">{String.fromCharCode(65 + oi)}.</span>
                          <span className="text-white text-sm">{opt}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  /* ── RENDER MAIN TRAINING ── */
  return (
    <div className="min-h-screen bg-black text-white flex flex-col">

      {/* Top bar */}
      <header className="bg-gray-900 border-b border-gray-800 px-4 py-3 flex items-center gap-3 sticky top-0 z-30">
        {/* Hamburger (mobile) */}
        <button
          className="md:hidden text-gray-400 hover:text-white"
          onClick={() => setSidebarOpen(!sidebarOpen)}
        >
          <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h16" />
          </svg>
        </button>

        {/* Logo / title */}
        <div className="flex items-center gap-2 flex-1">
          <div
            className="w-8 h-8 rounded-full flex items-center justify-center font-black text-black text-sm"
            style={{ background: '#F59E0B' }}
          >
            X
          </div>
          <div>
            <span className="text-sm font-bold text-white hidden sm:inline">Xeltis Nova7 </span>
            <span className="text-sm text-yellow-400 font-bold">Training</span>
          </div>
        </div>

        {/* Overall progress */}
        <div className="flex items-center gap-3">
          <div className="hidden sm:block text-right">
            <p className="text-[10px] text-gray-400">Overall Progress</p>
            <p className="text-xs font-bold text-yellow-400">{completedCount}/{TOTAL_LESSONS} lessons</p>
          </div>
          <div className="w-24 h-2 bg-gray-700 rounded-full overflow-hidden">
            <div
              className="h-full bg-yellow-400 rounded-full transition-all duration-500"
              style={{ width: `${overallPct}%` }}
            />
          </div>
          <span className="text-xs text-gray-400">{overallPct}%</span>
        </div>

        <div className="flex items-center gap-2">
          {allLessonsDone && (
            <button
              onClick={() => setQuizMode(true)}
              className="hidden sm:block bg-yellow-400 text-black text-xs font-bold px-3 py-1.5 rounded-lg hover:bg-yellow-300 transition-colors"
            >
              Take Quiz →
            </button>
          )}
          <Link
            to="/login"
            className="text-xs text-gray-400 hover:text-white transition-colors border border-gray-700 px-3 py-1.5 rounded-lg"
          >
            Login
          </Link>
        </div>
      </header>

      <div className="flex flex-1 relative">

        {/* ── SIDEBAR ── */}
        <aside
          className={`
            fixed md:sticky top-0 md:top-[57px] left-0 h-full md:h-[calc(100vh-57px)]
            w-72 bg-gray-900 border-r border-gray-800 overflow-y-auto z-20
            transition-transform duration-300
            ${sidebarOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0'}
          `}
          style={{ maxHeight: 'calc(100vh - 57px)' }}
        >
          {/* Overlay close on mobile */}
          {sidebarOpen && (
            <div
              className="fixed inset-0 bg-black/60 z-10 md:hidden"
              onClick={() => setSidebarOpen(false)}
            />
          )}

          <div className="relative z-20 p-4">
            <p className="text-[10px] text-gray-500 uppercase tracking-widest font-bold mb-4">Course Modules</p>

            {MODULES.map((mod, mIdx) => {
              const mp = moduleProgress(mIdx);
              const isActive = activeModule === mIdx;
              return (
                <div key={mod.id} className="mb-3">
                  {/* Module header */}
                  <button
                    onClick={() => {
                      setActiveModule(mIdx);
                      setActiveLesson(0);
                      setSidebarOpen(false);
                    }}
                    className={`w-full text-left rounded-xl px-3 py-3 transition-colors ${isActive ? 'bg-gray-800' : 'hover:bg-gray-800/60'}`}
                  >
                    <div className="flex items-center gap-2 mb-2">
                      <span className="text-lg">{mod.icon}</span>
                      <span className="text-sm font-bold text-white flex-1 leading-tight">{mod.title}</span>
                      <span className="text-[10px] text-gray-500">{mp.done}/{mp.total}</span>
                    </div>
                    <div className="h-1.5 bg-gray-700 rounded-full overflow-hidden">
                      <div
                        className="h-full rounded-full transition-all duration-500"
                        style={{ width: `${mp.pct}%`, background: mod.color }}
                      />
                    </div>
                  </button>

                  {/* Lessons (expanded when active) */}
                  {isActive && (
                    <div className="ml-3 mt-1 space-y-0.5">
                      {mod.lessons.map((les, lIdx) => {
                        const done = isLessonDone(mIdx, lIdx);
                        const isCurr = activeLesson === lIdx;
                        return (
                          <button
                            key={lIdx}
                            onClick={() => {
                              setActiveLesson(lIdx);
                              setSidebarOpen(false);
                            }}
                            className={`w-full text-left flex items-center gap-2 px-3 py-2 rounded-lg transition-colors ${isCurr ? 'bg-yellow-400/10 border border-yellow-400/30' : 'hover:bg-gray-800'}`}
                          >
                            <div
                              className="w-5 h-5 rounded-full border-2 flex items-center justify-center flex-shrink-0 transition-colors"
                              style={{
                                borderColor: done ? mod.color : '#374151',
                                background: done ? mod.color : 'transparent'
                              }}
                            >
                              {done && (
                                <svg className="w-3 h-3 text-black" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={3} d="M5 13l4 4L19 7" />
                                </svg>
                              )}
                            </div>
                            <div className="flex-1 min-w-0">
                              <p className={`text-xs leading-tight truncate ${isCurr ? 'text-yellow-400 font-bold' : 'text-gray-300'}`}>
                                {les.title}
                              </p>
                              <p className="text-[10px] text-gray-600">{les.duration}</p>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}

            {/* Quiz CTA in sidebar */}
            <div className="mt-6 pt-4 border-t border-gray-800">
              {allLessonsDone ? (
                <button
                  onClick={() => { setQuizMode(true); setSidebarOpen(false); }}
                  className="w-full bg-yellow-400 text-black font-bold py-3 rounded-xl hover:bg-yellow-300 transition-colors text-sm"
                >
                  🏆 Take Final Assessment
                </button>
              ) : (
                <div className="bg-gray-800/50 rounded-xl p-3 text-center">
                  <p className="text-xs text-gray-500">Complete all {TOTAL_LESSONS} lessons to unlock</p>
                  <p className="text-xs font-bold text-yellow-400/50 mt-1">the Final Assessment</p>
                </div>
              )}
            </div>
          </div>
        </aside>

        {/* ── MAIN CONTENT ── */}
        <main className="flex-1 overflow-y-auto">
          <div className="max-w-3xl mx-auto px-4 sm:px-8 py-8">

            {/* Breadcrumb */}
            <div className="flex items-center gap-2 text-xs text-gray-500 mb-6">
              <span style={{ color: currentModule.color }}>{currentModule.icon} {currentModule.title}</span>
              <span>›</span>
              <span className="text-gray-300">{currentLesson.title}</span>
            </div>

            {/* Lesson header */}
            <div className="mb-6">
              <div className="flex items-center gap-3 mb-2">
                <span
                  className="text-xs font-bold px-2 py-1 rounded-lg"
                  style={{ background: `${currentModule.color}20`, color: currentModule.color }}
                >
                  {currentLesson.duration}
                </span>
                {isLessonDone(activeModule, activeLesson) && (
                  <span className="text-xs font-bold text-green-400 flex items-center gap-1">
                    <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.5} d="M5 13l4 4L19 7" />
                    </svg>
                    Completed
                  </span>
                )}
              </div>
              <h1 className="text-2xl sm:text-3xl font-bold text-white leading-tight">
                {currentLesson.title}
              </h1>
            </div>

            {/* Lesson content */}
            <div className="bg-gray-900/50 rounded-2xl border border-gray-800 p-6 sm:p-8 mb-8">
              <div className="space-y-5">
                {currentLesson.content.trim().split('\n\n').map((para, i) => (
                  <p key={i} className="text-gray-300 leading-relaxed text-[15px]">
                    {para}
                  </p>
                ))}
              </div>
            </div>

            {/* Mark complete + nav */}
            <div className="flex flex-col sm:flex-row gap-3 items-stretch">
              <button
                onClick={goPrev}
                disabled={activeModule === 0 && activeLesson === 0}
                className="border border-gray-700 text-gray-400 font-bold px-6 py-3 rounded-xl hover:bg-gray-800 transition-colors disabled:opacity-30 disabled:cursor-not-allowed text-sm"
              >
                ← Previous
              </button>

              <button
                onClick={goNext}
                className="flex-1 font-bold py-3 rounded-xl transition-colors text-sm text-black hover:opacity-90"
                style={{ background: currentModule.color }}
              >
                {isLessonDone(activeModule, activeLesson)
                  ? (activeModule === MODULES.length - 1 && activeLesson === currentModule.lessons.length - 1
                    ? 'Go to Assessment →'
                    : 'Next Lesson →')
                  : 'Mark Complete & Continue →'
                }
              </button>
            </div>

            {/* Lesson counter */}
            <p className="text-center text-xs text-gray-600 mt-4">
              Lesson {activeLesson + 1} of {currentModule.lessons.length} in "{currentModule.title}"
            </p>

            {/* Module overview cards (below content) */}
            <div className="mt-12 pt-8 border-t border-gray-800">
              <p className="text-xs text-gray-500 uppercase tracking-widest font-bold mb-4">All Modules</p>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                {MODULES.map((mod, mIdx) => {
                  const mp = moduleProgress(mIdx);
                  const isAct = activeModule === mIdx;
                  return (
                    <button
                      key={mod.id}
                      onClick={() => { setActiveModule(mIdx); setActiveLesson(0); }}
                      className={`text-left rounded-xl p-3 border transition-colors ${isAct ? 'border-yellow-400/50 bg-yellow-400/5' : 'border-gray-800 hover:border-gray-600 bg-gray-900/30'}`}
                    >
                      <div className="text-2xl mb-2">{mod.icon}</div>
                      <p className="text-xs font-bold text-white leading-tight mb-2">{mod.title}</p>
                      <div className="h-1 bg-gray-800 rounded-full overflow-hidden">
                        <div
                          className="h-full rounded-full"
                          style={{ width: `${mp.pct}%`, background: mod.color }}
                        />
                      </div>
                      <p className="text-[10px] text-gray-500 mt-1">{mp.done}/{mp.total} lessons</p>
                    </button>
                  );
                })}
              </div>
            </div>

          </div>
        </main>
      </div>
    </div>
  );
}
