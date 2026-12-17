import { Helmet } from 'react-helmet-async';

const DEFAULT_KEYWORDS = [
  // Product names
  'NOVA7', 'XELTIS', 'XELTIS STANDARD', 'XELTIS AI', 'GeoAI', 'Sapiens Ndatabaye',
  // Core category
  'AI mineral intelligence platform', 'mineral exploration AI', 'satellite mineral analysis',
  'mineral intelligence software', 'mining AI software', 'geological AI tool',
  'earth observation mining technology', 'geospatial mineral assessment platform',
  // Reports & compliance
  'JORC report generator', 'JORC 2012 report', 'JORC 2012 AI', 'JORC compliant report',
  'NI 43-101 generator', 'NI 43-101 AI report', 'NI 43-101 compliant assessment',
  'mineral resource report AI', 'exploration report generator', 'qualified person report',
  'XELTIS STANDARD assessment', '90-chapter mineral assessment',
  // Remote sensing & technical
  'satellite mineral mapping', 'remote sensing mineral exploration',
  'Google Earth Engine mining', 'Sentinel-2 mineral mapping', 'Sentinel-1 SAR geology',
  'spectral band analysis geology', 'Fe-oxide index mapping', 'ferric iron oxide remote sensing',
  'clay alteration mapping', 'hydrothermal alteration mapping', 'silicification index',
  'SAR mineral detection', 'Synthetic Aperture Radar geology',
  'MCDA mineral scoring', 'multi-criteria decision analysis mining',
  'mineral prospectivity mapping', 'satellite prospectivity analysis',
  'SRTM elevation geology', 'WorldCover land classification mining', 'Terrain Wetness Index',
  // Geography
  'Africa mineral exploration', 'Sub-Saharan Africa mining technology',
  'DRC mineral mapping', 'Congo mineral assessment', 'Katanga mineral AI',
  'Mozambique mining satellite', 'West Africa gold exploration',
  'East Africa mineral intelligence', 'Ghana mineral AI', 'Tanzania mineral mapping',
  'critical minerals Africa', 'African mining technology', 'mining technology Africa',
  // Commodities
  'gold exploration AI', 'copper prospectivity Africa', 'cobalt exploration DRC',
  'lithium exploration satellite', 'critical minerals assessment',
  'battery minerals exploration', 'rare earth elements mapping',
  'iron ore satellite mapping', 'manganese exploration Africa', 'uranium remote sensing',
  // Use cases
  'mineral due diligence software', 'mining investor due diligence',
  'pre-investment mineral assessment', 'drill target identification AI',
  'geologist software tool', 'junior mining company software',
  'mineral exploration for investors', 'mining regulatory compliance',
  'field intelligence mining', 'digital twin geology', 'evidence chain mining',
  'mineral asset screening', 'mining intelligence platform',
].join(', ');

export default function SEO({ title, description, canonical, ogImage, keywords }) {
  const base = 'https://app.xeltis.org';
  const fullTitle = title ? `${title} | NOVA7 by XELTIS` : 'NOVA7 — AI Mineral Intelligence Platform | XELTIS';
  const fullCanonical = canonical ? `${base}${canonical}` : base;
  const img = ogImage || `${base}/xeltis-logo.png`;

  return (
    <Helmet>
      <title>{fullTitle}</title>
      <meta name="description" content={description || 'NOVA7 by XELTIS — satellite-powered mineral prospectivity screening, JORC/NI43-101 AI report generation, field intelligence and responsible mining tools for Africa and beyond.'} />
      <meta name="keywords" content={keywords || DEFAULT_KEYWORDS} />
      <meta name="author" content="Sapiens Ndatabaye, XELTIS International Ltd" />
      <meta name="robots" content="index, follow" />
      <link rel="canonical" href={fullCanonical} />
      <meta property="og:type" content="website" />
      <meta property="og:site_name" content="XELTIS — NOVA7 Mineral Intelligence" />
      <meta property="og:title" content={fullTitle} />
      <meta property="og:description" content={description || ''} />
      <meta property="og:url" content={fullCanonical} />
      <meta property="og:image" content={img} />
      <meta name="twitter:card" content="summary_large_image" />
      <meta name="twitter:site" content="@xeltistech" />
      <meta name="twitter:title" content={fullTitle} />
      <meta name="twitter:description" content={description || ''} />
      <meta name="twitter:image" content={img} />
    </Helmet>
  );
}
