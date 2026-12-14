import { Helmet } from 'react-helmet-async';

export default function SEO({ title, description, canonical, ogImage }) {
  const base = 'https://app.xeltis.org';
  const fullTitle = title ? `${title} | NOVA7 by XELTIS` : 'NOVA7 — AI Mineral Intelligence Platform | XELTIS';
  const fullCanonical = canonical ? `${base}${canonical}` : base;
  const img = ogImage || `${base}/xeltis-logo.png`;

  return (
    <Helmet>
      <title>{fullTitle}</title>
      <meta name="description" content={description || 'NOVA7 by XELTIS — satellite-powered mineral prospectivity screening, JORC/NI43-101 AI report generation, field intelligence and responsible mining tools for Africa and beyond.'} />
      <link rel="canonical" href={fullCanonical} />
      <meta property="og:title" content={fullTitle} />
      <meta property="og:description" content={description || ''} />
      <meta property="og:url" content={fullCanonical} />
      <meta property="og:image" content={img} />
      <meta name="twitter:card" content="summary_large_image" />
      <meta name="twitter:title" content={fullTitle} />
      <meta name="twitter:description" content={description || ''} />
    </Helmet>
  );
}
