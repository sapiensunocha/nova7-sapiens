import React from "react";
import SEO from "../components/SEO";

export default function PrivacyPolicy() {
  return (
    <>
    <SEO title="Privacy Policy" description="XELTIS International privacy policy — how we collect, use and protect your data on the NOVA7 platform." canonical="/privacy-policy" />
    <div className="min-h-screen bg-white text-gray-800 px-6 py-12 max-w-3xl mx-auto">
      <h1 className="text-3xl font-bold mb-2">Privacy Policy</h1>
      <p className="text-sm text-gray-500 mb-8">Last updated: December 2, 2026</p>

      <p className="mb-6">
        Xeltis ("we", "our", or "us") operates the Xeltis mobile application and web platform
        (the "Service"). This Privacy Policy explains how we collect, use, and protect your
        information when you use our Service.
      </p>

      <h2 className="text-xl font-bold mt-8 mb-3">1. Information We Collect</h2>
      <ul className="list-disc pl-6 space-y-2 mb-6">
        <li><strong>Account information:</strong> Name, email address, phone number, country, and professional role when you register.</li>
        <li><strong>Location data:</strong> Precise and approximate GPS coordinates when you perform geological scans. Location is used solely to query satellite data for the requested coordinates.</li>
        <li><strong>Usage data:</strong> Scan history, reports generated, and app interactions to improve the Service.</li>
        <li><strong>Device information:</strong> Device type, operating system version, and app version for support purposes.</li>
      </ul>

      <h2 className="text-xl font-bold mt-8 mb-3">2. How We Use Your Information</h2>
      <ul className="list-disc pl-6 space-y-2 mb-6">
        <li>To provide satellite-based geological analysis at the coordinates you submit.</li>
        <li>To generate JORC and NI 43-101 compliant exploration reports.</li>
        <li>To authenticate your account and manage your subscription.</li>
        <li>To send important service updates and notifications.</li>
        <li>To improve the accuracy of our mineral detection models.</li>
      </ul>

      <h2 className="text-xl font-bold mt-8 mb-3">3. Data Sharing</h2>
      <p className="mb-4">We do not sell your personal data. We share data only with:</p>
      <ul className="list-disc pl-6 space-y-2 mb-6">
        <li><strong>Google Earth Engine:</strong> Coordinate data is sent to process satellite imagery for analysis.</li>
        <li><strong>Supabase:</strong> Our database provider, used to store your account and scan data securely.</li>
        <li><strong>Stripe:</strong> Payment processing for subscription plans. We do not store payment card details.</li>
      </ul>

      <h2 className="text-xl font-bold mt-8 mb-3">4. Data Retention</h2>
      <p className="mb-6">
        We retain your account data for as long as your account is active. Scan results are
        retained for 12 months. You may request deletion of your data at any time by contacting us.
      </p>

      <h2 className="text-xl font-bold mt-8 mb-3">5. Security</h2>
      <p className="mb-6">
        We use industry-standard encryption (TLS) for all data in transit and at rest. Access to
        personal data is restricted to authorized personnel only.
      </p>

      <h2 className="text-xl font-bold mt-8 mb-3">6. Your Rights</h2>
      <p className="mb-4">You have the right to:</p>
      <ul className="list-disc pl-6 space-y-2 mb-6">
        <li>Access the personal data we hold about you.</li>
        <li>Request correction or deletion of your data.</li>
        <li>Withdraw consent for location access at any time via your device settings.</li>
        <li>Export your scan history and reports.</li>
      </ul>

      <h2 className="text-xl font-bold mt-8 mb-3">7. Children's Privacy</h2>
      <p className="mb-6">
        Xeltis is intended for professional use by adults 18 and older. We do not knowingly
        collect data from children under 13.
      </p>

      <h2 className="text-xl font-bold mt-8 mb-3">8. Changes to This Policy</h2>
      <p className="mb-6">
        We may update this Privacy Policy from time to time. We will notify you of significant
        changes via email or an in-app notification.
      </p>

      <h2 className="text-xl font-bold mt-8 mb-3">9. Contact Us</h2>
      <p className="mb-2">If you have questions about this Privacy Policy, contact us at:</p>
      <p className="font-medium">Xeltis / World Disaster Center</p>
      <p><a href="mailto:privacy@xeltis.org" className="text-blue-600 underline">privacy@xeltis.org</a></p>
      <p className="mt-1 text-gray-500">app.xeltis.org</p>
    </div>
    </>
  );
}
