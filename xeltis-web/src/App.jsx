import React, { useState, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { supabase } from './lib/supabase';
import OnboardingModal from './components/OnboardingModal';

// Import all our Pages
import Home from './pages/Home';
import Login from './pages/Login';
import Register from './pages/Register';
import ForgotPassword from './pages/ForgotPassword';
import EmailVerification from './pages/EmailVerification';
import Confirmation from './pages/Confirmation';

// Protected App Pages
import SmartGridMap from './pages/SmartGridMap';
import Dashboard from './pages/Dashboard';
import Profile from './pages/Profile';
import Community from './pages/Community';
import Investment from './pages/Investment';
import Resources from './pages/Resources';
import Settings from './pages/Settings';

// DEDICATED XELTIS ENGINE PAGES
import Defense from './pages/Defense';
import CUAS from './pages/CUAS';
import Operations from './pages/Operations';
import Disaster from './pages/Disaster';
import CarbonReport from './pages/CarbonReport';
import SuperEarth from './pages/super_earth';
import JORC from './pages/JORC';
import XeltisStandard from './pages/XeltisStandard';

// MISSING ENGINES WE JUST ADDED
import RealEstateEngine from './pages/RealEstateEngine';
import StockpileMonitoringEngine from './pages/StockpileMonitoringEngine';
import RockScannerEngine from './pages/RockScannerEngine';
import LandIntel from './pages/LandIntel';
import Agriculture from './pages/Agriculture';

// Commodity Deals Engine
import Deals from './pages/Deals';
import AdminDeals from './pages/AdminDeals';

// Marketplace & Projects
import Marketplace from './pages/Marketplace';
import MarketplaceListing from './pages/MarketplaceListing';
import MarketplaceCreate from './pages/MarketplaceCreate';
import OrderTracking from './pages/OrderTracking';
import SellerProfile from './pages/SellerProfile';
import ProfileVerification from './pages/ProfileVerification';
import MiningProjects from './pages/MiningProjects';
import ProposeProject from './pages/ProposeProject';
import ProjectDetail from './pages/ProjectDetail';

// Public investor pages (no auth required)
import PublicScanPage from './pages/PublicScanPage';

// Investor pitch deck (public, no auth required)
import PitchDeck from './pages/PitchDeck';

// Legal Pages
import PrivacyPolicy from './pages/PrivacyPolicy';
import TermsOfService from './pages/TermsOfService';
import UserDataDeletion from './pages/UserDataDeletion';
import DeleteAccount from './pages/DeleteAccount';

// Training
import Training from './pages/Training';
import SurveyPublic from './pages/SurveyPublic';
import Verify from './pages/Verify';
import SurveyDashboard from './pages/SurveyDashboard';

// MADINI AI Design Form
import MadiniForm from './pages/MadiniForm';
import MadiniLive from './pages/MadiniLive';

// Field Intelligence, Digital Twin, Evidence Chain, Device Dashboard
import FieldIntelligence from './pages/FieldIntelligence';
import DigitalTwin3D from './pages/DigitalTwin3D';
import EvidenceChain from './pages/EvidenceChain';
import DeviceDashboard from './pages/DeviceDashboard';

// Pricing
import Pricing from './pages/Pricing';

// Public Landing Page (Phase 2 → Enterprise)
import LandingPage from './pages/LandingPage';
import Methodology from './pages/Methodology';

// Additional engine pages (Phase 4-partial)
import XeltisAI from './pages/XeltisAI';
import GeoAI from './pages/GeoAI';
import NI43101 from './pages/NI43101';

// SEO landing pages (public)
import MineralExploration from './pages/MineralExploration';
import JORCReporting from './pages/JORCReporting';
import SatelliteMapping from './pages/SatelliteMapping';

// Enterprise public pages
import Nova7Page from './pages/enterprise/Nova7Page';
import AboutPage from './pages/enterprise/AboutPage';
import SearchPage from './pages/SearchPage';
import CustomerStories from './pages/CustomerStories';
import DemoPage from './pages/enterprise/DemoPage';
import IndustryPage from './pages/enterprise/IndustryPage';
import EventsPage from './pages/enterprise/EventsPage';
import NewsPage from './pages/enterprise/NewsPage';

// MOVED OUTSIDE: This fixes the "Cannot create components during render" error
const ProtectedRoute = ({ session, children }) => {
  if (!session) {
    return <Navigate to="/login" replace />;
  }
  return children;
};

// Public-only route: authenticated users are sent to /map (dashboard)
const PublicOnlyRoute = ({ session, children }) => {
  if (session) {
    return <Navigate to="/map" replace />;
  }
  return children;
};

export default function App() {
  const [session, setSession] = useState(null);
  const [loading, setLoading] = useState(true);
  const [showOnboarding, setShowOnboarding] = useState(false);

  useEffect(() => {
    window.supabaseClient = supabase;

    supabase.auth.getSession().then(({ data }) => {
      setSession(data.session);
      setLoading(false);
      const uid = data.session?.user?.id;
      const key = uid ? `xeltis_onboarding_v1_${uid}` : 'xeltis_onboarding_v1';
      if (data.session && !localStorage.getItem(key)) {
        setShowOnboarding(true);
      }
    });

    const { data: authListener } = supabase.auth.onAuthStateChange((event, session) => {
      setSession(session);
      const uid = session?.user?.id;
      const key = uid ? `xeltis_onboarding_v1_${uid}` : 'xeltis_onboarding_v1';
      if (event === 'SIGNED_IN' && !localStorage.getItem(key)) {
        setShowOnboarding(true);
      }
    });

    return () => { authListener.subscription.unsubscribe(); };
  }, []);

  if (loading) {
    return (
      <div className="h-screen w-screen bg-black flex flex-col items-center justify-center text-yellow-400 font-bold">
        <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-yellow-400 mb-4"></div>
        Initialising NOVA7...
      </div>
    );
  }

  return (
    <Router>
      <a
        href="#main-content"
        style={{ position: 'absolute', left: '-9999px' }}
        onFocus={(e) => { e.target.style.left = '0'; e.target.style.top = '0'; e.target.style.zIndex = '9999'; }}
        onBlur={(e) => { e.target.style.left = '-9999px'; }}
      >
        Skip to main content
      </a>
      {showOnboarding && <OnboardingModal onClose={() => setShowOnboarding(false)} userId={session?.user?.id} />}
      <Routes>
        {/* PUBLIC ROUTES */}
        {/* Corporate homepage — accessible to everyone (authenticated users are not auto-redirected) */}
        <Route path="/" element={<LandingPage />} />
        <Route path="/home" element={<Home />} />
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />
        <Route path="/forgot-password" element={<ForgotPassword />} />
        <Route path="/email-verification" element={<EmailVerification />} />
        <Route path="/confirmation" element={<Confirmation />} />
        <Route path="/public/scan/:token" element={<PublicScanPage />} />
        <Route path="/privacy-policy" element={<PrivacyPolicy />} />
        <Route path="/terms-of-service" element={<TermsOfService />} />
        <Route path="/delete-account" element={<DeleteAccount />} />
        <Route path="/user-data-deletion" element={<UserDataDeletion />} />
        <Route path="/training" element={<ProtectedRoute session={session}><Training /></ProtectedRoute>} />
        <Route path="/survey" element={<SurveyPublic />} />
        <Route path="/survey-dashboard" element={<SurveyDashboard />} />
        <Route path="/verify" element={<Verify />} />
        <Route path="/pitch-deck" element={<PitchDeck />} />
        <Route path="/madini" element={<MadiniForm />} />
        <Route path="/madini/live" element={<MadiniLive />} />
        <Route path="/pricing" element={<Pricing />} />
        <Route path="/methodology" element={<Methodology />} />
        <Route path="/mineral-exploration" element={<MineralExploration />} />
        <Route path="/jorc-reporting" element={<JORCReporting />} />
        <Route path="/satellite-mapping" element={<SatelliteMapping />} />

        {/* Enterprise public pages */}
        <Route path="/nova7" element={<Nova7Page />} />
        <Route path="/nova7/*" element={<Nova7Page />} />
        <Route path="/about" element={<AboutPage />} />
        <Route path="/about/*" element={<AboutPage />} />
        <Route path="/demo" element={<DemoPage />} />
        <Route path="/contact" element={<DemoPage />} />
        <Route path="/contact-sales" element={<DemoPage />} />

        {/* Enterprise stub routes — resolve to nearest implemented page */}
        <Route path="/products" element={<Nova7Page />} />
        <Route path="/industries/:slug" element={<IndustryPage />} />
        <Route path="/industries" element={<IndustryPage />} />
        <Route path="/insights" element={<Methodology />} />
        <Route path="/research" element={<Methodology />} />
        <Route path="/events" element={<EventsPage />} />
        <Route path="/news" element={<NewsPage />} />
        <Route path="/careers" element={<AboutPage />} />
        <Route path="/docs" element={<Methodology />} />
        <Route path="/glossary" element={<Methodology />} />
        <Route path="/faq" element={<Methodology />} />
        <Route path="/demos" element={<Nova7Page />} />
        <Route path="/scenarios" element={<MineralExploration />} />
        <Route path="/releases" element={<Methodology />} />
        <Route path="/support" element={<DemoPage />} />
        <Route path="/services/*" element={<DemoPage />} />
        <Route path="/capabilities/*" element={<MineralExploration />} />
        <Route path="/search" element={<SearchPage />} />
        <Route path="/stories" element={<CustomerStories />} />
        <Route path="/stories/:slug" element={<CustomerStories />} />

        {/* PROTECTED ROUTES */}
        <Route path="/map" element={<ProtectedRoute session={session}><SmartGridMap /></ProtectedRoute>} />
        <Route path="/dashboard" element={<ProtectedRoute session={session}><Dashboard /></ProtectedRoute>} />
        <Route path="/profile" element={<ProtectedRoute session={session}><Profile /></ProtectedRoute>} />
        <Route path="/community" element={<ProtectedRoute session={session}><Community /></ProtectedRoute>} />
        <Route path="/investment" element={<ProtectedRoute session={session}><Investment /></ProtectedRoute>} />
        <Route path="/resources" element={<ProtectedRoute session={session}><Resources /></ProtectedRoute>} />
        <Route path="/settings" element={<ProtectedRoute session={session}><Settings /></ProtectedRoute>} />

        {/* DEDICATED XELTIS ROUTES */}
        <Route path="/defense" element={<ProtectedRoute session={session}><Defense /></ProtectedRoute>} />
        <Route path="/operations" element={<ProtectedRoute session={session}><Operations /></ProtectedRoute>} />
        <Route path="/disaster" element={<ProtectedRoute session={session}><Disaster /></ProtectedRoute>} />
        <Route path="/cuas" element={<ProtectedRoute session={session}><CUAS /></ProtectedRoute>} />
        <Route path="/jorc" element={<ProtectedRoute session={session}><JORC /></ProtectedRoute>} />
        <Route path="/xeltis-standard" element={<ProtectedRoute session={session}><XeltisStandard /></ProtectedRoute>} />
        <Route path="/xeltis-ai" element={<ProtectedRoute session={session}><XeltisAI /></ProtectedRoute>} />
        <Route path="/geo-ai" element={<ProtectedRoute session={session}><GeoAI /></ProtectedRoute>} />
        <Route path="/ni43101" element={<ProtectedRoute session={session}><NI43101 /></ProtectedRoute>} />

        {/* SUPER EARTH & INFRASTRUCTURE ROUTES */}
        <Route path="/earth-intel" element={<ProtectedRoute session={session}><SuperEarth /></ProtectedRoute>} />
        <Route path="/infrastructure" element={<ProtectedRoute session={session}><SuperEarth /></ProtectedRoute>} />
        
        {/* MISSING ENGINE ROUTES ADDED */}
        <Route path="/real-estate" element={<ProtectedRoute session={session}><RealEstateEngine /></ProtectedRoute>} />
        <Route path="/stockpile" element={<ProtectedRoute session={session}><StockpileMonitoringEngine /></ProtectedRoute>} />
        <Route path="/rock-scanner" element={<ProtectedRoute session={session}><RockScannerEngine /></ProtectedRoute>} />
        <Route path="/land-intel" element={<ProtectedRoute session={session}><LandIntel /></ProtectedRoute>} />
        <Route path="/agriculture" element={<ProtectedRoute session={session}><Agriculture /></ProtectedRoute>} />
        
        {/* CARBON ROUTE */}
        <Route 
          path="/carbon" 
          element={
            <ProtectedRoute session={session}>
              <CarbonReport isOpen={true} onClose={() => window.location.href = '/map'} />
            </ProtectedRoute>
          } 
        /> 

        {/* COMMODITY DEALS ROUTES */}
        <Route path="/deals" element={<ProtectedRoute session={session}><Deals session={session} /></ProtectedRoute>} />
        <Route path="/admin/deals" element={<ProtectedRoute session={session}><AdminDeals session={session} /></ProtectedRoute>} />

        {/* MARKETPLACE ROUTES — browse is public, transactional pages require auth */}
        <Route path="/marketplace" element={<Marketplace />} />
        <Route path="/marketplace/create" element={<ProtectedRoute session={session}><MarketplaceCreate /></ProtectedRoute>} />
        <Route path="/marketplace/order/:id" element={<ProtectedRoute session={session}><OrderTracking /></ProtectedRoute>} />
        <Route path="/marketplace/:id" element={<MarketplaceListing />} />
        <Route path="/seller/:userId" element={<SellerProfile />} />
        <Route path="/verify" element={<ProtectedRoute session={session}><ProfileVerification /></ProtectedRoute>} />

        {/* MINING PROJECTS ROUTES */}
        <Route path="/projects" element={<ProtectedRoute session={session}><MiningProjects /></ProtectedRoute>} />
        <Route path="/projects/new" element={<ProtectedRoute session={session}><ProposeProject /></ProtectedRoute>} />
        <Route path="/projects/:id" element={<ProtectedRoute session={session}><ProjectDetail /></ProtectedRoute>} />

        {/* FIELD INTELLIGENCE, DIGITAL TWIN, EVIDENCE CHAIN, DEVICE DASHBOARD */}
        <Route path="/field"   element={<ProtectedRoute session={session}><FieldIntelligence /></ProtectedRoute>} />
        <Route path="/twin"    element={<ProtectedRoute session={session}><DigitalTwin3D /></ProtectedRoute>} />
        <Route path="/chain"   element={<ProtectedRoute session={session}><EvidenceChain /></ProtectedRoute>} />
        <Route path="/devices" element={<ProtectedRoute session={session}><DeviceDashboard /></ProtectedRoute>} />

        {/* FALLBACK ROUTE */}
        <Route path="*" element={<Navigate to={session ? "/map" : "/login"} replace />} />
      </Routes>
    </Router>
  );
}