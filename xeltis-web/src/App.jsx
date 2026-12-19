import React, { useState, useEffect, lazy, Suspense } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { supabase } from './lib/supabase';
import OnboardingModal from './components/OnboardingModal';

// Critical pages — loaded eagerly (above-the-fold or auth-critical)
import LandingPage from './pages/LandingPage';
import Home from './pages/Home';
import Login from './pages/Login';
import Register from './pages/Register';
import ForgotPassword from './pages/ForgotPassword';
import EmailVerification from './pages/EmailVerification';
import Confirmation from './pages/Confirmation';

// Lazy-loaded pages — split into separate chunks at build time
const SmartGridMap            = lazy(() => import('./pages/SmartGridMap'));
const Dashboard               = lazy(() => import('./pages/Dashboard'));
const Profile                 = lazy(() => import('./pages/Profile'));
const Community               = lazy(() => import('./pages/Community'));
const Investment              = lazy(() => import('./pages/Investment'));
const Resources               = lazy(() => import('./pages/Resources'));
const Settings                = lazy(() => import('./pages/Settings'));

const Defense                 = lazy(() => import('./pages/Defense'));
const CUAS                    = lazy(() => import('./pages/CUAS'));
const Operations              = lazy(() => import('./pages/Operations'));
const Disaster                = lazy(() => import('./pages/Disaster'));
const CarbonReport            = lazy(() => import('./pages/CarbonReport'));
const SuperEarth              = lazy(() => import('./pages/super_earth'));
const JORC                    = lazy(() => import('./pages/JORC'));
const XeltisStandard          = lazy(() => import('./pages/XeltisStandard'));

const RealEstateEngine        = lazy(() => import('./pages/RealEstateEngine'));
const StockpileMonitoringEngine = lazy(() => import('./pages/StockpileMonitoringEngine'));
const RockScannerEngine       = lazy(() => import('./pages/RockScannerEngine'));
const LandIntel               = lazy(() => import('./pages/LandIntel'));
const Agriculture             = lazy(() => import('./pages/Agriculture'));

const Deals                   = lazy(() => import('./pages/Deals'));
const AdminDeals              = lazy(() => import('./pages/AdminDeals'));

const Marketplace             = lazy(() => import('./pages/Marketplace'));
const MarketplaceListing      = lazy(() => import('./pages/MarketplaceListing'));
const MarketplaceCreate       = lazy(() => import('./pages/MarketplaceCreate'));
const OrderTracking           = lazy(() => import('./pages/OrderTracking'));
const SellerProfile           = lazy(() => import('./pages/SellerProfile'));
const ProfileVerification     = lazy(() => import('./pages/ProfileVerification'));
const MiningProjects          = lazy(() => import('./pages/MiningProjects'));
const ProposeProject          = lazy(() => import('./pages/ProposeProject'));
const ProjectDetail           = lazy(() => import('./pages/ProjectDetail'));

const PublicScanPage          = lazy(() => import('./pages/PublicScanPage'));
const PitchDeck               = lazy(() => import('./pages/PitchDeck'));

const PrivacyPolicy           = lazy(() => import('./pages/PrivacyPolicy'));
const TermsOfService          = lazy(() => import('./pages/TermsOfService'));
const UserDataDeletion        = lazy(() => import('./pages/UserDataDeletion'));
const DeleteAccount           = lazy(() => import('./pages/DeleteAccount'));
const Founder                 = lazy(() => import('./pages/Founder'));
const Legal                   = lazy(() => import('./pages/Legal'));

const Training                = lazy(() => import('./pages/Training'));
const SurveyPublic            = lazy(() => import('./pages/SurveyPublic'));
const Verify                  = lazy(() => import('./pages/Verify'));
const SurveyDashboard         = lazy(() => import('./pages/SurveyDashboard'));

const MadiniForm              = lazy(() => import('./pages/MadiniForm'));
const MadiniLive              = lazy(() => import('./pages/MadiniLive'));

const FieldIntelligence       = lazy(() => import('./pages/FieldIntelligence'));
const DigitalTwin3D           = lazy(() => import('./pages/DigitalTwin3D'));
const EvidenceChain           = lazy(() => import('./pages/EvidenceChain'));
const DeviceDashboard         = lazy(() => import('./pages/DeviceDashboard'));

const Pricing                 = lazy(() => import('./pages/Pricing'));
const Methodology             = lazy(() => import('./pages/Methodology'));

const XeltisAI                = lazy(() => import('./pages/XeltisAI'));
const XeltisAPI               = lazy(() => import('./pages/XeltisAPI'));
const AiPublic                = lazy(() => import('./pages/AiPublic'));
const MapCatalogue            = lazy(() => import('./pages/MapCatalogue'));
const GeoAI                   = lazy(() => import('./pages/GeoAI'));
const NI43101                 = lazy(() => import('./pages/NI43101'));
const ProjectIntelligence     = lazy(() => import('./pages/ProjectIntelligence'));

const MineralExploration      = lazy(() => import('./pages/MineralExploration'));
const JORCReporting           = lazy(() => import('./pages/JORCReporting'));
const SatelliteMapping        = lazy(() => import('./pages/SatelliteMapping'));

const Nova7Page               = lazy(() => import('./pages/enterprise/Nova7Page'));
const AboutPage               = lazy(() => import('./pages/enterprise/AboutPage'));
const SearchPage              = lazy(() => import('./pages/SearchPage'));
const CustomerStories         = lazy(() => import('./pages/CustomerStories'));
const DemoPage                = lazy(() => import('./pages/enterprise/DemoPage'));
const IndustryPage            = lazy(() => import('./pages/enterprise/IndustryPage'));
const EventsPage              = lazy(() => import('./pages/enterprise/EventsPage'));
const NewsPage                = lazy(() => import('./pages/enterprise/NewsPage'));
const RepresentativeApply    = lazy(() => import('./pages/RepresentativeApply'));
const RepresentativeAdmin    = lazy(() => import('./pages/RepresentativeAdmin'));
const RepresentativeStatus   = lazy(() => import('./pages/RepresentativeStatus'));

// Shared page-level fallback
function PageLoader() {
  return (
    <div className="h-screen w-screen bg-white flex items-center justify-center">
      <div className="animate-spin rounded-full h-8 w-8 border-t-2 border-b-2 border-corp-blue" />
    </div>
  );
}

const ProtectedRoute = ({ session, children }) => {
  if (!session) return <Navigate to="/login" replace />;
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
        className="fixed -top-full left-4 z-[9999] px-4 py-2 bg-corp-navy text-white rounded text-sm font-semibold no-underline focus:top-2 transition-[top]"
      >
        Skip to main content
      </a>
      {showOnboarding && <OnboardingModal onClose={() => setShowOnboarding(false)} userId={session?.user?.id} />}
      <Suspense fallback={<PageLoader />}>
        <Routes>
          {/* PUBLIC ROUTES */}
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
          <Route path="/founder" element={<Founder />} />
          <Route path="/legal" element={<Legal />} />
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
          <Route path="/developer" element={<XeltisAPI />} />
          <Route path="/api-docs" element={<XeltisAPI />} />
          <Route path="/ai/:slug" element={<AiPublic />} />
          <Route path="/map-catalogue" element={<ProtectedRoute session={session}><MapCatalogue /></ProtectedRoute>} />
          <Route path="/maps" element={<ProtectedRoute session={session}><MapCatalogue /></ProtectedRoute>} />

          {/* Enterprise public pages */}
          <Route path="/nova7" element={<Nova7Page />} />
          <Route path="/nova7/*" element={<Nova7Page />} />
          <Route path="/about" element={<AboutPage />} />
          <Route path="/about/*" element={<AboutPage />} />
          <Route path="/demo" element={<DemoPage />} />
          <Route path="/contact" element={<DemoPage />} />
          <Route path="/contact-sales" element={<DemoPage />} />

          {/* Enterprise stub routes */}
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
          <Route path="/map"        element={<ProtectedRoute session={session}><SmartGridMap /></ProtectedRoute>} />
          <Route path="/dashboard"  element={<ProtectedRoute session={session}><Dashboard /></ProtectedRoute>} />
          <Route path="/profile"    element={<ProtectedRoute session={session}><Profile /></ProtectedRoute>} />
          <Route path="/community"  element={<ProtectedRoute session={session}><Community /></ProtectedRoute>} />
          <Route path="/investment" element={<ProtectedRoute session={session}><Investment /></ProtectedRoute>} />
          <Route path="/resources"  element={<ProtectedRoute session={session}><Resources /></ProtectedRoute>} />
          <Route path="/settings"   element={<ProtectedRoute session={session}><Settings /></ProtectedRoute>} />

          {/* DEDICATED XELTIS ROUTES */}
          <Route path="/defense"         element={<ProtectedRoute session={session}><Defense /></ProtectedRoute>} />
          <Route path="/operations"      element={<ProtectedRoute session={session}><Operations /></ProtectedRoute>} />
          <Route path="/disaster"        element={<ProtectedRoute session={session}><Disaster /></ProtectedRoute>} />
          <Route path="/cuas"            element={<ProtectedRoute session={session}><CUAS /></ProtectedRoute>} />
          <Route path="/jorc"            element={<ProtectedRoute session={session}><JORC /></ProtectedRoute>} />
          <Route path="/xeltis-standard" element={<ProtectedRoute session={session}><XeltisStandard /></ProtectedRoute>} />
          <Route path="/xeltis-ai"       element={<ProtectedRoute session={session}><XeltisAI /></ProtectedRoute>} />
          <Route path="/geo-ai"          element={<ProtectedRoute session={session}><GeoAI /></ProtectedRoute>} />
          <Route path="/ni43101"         element={<ProtectedRoute session={session}><NI43101 /></ProtectedRoute>} />
          <Route path="/project-intelligence"     element={<ProtectedRoute session={session}><ProjectIntelligence /></ProtectedRoute>} />
          <Route path="/project-intelligence/:projectId" element={<ProtectedRoute session={session}><ProjectIntelligence /></ProtectedRoute>} />

          {/* SUPER EARTH & INFRASTRUCTURE */}
          <Route path="/earth-intel"    element={<ProtectedRoute session={session}><SuperEarth /></ProtectedRoute>} />
          <Route path="/infrastructure" element={<ProtectedRoute session={session}><SuperEarth /></ProtectedRoute>} />

          {/* MISSING ENGINE ROUTES */}
          <Route path="/real-estate"  element={<ProtectedRoute session={session}><RealEstateEngine /></ProtectedRoute>} />
          <Route path="/stockpile"    element={<ProtectedRoute session={session}><StockpileMonitoringEngine /></ProtectedRoute>} />
          <Route path="/rock-scanner" element={<ProtectedRoute session={session}><RockScannerEngine /></ProtectedRoute>} />
          <Route path="/land-intel"   element={<ProtectedRoute session={session}><LandIntel /></ProtectedRoute>} />
          <Route path="/agriculture"  element={<ProtectedRoute session={session}><Agriculture /></ProtectedRoute>} />

          {/* CARBON */}
          <Route
            path="/carbon"
            element={
              <ProtectedRoute session={session}>
                <CarbonReport isOpen={true} onClose={() => window.location.href = '/map'} />
              </ProtectedRoute>
            }
          />

          {/* COMMODITY DEALS */}
          <Route path="/deals"       element={<ProtectedRoute session={session}><Deals session={session} /></ProtectedRoute>} />
          <Route path="/admin/deals" element={<ProtectedRoute session={session}><AdminDeals session={session} /></ProtectedRoute>} />

          {/* MARKETPLACE */}
          <Route path="/marketplace"            element={<Marketplace />} />
          <Route path="/marketplace/create"     element={<ProtectedRoute session={session}><MarketplaceCreate /></ProtectedRoute>} />
          <Route path="/marketplace/order/:id"  element={<ProtectedRoute session={session}><OrderTracking /></ProtectedRoute>} />
          <Route path="/marketplace/:id"        element={<MarketplaceListing />} />
          <Route path="/seller/:userId"         element={<SellerProfile />} />
          <Route path="/verify"                 element={<ProtectedRoute session={session}><ProfileVerification /></ProtectedRoute>} />

          {/* MINING PROJECTS */}
          <Route path="/projects"      element={<ProtectedRoute session={session}><MiningProjects /></ProtectedRoute>} />
          <Route path="/projects/new"  element={<ProtectedRoute session={session}><ProposeProject /></ProtectedRoute>} />
          <Route path="/projects/:id"  element={<ProtectedRoute session={session}><ProjectDetail /></ProtectedRoute>} />

          {/* FIELD INTELLIGENCE, DIGITAL TWIN, EVIDENCE CHAIN, DEVICE DASHBOARD */}
          <Route path="/field"   element={<ProtectedRoute session={session}><FieldIntelligence /></ProtectedRoute>} />
          <Route path="/twin"    element={<ProtectedRoute session={session}><DigitalTwin3D /></ProtectedRoute>} />
          <Route path="/chain"   element={<ProtectedRoute session={session}><EvidenceChain /></ProtectedRoute>} />
          <Route path="/devices" element={<ProtectedRoute session={session}><DeviceDashboard /></ProtectedRoute>} />

          {/* REPRESENTATIVES */}
          <Route path="/representative/apply"  element={<RepresentativeApply />} />
          <Route path="/representative/status" element={<RepresentativeStatus />} />
          <Route path="/representative/admin"  element={<RepresentativeAdmin />} />
          <Route path="/representatives/admin" element={<RepresentativeAdmin />} />

          {/* FALLBACK */}
          <Route path="*" element={<Navigate to={session ? "/map" : "/login"} replace />} />
        </Routes>
      </Suspense>
    </Router>
  );
}
