import React from 'react';
import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { createBottomTabNavigator } from '@react-navigation/bottom-tabs';
import { Ionicons } from '@expo/vector-icons';

import { useAuth } from '../context/AuthContext';
import { colors } from '../config/theme';
import LoadingScreen from '../components/LoadingScreen';

// Auth
import LoginScreen    from '../screens/auth/LoginScreen';
import RegisterScreen from '../screens/auth/RegisterScreen';

// App tabs
import MapScreen         from '../screens/app/MapScreen';
import AnalyzeScreen     from '../screens/app/AnalyzeScreen';
import DashboardScreen   from '../screens/app/DashboardScreen';
import MarketplaceScreen from '../screens/app/MarketplaceScreen';
import CommunityScreen   from '../screens/app/CommunityScreen';

// Stack-only screens
import ProfileScreen       from '../screens/app/ProfileScreen';
import ResultScreen        from '../screens/app/ResultScreen';
import ReportsScreen       from '../screens/app/ReportsScreen';
import ListingDetailScreen from '../screens/app/ListingDetailScreen';
import CreateListingScreen from '../screens/app/CreateListingScreen';
import OrderTrackingScreen from '../screens/app/OrderTrackingScreen';
import ProjectsScreen      from '../screens/app/ProjectsScreen';
import ProjectDetailScreen from '../screens/app/ProjectDetailScreen';
import TrainingScreen      from '../screens/app/TrainingScreen';

const Stack = createNativeStackNavigator();
const Tab   = createBottomTabNavigator();

const TAB_ICONS = {
  Map:       { active: 'map',             inactive: 'map-outline' },
  Analyze:   { active: 'scan-circle',     inactive: 'scan-circle-outline' },
  Dashboard: { active: 'grid',            inactive: 'grid-outline' },
  Market:    { active: 'storefront',      inactive: 'storefront-outline' },
  Community: { active: 'people',          inactive: 'people-outline' },
};

function AppTabs() {
  return (
    <Tab.Navigator
      screenOptions={({ route }) => ({
        headerShown: false,
        tabBarActiveTintColor: colors.accent,
        tabBarInactiveTintColor: colors.textMuted,
        tabBarStyle: {
          backgroundColor: '#0E0E0E',
          borderTopColor: colors.border,
          borderTopWidth: 0.5,
          height: 62,
          paddingBottom: 8,
          paddingTop: 6,
        },
        tabBarLabelStyle: { fontSize: 10, fontWeight: '700', letterSpacing: 0.5 },
        tabBarIcon: ({ focused, color, size }) => {
          const icons = TAB_ICONS[route.name];
          const name  = focused ? icons.active : icons.inactive;
          return <Ionicons name={name} size={focused ? 24 : 22} color={color} />;
        },
      })}
    >
      <Tab.Screen name="Map"       component={MapScreen} />
      <Tab.Screen name="Analyze"   component={AnalyzeScreen} />
      <Tab.Screen name="Dashboard" component={DashboardScreen} />
      <Tab.Screen name="Market"    component={MarketplaceScreen} />
      <Tab.Screen name="Community" component={CommunityScreen} />
    </Tab.Navigator>
  );
}

function AuthStack() {
  return (
    <Stack.Navigator screenOptions={{ headerShown: false }}>
      <Stack.Screen name="Login"    component={LoginScreen} />
      <Stack.Screen name="Register" component={RegisterScreen} />
    </Stack.Navigator>
  );
}

function AppStack() {
  return (
    <Stack.Navigator
      screenOptions={{
        headerShown: false,
        animation: 'fade_from_bottom',
        animationDuration: 280,
        contentStyle: { backgroundColor: '#0A0A0A' },
      }}
    >
      <Stack.Screen name="Tabs" component={AppTabs} />

      {/* Profile */}
      <Stack.Screen name="Profile" component={ProfileScreen} options={{ animation: 'slide_from_right' }} />

      {/* Analysis */}
      <Stack.Screen name="Result"  component={ResultScreen}  options={{ presentation: 'modal', animation: 'slide_from_bottom', animationDuration: 320 }} />
      <Stack.Screen name="Reports" component={ReportsScreen} />

      {/* Marketplace */}
      <Stack.Screen name="ListingDetail"  component={ListingDetailScreen}  options={{ animation: 'slide_from_right' }} />
      <Stack.Screen name="CreateListing"  component={CreateListingScreen}  options={{ presentation: 'modal', animation: 'slide_from_bottom' }} />
      <Stack.Screen name="OrderTracking"  component={OrderTrackingScreen}  options={{ animation: 'slide_from_right' }} />

      {/* Projects */}
      <Stack.Screen name="Projects"      component={ProjectsScreen}       options={{ animation: 'slide_from_right' }} />
      <Stack.Screen name="ProjectDetail" component={ProjectDetailScreen}  options={{ animation: 'slide_from_right' }} />

      {/* Training */}
      <Stack.Screen name="Training"      component={TrainingScreen}       options={{ animation: 'slide_from_right' }} />
    </Stack.Navigator>
  );
}

export default function Navigation() {
  const { session, loading } = useAuth();
  if (loading) return <LoadingScreen />;
  return (
    <NavigationContainer>
      {session ? <AppStack /> : <AuthStack />}
    </NavigationContainer>
  );
}
