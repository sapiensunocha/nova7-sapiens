import React from 'react';
import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { createBottomTabNavigator } from '@react-navigation/bottom-tabs';
import { Ionicons } from '@expo/vector-icons';

import { useAuth } from '../context/AuthContext';
import { colors } from '../config/theme';
import LoadingScreen from '../components/LoadingScreen';

import LoginScreen from '../screens/auth/LoginScreen';
import RegisterScreen from '../screens/auth/RegisterScreen';

import MapScreen from '../screens/app/MapScreen';
import AnalyzeScreen from '../screens/app/AnalyzeScreen';
import DashboardScreen from '../screens/app/DashboardScreen';
import ReportsScreen from '../screens/app/ReportsScreen';
import ProfileScreen from '../screens/app/ProfileScreen';
import ResultScreen from '../screens/app/ResultScreen';

const Stack = createNativeStackNavigator();
const Tab = createBottomTabNavigator();

const TAB_ICONS = {
  Map:       { active: 'map',           inactive: 'map-outline' },
  Analyze:   { active: 'scan-circle',   inactive: 'scan-circle-outline' },
  Dashboard: { active: 'grid',          inactive: 'grid-outline' },
  Reports:   { active: 'documents',     inactive: 'documents-outline' },
  Profile:   { active: 'person-circle', inactive: 'person-circle-outline' },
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
          const name = focused ? TAB_ICONS[route.name].active : TAB_ICONS[route.name].inactive;
          return <Ionicons name={name} size={focused ? 24 : 22} color={color} />;
        },
      })}
    >
      <Tab.Screen name="Map"       component={MapScreen} />
      <Tab.Screen name="Analyze"   component={AnalyzeScreen} />
      <Tab.Screen name="Dashboard" component={DashboardScreen} />
      <Tab.Screen name="Reports"   component={ReportsScreen} />
      <Tab.Screen name="Profile"   component={ProfileScreen} />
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
      <Stack.Screen
        name="Result"
        component={ResultScreen}
        options={{
          presentation: 'modal',
          animation: 'slide_from_bottom',
          animationDuration: 320,
        }}
      />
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
