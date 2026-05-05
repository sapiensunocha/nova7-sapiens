import React from 'react';
import { StatusBar } from 'expo-status-bar';
import { AuthProvider } from './src/context/AuthContext';
import { NetworkProvider } from './src/context/NetworkContext';
import Navigation from './src/navigation';

export default function App() {
  return (
    <NetworkProvider>
      <AuthProvider>
        <StatusBar style="light" backgroundColor="#0A0A0A" />
        <Navigation />
      </AuthProvider>
    </NetworkProvider>
  );
}
