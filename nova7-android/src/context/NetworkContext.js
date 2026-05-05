import React, { createContext, useContext, useState, useEffect, useRef } from 'react';
import { AppState } from 'react-native';

const NetworkContext = createContext({ isOnline: true, checkNow: () => {} });

const PING_URL = 'https://weabfpujnqiefcoypybf.supabase.co/rest/v1/';
const POLL_INTERVAL = 30000;

export function NetworkProvider({ children }) {
  const [isOnline, setIsOnline] = useState(true);
  const intervalRef = useRef(null);

  const checkNow = async () => {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      await fetch(PING_URL, { method: 'HEAD', signal: controller.signal });
      clearTimeout(timer);
      setIsOnline(true);
    } catch {
      setIsOnline(false);
    }
  };

  useEffect(() => {
    checkNow();
    intervalRef.current = setInterval(checkNow, POLL_INTERVAL);

    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'active') checkNow();
    });

    return () => {
      clearInterval(intervalRef.current);
      sub.remove();
    };
  }, []);

  return (
    <NetworkContext.Provider value={{ isOnline, checkNow }}>
      {children}
    </NetworkContext.Provider>
  );
}

export const useNetwork = () => useContext(NetworkContext);
