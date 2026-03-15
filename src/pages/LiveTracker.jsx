import React, { useState, useEffect, useRef } from 'react';
import { Compass, MapPin, Crosshair, Mic, Send, ArrowUp, Activity } from 'lucide-react';

export default function LiveTracker() {
  const [currentPos, setCurrentPos] = useState({ lat: 0, lng: 0 });
  const [targetPos, setTargetPos] = useState({ lat: 3.1005, lng: 29.6005 }); // Example Kibali target, can be passed via props/router
  const [distance, setDistance] = useState(0);
  const [bearing, setBearing] = useState(0);
  const [heading, setHeading] = useState(0);
  const [isTracking, setIsTracking] = useState(false);
  
  // Chat State
  const [chatInput, setChatInput] = useState('');
  const [messages, setMessages] = useState([
    { role: 'ai', text: 'Système HUD Xeltis en ligne. Je surveille vos coordonnées. Que voyez-vous sur le terrain ?' }
  ]);
  const chatEndRef = useRef(null);

  // Math: Calculate Distance (Haversine) and Bearing
  const calculateNavigation = (lat1, lon1, lat2, lon2) => {
    const R = 6371e3; // Earth radius in meters
    const φ1 = lat1 * Math.PI/180;
    const φ2 = lat2 * Math.PI/180;
    const Δφ = (lat2-lat1) * Math.PI/180;
    const Δλ = (lon2-lon1) * Math.PI/180;

    const a = Math.sin(Δφ/2) * Math.sin(Δφ/2) +
              Math.cos(φ1) * Math.cos(φ2) *
              Math.sin(Δλ/2) * Math.sin(Δλ/2);
    const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
    const dist = R * c;

    const y = Math.sin(Δλ) * Math.cos(φ2);
    const x = Math.cos(φ1) * Math.sin(φ2) - Math.sin(φ1) * Math.cos(φ2) * Math.cos(Δλ);
    const brng = (Math.atan2(y, x) * 180 / Math.PI + 360) % 360;

    setDistance(Math.round(dist));
    setBearing(Math.round(brng));
  };

  // Real-time Hardware GPS Tracking
  useEffect(() => {
    let watchId;
    if (isTracking && 'geolocation' in navigator) {
      watchId = navigator.geolocation.watchPosition(
        (position) => {
          const { latitude, longitude, heading: deviceHeading } = position.coords;
          setCurrentPos({ lat: latitude, lng: longitude });
          if (deviceHeading) setHeading(deviceHeading);
          calculateNavigation(latitude, longitude, targetPos.lat, targetPos.lng);
        },
        (error) => console.error("GPS Error:", error),
        { enableHighAccuracy: true, maximumAge: 0, timeout: 5000 }
      );
    }
    return () => { if (watchId) navigator.geolocation.clearWatch(watchId); };
  }, [isTracking, targetPos]);

  // Auto-scroll chat
  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  // Real API Call to Xeltis AI for Field Guidance
  const sendChatMessage = async () => {
    if (!chatInput.trim()) return;
    const userText = chatInput;
    setMessages(prev => [...prev, { role: 'user', text: userText }]);
    setChatInput('');

    try {
      const res = await fetch('/api/field_chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          message: userText, 
          lat: currentPos.lat, 
          lng: currentPos.lng,
          distance_to_target: distance
        })
      });
      const data = await res.json();
      setMessages(prev => [...prev, { role: 'ai', text: data.reply }]);
    } catch (err) {
      setMessages(prev => [...prev, { role: 'ai', text: "Erreur de connexion satellitaire." }]);
    }
  };

  // Calculate the rotation for the navigation arrow
  const arrowRotation = bearing - heading;

  return (
    <div className="flex flex-col h-screen bg-black text-white font-sans overflow-hidden">
      
      {/* HUD HEADER */}
      <header className="flex justify-between items-center p-6 bg-white/5 backdrop-blur-xl border-b border-white/10 z-20">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2"><Crosshair className="text-yellow-400" /> Xeltis Live HUD</h1>
          <p className="text-xs text-gray-400 font-mono mt-1">LAT: {currentPos.lat.toFixed(6)} | LNG: {currentPos.lng.toFixed(6)}</p>
        </div>
        <button 
          onClick={() => setIsTracking(!isTracking)}
          className={`px-4 py-2 rounded-full font-bold text-sm flex items-center gap-2 transition-all ${isTracking ? 'bg-red-500/20 text-red-500 border border-red-500/50' : 'bg-green-500/20 text-green-500 border border-green-500/50'}`}
        >
          <Activity size={16} className={isTracking ? 'animate-pulse' : ''} />
          {isTracking ? 'STOP TRACKING' : 'ENGAGE GPS'}
        </button>
      </header>

      {/* NAVIGATION CENTER */}
      <div className="flex-1 relative flex flex-col items-center justify-center p-8">
        {/* Radar Background Glow */}
        <div className="absolute top-1/2 left-1/2 transform -translate-x-1/2 -translate-y-1/2 w-64 h-64 bg-yellow-500/5 rounded-full blur-3xl pointer-events-none"></div>
        
        <div className="relative z-10 flex flex-col items-center">
          <div 
            className="w-48 h-48 rounded-full border-4 border-white/10 flex items-center justify-center relative shadow-[0_0_50px_rgba(255,255,255,0.05)] backdrop-blur-md"
            style={{ transform: `rotate(${arrowRotation}deg)`, transition: 'transform 0.5s ease-out' }}
          >
            <div className="absolute top-4 text-yellow-400"><ArrowUp size={64} /></div>
            <div className="absolute w-full h-[1px] bg-white/10"></div>
            <div className="absolute h-full w-[1px] bg-white/10"></div>
          </div>
          
          <div className="mt-8 text-center bg-white/5 p-6 rounded-3xl border border-white/10 backdrop-blur-xl min-w-[250px]">
            <p className="text-gray-400 text-sm font-bold uppercase tracking-widest mb-1">Distance to Target</p>
            <p className="text-5xl font-black text-white">{distance} <span className="text-xl text-yellow-400">meters</span></p>
          </div>
        </div>
      </div>

      {/* FIELD AI AGENT CHAT */}
      <div className="h-64 bg-gray-900/80 backdrop-blur-2xl border-t border-white/10 flex flex-col z-20">
        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {messages.map((msg, idx) => (
            <div key={idx} className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
              <div className={`max-w-[80%] p-3 rounded-2xl text-sm ${msg.role === 'user' ? 'bg-yellow-500 text-black font-medium' : 'bg-white/10 text-gray-200 border border-white/5'}`}>
                {msg.text}
              </div>
            </div>
          ))}
          <div ref={chatEndRef} />
        </div>
        
        <div className="p-4 border-t border-white/5 flex gap-2">
          <button className="p-3 bg-white/5 text-gray-400 rounded-xl hover:bg-white/10 hover:text-white transition-colors"><Mic size={20} /></button>
          <input 
            type="text" 
            value={chatInput}
            onChange={(e) => setChatInput(e.target.value)}
            onKeyPress={(e) => e.key === 'Enter' && sendChatMessage()}
            placeholder="Décrivez la roche ou le terrain..." 
            className="flex-1 bg-black/50 border border-white/10 rounded-xl px-4 text-white focus:outline-none focus:border-yellow-500 transition-colors"
          />
          <button onClick={sendChatMessage} className="p-3 bg-yellow-500 text-black rounded-xl hover:bg-yellow-400 transition-colors"><Send size={20} /></button>
        </div>
      </div>

    </div>
  );
}