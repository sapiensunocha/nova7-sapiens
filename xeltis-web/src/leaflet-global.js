import L from 'leaflet';
import 'leaflet-draw';
// Expose the bundled Leaflet instance as window.L so components
// that use window.L (GeoAI.jsx, SmartGridMap.jsx) share the same
// instance as react-leaflet and react-leaflet-draw users.
if (typeof window !== 'undefined') window.L = L;
