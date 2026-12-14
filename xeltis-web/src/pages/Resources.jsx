import React, { useState } from 'react';
import { ShieldCheck, Globe } from 'lucide-react';
import AppSidebar from '../components/AppSidebar';

export default function Resources() {
  const [assets] = useState([
    { name: "Concentré d'Or (XAU)", purity: "94.2%", location: "Kibali, RDC", price: "$62,400/kg", status: "Vérifié" },
    { name: "Spodumène de Lithium", purity: "6.0% Li2O", location: "Manono, RDC", price: "$1,150/tonne", status: "En attente" },
    { name: "Cathodes de Cuivre", purity: "99.9%", location: "Kolwezi, RDC", price: "$8,200/tonne", status: "Vérifié" }
  ]);

  return (
    <div className="flex min-h-screen bg-black text-white relative font-sans overflow-hidden">
      <AppSidebar active="resources" />

      <main className="lg:ml-64 page-main p-8 w-full relative z-10 overflow-y-auto">
        <div className="max-w-6xl mx-auto">
          <h1 className="text-4xl font-bold tracking-tight mb-2">Marketplace <span className="text-yellow-400">Xeltis</span></h1>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-8 mt-12">
            {assets.map((asset, i) => (
              <div key={i} className="bg-white/5 backdrop-blur-xl border border-white/10 rounded-[32px] p-8 hover:border-yellow-400/50 transition-all shadow-2xl">
                <ShieldCheck className="text-green-400 mb-4" size={24}/>
                <h3 className="text-xl font-bold mb-1">{asset.name}</h3>
                <p className="text-gray-500 text-sm mb-6 flex items-center gap-2"><Globe size={14}/> {asset.location}</p>
                <div className="flex justify-between items-end border-t border-white/10 pt-6">
                   <div><p className="text-xs text-gray-500 font-bold">PRIX</p><p className="text-2xl font-bold">{asset.price}</p></div>
                   <button className="bg-white text-black font-bold px-4 py-2 rounded-xl text-xs">Détails</button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </main>
    </div>
  );
}