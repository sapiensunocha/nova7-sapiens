// src/services/afrManager.js
// Bridges Xeltis Discoveries with the IFB AFR Banking Ledger & EVM Smart Contract

const XELTIS_BACKEND = '/api'; // Your Flask backend

export const requestInstitutionalCertification = async (discoveryData, afrWalletId) => {
  try {
    console.log("Initiating AFR Escrow & Certification Protocol...");

    // 1. Request AFR Deduction via Xeltis Backend (Acting as Oracle to IFB)
    const escrowResponse = await fetch(`${XELTIS_BACKEND}/oracle/escrow_afr`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        wallet_id: afrWalletId,
        amount: 25000, // 25,000 AFR Certification Fee
        memo: `Certification for ${discoveryData.mineral} at ${discoveryData.lat}, ${discoveryData.lng}`
      })
    });

    const escrowData = await escrowResponse.json();
    
    if (!escrowResponse.ok || !escrowData.success) {
      throw new Error(escrowData.error || "Fonds AFR insuffisants.");
    }

    // 2. If AFR is locked, trigger the Smart Contract via Backend
    const contractResponse = await fetch(`${XELTIS_BACKEND}/blockchain/propose_discovery`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        lat_lng: `${discoveryData.lat}, ${discoveryData.lng}`,
        mineral: discoveryData.mineral,
        report_hash: discoveryData.reportIpfsHash, // The AI report
        user_wallet: afrWalletId
      })
    });

    const contractData = await contractResponse.json();
    
    return {
      success: true,
      message: "Fonds AFR sécurisés. Les 3 experts ont été notifiés pour validation.",
      transactionId: escrowData.transaction_id,
      discoveryId: contractData.discovery_id
    };

  } catch (error) {
    console.error("Certification Error:", error);
    return { success: false, error: error.message };
  }
};