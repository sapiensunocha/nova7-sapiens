// src/services/web3Manager.js
import { BrowserProvider, Contract } from 'ethers';
import ValidationTokenABI from '../contracts/abi/XeltisValidationToken.json'; // Compiled ABI

const CONTRACT_ADDRESS = import.meta.env.VITE_CONTRACT_ADDRESS;

export const web3Manager = {
  async connectWallet() {
    if (!window.ethereum) throw new Error("MetaMask (or Web3 wallet) is required.");
    await window.ethereum.request({ method: 'eth_requestAccounts' });
    const provider = new BrowserProvider(window.ethereum);
    return await provider.getSigner();
  },

  async proposeDiscoveryToChain(latLng, mineral, reportIpfsHash) {
    const signer = await this.connectWallet();
    const contract = new Contract(CONTRACT_ADDRESS, ValidationTokenABI, signer);
    
    // Executes the actual transaction on the EVM blockchain
    console.log("Submitting discovery to blockchain...");
    const tx = await contract.proposeDiscovery(latLng, mineral, reportIpfsHash);
    const receipt = await tx.wait(); // Wait for block confirmation
    
    console.log("✅ Discovery sealed in block:", receipt.blockNumber);
    return receipt;
  }
};