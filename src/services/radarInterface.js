// src/services/radarInterface.js
export class RadarHardwareInterface {
  constructor() {
    this.port = null;
    this.reader = null;
    this.isReading = false;
  }

  async connectGPR() {
    try {
      // Prompts user to select the physical COM/USB port connected to the Radar
      this.port = await navigator.serial.requestPort();
      await this.port.open({ baudRate: 9600 }); // Standard baud rate for NMEA/Geophysics hardware
      console.log("✅ GPR Hardware Connected.");
      return true;
    } catch (error) {
      console.error("❌ Hardware connection failed:", error);
      return false;
    }
  }

  async startScanning(onDataReceived) {
    if (!this.port) throw new Error("Port not connected.");
    this.isReading = true;
    
    // Read the raw byte stream from the physical device
    while (this.port.readable && this.isReading) {
      this.reader = this.port.readable.getReader();
      try {
        while (true) {
          const { value, done } = await this.reader.read();
          if (done) break;
          // Decode raw Uint8Array to string (or parse binary depending on GPR model)
          const dataChunk = new TextDecoder().decode(value);
          onDataReceived(dataChunk); 
        }
      } catch (error) {
        console.error("Radar Read Error:", error);
      } finally {
        this.reader.releaseLock();
      }
    }
  }

  async disconnect() {
    this.isReading = false;
    if (this.reader) await this.reader.cancel();
    if (this.port) await this.port.close();
    console.log("GPR Disconnected.");
  }
}