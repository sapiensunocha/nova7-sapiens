// src/services/voiceService.js
export const voiceService = {
  mediaRecorder: null,
  audioChunks: [],

  async startRecording() {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    this.mediaRecorder = new MediaRecorder(stream);
    this.audioChunks = [];

    this.mediaRecorder.ondataavailable = (event) => {
      if (event.data.size > 0) this.audioChunks.push(event.data);
    };
    this.mediaRecorder.start();
  },

  async stopAndTranscribe() {
    return new Promise((resolve, reject) => {
      this.mediaRecorder.onstop = async () => {
        const audioBlob = new Blob(this.audioChunks, { type: 'audio/webm' });
        const formData = new FormData();
        formData.append('file', audioBlob, 'field_audio.webm');
        formData.append('model', 'whisper-large-v3'); // Groq's insanely fast Whisper
        formData.append('language', 'fr'); // Set to French

        try {
          // Pointing to GROQ instead of OpenAI
          const response = await fetch('https://api.groq.com/openai/v1/audio/transcriptions', {
            method: 'POST',
            headers: { 'Authorization': `Bearer ${import.meta.env.VITE_GROQ_API_KEY}` },
            body: formData
          });
          const data = await response.json();
          resolve(data.text);
        } catch (error) {
          reject(error);
        }
      };
      this.mediaRecorder.stop();
    });
  },

  async speakText(text) {
    // 100% FREE Native Browser TTS (Replaces ElevenLabs)
    if ('speechSynthesis' in window) {
      // Cancel any ongoing speech so it doesn't overlap
      window.speechSynthesis.cancel(); 
      
      const utterance = new SpeechSynthesisUtterance(text);
      utterance.lang = 'fr-FR'; // French pronunciation
      utterance.rate = 1.0;     // Normal speed
      utterance.pitch = 1.0;    // Standard voice pitch
      
      window.speechSynthesis.speak(utterance);
    } else {
      console.error("L'audio natif n'est pas supporté par ce navigateur.");
    }
  }
};