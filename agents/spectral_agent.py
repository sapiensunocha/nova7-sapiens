import os
from groq import Groq
import logging

class SpectralAgent:
    def __init__(self):
        self.client = Groq(api_key=os.getenv('GROQ_API_KEY'))

    def analyze(self, lat, lng, target_mineral, satellite_stats):
        logging.info("🛰️ Spectral Agent calculating geophysics anomalies...")
        
        prompt = f"""
        You are the Chief Remote Sensing Geophysicist at Xeltis.
        You only care about hard data, spectral reflectance, and thermal inertia.
        
        Target: {target_mineral} at {lat}, {lng}.
        Data: {satellite_stats}
        
        Task:
        1. Analyze the specific indices (Iron_Oxide, Silica, Hydroxyl, Thermal_Signature).
        2. Do these exact bands match the known geophysical signature of {target_mineral}?
        3. Give a "Spectral Confidence Score" (0-100%, where 100% means a perfect mathematical match).
        
        Be highly technical. Talk about Short-Wave Infrared (SWIR) and Synthetic Aperture Radar (SAR) correlations.
        """
        
        try:
            response = self.client.chat.completions.create(
                messages=[{"role": "system", "content": prompt}],
                model="llama-3.3-70b-versatile",
                temperature=0.1,
            )
            return response.choices[0].message.content
        except Exception as e:
            return f"Spectral Agent Error: {str(e)}"