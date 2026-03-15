import os
from groq import Groq
import logging

class GeologistAgent:
    def __init__(self):
        self.client = Groq(api_key=os.getenv('GROQ_API_KEY'))

    def analyze(self, lat, lng, target_mineral, historical_context, satellite_stats):
        logging.info("🕵️‍♂️ Skeptic Geologist Agent analyzing structural risks...")
        
        prompt = f"""
        You are a highly skeptical Structural Geologist with 40 years of field experience in Africa.
        Your job is to find the FLAWS in this exploration target.
        
        Target: {target_mineral} at {lat}, {lng}.
        Satellite Stats: {satellite_stats}
        Historical RAG Data: {historical_context}
        
        Task: 
        1. Analyze the 'Structural_Complexity' (Radar) and 'Slope' (Topography). Is the terrain too rugged? Are there faults that might have displaced the ore body?
        2. Read the Historical Data. Did previous explorers fail here? Why?
        3. Give a "Geological Risk Score" (0-100%, where 100% is extremely risky).
        
        Be brutal, analytical, and concise.
        """
        
        try:
            response = self.client.chat.completions.create(
                messages=[{"role": "system", "content": prompt}],
                model="llama-3.3-70b-versatile",
                temperature=0.2, # Low temperature for analytical consistency
            )
            return response.choices[0].message.content
        except Exception as e:
            return f"Geologist Agent Error: {str(e)}"