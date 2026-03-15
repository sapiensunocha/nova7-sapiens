import os
from groq import Groq
import logging

class FinancialAgent:
    def __init__(self):
        self.client = Groq(api_key=os.getenv('GROQ_API_KEY'))

    def analyze(self, target_mineral, estimated_tonnes, depth, infrastructure_data, market_price):
        logging.info("💼 Financial Agent calculating CapEx and NPV...")
        
        prompt = f"""
        You are a ruthless Tier-1 Mining Private Equity Strategist.
        You are evaluating if a {target_mineral} deposit is worth funding.
        
        Data:
        - Estimated Ore: {estimated_tonnes} tonnes
        - Depth to Target: {depth} meters
        - Current Market Price: ${market_price}
        - Nearby Infrastructure (World Bank): {infrastructure_data}
        
        Task:
        1. Calculate estimated CapEx (Capital Expenditure) to dig to {depth}m in this environment.
        2. Factor in the infrastructure (Are there roads/power lines? If not, add $50M to CapEx).
        3. Give an "Economic Viability Score" (0-100%).
        
        Use strict financial terminology: IRR, NPV, CapEx, OpEx, Logistics discount.
        """
        
        try:
            response = self.client.chat.completions.create(
                messages=[{"role": "system", "content": prompt}],
                model="llama-3.3-70b-versatile",
                temperature=0.3,
            )
            return response.choices[0].message.content
        except Exception as e:
            return f"Financial Agent Error: {str(e)}"