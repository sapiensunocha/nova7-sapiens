import os
import logging
import requests
import json
from groq import Groq
from agents.geologist_agent import GeologistAgent
from agents.spectral_agent import SpectralAgent
from agents.financial_agent import FinancialAgent

class ConsensusEngine:
    def __init__(self):
        api_key = os.getenv('GROK_API_KEY_2') or os.getenv('GROQ_API_KEY')
        if api_key:
            self.client = Groq(api_key=api_key)
        else:
            self.client = None
            
        self.geologist = GeologistAgent()
        self.spectral = SpectralAgent()
        self.financier = FinancialAgent()

    def calculate_dci(self, history, location_name):
        """Calculates the Data Confidence Index (DCI) based on historical evidence."""
        dci_score = 0
        if "No specific historical data found" not in history:
            dci_score += 25  # At least country-level data exists
            if location_name.split(',')[0].upper() in history.upper():
                dci_score += 50  # Precise Region/Province match
            if "Historic Grade/Tonnage: None / None" not in history and "Historic Grade" in history:
                dci_score += 25  # Quantitative data present
        else:
            dci_score = 10  # Pure blind target
        return min(100, dci_score)

    def generate_final_verdict(self, lat, lng, location_name, target_mineral, stats, depth, tonnes, value, infra_data, history, papers, lang):
        logging.info(f"⚖️ Consensus Engine initiating Board Review... Requested Language: {lang.upper()}")

        # ---------------------------------------------------------
        # 1. CALCULATE CONFIDENCE & TRIGGER AUGMENTED RESEARCH
        # ---------------------------------------------------------
        dci_score = self.calculate_dci(history, location_name)
        augmented_context = ""
        
        if 30 <= dci_score < 75 and self.client:
            logging.info(f"🔍 DCI is Moderate ({dci_score}%). Triggering Augmented Research Protocol via Groq...")
            try:
                aug_prompt = f"Provide a strict, highly professional 3-sentence geological summary of known {target_mineral} metallogeny and deposit models in {location_name}. Do not invent data."
                aug_res = self.client.chat.completions.create(
                    messages=[{"role": "user", "content": aug_prompt}],
                    model="llama-3.3-70b-versatile",
                    temperature=0.1
                )
                augmented_context = "\n--- AUGMENTED AI RESEARCH (LLM Web Context) ---\n" + aug_res.choices[0].message.content
            except Exception as e:
                logging.warning(f"Augmented research failed: {e}")
                
        final_history = history + augmented_context

        # ---------------------------------------------------------
        # 2. DYNAMIC COMMODITY CONFIDENCE & VOLUMETRIC GUARDRAIL
        # ---------------------------------------------------------
        # Pull the dynamically calculated confidence directly from the backend tuning (MCDA)
        overall_confidence = stats.get("Calculated_Confidence", 15) if isinstance(stats, dict) else 15

        # JORC / NI 43-101 Guardrail Logic
        if overall_confidence < 35 or dci_score < 30:
            volumetric_statement_en = "<b>Data Insufficient for Quantitative Resource Estimation—Physical Ground Truthing Required.</b>"
            volumetric_statement_fr = "<b>Données insuffisantes pour une estimation quantitative des ressources — Vérification terrain physique requise.</b>"
            dci_warning_en = "No historical corroboration exists. This is a purely spectral greenfield target with uncorroborated signatures."
            dci_warning_fr = "Aucune corroboration historique n'existe. Il s'agit d'une cible 'greenfield' purement spectrale avec des signatures non corroborées."
        else:
            volumetric_statement_en = f"Preliminary volumetric modeling suggests a conceptual target at approx {depth}m depth, yielding a highly conceptual in-situ volume of {tonnes:,.0f} units."
            volumetric_statement_fr = f"La modélisation volumétrique préliminaire suggère une cible conceptuelle à environ {depth}m de profondeur, générant un volume in-situ hautement conceptuel de {tonnes:,.0f} unités."
            dci_warning_en = "Target is supported by historical database overlap and positive spectral indicators."
            dci_warning_fr = "La cible est soutenue par une superposition avec la base de données historique et des indicateurs spectraux positifs."

        # ---------------------------------------------------------
        # 3. ANTI-HALLUCINATION, VECTORING & STRICT TEMPLATES
        # ---------------------------------------------------------
        anti_hallucination = f"""
        CRITICAL GEOLOGICAL RULE: You are a strict, skeptical senior geologist adhering to JORC and NI 43-101 reporting standards.
        If '{target_mineral}' is geologically improbable in '{location_name}', declare the spectral anomaly as an "Uncorroborated spectral signature" or a "False positive caused by surface weathering." 
        NEVER invent numbers. Use the exact volumetric statement provided.
        
        ECONOMIC VECTORING RULE: If the confidence is below 35%, YOU MUST populate Section 5 with highly specific, actionable advice on WHERE in the country/region the user SHOULD look for '{target_mineral}' instead (name specific geological belts, cratons, or neighboring provinces known for this mineral).
        """

        if lang == 'en':
            language_instruction = "CRITICAL RULE: YOU MUST WRITE THE ENTIRE RESPONSE EXCLUSIVELY IN ENGLISH."
            structure_template = f"""
            <h3>Executive Summary & Confidence Level</h3>
            <p><b>Geological Confidence: {overall_confidence}% (Data Confidence Index: {dci_score}%)</b></p>
            <p>Based on the data analyzed, we estimate the confidence in the presence of {target_mineral} in the study area at approximately {overall_confidence}%. 
            {dci_warning_en} 
            {volumetric_statement_en} 
            Therefore, we recommend [State clearly: Classify as Greenfield Target, Ground-Truthing Required, or No-Go].</p>
            
            <hr>
            <h3>The "Why": Major Signals Explained</h3>
            
            <h4>1. Commodity-Tuned Spectral Signatures</h4>
            <p>[Analyze the specific spectral indices from {stats}. Note that the sensor was dynamically tuned for {target_mineral}. Explain if the signature is legitimate or noise].</p>
            
            <h4>2. Structural Geology & Tectonics</h4>
            <p>[Analyze radar Structural_Complexity. Is there a fluid pathway or trap?].</p>
            
            <h4>3. Regional Geology & Deposit Model</h4>
            <p>[CRITICAL: Based on the Historical Data below, explain the exact deposit model. If {target_mineral} does not belong here, explain WHY.]</p>
            
            <h4>4. Historical Validation & Augmented Research</h4>
            <p>[Summarize the provided historical data and Augmented AI Research. Do not invent history outside of what is provided below].</p>
            
            <h4>5. Strategic Vectoring & Alternative Targets</h4>
            <p>[CRITICAL: If confidence is high, explain how to expand the current claim. If confidence is LOW (< 35%), explicitly tell the user WHERE else in the country/continent they should pivot to find {target_mineral} based on known metallogenic belts. Be specific with names of provinces or geological formations.]</p>
            """
        else:
            language_instruction = "RÈGLE CRITIQUE : TU DOIS RÉDIGER L'INTÉGRALITÉ DE LA RÉPONSE EXCLUSIVEMENT EN FRANÇAIS."
            structure_template = f"""
            <h3>Résumé Exécutif & Niveau de Confiance</h3>
            <p><b>Confiance Géologique : {overall_confidence}% (Indice de Confiance des Données : {dci_score}%)</b></p>
            <p>Sur la base des données analysées, nous estimons la confiance dans la présence de {target_mineral} dans la zone d'étude à environ {overall_confidence}%. 
            {dci_warning_fr} 
            {volumetric_statement_fr} 
            Par conséquent, nous recommandons [Indiquer clairement : Classifier comme Cible Greenfield, Vérification Terrain Requise, ou No-Go].</p>
            
            <hr>
            <h3>Le "Pourquoi" : Explication des Signaux Majeurs</h3>
            
            <h4>1. Signatures Spectrales Ajustées au Minerai</h4>
            <p>[Analyse les indices spectraux spécifiques issus de {stats}. Note que le capteur a été dynamiquement ajusté pour {target_mineral}. Explique s'il s'agit d'une signature légitime ou de bruit].</p>
            
            <h4>2. Géologie Structurale & Tectonique</h4>
            <p>[Analyse la complexité structurale radar. Y a-t-il une voie de fluide ou un piège structural ?].</p>
            
            <h4>3. Contexte Géologique Régional & Modèle de Gisement</h4>
            <p>[CRITIQUE : En te basant sur les Données Historiques ci-dessous, explique le modèle de gisement exact. Si {target_mineral} est improbable ici, explique POURQUOI.]</p>
            
            <h4>4. Validation Historique & Recherche Augmentée</h4>
            <p>[Résume les données historiques fournies et la Recherche IA Augmentée. N'invente pas d'historique en dehors de ce qui est fourni ci-dessous].</p>
            
            <h4>5. Pivot Stratégique & Cibles Alternatives</h4>
            <p>[CRITIQUE : Si la confiance est élevée, explique comment étendre la concession actuelle. Si la confiance est FAIBLE (< 35%), dis explicitement à l'utilisateur OÙ ailleurs dans le pays/continent il devrait pivoter pour trouver {target_mineral} en se basant sur les ceintures métallogéniques connues. Sois précis avec les noms de provinces ou de formations géologiques.]</p>
            """

        prompt = f"""
        You are the Chief Geologist & Exploration Strategist of Xeltis AI. Evaluate the {target_mineral} project at {lat}, {lng} ({location_name}).
        
        YOUR PERSONA: A world-class expert strictly adhering to mining reporting standards (JORC/NI 43-101). You focus heavily on economic viability and strategic capital allocation.
        
        {anti_hallucination}
        
        XELTIS DATABASE & AUGMENTED HISTORY:
        {final_history}
        
        FORMAT: USE EXCLUSIVELY HTML TAGS (<p>, <b>, <ul>, <li>, <h3>, <h4>). DO NOT USE MARKDOWN DASHES (```).
        
        {language_instruction}
        
        YOU MUST STRICTLY FOLLOW THIS EXACT STRUCTURE AND TRANSLATE IT TO THE REQUESTED LANGUAGE:
        {structure_template}
        """

        try:
            if not self.client:
                raise ValueError("Groq client not initialized")
            
            response = self.client.chat.completions.create(
                messages=[{"role": "system", "content": prompt}],
                model="llama-3.3-70b-versatile",
                temperature=0.2, 
            )
            logging.info(f"✅ JORC-Compliant Verdict & Vectoring generated via Groq in {lang.upper()}.")
            return response.choices[0].message.content
            
        except Exception as e:
            logging.warning(f"⚠️ Groq Failed ({e}). Swapping to Local Ollama...")
            
            try:
                res = requests.post('http://localhost:11434/api/generate', 
                                    json={
                                        "model": "llama3", 
                                        "prompt": prompt, 
                                        "stream": False
                                    }, 
                                    timeout=180)
                if res.status_code == 200:
                    logging.info("✅ Verdict generated via Local Ollama!")
                    return res.json()['response']
                else:
                    return f"<p><b>Ollama API Error:</b> {res.text}</p>"
            except Exception as ollama_e:
                logging.error(f"❌ Local Ollama Offline: {ollama_e}")
                return "<p><b>System Offline. Ensure Ollama is running.</b></p>"