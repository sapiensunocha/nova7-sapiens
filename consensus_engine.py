import os
import logging
import requests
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

    def generate_final_verdict(self, lat, lng, location_name, target_mineral, stats, depth, tonnes, value, infra_data, history, papers, lang):
        logging.info(f"⚖️ Consensus Engine initiating Board Review... Requested Language: {lang.upper()}")

        geo_report, spec_report, fin_report = "", "", ""
        try:
            geo_report = self.geologist.analyze(lat, lng, target_mineral, history, stats)
            spec_report = self.spectral.analyze(lat, lng, target_mineral, stats)
            fin_report = self.financier.analyze(target_mineral, tonnes, depth, infra_data, value)
        except Exception as e:
            logging.warning(f"⚠️ Sub-agents rate limited. Proceeding to direct synthesis. Error: {e}")

        # STRICT LANGUAGE ENFORCEMENT & SMART FALLBACK
        if lang == 'en':
            language_instruction = "CRITICAL RULE: YOU MUST WRITE THE ENTIRE RESPONSE EXCLUSIVELY IN ENGLISH. DO NOT USE ANY FRENCH WORDS."
            structure_template = f"""
            <h3>Executive Summary & Confidence Level</h3>
            <p><b>Average Confidence: [Generate score here, e.g. 74.1%]</b></p>
            <p>[Write exactly 5 sentences here]: 
            1. Based on the data analyzed, we estimate the confidence in the presence of {target_mineral} in the study area at approximately [Score]%. 
            2. Practically, this means the zone presents [describe economic/geological potential]. 
            3. We determined this by cross-referencing multispectral satellite anomalies with regional historical databases. 
            4. Modeling suggests a target at approx {depth}m depth with a conceptual tonnage of {tonnes} tonnes. 
            5. Therefore, we recommend [Go or No-Go for exploration/drilling].</p>
            
            <hr>
            <h3>The "Why": Major Signals Explained</h3>
            
            <h4>1. Remote Sensing & Spectral Signatures [Confidence: X%]</h4>
            <p>[Analyze iron oxide and hydroxyl from {stats} and explain chemical meaning].</p>
            <p><i>💡 Jamy's Note:</i> [Add a fun, simple analogy. E.g., "Imagine the satellite wearing infrared glasses to see the rust left by hot water millions of years ago!"]</p>
            
            <h4>2. Structural Geology & Tectonics [Confidence: X%]</h4>
            <p>[Analyze radar Structural_Complexity and explain faults].</p>
            <p><i>💡 Jamy's Note:</i> [Fault analogy. E.g., "It's like an underground highway: when rock fractures, it creates a perfect path for gold-bearing fluids!"]</p>
            
            <h4>3. Regional Geology & Deposit Model [Confidence: X%]</h4>
            <p>[CRITICAL: If historical data is missing or empty, YOU MUST PREDICT and deduce the exact geology, rock, and deposit models typical for {location_name} using your internal geological knowledge. DO NOT say "no data".]</p>
            <p><i>💡 Jamy's Note:</i> [Explain why this rock is a good trap].</p>
            
            <h4>4. Historical Validation & ASM [Confidence: X%]</h4>
            <p>[Detail historical or artisanal mining known for this province. If none provided, state the typical ASM context for {location_name}].</p>
            """
        else:
            language_instruction = "RÈGLE CRITIQUE : TU DOIS RÉDIGER L'INTÉGRALITÉ DE LA RÉPONSE EXCLUSIVEMENT EN FRANÇAIS."
            structure_template = f"""
            <h3>Résumé Exécutif & Niveau de Confiance</h3>
            <p><b>Confiance Moyenne : [Génère un score global ici, ex: 74,1%]</b></p>
            <p>[Écris un paragraphe résumé STRICTEMENT structuré en 5 phrases] : 
            1. Sur la base des données analysées, nous estimons que la confiance dans la présence de {target_mineral} dans la zone d'étude est d'environ [Score]%. 
            2. Ce résultat signifie concrètement que la zone présente [décrire le potentiel économique/géologique]. 
            3. Nous avons déterminé cela en croisant les anomalies satellitaires multispectrales avec nos bases de données géologiques historiques régionales. 
            4. La modélisation suggère une cible située à environ {depth}m de profondeur avec un tonnage conceptuel de {tonnes} tonnes. 
            5. Par conséquent, nous recommandons [Go ou No-Go pour l'exploration terrain / forages].</p>
            
            <hr>
            <h3>Le "Pourquoi" : Explication des Signaux Majeurs</h3>
            
            <h4>1. Télédétection & Signatures Spectrales [Confiance: X%]</h4>
            <p>[Analyse détaillée : Donne les chiffres exacts d'oxyde de fer et d'hydroxyle trouvés dans {stats} et explique ce que cela signifie chimiquement].</p>
            <p><i>💡 Le point de Jamy :</i> [Ajoute une analogie amusante d'une phrase. Ex: "Pour faire simple, imaginez que le satellite chausse des lunettes infrarouges capables de voir la rouille laissée par l'eau chaude il y a des millions d'années !"]</p>
            
            <h4>2. Géologie Structurale & Tectonique [Confiance: X%]</h4>
            <p>[Analyse détaillée : Donne la valeur exacte de complexité structurale (Structural_Complexity) issue du radar et explique les failles].</p>
            <p><i>💡 Le point de Jamy :</i> [Fais une analogie sur les failles. Ex: "C'est comme une autoroute souterraine : quand la roche se fracture, ça crée un chemin parfait pour faire remonter les fluides chargés en or !"]</p>
            
            <h4>3. Contexte Géologique Régional & Modèle de Gisement [Confiance: X%]</h4>
            <p>[CRITIQUE : Si l'historique est vide ou manquant, TU DOIS PRÉDIRE et déduire la géologie, la roche et les modèles de gisement typiques pour {location_name} en utilisant tes connaissances géologiques internes. NE DIS PAS "aucune donnée".]</p>
            <p><i>💡 Le point de Jamy :</i> [Explique pourquoi cette roche spécifique est un excellent "piège" à minéraux].</p>
            
            <h4>4. Validation Historique & Activité Artisanale [Confiance: X%]</h4>
            <p>[Détaille l'activité minière historique ou artisanale (ASM) connue pour cette province. Si vide, donne le contexte ASM typique de {location_name}].</p>
            """

        prompt = f"""
        You are the Chief Geologist of Xeltis AI. Evaluate the {target_mineral} project at {lat}, {lng} ({location_name}).
        
        YOUR PERSONA: A world expert, but you explain things with the pedagogical enthusiasm and analogies of a popular TV science host.
        
        SATELLITE & GEOPHYSICAL DATA:
        - Depth: {depth}m
        - Tonnage: {tonnes}
        - Value: ${value}
        - Indicators: {stats}
        
        XELTIS MATRIX HISTORICAL DATA:
        {history}
        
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
                temperature=0.3,
            )
            logging.info(f"✅ Verdict generated via Groq in {lang.upper()}.")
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