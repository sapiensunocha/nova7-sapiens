import os
import logging
import requests
import json
import time
from groq import Groq
try:
    from groq import RateLimitError as GroqRateLimitError
except ImportError:
    GroqRateLimitError = None
try:
    from google import genai
    from google.genai import types as genai_types
except ImportError:
    genai = None
    genai_types = None
from agents.geologist_agent import GeologistAgent
from agents.spectral_agent import SpectralAgent
from agents.financial_agent import FinancialAgent

class ConsensusEngine:
    def __init__(self):
        # Build ordered list of all unique Groq keys across env vars
        _groq_keys = []
        for _k in ['GROK_API_KEY_2', 'GROQ_API_KEY', 'GROK_API_KEY_MINERAL', 'GROQ_API_KEY_3', 'GROQ_API_KEY_4']:
            _v = os.getenv(_k)
            if _v and _v not in _groq_keys:
                _groq_keys.append(_v)
        self._groq_clients = [Groq(api_key=k) for k in _groq_keys]
        # Keep .client / .client2 aliases for legacy code paths
        self.client = self._groq_clients[0] if self._groq_clients else None
        self.client2 = self._groq_clients[1] if len(self._groq_clients) > 1 else None

        gemini_key = os.getenv('GEMINI_API_KEY')
        self.gemini = genai.Client(api_key=gemini_key) if (genai and gemini_key) else None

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
        overall_confidence = stats.get("Calculated_Confidence", 15) if isinstance(stats, dict) else 15
        augmented_context = ""

        if (dci_score < 75 or overall_confidence >= 70) and (self.client or self.gemini):
            logging.info(f"🔍 DCI={dci_score}% / Spectral={overall_confidence}%. Triggering Augmented Research...")
            aug_prompt = f"Provide a strict, highly professional 3-sentence geological summary of known {target_mineral} metallogeny and deposit models in {location_name}. Do not invent data."
            # Augmented research — try each provider cheapest first
            _aug_providers = [
                (f"Groq-{i+1}", lambda c=c: c.chat.completions.create(
                    messages=[{"role": "user", "content": aug_prompt}],
                    model="qwen/qwen3.8-27b", temperature=0.1, max_tokens=400, timeout=15
                ).choices[0].message.content)
                for i, c in enumerate(self._groq_clients)
            ] + [
                ("Gemini-Aug", lambda: self.gemini.models.generate_content(
                    model="gemini-2.0-flash", contents=aug_prompt
                ).text if self.gemini else (_ for _ in ()).throw(ValueError("no gemini"))),
            ]
            _aug_deadline = time.time() + 15
            for aug_label, aug_fn in _aug_providers:
                if time.time() > _aug_deadline:
                    break
                try:
                    augmented_context = "\n--- AUGMENTED AI RESEARCH ---\n" + aug_fn()
                    logging.info(f"✅ Augmented research via {aug_label}.")
                    break
                except Exception as e:
                    _is_rl = "rate_limit" in str(e).lower() or "429" in str(e)
                    if _is_rl:
                        logging.warning(f"⏳ Aug research {aug_label} rate-limited. Waiting 1s...")
                        time.sleep(1)
                    logging.warning(f"⚠️ Aug research {aug_label} failed: {type(e).__name__}")
                
        final_history = history + augmented_context

        # ---------------------------------------------------------
        # 2. DYNAMIC COMMODITY CONFIDENCE & VOLUMETRIC GUARDRAIL
        # ---------------------------------------------------------
        # JORC / NI 43-101 Guardrail Logic
        # High spectral confidence (>=70%) overrides low DCI — strong satellite signal is a valid greenfield lead
        if overall_confidence < 35 or (dci_score < 30 and overall_confidence < 70):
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
        CRITICAL GEOLOGICAL RULE: You are a strict, senior geologist adhering to JORC and NI 43-101 reporting standards.

        SPECTRAL CONFIDENCE OVERRIDE RULE: The calculated spectral confidence is {overall_confidence}%.
        - If spectral confidence >= 70%: The satellite signal is STRONG. Treat this as a credible greenfield exploration target regardless of historical database gaps. Absence of historical records does NOT mean the mineral is absent — it may mean the area is UNDEREXPLORED. State it as a high-priority greenfield target requiring ground-truthing.
        - If spectral confidence < 35%: Declare the spectral anomaly as an "Uncorroborated spectral signature" or a "False positive caused by surface weathering."
        - If 35% <= spectral confidence < 70%: Apply normal geological skepticism and assess probability based on regional geology.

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

        # --- VERDICT GENERATION FALLBACK CHAIN ---
        # Build two prompt variants: full and compressed (for 8B / payload-limit scenarios)
        MAX_HISTORY_CHARS = 6000
        truncated_history = final_history[:MAX_HISTORY_CHARS] + "\n[...truncated for payload limits...]" if len(final_history) > MAX_HISTORY_CHARS else final_history
        compressed_prompt = prompt.replace(final_history, truncated_history)

        # 1..N — All Groq keys in order, try primary model then fallbacks
        # max_tokens per model: gpt-oss has high limits; qwen/allam are free-tier capped
        _groq_attempts = [
            ("openai/gpt-oss-120b", prompt,            4000),
            ("openai/gpt-oss-20b",  compressed_prompt, 4000),
            ("qwen/qwen3.8-27b",    compressed_prompt,  900),
            ("allam-2-7b",          compressed_prompt,  800),
        ]
        _rate_limited = False
        _groq_deadline = time.time() + 30  # hard cap: move to Gemini after 30s
        for idx, client in enumerate(self._groq_clients):
            if time.time() > _groq_deadline:
                logging.warning("⏱ Groq budget exhausted, moving to Gemini.")
                break
            for model, mprompt, max_tok in _groq_attempts:
                if time.time() > _groq_deadline:
                    break
                for _attempt in range(2):  # one retry per model on rate-limit
                    try:
                        response = client.chat.completions.create(
                            messages=[{"role": "user", "content": mprompt}],
                            model=model,
                            temperature=0.2,
                            max_tokens=max_tok,
                            timeout=25,
                        )
                        logging.info(f"✅ Verdict via Groq-{idx+1} ({model}).")
                        return response.choices[0].message.content
                    except Exception as e:
                        _is_rate_limit = (
                            (GroqRateLimitError and isinstance(e, GroqRateLimitError))
                            or "rate_limit" in str(e).lower()
                            or "429" in str(e)
                        )
                        if _is_rate_limit and _attempt == 0:
                            _rate_limited = True
                            logging.warning(f"⏳ Groq-{idx+1}/{model} rate-limited. Waiting 2s then retry...")
                            time.sleep(2)
                            continue
                        logging.warning(f"⚠️ Groq-{idx+1}/{model} Failed ({type(e).__name__}). Next...")
                        break

        # 3 — Gemini
        try:
            if not self.gemini:
                raise ValueError("No Gemini client")
            gem_res = self.gemini.models.generate_content(
                model="gemini-2.0-flash",
                contents=prompt,
                config=genai_types.GenerateContentConfig(temperature=0.2) if genai_types else None
            )
            logging.info("✅ Verdict via Gemini.")
            return gem_res.text
        except Exception as e:
            logging.warning(f"⚠️ Gemini Failed ({type(e).__name__}). Next...")

        # 4 — Ollama (supports remote URL via OLLAMA_BASE_URL env var)
        ollama_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        try:
            res = requests.post(
                f"{ollama_url}/api/generate",
                json={"model": os.getenv("OLLAMA_MODEL", "llama3"), "prompt": prompt, "stream": False},
                timeout=180
            )
            if res.status_code == 200:
                logging.info(f"✅ Verdict via Ollama ({ollama_url}).")
                return res.json()['response']
            raise ValueError(f"Ollama HTTP {res.status_code}")
        except Exception as e:
            logging.warning(f"⚠️ Ollama Failed ({type(e).__name__}). Next...")

        # 5 — HuggingFace Inference API
        hf_token = os.getenv("HF_TOKEN") or os.getenv("HUGGINGFACE_API_KEY")
        _hf_attempts = []
        if hf_token:
            # Gated model first (better quality, needs token)
            _hf_attempts.append(("meta-llama/Llama-3.1-8B-Instruct", {"Authorization": f"Bearer {hf_token}", "Content-Type": "application/json"}))
        # Open/public models (no token required)
        _open_headers = {"Content-Type": "application/json"}
        if hf_token:
            _open_headers["Authorization"] = f"Bearer {hf_token}"
        _hf_attempts += [
            ("mistralai/Mistral-7B-Instruct-v0.3", _open_headers),
            ("HuggingFaceH4/zephyr-7b-beta", _open_headers),
        ]
        for hf_model, hf_headers in _hf_attempts:
            try:
                # Try both the legacy and newer router endpoints
                hf_url = f"https://router.huggingface.co/hf-inference/models/{hf_model}/v1/chat/completions"
                hf_res = requests.post(
                    hf_url,
                    headers=hf_headers,
                    json={
                        "model": hf_model,
                        "messages": [{"role": "user", "content": prompt}],
                        "max_tokens": 2048,
                        "temperature": 0.2
                    },
                    timeout=120
                )
                if hf_res.status_code == 200:
                    logging.info(f"✅ Verdict via HuggingFace ({hf_model}).")
                    return hf_res.json()["choices"][0]["message"]["content"]
                raise ValueError(f"HF HTTP {hf_res.status_code}: {hf_res.text[:200]}")
            except Exception as e:
                logging.warning(f"⚠️ HuggingFace {hf_model} Failed ({type(e).__name__}: {e}).")

        logging.error("❌ All AI providers exhausted.")
        if _rate_limited:
            return "<p><b>All AI keys are temporarily rate-limited (free tier). Please wait 30–60 seconds and click Analyze again — quota resets automatically. For uninterrupted analysis, add billing to Groq Dev Tier or Google AI Studio.</b></p>"
        return "<p><b>All AI providers are currently unavailable. Please retry in a few minutes. If this persists, check your Groq and Gemini API keys in the backend configuration.</b></p>"