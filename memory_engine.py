# memory_engine.py
import os
import logging
try:
    from pinecone import Pinecone, ServerlessSpec
    from sentence_transformers import SentenceTransformer
    _DEPS_OK = True
except ImportError:
    _DEPS_OK = False
from dotenv import load_dotenv

load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s - NEURAL MEMORY - %(message)s')

class XeltisMemory:
    def __init__(self):
        pinecone_api_key = os.getenv("PINECONE_API_KEY")
        self.index_name = "xeltis-geology-memory"
        self.pc = None

        if not pinecone_api_key:
            logging.warning("⚠️ PINECONE_API_KEY not set. Neural Memory is offline.")
            return

        if not _DEPS_OK:
            logging.warning("⚠️ pinecone/sentence_transformers not installed. Neural Memory is offline.")
            return

        # Connect to Pinecone Cloud
        self.pc = Pinecone(api_key=pinecone_api_key)
        
        # Initialize the Local Embedding Model (Fast & Free)
        # This converts human words into mathematical vectors
        logging.info("⏳ Loading embedding model...")
        self.embedder = SentenceTransformer('all-MiniLM-L6-v2') 

        # Create the Vector Matrix if it doesn't exist
        if self.index_name not in self.pc.list_indexes().names():
            logging.info(f"🧠 Creating new Pinecone Neural Matrix: {self.index_name}")
            self.pc.create_index(
                name=self.index_name,
                dimension=384, # Output dimension of MiniLM-L6-v2
                metric='cosine',
                spec=ServerlessSpec(cloud='aws', region='us-east-1')
            )

        self.index = self.pc.Index(self.index_name)
        logging.info("✅ Pinecone Neural Memory Connected & Ready.")

    def chunk_text(self, text, chunk_size=500):
        """Splits massive geological reports into digestible neural chunks."""
        words = text.split()
        chunks = []
        for i in range(0, len(words), chunk_size):
            chunks.append(" ".join(words[i:i + chunk_size]))
        return chunks

    def memorize_report(self, task_id, bloc_id, lat, lng, target_mineral, document_text):
        """Embeds a verified field report and permanently stores it in the AI's brain."""
        if not self.pc: return False

        chunks = self.chunk_text(document_text)
        vectors = []

        for i, chunk in enumerate(chunks):
            # Convert text to a mathematical vector
            embedding = self.embedder.encode(chunk).tolist()
            
            # Attach Metadata so the AI knows EXACTLY where this data came from
            metadata = {
                "task_id": str(task_id),
                "bloc_id": str(bloc_id),
                "lat": float(lat),
                "lng": float(lng),
                "mineral": target_mineral.lower(),
                "text_snippet": chunk[:2000] # Store the text to feed the LLM later
            }
            
            vector_id = f"bloc_{bloc_id}_task_{task_id}_chunk_{i}"
            vectors.append((vector_id, embedding, metadata))

        # Upload the "memory" to Pinecone
        self.index.upsert(vectors=vectors)
        logging.info(f"📥 Memorized {len(chunks)} neural chunks for Bloc {bloc_id} ({target_mineral}).")
        return True

    def recall_context(self, lat, lng, mineral, query_text="drilling depth, ore grade, structural traps, fault lines"):
        """Searches the memory banks for relevant past field reports."""
        if not self.pc: return ""

        # What is the AI trying to remember?
        query_vector = self.embedder.encode(query_text).tolist()

        # Search Pinecone for the top 3 most semantically relevant historical uploads
        results = self.index.query(
            vector=query_vector,
            top_k=3,
            include_metadata=True,
            filter={
                "mineral": {"$eq": mineral.lower()} # Filter memories by target mineral
            }
        )

        if not results['matches']:
            return ""

        memory_context = "\n--- 🧠 XELTIS NEURAL MEMORY (VERIFIED FIELD REPORTS) ---\n"
        memory_context += "CRITICAL: The following data was uploaded by verified Xeltis geologists on the ground. Prioritize this information heavily.\n\n"
        
        for match in results['matches']:
            memory_context += f"📍 Ground Truth Reference (Semantic Match: {round(match['score'] * 100, 1)}%):\n"
            memory_context += f"Coordinates: {match['metadata']['lat']}, {match['metadata']['lng']}\n"
            memory_context += f"Extracted Text: {match['metadata']['text_snippet']}...\n\n"

        return memory_context