import os
import logging
from pinecone import Pinecone, ServerlessSpec
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_pinecone import PineconeVectorStore
from dotenv import load_dotenv

load_dotenv()
logging.basicConfig(level=logging.INFO)

# We use a highly efficient open-source embedding model for geological text
embeddings = HuggingFaceEmbeddings(model_name="all-MiniLM-L6-v2")
INDEX_NAME = "xeltis-geology-history"

class VectorDBManager:
    def __init__(self):
        pc_api_key = os.getenv("PINECONE_API_KEY")
        if not pc_api_key:
            logging.warning("⚠️ PINECONE_API_KEY not set. RAG memory offline.")
            self.index = None
            return
            
        self.pc = Pinecone(api_key=pc_api_key)
        
        # Create index if it doesn't exist (Dimensions=384 for MiniLM)
        if INDEX_NAME not in self.pc.list_indexes().names():
            logging.info(f"Creating new Pinecone index: {INDEX_NAME}...")
            self.pc.create_index(
                name=INDEX_NAME,
                dimension=384,
                metric="cosine",
                spec=ServerlessSpec(cloud="aws", region="us-east-1")
            )
        
        self.vector_store = PineconeVectorStore(index_name=INDEX_NAME, embedding=embeddings)
        logging.info("✅ Pinecone Vector DB connected successfully.")

    def store_documents(self, chunks):
        """Stores chunked geological text into the vector database."""
        if self.vector_store:
            self.vector_store.add_documents(chunks)
            logging.info(f"Stored {len(chunks)} document chunks in Vector DB.")

    def search_history(self, query, top_k=5):
        """Allows AI Agents to search 50 years of history based on a query."""
        if not self.vector_store:
            return []
        return self.vector_store.similarity_search(query, k=top_k)

# Initialize singleton
db_manager = VectorDBManager()