import os
import fitz  # PyMuPDF
import logging
from langchain.text_splitter import RecursiveCharacterTextSplitter
from langchain.schema import Document
from vector_db_manager import db_manager

logging.basicConfig(level=logging.INFO)

class GeologicalIngestPipeline:
    def __init__(self):
        # Breaks large reports into overlapping chunks so AI doesn't lose context
        self.text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=1000,
            chunk_overlap=200,
            separators=["\n\n", "\n", ".", " ", ""]
        )

    def extract_text_from_pdf(self, pdf_path):
        """Reads a PDF and extracts text. (Add Tesseract OCR here later for scanned images)"""
        text = ""
        try:
            doc = fitz.open(pdf_path)
            for page in doc:
                text += page.get_text("text") + "\n"
            return text
        except Exception as e:
            logging.error(f"Failed to read {pdf_path}: {e}")
            return ""

    def process_and_store(self, file_path, metadata=None):
        """End-to-end processing of a geological report."""
        logging.info(f"Processing document: {file_path}...")
        
        if not metadata:
            metadata = {"source": os.path.basename(file_path)}

        raw_text = self.extract_text_from_pdf(file_path)
        if not raw_text.strip():
            logging.warning("No text extracted. Skipping.")
            return

        # Split into AI-digestible chunks
        chunks = self.text_splitter.split_text(raw_text)
        docs = [Document(page_content=chunk, metadata=metadata) for chunk in chunks]
        
        # Send to Pinecone
        db_manager.store_documents(docs)
        logging.info(f"✅ Successfully ingested {len(docs)} chunks from {metadata['source']}")

if __name__ == "__main__":
    # Test the pipeline
    pipeline = GeologicalIngestPipeline()
    print("Ingest Pipeline Ready. Drop a PDF in the folder and call process_and_store().")