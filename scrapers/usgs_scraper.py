import os
import requests
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
DOWNLOAD_DIR = os.path.join(os.path.dirname(__file__), "../data/raw_reports")
os.makedirs(DOWNLOAD_DIR, exist_ok=True)

def scrape_usgs_reports_real(country="Congo", mineral="Gold", limit=5):
    """
    Queries the actual USGS Publications API and downloads the PDFs.
    """
    logging.info(f"Initiating REAL Scraper Agent for {mineral} in {country}...")
    
    # Official USGS Pubs API
    search_url = "https://pubs.er.usgs.gov/pubs-services/publication/"
    params = {
        "q": f"{country} {mineral} geology",
        "page_size": limit
    }
    
    try:
        response = requests.get(search_url, params=params, timeout=20)
        response.raise_for_status()
        data = response.json()
        
        records = data.get('records', [])
        logging.info(f"Found {len(records)} official records. Initiating downloads...")
        
        for record in records:
            title = record.get('title', 'Unknown Title').replace('/', '_')
            links = record.get('links', [])
            
            # Find the actual PDF download link
            pdf_url = None
            for link in links:
                if link.get('type', {}).get('text') == 'Document' and link.get('url', '').endswith('.pdf'):
                    pdf_url = link.get('url')
                    break
            
            if pdf_url:
                logging.info(f"Downloading: {title}...")
                pdf_res = requests.get(pdf_url, stream=True, timeout=30)
                file_path = os.path.join(DOWNLOAD_DIR, f"{title[:50]}.pdf")
                
                with open(file_path, 'wb') as f:
                    for chunk in pdf_res.iter_content(chunk_size=8192):
                        f.write(chunk)
                logging.info(f"✅ Saved to {file_path}")
            else:
                logging.warning(f"No direct PDF link found for: {title}")
                
    except Exception as e:
        logging.error(f"❌ Scraper failed: {e}")

if __name__ == "__main__":
    # Test it by downloading real reports on Tanzanian Gold
    scrape_usgs_reports_real("Tanzania", "Gold", limit=3)