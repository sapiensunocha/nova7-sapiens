# 1. Use an incredibly stable version of Python where everything is pre-built
FROM python:3.11-slim

# 2. Install the C++ compilers and PostgreSQL libraries Google's bot was missing
RUN apt-get update && apt-get install -y \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# 3. Set up your working directory
WORKDIR /app

# 4. Copy your requirements and install them
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 5. Copy the rest of your Python files
COPY . .

# 6. Start the server using Google Cloud's dynamic $PORT
CMD gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 8 --timeout 0 --forwarded-allow-ips '*' app:app