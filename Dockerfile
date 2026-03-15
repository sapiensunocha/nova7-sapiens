# Use the official lightweight Python image
FROM python:3.10-slim

# Allow statements and log messages to immediately appear in the Knative logs
ENV PYTHONUNBUFFERED True

# Set the working directory
WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy local code to the container image
COPY . .

# Run the web service on container startup using gunicorn
# Cloud Run automatically injects the $PORT environment variable
CMD exec gunicorn --bind :$PORT --workers 1 --threads 8 --timeout 120 app:app