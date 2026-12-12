FROM python:3.12-slim

RUN apt-get update && apt-get install -y \
    bluez \
    bluetooth \
    usbutils \
    curl \
    sqlite3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements-connectbox.txt .
RUN pip install --no-cache-dir -r requirements-connectbox.txt

# Copy all connectbox source files
COPY *.py ./

# Create data directory for SQLite and health reports
RUN mkdir -p /data

CMD ["python", "data_bridge.py"]
