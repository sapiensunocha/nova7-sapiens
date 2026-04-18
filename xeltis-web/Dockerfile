# Use an explicit, Vite-approved Node version
FROM node:22.14.0-slim

# Set working directory
WORKDIR /app

# Copy package files first
COPY package.json ./

# Force a clean install, ignoring local lockfile issues
RUN npm install --legacy-peer-deps

# Copy the rest of your React code
COPY . .

# Build the React app
RUN npm run build

# Install a simple static server
RUN npm install -g serve

# Serve the 'dist' folder on Railway's dynamic PORT
CMD serve -s dist -l $PORT