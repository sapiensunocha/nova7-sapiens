#!/bin/bash
set -e

PROJECT=white-setting-405903
REGION=us-central1
SERVICE=xeltis-frontend
IMAGE=gcr.io/$PROJECT/$SERVICE

echo "Building frontend image..."
cd "$(dirname "$0")/xeltis-web"
gcloud builds submit --tag $IMAGE --project $PROJECT

echo "Deploying to Cloud Run..."
gcloud run deploy $SERVICE \
  --image $IMAGE \
  --platform managed \
  --region $REGION \
  --allow-unauthenticated \
  --port 3000 \
  --memory 512Mi \
  --min-instances 0 \
  --max-instances 5 \
  --project $PROJECT

echo "Done! Frontend live at:"
gcloud run services describe $SERVICE --region $REGION --project $PROJECT --format "value(status.url)"
