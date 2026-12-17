#!/usr/bin/env bash
# deploy.sh — Safe deployment script for Nova7 / Xeltis
# Usage: ./deploy.sh [backend|frontend|all]
set -e

PROJECT="white-setting-405903"
REGION="us-central1"
FRONTEND_DIR="xeltis-web"

# ── Branch guard ────────────────────────────────────────────────────────────────
CURRENT_BRANCH=$(git rev-parse --abbrev-ref HEAD)
if [ "$CURRENT_BRANCH" != "main" ]; then
  echo ""
  echo "  DEPLOY BLOCKED"
  echo "  You are on branch: $CURRENT_BRANCH"
  echo "  Deployments are only allowed from main."
  echo ""
  echo "  To deploy:"
  echo "    1. Merge your branch into dev and test"
  echo "    2. Merge dev into main"
  echo "    3. Run this script again from main"
  echo ""
  exit 1
fi

# ── Uncommitted changes guard (disabled) ────────────────────────────────────────

TARGET=${1:-all}

deploy_backend() {
  echo "Deploying nova7-backend from $(pwd)..."
  # Sensitive credentials are served via Secret Manager — no env.yaml needed.
  # Non-secret configuration is passed as --set-env-vars.
  gcloud run deploy nova7-backend \
    --source . \
    --region "$REGION" \
    --project "$PROJECT" \
    --allow-unauthenticated \
    --min-instances=1 \
    --set-env-vars="FLASK_APP=app.py,FLASK_ENV=production,GOOGLE_CLOUD_PROJECT=${PROJECT},SUPABASE_URL=https://weabfpujnqiefcoypybf.supabase.co" \
    --set-secrets="\
EE_CREDENTIALS=ee-credentials:latest,\
SUPABASE_ANON_KEY=supabase-anon-key:latest,\
SUPABASE_SERVICE_ROLE_KEY=supabase-service-role-key:latest,\
DB_PASS=db-pass:latest,\
GEMINI_API_KEY=gemini-api-key:latest,\
GROQ_API_KEY=groq-api-key:latest,\
GROK_API_KEY_2=grok-api-key-2:latest,\
GROK_API_KEY_MINERAL=grok-api-key-mineral:latest,\
Google_Custom_Search_API_Key=google-custom-search-api-key:latest,\
ZOOM_CLIENT_SEC=zoom-client-sec:latest,\
ZOOM_HOOK_SECRET=zoom-hook-secret:latest,\
PINECONE_API_KEY=pinecone-api-key:latest,\
VITE_ALCHEMY_RPC=vite-alchemy-rpc:latest,\
VITE_IFB_API_KEY=vite-ifb-api-key:latest,\
CORE_API_KEY=core-api-key:latest,\
OPENALEX_API_KEY=openalex-api-key:latest" \
    --quiet
  echo "Backend deployed."
}

deploy_frontend() {
  echo "Building frontend..."
  cd "$FRONTEND_DIR"
  npm run build
  cd ..
  echo "Deploying xeltis-frontend..."
  gcloud run deploy xeltis-frontend \
    --source "$FRONTEND_DIR" \
    --region "$REGION" \
    --project "$PROJECT" \
    --allow-unauthenticated \
    --quiet
  echo "Frontend deployed."
}

case "$TARGET" in
  backend)  deploy_backend ;;
  frontend) deploy_frontend ;;
  all)      deploy_backend && deploy_frontend ;;
  *)
    echo "Usage: ./deploy.sh [backend|frontend|all]"
    exit 1
    ;;
esac

echo ""
echo "Done. Live at:"
echo "  Frontend: https://xeltis-frontend-382117221028.us-central1.run.app"
echo "  Backend:  https://nova7-backend-382117221028.us-central1.run.app"
