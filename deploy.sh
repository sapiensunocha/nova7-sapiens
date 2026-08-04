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

# ── Uncommitted changes guard ───────────────────────────────────────────────────
if ! git diff-index --quiet HEAD --; then
  echo ""
  echo "  DEPLOY BLOCKED"
  echo "  You have uncommitted changes on main."
  echo "  Commit or stash them before deploying."
  echo ""
  exit 1
fi

TARGET=${1:-all}

deploy_backend() {
  echo "Deploying nova7-backend from $(pwd)..."
  gcloud run deploy nova7-backend \
    --source . \
    --region "$REGION" \
    --project "$PROJECT" \
    --allow-unauthenticated \
    --min-instances=1 \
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
