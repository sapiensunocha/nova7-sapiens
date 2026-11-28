#!/usr/bin/env bash
# migrate_project.sh — Migrate Nova7 to a new GCP project
# Usage: ./migrate_project.sh <billing-account-id> [new-project-id]
# Example: ./migrate_project.sh 0194ED-C51035-F9189D nova7-xeltis-prod
set -e

BILLING_ACCOUNT=${1:?Usage: ./migrate_project.sh <billing-account-id> [project-id]}
NEW_PROJECT=${2:-nova7-xeltis-$(date +%s | tail -c 6)}
REGION="us-central1"
ACCOUNT=$(gcloud config get-value account 2>/dev/null)

echo ""
echo "══════════════════════════════════════════════════════"
echo "  Nova7 Migration → New GCP Project"
echo "  Billing account : $BILLING_ACCOUNT"
echo "  New project ID  : $NEW_PROJECT"
echo "  Region          : $REGION"
echo "  GCP account     : $ACCOUNT"
echo "══════════════════════════════════════════════════════"
echo ""

# ── 1. Create project ────────────────────────────────────────────────────────
echo "[1/7] Creating project $NEW_PROJECT …"
gcloud projects create "$NEW_PROJECT" --name="Nova7 Mining" 2>&1 || echo "  (project may already exist)"
gcloud config set project "$NEW_PROJECT"

# ── 2. Link billing ──────────────────────────────────────────────────────────
echo "[2/7] Linking billing account $BILLING_ACCOUNT …"
gcloud billing projects link "$NEW_PROJECT" --billing-account="$BILLING_ACCOUNT"

# ── 3. Enable required APIs ──────────────────────────────────────────────────
echo "[3/7] Enabling Cloud Run, Build, Artifact Registry APIs …"
gcloud services enable \
  run.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com \
  --project="$NEW_PROJECT"
echo "  APIs enabled."

# ── 4. Deploy backend ────────────────────────────────────────────────────────
echo "[4/7] Deploying nova7-backend …"
gcloud run deploy nova7-backend \
  --source . \
  --region "$REGION" \
  --project "$NEW_PROJECT" \
  --allow-unauthenticated \
  --quiet

BACKEND_URL=$(gcloud run services describe nova7-backend \
  --region "$REGION" --project "$NEW_PROJECT" \
  --format="value(status.url)")
echo "  Backend live: $BACKEND_URL"

# ── 5. Update frontend env ───────────────────────────────────────────────────
echo "[5/7] Updating xeltis-web/.env with new backend URL …"
ENV_FILE="xeltis-web/.env"
# Replace VITE_API_BASE line
sed -i.bak "s|VITE_API_BASE=.*|VITE_API_BASE=$BACKEND_URL|g" "$ENV_FILE"
echo "  VITE_API_BASE → $BACKEND_URL"

# ── 6. Build + deploy frontend ───────────────────────────────────────────────
echo "[6/7] Building and deploying xeltis-frontend …"
cd xeltis-web
npm run build
cd ..
gcloud run deploy xeltis-frontend \
  --source xeltis-web \
  --region "$REGION" \
  --project "$NEW_PROJECT" \
  --allow-unauthenticated \
  --quiet

FRONTEND_URL=$(gcloud run services describe xeltis-frontend \
  --region "$REGION" --project "$NEW_PROJECT" \
  --format="value(status.url)")
echo "  Frontend live: $FRONTEND_URL"

# ── 7. Update deploy.sh for future deploys ───────────────────────────────────
echo "[7/7] Updating deploy.sh with new project …"
sed -i.bak "s|PROJECT=\".*\"|PROJECT=\"$NEW_PROJECT\"|g" deploy.sh
# Update the printed URLs at the bottom
sed -i '' "s|xeltis-frontend.*\.run\.app|$(echo $FRONTEND_URL | sed 's|https://||')|g" deploy.sh
sed -i '' "s|nova7-backend.*\.run\.app|$(echo $BACKEND_URL | sed 's|https://||')|g" deploy.sh

echo ""
echo "══════════════════════════════════════════════════════"
echo "  MIGRATION COMPLETE ✅"
echo "  Frontend : $FRONTEND_URL"
echo "  Backend  : $BACKEND_URL"
echo "══════════════════════════════════════════════════════"
echo ""
echo "  Save these URLs — share the frontend with Imbera Gold."
echo ""
