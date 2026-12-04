#!/usr/bin/env bash
# Deploys the ZeroRay website contact service and the mail bridge to Google Cloud Run.
# Run it in Cloud Shell or on macOS/Linux with gcloud, from a checkout of the repository:
#   git clone https://github.com/zerorayhq/zeroray && cd zeroray/website/backend && bash setup-gcp.sh
# It asks for the secrets interactively; nothing secret is written to disk or shown.
# Running it again updates the deployment; press Enter at a secret prompt to keep the stored value.
set -euo pipefail

PROJECT=${PROJECT:-$(gcloud config get-value project 2>/dev/null)}
REGION=${REGION:-europe-west3}
SITE_URL=${SITE_URL:-https://zeroray.io}
ALLOWED_ORIGINS=${ALLOWED_ORIGINS:-https://zeroray.io,https://www.zeroray.io}
ENQUIRIES_REPO=${ENQUIRIES_REPO:-zerorayhq/enquiries}
SCHEDULE=${SCHEDULE:-*/15 * * * *}
SA_NAME=zeroray-enquiries
SA="$SA_NAME@$PROJECT.iam.gserviceaccount.com"

[ -n "$PROJECT" ] || { echo "Set PROJECT=<gcp project id>"; exit 1; }
echo "Project $PROJECT, region $REGION"
gcloud config set project "$PROJECT" >/dev/null

gcloud services enable run.googleapis.com secretmanager.googleapis.com cloudscheduler.googleapis.com \
  cloudbuild.googleapis.com artifactregistry.googleapis.com >/dev/null

gcloud iam service-accounts describe "$SA" >/dev/null 2>&1 ||
  gcloud iam service-accounts create "$SA_NAME" --display-name "ZeroRay enquiries" >/dev/null

# Environment values go through YAML files: values may contain commas and @ (gcloud's dict syntax breaks on them).
# Portable to macOS (bash 3.2, BSD tools) and Linux; needs no python.
ENV_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zeroray-setup.XXXXXX")
trap 'rm -rf "$ENV_DIR"' EXIT
yaml_quote() { # value -> double-quoted YAML scalar
  local v=$1
  v=${v//\\/\\\\}
  v=${v//\"/\\\"}
  printf '"%s"' "$v"
}
envfile() { # FILE KEY VALUE [KEY VALUE ...]
  local f="$ENV_DIR/$1"; shift
  : > "$f"
  while [ $# -ge 2 ]; do
    printf '%s: %s\n' "$1" "$(yaml_quote "$2")" >> "$f"
    shift 2
  done
}

secret() { # name prompt
  local name=$1 prompt=$2 value
  read -r -s -p "$prompt: " value; echo
  if ! gcloud secrets describe "$name" >/dev/null 2>&1; then
    [ -n "$value" ] || { echo "$name is required the first time"; exit 1; }
    gcloud secrets create "$name" --replication-policy=user-managed --locations="$REGION" >/dev/null
  fi
  if [ -n "$value" ]; then printf '%s' "$value" | gcloud secrets versions add "$name" --data-file=- >/dev/null; fi
  gcloud secrets add-iam-policy-binding "$name" --member="serviceAccount:$SA" \
    --role=roles/secretmanager.secretAccessor >/dev/null
}

secret zeroray-enquiries-github-token "GitHub fine-grained token (Issues: read and write on $ENQUIRIES_REPO)"
read -r -p "IMAP server host name (for example mail.example.com): " IMAP_HOST
read -r -p "IMAP user name of the enquiry mailbox: " IMAP_USER
secret zeroray-enquiries-imap-password "IMAP password or app password for $IMAP_USER"

envfile contact.yaml ALLOWED_ORIGINS "$ALLOWED_ORIGINS" SITE_URL "$SITE_URL" ENQUIRIES_REPO "$ENQUIRIES_REPO"

echo "Deploying the contact service..."
gcloud run deploy zeroray-contact --source . --region "$REGION" --service-account "$SA" \
  --allow-unauthenticated --max-instances 2 --memory 256Mi --cpu 1 --concurrency 20 \
  --env-vars-file "$ENV_DIR/contact.yaml" \
  --set-secrets "GITHUB_TOKEN=zeroray-enquiries-github-token:latest" --quiet >/dev/null
URL=$(gcloud run services describe zeroray-contact --region "$REGION" --format='value(status.url)')
IMAGE=$(gcloud run services describe zeroray-contact --region "$REGION" --format='value(spec.template.spec.containers[0].image)')

envfile mailbridge.yaml IMAP_HOST "$IMAP_HOST" IMAP_USER "$IMAP_USER" ENQUIRIES_REPO "$ENQUIRIES_REPO"

echo "Deploying the mail bridge job..."
gcloud run jobs deploy zeroray-mailbridge --image "$IMAGE" --region "$REGION" --service-account "$SA" \
  --command python --args mailbridge.py --max-retries 0 --task-timeout 300s --memory 512Mi --cpu 1 \
  --env-vars-file "$ENV_DIR/mailbridge.yaml" \
  --set-secrets "GITHUB_TOKEN=zeroray-enquiries-github-token:latest,IMAP_PASSWORD=zeroray-enquiries-imap-password:latest" \
  --quiet >/dev/null

gcloud run jobs add-iam-policy-binding zeroray-mailbridge --region "$REGION" \
  --member="serviceAccount:$SA" --role=roles/run.invoker >/dev/null
RUN_URI="https://run.googleapis.com/v2/projects/$PROJECT/locations/$REGION/jobs/zeroray-mailbridge:run"
if gcloud scheduler jobs describe zeroray-mailbridge --location "$REGION" >/dev/null 2>&1; then
  gcloud scheduler jobs update http zeroray-mailbridge --location "$REGION" --schedule "$SCHEDULE" \
    --uri "$RUN_URI" --http-method POST --oauth-service-account-email "$SA" >/dev/null
else
  gcloud scheduler jobs create http zeroray-mailbridge --location "$REGION" --schedule "$SCHEDULE" \
    --time-zone "Europe/Prague" --uri "$RUN_URI" --http-method POST --oauth-service-account-email "$SA" >/dev/null
fi

echo "Checking the mailbox once..."
gcloud run jobs execute zeroray-mailbridge --region "$REGION" --wait >/dev/null && echo "Mail bridge run OK" ||
  echo "Mail bridge run FAILED: gcloud run jobs executions list --job zeroray-mailbridge --region $REGION"

echo
echo "Done. Contact endpoint: $URL/enquiry"
echo "Send this URL (it is not secret) to the website thread so the form can use it."
