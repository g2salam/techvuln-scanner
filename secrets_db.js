// Secrets detector database — Trufflehog/Gitleaks-style provider patterns.
// Each entry: { id, name, severity, re: /regex/, group?: 1, notes?: "..." }
//   - "severity" tracks blast radius if leaked (live keys > test keys > public ids).
//   - "group" indicates which capture group holds the actual secret when the
//     regex is contextual (keyword + assignment + key).
//   - Patterns without "group" use the full match.
//
// Verification (calling the provider's API to confirm the credential is live)
// is intentionally NOT implemented — that would be active probing. We stop at
// "this string strongly looks like a $PROVIDER credential."

const SECRETS_DB = [
  // ============================================================
  // AWS
  // ============================================================
  { id: "aws-access-key",    name: "AWS Access Key ID",     severity: "high",
    re: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: "aws-tmp-access",    name: "AWS Temporary Access Key", severity: "high",
    re: /\bASIA[0-9A-Z]{16}\b/g },
  { id: "aws-secret-key",    name: "AWS Secret Access Key", severity: "critical",
    re: /aws[_-]?(?:secret|access)[_-]?(?:key|access[_-]?key)?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi, group: 1 },
  { id: "aws-mws-token",     name: "AWS MWS Auth Token",    severity: "high",
    re: /\bamzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g },
  { id: "aws-account-id",    name: "AWS Account ID (in ARN/URN)", severity: "info",
    re: /\barn:aws:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):/g, group: 1 },
  { id: "aws-s3-bucket",     name: "AWS S3 bucket URL",     severity: "info",
    re: /\bhttps?:\/\/[a-z0-9.\-]+\.s3[.-][a-z0-9\-]*\.amazonaws\.com\b/gi },

  // ============================================================
  // Google Cloud
  // ============================================================
  { id: "gcp-api-key",       name: "Google API Key",        severity: "high",
    re: /\bAIza[0-9A-Za-z_\-]{35}\b/g },
  { id: "gcp-oauth-id",      name: "Google OAuth Client ID", severity: "info",
    re: /\b\d{12}-[A-Za-z0-9_]{32}\.apps\.googleusercontent\.com\b/g },
  { id: "gcp-oauth-secret",  name: "Google OAuth Client Secret", severity: "critical",
    re: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g },
  { id: "gcp-service-account", name: "Google Service Account JSON", severity: "critical",
    re: /"type"\s*:\s*"service_account"[\s\S]{0,300}"private_key"\s*:\s*"-----BEGIN/g },
  { id: "firebase-realtime-url", name: "Firebase Realtime DB URL", severity: "info",
    re: /\bhttps:\/\/[a-z0-9-]+\.firebaseio\.com\b/gi },
  { id: "firebase-config",   name: "Firebase Web Config (apiKey)", severity: "info",
    re: /apiKey\s*:\s*["']AIza[0-9A-Za-z_\-]{35}["']/g },
  { id: "firebase-fcm-server", name: "Firebase Cloud Messaging Server Key", severity: "critical",
    re: /\bAAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{134}\b/g },

  // ============================================================
  // Microsoft Azure
  // ============================================================
  { id: "azure-storage-key", name: "Azure Storage Account Key", severity: "critical",
    re: /AccountKey\s*=\s*([A-Za-z0-9+/]{86}==)/g, group: 1 },
  { id: "azure-sas-token",   name: "Azure SAS Token",       severity: "high",
    re: /\bsv=\d{4}-\d{2}-\d{2}&[^"'\s]*sig=[A-Za-z0-9%]{20,}/g },
  { id: "azure-connection",  name: "Azure Connection String", severity: "critical",
    re: /DefaultEndpointsProtocol=https?;AccountName=[^;"']+;AccountKey=[A-Za-z0-9+/=]{20,}/g },
  { id: "azure-jwt",         name: "Azure AD Access Token (JWT-shaped)", severity: "high",
    re: /\beyJ0eXAi[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/g },

  // ============================================================
  // Cloudflare / Fastly / Akamai
  // ============================================================
  { id: "cloudflare-api-token", name: "Cloudflare API Token (v4)", severity: "high",
    re: /\b(?:CLOUDFLARE|CF)_API_TOKEN\s*[:=]\s*["']?([A-Za-z0-9_-]{40})["']?/gi, group: 1 },
  { id: "cloudflare-global-key", name: "Cloudflare Global API Key", severity: "critical",
    re: /\b(?:cf|cloudflare)[_-]?(?:global[_-]?)?api[_-]?key\s*[:=]\s*["']?([a-f0-9]{37})["']?/gi, group: 1 },
  { id: "fastly-api-token",  name: "Fastly API Token",      severity: "high",
    re: /\bFASTLY_API_TOKEN\s*[:=]\s*["']?([A-Za-z0-9_-]{32})["']?/gi, group: 1 },
  { id: "akamai-edgegrid",   name: "Akamai EdgeGrid Token", severity: "high",
    re: /\bakab-[A-Za-z0-9]{16}-[A-Za-z0-9]{16}\b/g },

  // ============================================================
  // DigitalOcean / Linode / Heroku / Vercel / Netlify
  // ============================================================
  { id: "digitalocean-token", name: "DigitalOcean PAT",     severity: "high",
    re: /\bdop_v1_[a-f0-9]{64}\b/g },
  { id: "digitalocean-spaces", name: "DigitalOcean Spaces Key", severity: "high",
    re: /\bDO[A-Z0-9]{20}\b/g },
  { id: "heroku-api-key",    name: "Heroku API Key",        severity: "high",
    re: /heroku[_-]?(?:api[_-]?)?key\s*[:=]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']?/gi, group: 1 },
  { id: "vercel-token",      name: "Vercel API Token",      severity: "high",
    re: /\bVERCEL_TOKEN\s*[:=]\s*["']?([A-Za-z0-9]{24})["']?/gi, group: 1 },
  { id: "netlify-pat",       name: "Netlify Personal Access Token", severity: "high",
    re: /\bnf[ps]_[A-Za-z0-9]{40}\b/g },

  // ============================================================
  // Payments
  // ============================================================
  { id: "stripe-live-sk",    name: "Stripe Live Secret Key", severity: "critical",
    re: /\bsk_live_[0-9a-zA-Z]{24,}\b/g },
  { id: "stripe-test-sk",    name: "Stripe Test Secret Key", severity: "high",
    re: /\bsk_test_[0-9a-zA-Z]{24,}\b/g },
  { id: "stripe-restricted", name: "Stripe Restricted Key", severity: "high",
    re: /\brk_(?:live|test)_[0-9a-zA-Z]{24,}\b/g },
  { id: "stripe-pk",         name: "Stripe Publishable Key", severity: "info",
    re: /\bpk_(?:live|test)_[0-9a-zA-Z]{24,}\b/g },
  { id: "stripe-webhook",    name: "Stripe Webhook Secret", severity: "high",
    re: /\bwhsec_[A-Za-z0-9]{32,}\b/g },
  { id: "square-access",     name: "Square Access Token",   severity: "high",
    re: /\bsq0[a-z]{3}-[0-9A-Za-z_-]{22,43}\b/g },
  { id: "square-app-secret", name: "Square Application Secret", severity: "critical",
    re: /\bsq0csp-[0-9A-Za-z_\-]{43}\b/g },
  { id: "paypal-braintree",  name: "PayPal / Braintree Access Token", severity: "high",
    re: /\baccess_token\$(?:production|sandbox)\$[a-z0-9]{16}\$[a-f0-9]{32}\b/g },
  { id: "razorpay-key",      name: "Razorpay API Key",      severity: "high",
    re: /\brzp_(?:live|test)_[A-Za-z0-9]{14,}\b/g },
  { id: "plaid-secret",      name: "Plaid Secret Key",      severity: "critical",
    re: /\bplaid[_-]?secret\s*[:=]\s*["']?([a-f0-9]{30})["']?/gi, group: 1 },
  { id: "plaid-client-id",   name: "Plaid Client ID",       severity: "info",
    re: /\bplaid[_-]?client[_-]?id\s*[:=]\s*["']?([a-f0-9]{24})["']?/gi, group: 1 },

  // ============================================================
  // Email / messaging
  // ============================================================
  { id: "sendgrid-api",      name: "SendGrid API Key",      severity: "high",
    re: /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g },
  { id: "mailgun-private",   name: "Mailgun Private API Key", severity: "high",
    re: /\bkey-[0-9a-f]{32}\b/g },
  { id: "mailgun-public",    name: "Mailgun Public API Key", severity: "info",
    re: /\bpubkey-[0-9a-f]{32}\b/g },
  { id: "mailchimp-api",     name: "Mailchimp API Key",     severity: "high",
    re: /\b[a-f0-9]{32}-us\d{1,2}\b/g },
  { id: "postmark-token",    name: "Postmark Server Token", severity: "high",
    re: /\bpostmark[_-]?(?:server[_-]?)?token\s*[:=]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']?/gi, group: 1 },
  { id: "twilio-sid",        name: "Twilio Account SID",    severity: "medium",
    re: /\bAC[0-9a-fA-F]{32}\b/g },
  { id: "twilio-api-key",    name: "Twilio API Key SID",    severity: "high",
    re: /\bSK[0-9a-fA-F]{32}\b/g },
  { id: "twilio-auth-token", name: "Twilio Auth Token",     severity: "critical",
    re: /\btwilio[_-]?auth[_-]?token\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi, group: 1 },

  // ============================================================
  // Chat / collaboration
  // ============================================================
  { id: "slack-token",       name: "Slack Token",           severity: "high",
    re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: "slack-webhook",     name: "Slack Webhook URL",     severity: "high",
    re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,}/g },
  { id: "discord-webhook",   name: "Discord Webhook URL",   severity: "high",
    re: /https:\/\/(?:discord(?:app)?\.com|canary\.discord\.com)\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{60,}/g },
  { id: "discord-bot-token", name: "Discord Bot Token",     severity: "critical",
    re: /\b[MN][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}\b/g },
  { id: "telegram-bot",      name: "Telegram Bot Token",    severity: "high",
    re: /\b\d{8,12}:AAH[A-Za-z0-9_-]{32,35}\b/g },
  { id: "msteams-webhook",   name: "Microsoft Teams Webhook URL", severity: "medium",
    re: /https:\/\/[a-z0-9-]+\.webhook\.office\.com\/webhookb2\/[A-Za-z0-9@/-]+/g },

  // ============================================================
  // Code hosting / DevOps
  // ============================================================
  { id: "github-pat",        name: "GitHub PAT / OAuth / App / Refresh", severity: "critical",
    re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g },
  { id: "github-fine-grained", name: "GitHub Fine-grained PAT", severity: "critical",
    re: /\bgithub_pat_[A-Za-z0-9_]{82}\b/g },
  { id: "gitlab-pat",        name: "GitLab Personal Access Token", severity: "critical",
    re: /\bglpat-[0-9A-Za-z_\-]{20}\b/g },
  { id: "gitlab-runner",     name: "GitLab Runner Registration Token", severity: "high",
    re: /\bglrt-[0-9A-Za-z_\-]{20}\b/g },
  { id: "bitbucket-app-pwd", name: "Bitbucket App Password", severity: "high",
    re: /\bATBB[A-Za-z0-9]{27,32}\b/g },
  { id: "atlassian-token",   name: "Atlassian API Token",   severity: "high",
    re: /\bATATT[A-Za-z0-9_\-]{40,200}=?\b/g },
  { id: "jenkins-token",     name: "Jenkins API Token",     severity: "high",
    re: /\bjenkins[_-]?(?:api[_-]?)?token\s*[:=]\s*["']?(11[a-f0-9]{32})["']?/gi, group: 1 },
  { id: "circleci-token",    name: "CircleCI API Token",    severity: "high",
    re: /\bcircleci[_-]?(?:api[_-]?)?token\s*[:=]\s*["']?([a-f0-9]{40})["']?/gi, group: 1 },
  { id: "travis-token",      name: "Travis CI API Token",   severity: "high",
    re: /\btravis[_-]?(?:api[_-]?)?token\s*[:=]\s*["']?([A-Za-z0-9_-]{22})["']?/gi, group: 1 },
  { id: "terraform-token",   name: "Terraform Cloud Token", severity: "high",
    re: /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-]{60,80}\b/g },
  { id: "npm-token",         name: "npm Access Token",      severity: "critical",
    re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: "docker-hub-pat",    name: "Docker Hub PAT",        severity: "high",
    re: /\bdckr_pat_[A-Za-z0-9_-]{27}\b/g },

  // ============================================================
  // Auth providers / identity
  // ============================================================
  { id: "auth0-mgmt-jwt",    name: "Auth0 Management API JWT", severity: "high",
    re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{0,2000}(?:auth0\.com)[A-Za-z0-9_.\-/]{0,2000}\.[A-Za-z0-9_-]{20,}/g },
  { id: "okta-api-token",    name: "Okta API Token",        severity: "critical",
    re: /\b00[A-Za-z0-9_-]{40}\b/g },
  { id: "onelogin-api",      name: "OneLogin API Credential", severity: "high",
    re: /\bonelogin[_-]?(?:api[_-]?)?(?:secret|key)\s*[:=]\s*["']?([A-Fa-f0-9]{64})["']?/gi, group: 1 },

  // ============================================================
  // Databases
  // ============================================================
  { id: "mongodb-uri",       name: "MongoDB Connection URI (with credentials)", severity: "critical",
    re: /\bmongodb(?:\+srv)?:\/\/[^:\/\s"']+:[^@\/\s"']+@[A-Za-z0-9.\-]+(?:\/[^\s"']*)?/g },
  { id: "postgres-uri",      name: "Postgres Connection URI (with credentials)", severity: "critical",
    re: /\bpostgres(?:ql)?:\/\/[^:\/\s"']+:[^@\/\s"']+@[A-Za-z0-9.\-]+(?:\/[^\s"']*)?/g },
  { id: "mysql-uri",         name: "MySQL Connection URI (with credentials)", severity: "critical",
    re: /\bmysql:\/\/[^:\/\s"']+:[^@\/\s"']+@[A-Za-z0-9.\-]+(?:\/[^\s"']*)?/g },
  { id: "redis-uri",         name: "Redis Connection URI (with credentials)", severity: "high",
    re: /\bredis(?:s)?:\/\/[^:\/\s"']*:[^@\/\s"']+@[A-Za-z0-9.\-]+/g },
  { id: "elastic-cloud-uri", name: "Elasticsearch URL (with credentials)", severity: "high",
    re: /\bhttps?:\/\/[^:\/\s"']+:[^@\/\s"']+@[^"'\s]+\.(?:es|elastic-cloud|cloud\.es)\.io[^\s"']*/g },
  { id: "snowflake-uri",     name: "Snowflake Connection",  severity: "high",
    re: /\bsnowflake:\/\/[^:\/\s"']+:[^@\/\s"']+@[A-Za-z0-9.\-]+/g },

  // ============================================================
  // Monitoring / observability
  // ============================================================
  { id: "sentry-dsn",        name: "Sentry DSN",            severity: "info",
    re: /\bhttps:\/\/[a-f0-9]{32}@[a-z0-9.\-]+\.ingest\.(?:us\.)?sentry\.io\/\d+\b/g },
  { id: "datadog-api-key",   name: "Datadog API Key",       severity: "high",
    re: /\b(?:DD|datadog)[_-]?api[_-]?key\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi, group: 1 },
  { id: "datadog-app-key",   name: "Datadog Application Key", severity: "high",
    re: /\b(?:DD|datadog)[_-]?app(?:lication)?[_-]?key\s*[:=]\s*["']?([a-f0-9]{40})["']?/gi, group: 1 },
  { id: "newrelic-license",  name: "New Relic License Key", severity: "high",
    re: /\bNRAK-[A-Z0-9]{27}\b/g },
  { id: "newrelic-ingest",   name: "New Relic Ingest License Key", severity: "high",
    re: /\bNRJS-[a-f0-9]{19}\b/g },
  { id: "bugsnag-api-key",   name: "Bugsnag API Key",       severity: "medium",
    re: /\bbugsnag[_-]?api[_-]?key\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi, group: 1 },
  { id: "honeycomb-api",     name: "Honeycomb API Key",     severity: "high",
    re: /\bhcaik_[A-Za-z0-9]{58}\b/g },

  // ============================================================
  // AI / ML providers
  // ============================================================
  { id: "openai-key",        name: "OpenAI API Key",        severity: "critical",
    re: /\bsk-(?!ant-|or-v1-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,164}\b/g },
  { id: "openai-org",        name: "OpenAI Organisation ID", severity: "info",
    re: /\borg-[A-Za-z0-9]{24}\b/g },
  { id: "anthropic-key",     name: "Anthropic API Key",     severity: "critical",
    re: /\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_\-]{80,120}\b/g },
  { id: "hugging-face",      name: "Hugging Face Token",    severity: "high",
    re: /\bhf_[A-Za-z0-9]{34,38}\b/g },
  { id: "cohere-api",        name: "Cohere API Key",        severity: "high",
    re: /\bcohere[_-]?(?:api[_-]?)?key\s*[:=]\s*["']?([A-Za-z0-9]{40})["']?/gi, group: 1 },
  { id: "replicate-token",   name: "Replicate API Token",   severity: "high",
    re: /\br8_[A-Za-z0-9]{37,40}\b/g },
  { id: "groq-key",          name: "Groq API Key",          severity: "high",
    re: /\bgsk_[A-Za-z0-9]{52}\b/g },
  { id: "openrouter-key",    name: "OpenRouter API Key",    severity: "high",
    re: /\bsk-or-v1-[a-f0-9]{64}\b/g },
  { id: "perplexity-key",    name: "Perplexity API Key",    severity: "high",
    re: /\bpplx-[a-f0-9]{48}\b/g },
  { id: "assemblyai-key",    name: "AssemblyAI API Key",    severity: "high",
    re: /\bassemblyai[_-]?(?:api[_-]?)?key\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi, group: 1 },
  { id: "deepgram-key",      name: "Deepgram API Key",      severity: "high",
    re: /\bdeepgram[_-]?(?:api[_-]?)?key\s*[:=]\s*["']?([a-f0-9]{40})["']?/gi, group: 1 },

  // ============================================================
  // SaaS / collaboration
  // ============================================================
  { id: "shopify-access",    name: "Shopify Admin Access Token", severity: "critical",
    re: /\bshpat_[a-fA-F0-9]{32}\b/g },
  { id: "shopify-shared",    name: "Shopify Shared Secret", severity: "high",
    re: /\bshpss_[a-fA-F0-9]{32}\b/g },
  { id: "shopify-private",   name: "Shopify Private App Token", severity: "critical",
    re: /\bshppa_[a-fA-F0-9]{32}\b/g },
  { id: "shopify-custom",    name: "Shopify Custom App Token", severity: "critical",
    re: /\bshpca_[a-fA-F0-9]{32}\b/g },
  { id: "notion-secret",     name: "Notion Integration Token", severity: "high",
    re: /\bsecret_[A-Za-z0-9]{43}\b/g },
  { id: "linear-api",        name: "Linear API Key",        severity: "high",
    re: /\blin_api_[A-Za-z0-9]{40}\b/g },
  { id: "linear-oauth",      name: "Linear OAuth Token",    severity: "high",
    re: /\blin_oauth_[A-Za-z0-9]{40}\b/g },
  { id: "figma-pat",         name: "Figma Personal Access Token", severity: "high",
    re: /\bfigd_[A-Za-z0-9_-]{40,}\b/g },
  { id: "asana-pat",         name: "Asana Personal Access Token", severity: "high",
    re: /\b\d\/\d{16}\/[a-f0-9]{32}\b/g },
  { id: "clickup-token",     name: "ClickUp API Token",     severity: "high",
    re: /\bpk_\d+_[A-Z0-9]{32}\b/g },
  { id: "intercom-token",    name: "Intercom Access Token", severity: "high",
    re: /\bdG9rOg-[A-Za-z0-9_\-]+/g },
  { id: "salesforce-token",  name: "Salesforce Access Token", severity: "high",
    re: /\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{60,200}\b/g },
  { id: "hubspot-api",       name: "HubSpot Private App Token", severity: "high",
    re: /\bpat-(?:na|eu)\d-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b/g },
  { id: "zendesk-api",       name: "Zendesk API Token",     severity: "high",
    re: /\bzendesk[_-]?(?:api[_-]?)?token\s*[:=]\s*["']?([A-Za-z0-9_-]{40})["']?/gi, group: 1 },

  // ============================================================
  // Storage / sync
  // ============================================================
  { id: "dropbox-access",    name: "Dropbox Access Token",  severity: "high",
    re: /\bsl\.[A-Za-z0-9_-]{130,140}\b/g },
  { id: "dropbox-short-lived", name: "Dropbox Short-lived Token", severity: "high",
    re: /\bsl\.u\.[A-Za-z0-9_-]{130,}\b/g },
  { id: "box-jwt",           name: "Box JWT (private_key block)", severity: "high",
    re: /\bboxJWTConfig\b[^{]{0,200}\{[\s\S]{0,2000}"privateKey"/g },

  // ============================================================
  // Search / realtime / push
  // ============================================================
  { id: "algolia-admin",     name: "Algolia Admin/API Key", severity: "high",
    re: /\balgolia[_-]?(?:admin[_-]?)?(?:api[_-]?)?key\s*[:=]\s*["']?([A-Za-z0-9]{32})["']?/gi, group: 1 },
  { id: "mapbox-secret",     name: "Mapbox Secret Token",   severity: "critical",
    re: /\bsk\.eyJ[A-Za-z0-9_-]{60,}\.[A-Za-z0-9_-]{22,}\b/g },
  { id: "mapbox-public",     name: "Mapbox Public Token",   severity: "info",
    re: /\bpk\.eyJ[A-Za-z0-9_-]{60,}\.[A-Za-z0-9_-]{22,}\b/g },
  { id: "pusher-secret",     name: "Pusher App Secret",     severity: "high",
    re: /\bpusher[_-]?(?:app[_-]?)?secret\s*[:=]\s*["']?([a-f0-9]{20})["']?/gi, group: 1 },
  { id: "ably-key",          name: "Ably API Key",          severity: "high",
    re: /\b[A-Za-z0-9_-]{8,32}\.[A-Za-z0-9_-]{8,32}:[A-Za-z0-9_-]{20,40}\b(?=[\s"']|$)/g },
  { id: "onesignal-rest",    name: "OneSignal REST API Key", severity: "high",
    re: /\bos_v2_[a-f0-9]{32,}\b/g },

  // ============================================================
  // Misc / generic
  // ============================================================
  { id: "facebook-access",   name: "Facebook Access Token", severity: "high",
    re: /\bEAA[A-Za-z0-9]{200,}\b/g },
  { id: "jwt",               name: "JSON Web Token",        severity: "medium",
    re: /\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g },
  { id: "private-key",       name: "Private key block",     severity: "critical",
    re: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED |)PRIVATE KEY-----/g },
  { id: "pgp-private",       name: "PGP Private Key Block", severity: "critical",
    re: /-----BEGIN PGP PRIVATE KEY BLOCK-----/g },
  { id: "ssh-rsa-private",   name: "SSH Private Key (OPENSSH)", severity: "critical",
    re: /-----BEGIN OPENSSH PRIVATE KEY-----/g },
  { id: "basic-auth-url",    name: "Basic-auth credentials in URL", severity: "high",
    re: /\bhttps?:\/\/[A-Za-z0-9._~\-%]+:[^@\s"']{4,}@[A-Za-z0-9.\-]+/g },
  { id: "htpasswd-bcrypt",   name: ".htpasswd bcrypt hash",  severity: "high",
    re: /\b[a-z0-9._\-]+:\$2[ayb]\$\d+\$[./A-Za-z0-9]{53}\b/g },
  { id: "htpasswd-md5",      name: ".htpasswd MD5 hash",     severity: "medium",
    re: /\b[a-z0-9._\-]+:\$apr1\$[./A-Za-z0-9]{8}\$[./A-Za-z0-9]{22}\b/g },
  { id: "internal-ip",       name: "Internal/RFC1918 hostname", severity: "low",
    re: /\b(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g },
  { id: "generic-bearer",    name: "Bearer in JS (contextual)", severity: "low",
    re: /\b(?:bearer|Bearer)\s+([A-Za-z0-9_\-.=]{20,})/g, group: 1 },
  { id: "generic-api-key",   name: "Generic api_key= assignment (contextual)", severity: "low",
    re: /(?<!\w)(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*["']([A-Za-z0-9_\-]{16,})["']/gi, group: 1 }
];

if (typeof window !== "undefined") window.SECRETS_DB = SECRETS_DB;
if (typeof module !== "undefined") module.exports = SECRETS_DB;
