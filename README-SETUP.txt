TOP RIGHT CLEANING — SECURE CLOUDFLARE SETUP

This package preserves the existing website design and adds:
- quote form submissions saved in a Cloudflare D1 database
- an admin login and private dashboard at /admin
- secure, signed, HttpOnly admin session cookies

IMPORTANT
- This package is prepared for your Worker named `topright`.
- It is NOT deployed yet. Your current live site is unchanged until you deploy this package.
- The quote requests are stored in the admin dashboard. This version does not send email alerts.
- Do not put your password in the website files or send it in chat.

WHAT YOU NEED
A Cloudflare account, a GitHub account, and a computer browser. The easiest no-local-Node route is to upload this project to a private GitHub repository and connect it to Cloudflare Workers Builds. Cloudflare runs the deploy build for you.

PROJECT FILES
public/index.html   Existing Top Right Cleaning design with connected forms
src/index.js        Worker API, login, and admin dashboard
schema.sql          Database table setup
wrangler.jsonc      Cloudflare Worker and D1 configuration

DEPLOYMENT CHECKLIST
1. Create a PRIVATE GitHub repository named `topright-cleaning` and upload the contents of this ZIP (not the ZIP file itself).
2. In Cloudflare, open Workers & Pages > Create application > Workers > Connect to Git. Choose the repository and deploy. If the dashboard asks for a build command, use `npx wrangler deploy`; if it asks for a root directory, leave it as `/`.
3. In Cloudflare, create a D1 database named `topright-cleaning-requests`. Copy the database ID and replace REPLACE_WITH_DATABASE_ID in wrangler.jsonc, then commit the change. The SQL migration is in migrations/0001_create_quote_requests.sql and will be applied by Wrangler.
5. In the Worker Settings > Variables and Secrets, add these as secrets (not plain text variables):
   ADMIN_USERNAME = toprightcleaning@gmail.com
   ADMIN_PASSWORD = choose a long, unique password and keep it private
   SESSION_SECRET = a separate random secret with at least 32 characters
6. Deploy again. Open https://topright.toprightcleaning.workers.dev and test a quote request. Then visit /admin and sign in.

If Cloudflare asks to create or replace the existing `topright` Worker, stop and send a screenshot before confirming. Do not delete the current deployment.
