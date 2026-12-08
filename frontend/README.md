# BlockSecure Frontend Deployment

This folder is a static frontend intended for Vercel.

## Deploy
1. Import this GitHub repository into Vercel.
2. Set the project Root Directory to `frontend`.
3. Use Framework Preset **Other**; Build Command and Output Directory can remain empty/default (static files).
4. Deploy.

## Backend connection
The frontend calls a real BlockSecure API; demo/localStorage mode is disabled. By default API calls use the same origin. For a separately hosted backend, edit `config.js` and set `window.BLOCKSECURE_API_URL = "https://your-api-host";`. The config file is loaded before `script.js` on each page. Redeploy after changing it.

The API must have:
- A publicly reachable HTTPS URL from the browser
- Correct CORS allowlisting for the deployed Vercel domain
- A working Fabric Gateway connection to a reachable Fabric peer
- The current `blocksecure` chaincode deployed on `mychannel`

## Security and environment
Do not put Fabric certificate/private key material, wallet files, or backend environment secrets in this frontend or Vercel frontend environment variables. They belong only in the backend host's secret store. The backend uses one configured Fabric identity, so this is a development/demo integration and not multi-user production authentication.

## Local
Serve this directory over localhost (not file://) and run the backend separately. Configure the backend CORS origin for your local frontend origin.
