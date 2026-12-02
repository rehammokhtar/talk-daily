# Talk Daily

Talk Daily is an English practice app with Egyptian Arabic guidance. It includes install support and an offline app shell. Conversation and correction features can use your ChatGPT plan through Sign in with ChatGPT, without an API key.

## Use ChatGPT without an API key

Requirements: Windows, Node.js 18 or later, and an eligible ChatGPT account. This connection uses ChatGPT plan usage and its limits; it does not use OpenAI API billing. You can review or change usage in [ChatGPT usage settings](https://chatgpt.com/settings/usage).

1. Open PowerShell in this folder and run:

   ```powershell
   node .\server.mjs
   ```

2. On the same Windows computer, open `http://127.0.0.1:8000`.
3. Open **Settings → ChatGPT (without an API key)**, click **Continue with ChatGPT**, and approve the requested access.
4. Choose a model and click **Save & Test**.

Your sign-in tokens are stored outside the app folder in your Windows user profile and protected with Windows DPAPI. Talk Daily sends inference requests through the official Responses API with storage disabled. The local sign-in flow only works in a browser on the computer running `server.mjs`; opening the app from a phone on the network does not transfer that login.

## Other AI providers

Gemini, Groq, OpenRouter, and compatible services remain available in Settings with their own API keys. Those keys are stored in that browser's local storage and sent to the selected provider. Review each provider's pricing and usage terms.

## Optional OpenAI API connection

The separate **OpenAI API (ChatGPT)** option uses API billing, not your ChatGPT plan. Set `OPENAI_API_KEY` in the server environment before starting the app. Keep the key out of the HTML, browser settings, and public repositories.

## Use from a phone or deploy online

The app shell can be served to another device over HTTPS and installed as a PWA, but the no-key ChatGPT sign-in in this build is local-computer only. To protect API routes for a private deployment, configure a strong `APP_ACCESS_TOKEN` in the host's environment and set `HOST=0.0.0.0`. The server refuses to listen on a network interface without an access token. Do not expose provider keys or authentication tokens publicly.

## Offline behavior

After the first online visit, the app shell and built-in practice content are cached. AI features need an internet connection and the server running. Speech recognition and voices depend on browser and device support. Progress is stored in that browser; use the backup controls in Settings to move it.

## Files

- `index.html` — app and practice content
- `manifest.webmanifest`, `sw.js`, and the icons — install and offline support
- `server.mjs` — local app server, OpenAI API proxy, and ChatGPT sign-in connection
