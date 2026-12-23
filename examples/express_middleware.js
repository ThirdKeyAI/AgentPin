/**
 * Reference: AgentPin credential verification as Express middleware.
 *
 * Usage:
 *   npm install express agentpin
 *   AGENTPIN_AUDIENCE=your-domain.example node examples/express_middleware.js
 *
 * This is example code — copy and adapt for your own server.
 */

import express from 'express';
import {
    httpExtractCredential,
    verifyCredential,
    defaultVerifierConfig,
    KeyPinStore,
} from 'agentpin';

// The `aud` every credential must carry: this service's own domain. Without
// it a credential issued for another service would be accepted here.
const AUDIENCE = process.env.AGENTPIN_AUDIENCE;
if (!AUDIENCE) {
    throw new Error('Set AGENTPIN_AUDIENCE to this service\'s domain (the expected aud)');
}

// TOFU key pins. In-memory here; persist it (pinStore.toJson()) in a real
// deployment so pins survive a restart.
const pinStore = new KeyPinStore();
const config = defaultVerifierConfig();

/**
 * Express middleware that verifies the AgentPin credential in the
 * Authorization header and attaches the verification result to
 * req.agentpin. A request whose credential is missing, malformed or fails
 * verification is rejected with 401 and never reaches the route.
 */
async function agentpinAuth(req, res, next) {
    const auth = req.headers.authorization;
    if (!auth) {
        return res.status(401).json({ error: 'Missing Authorization header' });
    }

    let result;
    try {
        const jwt = httpExtractCredential(auth);
        // Online verification: fetches the issuer's discovery and revocation
        // documents. Use verifyCredentialOffline / verifyCredentialWithResolver
        // with a trust bundle to verify without network access.
        result = await verifyCredential(jwt, pinStore, AUDIENCE, config);
    } catch (err) {
        return res.status(401).json({ error: err.message });
    }
    if (!result || result.valid !== true) {
        return res.status(401).json({ error: (result && result.error_code) || 'verification failed' });
    }

    req.agentpin = result;
    next();
}

const app = express();

app.get('/protected', agentpinAuth, (req, res) => {
    const { agent_id: agentId, issuer } = req.agentpin;
    res.json({ message: `Authenticated as ${agentId} (issuer ${issuer})` });
});

app.get('/health', (_req, res) => {
    res.json({ status: 'ok' });
});

const port = process.env.PORT || 3000;
app.listen(port, () => {
    console.log(`Listening on http://127.0.0.1:${port}`);
});
