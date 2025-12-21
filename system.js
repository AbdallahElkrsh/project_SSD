'use strict';

// FIX: Use execFile instead of execSync/exec to prevent shell injection
const { execFile } = require('child_process');
// FIX: Remove 'node-serialize' completely. It is insecure by design.
const axios = require('axios'); 

module.exports = (app, db) => {

    /* =========================================================
       1. Command Injection Fix (RCE)
       - We replaced `execSync` with `execFile` (doesn't spawn a shell).
       - Added strict Input Validation (Alphanumeric only).
    ========================================================= */
    app.get('/v1/status/:brand', (req, res) => {
        const brand = req.params.brand;

        // Strict Validation: Allow only letters and numbers
        // This kills any injection attempt like "; rm -rf /"
        if (!/^[a-zA-Z0-9]+$/.test(brand)) {
            return res.status(400).send("Invalid input");
        }

        // Hardcoded command + Argument Array = Safe
        execFile('/usr/bin/curl', ['-I', `https://letmegooglethat.com/?q=${brand}`], (error, stdout, stderr) => {
            if (error) {
                // Log error internally, don't send details to user
                console.error(error); 
                return res.status(500).send("Error executing check");
            }
            res.send(stdout);
        });
    });

    /* =========================================================
       2. Open Redirect Fix
       - We restrict redirects to RELATIVE paths only (same site).
    ========================================================= */
    app.get('/v1/redirect/', (req, res, next) => {
        const url = req.query.url;

        if (url) {
            // Check if it starts with '/' but NOT '//' (to prevent protocol relative bypass)
            if (url.startsWith('/') && !url.startsWith('//')) {
                return res.redirect(url);
            } else {
                return res.status(400).send("External redirects are not allowed");
            }
        } else {
            // Logic fix: Ensure next() is defined or handle missing URL
            res.status(400).send("URL required");
        }
    });

    /* =========================================================
       3. Insecure Deserialization Fix (RCE)
       - Removed `node-serialize`.
       - Using standard `req.body` which is parsed safely as JSON.
    ========================================================= */
    app.post('/v1/init', (req, res) => {
        // FIX: Just use the JSON body directly. 
        // Express body-parser handles this safely.
        // Attempting to execute code inside JSON will imply fail here.
        const body = req.body.object;

        if (!body) {
            return res.status(400).send("No object provided");
        }

        console.log("Securely processed object:", body);
        res.json({ status: "Success", data: body });
    });

    /* =========================================================
       4. Server Side Request Forgery (SSRF) Fix
       - Added an Allowlist (Whitelist) of permitted domains.
    ========================================================= */
    app.get('/v1/test/', (req, res) => {
        const urlParam = req.query.url;

        if (!urlParam) {
            return res.json({ error: "No url provided" });
        }

        try {
            const myUrl = new URL(urlParam);
            
            // SECURITY: Allowlist specific domains only
            const allowedDomains = ['google.com', 'letmegooglethat.com', 'localhost'];
            
            if (!allowedDomains.includes(myUrl.hostname)) {
                return res.status(403).json({ error: "Domain not allowed" });
            }

            // Safe Request
            axios.get(urlParam)
                .then(Ares => {
                    res.json({ response: Ares.status });
                    console.log(`statusCode: ${Ares.status}`);
                })
                .catch(error => {
                    console.error(error.message);
                    res.json({ error: "Request failed" });
                });

        } catch (e) {
            res.status(400).json({ error: "Invalid URL format" });
        }
    });
};
