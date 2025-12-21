'use strict';

var fs = require('fs');
var path = require('path');

module.exports = (app, db) => {

    /* =========================================================
       1. Excessive Data Exposure Fix (PII)
       - Problem: leaking user data with beers.
       - Fix: Removed {include: "users"}.
    ========================================================= */
    app.get('/v1/order', (req, res) => {
        // FIX: Only fetch beer data, do NOT include associated users
        db.beer.findAll()
            .then(beer => {
                res.json(beer);
            })
            .catch(err => {
                res.status(500).json({ error: "Internal Server Error" });
            });
    });

    /* =========================================================
       2. Path Traversal Fix (LFI)
       - Problem: User inputs `../../` to read system files.
       - Fix: Sanitize filename with path.basename() & validate directory.
    ========================================================= */
    app.get('/v1/beer-pic/', (req, res) => {
        var filename = req.query.picture;

        if (!filename) {
            return res.status(400).send("No picture provided");
        }

        // FIX: Strip directory traversal characters (e.g. "../")
        // path.basename("foo/../bar.png") returns just "bar.png"
        const cleanFilename = path.basename(filename);
        
        // Define the SAFE upload directory relative to this file
        // Assumes uploads are in project root/uploads
        const uploadDir = path.join(__dirname, '../../../uploads/');
        const safePath = path.join(uploadDir, cleanFilename);

        // Extra Security: Verify path is still inside uploads dir
        if (!safePath.startsWith(uploadDir)) {
             return res.status(403).send("Access Denied");
        }

        fs.readFile(safePath, function (err, data) {
            if (err) {
                // Don't leak internal paths in error messages
                return res.status(404).send("Image not found");
            } else {
                res.type('image/jpeg');
                res.send(data);
            }
        });
    });

    /* =========================================================
       3. SQL Injection Fix
       - Problem: Concatenating strings into SQL query.
       - Fix: Use Sequelize ORM + Column Whitelist.
    ========================================================= */
    app.get('/v1/search/:filter/:query', (req, res) => {
        const filter = req.params.filter;
        const query = req.params.query;

        // FIX: Allowlist Strategy
        // Only allow filtering by known safe columns to prevent logic errors or injection
        const allowedColumns = ['id', 'name', 'description', 'brand', 'price'];

        if (!allowedColumns.includes(filter)) {
            return res.status(400).json({ error: "Invalid search filter" });
        }

        // FIX: Use Sequelize ORM (Parameterized Query)
        // Instead of writing raw SQL, we let the ORM handle it safely.
        db.beer.findAll({
            where: {
                [filter]: query
            }
        }).then(beers => {
            res.status(200).send(beers);
        }).catch(function (err) {
            // Log full error internally, send generic error to user
            console.error("Search Error:", err); 
            res.status(500).send("Error searching beers");
        });
    });
};
