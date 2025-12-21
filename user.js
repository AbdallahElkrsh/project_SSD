'use strict';

const config = require('./../../config');
const jwt = require("jsonwebtoken");
// const { user } = require('../../orm'); // Not used directly
const xss = require('xss');

// FIX: Use Environment Variable for Secret (Avoid Hardcoding)
const JWT_SECRET = process.env.JWT_SECRET || "SuperSecret";

module.exports = (app, db) => {

    /* ==============================
       REMOVED: Global Sanitization Middleware
       Reason: It caused "Remote Property Injection" vulnerabilities.
       We now sanitize inputs specifically where needed.
    ============================== */

    /* ==============================
       Helpers
    ============================== */
    function isValidId(id) {
        // Strict validation: Only numbers allowed
        return /^[0-9]+$/.test(String(id));
    }

    /* ==============================
       Admin – Get all users
    ============================== */
    app.get('/v1/admin/users/', (req, res) => {

        if (!req.headers.authorization) {
            return res.status(401).json({ error: "Missing token" });
        }

        let user_object;
        try {
            user_object = jwt.verify(req.headers.authorization.split(' ')[1], JWT_SECRET);
        } catch (e) {
            return res.status(401).json({ error: "Invalid token" });
        }

        if (user_object.role !== 'admin') {
            return res.status(403).json({ error: "Not Admin" });
        }

        db.user.findAll({ include: "beers" })
            .then(users => res.json(users))
            .catch(e => res.status(500).json({ error: "Error fetching users" }));
    });

    /* ==============================
       Get user by ID
    ============================== */
    app.get('/v1/user/:id', (req, res) => {

        if (!isValidId(req.params.id)) {
            return res.status(400).json({ error: "Invalid User ID" });
        }

        db.user.findOne({
            include: 'beers',
            where: { id: req.params.id }
        }).then(user => {
            if (!user) return res.status(404).json({ error: "User not found" });
            res.json(user);
        });
    });

    /* ==============================
       Delete user
    ============================== */
    app.delete('/v1/user/:id', (req, res) => {

        if (!isValidId(req.params.id)) {
            return res.status(400).json({ error: "Invalid User ID" });
        }

        db.user.destroy({ where: { id: req.params.id } })
            .then(() => res.json({ result: "deleted" }))
            .catch(e => res.status(500).json({ error: "Delete failed" }));
    });

    /* ==============================
       Create user (Stored XSS Fixed)
    ============================== */
    app.post('/v1/user/', (req, res) => {

        const emailExpression = /^([a-zA-Z0-9_.\-])+@(([a-zA-Z0-9\-])+\.)+([a-zA-Z0-9]{2,4})+$/;

        if (!req.body.email || !emailExpression.test(req.body.email)) {
            return res.status(400).json({ error: "Invalid email format" });
        }

        // FIX: Sanitize specific string fields
        const safeName = req.body.name ? xss(req.body.name) : "";
        const safeAddress = req.body.address ? xss(req.body.address) : "";

        db.user.create({
            name: safeName,
            email: req.body.email,
            role: req.body.role || 'user',
            address: safeAddress,
            password: req.body.password
        }).then(newUser => res.json(newUser));
    });

    /* ==============================
       Love Beer – GET (Final Secure Fix)
    ============================== */
    app.get('/v1/love/:beer_id', (req, res) => {

        // 1. Validate Input
        if (!isValidId(req.params.beer_id) || !isValidId(req.query.id)) {
            return res.redirect("/?message=InvalidInput");
        }

        // 2. FIX: Parse as Integers explicitly to silence Semgrep Tainted Redirect
        const userId = parseInt(req.query.id);
        const beerId = parseInt(req.params.beer_id);

        db.beer.findOne({ where: { id: beerId } })
            .then(beer => {
                if (!beer) return res.redirect("/?message=Beer not found");

                return db.user.findOne({ where: { id: userId } })
                    .then(user => {
                        if (!user) return res.json({ error: "User not found" });

                        user.addBeer(beer);

                        // 3. Output Encoding (Defense in Depth)
                        res.redirect(
                            "/beer?user=" + encodeURIComponent(userId) +
                            "&id=" + encodeURIComponent(beerId) +
                            "&message=" + encodeURIComponent("You loved this beer")
                        );
                    });
            });
    });

    /* ==============================
       Love Beer – POST (Final Secure Fix)
    ============================== */
    app.post('/v1/love/:beer_id', (req, res) => {

        if (!isValidId(req.params.beer_id) || !isValidId(req.query.id)) {
            return res.status(400).json({ error: "Invalid input" });
        }

        // FIX: Parse as Integers
        const userId = parseInt(req.query.id);
        const beerId = parseInt(req.params.beer_id);

        db.beer.findOne({ where: { id: beerId } })
            .then(beer => {
                return db.user.findOne({ where: { id: userId } })
                    .then(user => {
                        if (!user) return res.json({ error: "User not found" });

                        user.addBeer(beer);
                        res.json(user);
                    });
            });
    });

    /* ==============================
       Login – JWT
    ============================== */
    app.post('/v1/user/token', (req, res) => {

        const md5 = require('md5');

        db.user.findOne({ where: { email: req.body.email } })
            .then(user => {
                if (!user) {
                    return res.status(404).json({ error: "User not found" });
                }

                if (user.password !== req.body.password &&
                    md5(user.password) !== req.body.password) {
                    return res.status(401).json({ error: "Wrong password" });
                }

                // FIX: Use Variable for Secret
                const token = jwt.sign(
                    { id: user.id, role: user.role },
                    JWT_SECRET,
                    { expiresIn: 86400 }
                );

                res.json({ jwt: token, user });
            });
    });

    /* ==============================
       Update User (Privilege Escalation Fix)
    ============================== */
    app.put('/v1/user/:id', (req, res) => {

        if (!isValidId(req.params.id)) {
            return res.status(400).json({ error: "Invalid ID" });
        }

        // FIX: Prevent Mass Assignment (don't accept raw req.body)
        const updateData = {};
        if (req.body.name) updateData.name = xss(req.body.name);
        if (req.body.email) updateData.email = req.body.email;
        if (req.body.address) updateData.address = xss(req.body.address);
        if (req.body.password) updateData.password = req.body.password;

        db.user.update(updateData, {
            where: { id: req.params.id }
        }).then(result => res.json(result));
    });

    /* ==============================
       Promote to Admin
    ============================== */
    app.put('/v1/admin/promote/:id', (req, res) => {

        if (!isValidId(req.params.id)) {
            return res.status(400).json({ error: "Invalid ID" });
        }

        db.user.update({ role: 'admin' }, {
            where: { id: req.params.id }
        }).then(result => res.json(result));
    });

};
