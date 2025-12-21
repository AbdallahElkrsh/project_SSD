'use strict';

// FIX: Import XSS library to sanitize inputs
const xss = require('xss');

module.exports = (app, db) => {

    // =========================================================
    // 1. Home Page (XSS Fixed)
    // =========================================================
    app.get('/', (req, res) => {
        // FIX: Sanitize the 'message' query parameter to prevent Reflected XSS
        const rawMessage = req.query.message;
        const safeMessage = rawMessage ? xss(rawMessage) : "Please log in to continue";
        
        res.render('user.html', { 
            message: safeMessage 
        });
    });

    // =========================================================
    // 2. Register Page (XSS Fixed)
    // =========================================================
    app.get('/register', (req, res) => {
        // FIX: Sanitize input here too
        const rawMessage = req.query.message;
        const safeMessage = rawMessage ? xss(rawMessage) : "Please log in to continue";
        
        res.render('user-register.html', { 
            message: safeMessage 
        });
    });

    // =========================================================
    // 3. Register Form Action
    // =========================================================
    app.get('/registerform', (req, res) => {
        const userEmail = req.query.email;
        const userName = req.query.name;
        const userRole = 'user';
        const userPassword = req.query.password;
        const userAddress = req.query.address;

        // Input Validation: Email Regex
        var emailExpression = /^([a-zA-Z0-9_\.\-])+\@(([a-zA-Z0-9\-])+\.)+([a-zA-Z0-9]{2,4})+$/;
        
        if (!emailExpression.test(userEmail)) {
            return res.redirect("/register?message=Email couldn't be validated, please try again.");
        }

        const md5 = require('md5');
        db.user.create({
            name: userName ? xss(userName) : "", // Sanitize name just in case
            email: userEmail,
            role: userRole,
            address: userAddress ? xss(userAddress) : "", // Sanitize address
            password: md5(userPassword)
        }).then(new_user => {
            res.redirect('/profile?id=' + new_user.id);
        }).catch((e) => {
            res.redirect('/?message=Error registering, please try again');
        });
    });

    // =========================================================
    // 4. Login Action
    // =========================================================
    app.get('/login', (req, res) => {
        var userEmail = req.query.email;
        var userPassword = req.query.password;
        
        db.user.findAll({
            where: { email: userEmail }
        }).then(user => {
            if (user.length == 0) {
                return res.redirect('/?message=Password was not found! Please Try again');
            }

            const md5 = require('md5');
            if ((user[0].password == userPassword) || (md5(user[0].password) == userPassword)) {
                if (req.session) {
                    req.session.logged = true;
                }
                return res.redirect('/profile?id=' + user[0].id);
            }
            res.redirect('/?message=Password was not correct, please try again');
        });
    });

    // =========================================================
    // 5. Profile Page
    // =========================================================
    app.get('/profile', (req, res) => {
        if (!req.query.id || isNaN(req.query.id)) {
            return res.redirect("/?message=Invalid User ID");
        }

        db.user.findAll({
            include: ['beers'], 
            where: { id: req.query.id }
        }).then(user => {
            if (user.length == 0) {
                return res.redirect('/?message=User not found, please log in');
            }
            
            db.beer.findAll().then(beers => {
                res.render('profile.html', {
                    beers: beers, 
                    user: user[0]
                });
            });
        });
    });

    // =========================================================
    // 6. Beer Page (XSS Fixed)
    // =========================================================
    app.get('/beer', (req, res) => {
        if (!req.query.id || isNaN(req.query.id)) {
            return res.redirect("/?message=Invalid Beer ID");
        }

        db.beer.findAll({
            include: ['users'],
            where: { id: req.query.id }
        }).then(beer => {
            if (beer.length == 0) {
                return res.redirect('/?message=Beer not found, please try again');
            }
            
            if (!req.query.user) {
                 return res.render('beer.html', { 
                     beers: beer, 
                     message: "Please login to see relationship", 
                     user: null 
                 });
            }

            db.user.findOne({ where: { id: req.query.user } }).then(user => {
                if (!user) {
                    return res.redirect('/?message=User not found, please try again');
                }

                user.hasBeer(beer[0]).then(result => {
                    let love_message = result ? "You Love THIS BEER!!" : "...";
                    
                    // FIX: This was another XSS vector!
                    // req.query.relationship flows directly to love_message then to HTML
                    if (req.query.relationship) {
                        love_message = xss(req.query.relationship);
                    }

                    res.render('beer.html', {
                        beers: beer,
                        message: love_message,
                        user: user
                    });
                });
            });
        });
    });
};
