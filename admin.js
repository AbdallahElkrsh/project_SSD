'use strict';

const multer = require('multer');
const libxmljs = require('libxmljs');

// FIX: Secure File Upload Configuration
// 1. We check file types to prevent uploading malicious scripts (e.g. .php, .sh)
const storage = multer.memoryStorage();
const upload = multer({
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024 }, // Limit file size to 5MB
    fileFilter: (req, file, cb) => {
        // Accept images only
        if (file.mimetype.startsWith('image/') || file.mimetype === 'application/xml' || file.mimetype === 'text/xml') {
            cb(null, true);
        } else {
            cb(new Error('Invalid file type! Only images or XML allowed.'), false);
        }
    }
});

module.exports = (app, db) => {

    /* =========================================================
       1. Create New Beer (Standard JSON)
    ========================================================= */
    app.post('/v1/admin/new-beer/', (req, res) => {
        
        // Note: In production, add authentication middleware here!
        
        const beerName = req.body.name;
        const beerPrice = req.body.price;
        const beerPic = req.body.picture;
        
        db.beer.create({
            name: beerName,
            currency: 'USD',
            stock: 'plenty',
            price: beerPrice,
            picture: beerPic,
        }).then(new_beer => {
            res.json(new_beer);
        }).catch(err => {
            res.status(500).json({ error: "Creation failed" });
        });
    });

    /* =========================================================
       2. Upload Picture (Secure)
    ========================================================= */
    app.post('/v1/admin/upload-pic/', upload.single('file'), async function (req, res) {
        if (!req.file) {
            return res.status(400).send("No file uploaded or invalid file type");
        }

        try {
            // FIX: Don't just return the file object directly as it might contain path info
            // In a real app, you'd save this buffer to a cloud bucket or disk
            res.json({ 
                message: "File uploaded successfully", 
                filename: req.file.originalname,
                mimetype: req.file.mimetype
            });

        } catch (err) {
            res.status(500).json({ error: "Upload failed" });
        }
    });

    /* =========================================================
       3. XXE Fix (The Main Issue)
       - Vulnerability: XML External Entity (XXE)
       - Fix: Disable 'noent' and 'dtdload'
    ========================================================= */
    app.post('/v1/admin/new-beer-xml/', upload.single('file'), async function (req, res) {
        if (!req.file) {
            return res.status(400).send("No file uploaded");
        }

        try {
            const xml = req.file.buffer;
            
            // FIX: Removed console.log(xml) to prevent sensitive data leakage in logs

            // FIX: Secure Parsing Options
            // noent: false -> PREVENTS expanding entities (The XXE fix)
            // dtdload: false -> PREVENTS loading external DTDs (SSRF fix)
            const doc = libxmljs.parseXml(xml, { 
                noent: false, 
                dtdload: false,
                blanks: false
            });

            // Parse data securely using XPath or simple traversal
            // Note: Adjust extraction logic based on your exact XML structure
            let beerName = "Unknown Beer";
            let beerPrice = "0";

            // Try/Catch block for parsing specific nodes
            try {
                const root = doc.root();
                // Assuming XML structure: <beer><name>...</name><price>...</price></beer>
                // Using generic safe access
                const nameNode = root.get('//name');
                const priceNode = root.get('//price');

                if (nameNode) beerName = nameNode.text();
                if (priceNode) beerPrice = priceNode.text();

            } catch (parseErr) {
                console.error("XML Structure Error");
            }

            db.beer.create({
                name: beerName,
                currency: 'USD',
                stock: 'plenty',
                price: beerPrice,
                picture: 'default.jpg',
            }).then(new_beer => {
                res.json(new_beer);
            });

        } catch (err) {
            // Generic error message to prevent leaking stack traces
            res.status(500).send("Error parsing XML");
        }
    });
};
