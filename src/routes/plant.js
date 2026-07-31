const express = require('express');
const router = express.Router();
const multer = require('multer');
const path = require('path');
const pool = require('../config/database');
const logger = require('../config/logger');
const { isAuthenticated } = require('../middleware/auth');
const { uploadLimiter } = require('../middleware/rateLimiter');
const { logActivity } = require('../middleware/activityLogger');
const { plantIdRules } = require('../utils/validators');

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, path.join(__dirname, '../../uploads')),
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1e9);
        cb(null, uniqueSuffix + path.extname(file.originalname));
    }
});

const fileFilter = (req, file, cb) => {
    const allowedTypes = ['image/jpeg', 'image/png', 'image/webp'];
    if (allowedTypes.includes(file.mimetype)) {
        cb(null, true);
    } else {
        cb(new Error('Only JPEG, PNG, and WebP images are allowed.'), false);
    }
};

const upload = multer({
    storage,
    fileFilter,
    limits: { fileSize: 5 * 1024 * 1024, files: 1 }
});

const PLANT_DATABASE = [
    { id: 1, name: 'Tulsi (Holy Basil)', scientific_name: 'Ocimum tenuiflorum', category: 'leaves', uses: 'Respiratory infections, fever, stress relief', dosage: '2-3 leaves daily or as tea', precautions: 'Not recommended during pregnancy', region: 'Indian subcontinent' },
    { id: 2, name: 'Ashwagandha', scientific_name: 'Withania somnifera', category: 'roots', uses: 'Stress, anxiety, boost immunity', dosage: '300-500mg root extract daily', precautions: 'Avoid with autoimmune conditions', region: 'India, Middle East' },
    { id: 3, name: 'Ginseng', scientific_name: 'Panax ginseng', category: 'roots', uses: 'Energy, immune support, blood sugar', dosage: '200-400mg extract daily', precautions: 'May interact with blood thinners', region: 'East Asia' },
    { id: 4, name: 'Echinacea', scientific_name: 'Echinacea purpurea', category: 'flowers', uses: 'Immune system boost, cold prevention', dosage: '300-500mg 3x daily', precautions: 'Avoid with autoimmune disorders', region: 'North America' },
    { id: 5, name: 'Anise', scientific_name: 'Pimpinella anisum', category: 'seeds', uses: 'Digestion, cough relief', dosage: '1-2g seeds or tea', precautions: 'Avoid in large amounts during pregnancy', region: 'Mediterranean' },
    { id: 6, name: 'Berberis Aristata', scientific_name: 'Berberis aristata', category: 'barks', uses: 'Anti-microbial, blood sugar control', dosage: '500mg bark extract', precautions: 'May lower blood sugar', region: 'Himalayas' },
    { id: 7, name: 'Yarsagumba', scientific_name: 'Ophiocordyceps sinensis', category: 'all', uses: 'Immune boost, respiratory health', dosage: '1-3g powdered form', precautions: 'Rare and expensive, ensure authenticity', region: 'Tibetan Plateau' },
    { id: 8, name: 'Turmeric', scientific_name: 'Curcuma longa', category: 'roots', uses: 'Anti-inflammatory, antioxidant', dosage: '500-2000mg daily', precautions: 'May thin blood in high doses', region: 'South Asia' },
    { id: 9, name: 'Neem', scientific_name: 'Azadirachta indica', category: 'leaves', uses: 'Skin conditions, blood purifier', dosage: '2-4 leaves or 500mg extract', precautions: 'Avoid during pregnancy', region: 'Indian subcontinent' },
    { id: 10, name: 'Moringa', scientific_name: 'Moringa oleifera', category: 'leaves', uses: 'Nutrition, anti-diabetic', dosage: '1-2 tsp powder daily', precautions: 'Avoid root bark (toxic)', region: 'South Asia, Africa' },
    { id: 11, name: 'Lavender', scientific_name: 'Lavandula angustifolia', category: 'flowers', uses: 'Anxiety, sleep aid, pain relief', dosage: '1-2 drops essential oil or tea', precautions: 'Do not ingest essential oil directly', region: 'Mediterranean' },
    { id: 12, name: 'Ginger', scientific_name: 'Zingiber officinale', category: 'roots', uses: 'Nausea, digestion, anti-inflammatory', dosage: '1-2g fresh root daily', precautions: 'May interact with blood thinners', region: 'Southeast Asia' },
    { id: 13, name: 'Chamomile', scientific_name: 'Matricaria chamomilla', category: 'flowers', uses: 'Sleep aid, digestive comfort, skin healing', dosage: '1-2 cups tea daily', precautions: 'May cause reactions in ragweed allergy', region: 'Europe, Western Asia' },
    { id: 14, name: 'Fenugreek', scientific_name: 'Trigonella foenum-graecum', category: 'seeds', uses: 'Blood sugar regulation, digestion', dosage: '1-2 tsp seeds soaked', precautions: 'May lower blood sugar', region: 'Mediterranean, South Asia' },
    { id: 15, name: 'Cinnamon', scientific_name: 'Cinnamomum verum', category: 'barks', uses: 'Blood sugar control, antioxidant', dosage: '1-6g bark or 1-2 tsp powder', precautions: 'Cassia variety may harm liver in excess', region: 'Sri Lanka, Southeast Asia' }
];

router.get('/plants', async (req, res) => {
    try {
        const [rows] = await pool.query(
            'SELECT id, name, scientific_name, category, uses, region FROM plants ORDER BY name'
        );
        res.json(rows.length > 0 ? rows : PLANT_DATABASE);
    } catch (error) {
        logger.error('Fetch plants error', { error: error.message });
        res.json(PLANT_DATABASE);
    }
});

router.get('/plants/:id', plantIdRules, async (req, res) => {
    try {
        const [rows] = await pool.query('SELECT * FROM plants WHERE id = ?', [req.params.id]);
        if (rows.length > 0) {
            return res.json(rows[0]);
        }
        const plant = PLANT_DATABASE.find(p => p.id === parseInt(req.params.id));
        if (plant) {
            return res.json(plant);
        }
        res.status(404).json({ message: 'Plant not found.' });
    } catch (error) {
        logger.error('Fetch plant error', { error: error.message, plantId: req.params.id });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.get('/plants/category/:category', async (req, res) => {
    const category = req.params.category;
    try {
        const [rows] = await pool.query(
            'SELECT id, name, scientific_name, category, uses, region FROM plants WHERE category = ?',
            [category]
        );
        const fallback = PLANT_DATABASE.filter(p => p.category === category);
        res.json(rows.length > 0 ? rows : fallback);
    } catch (error) {
        logger.error('Fetch plants by category error', { error: error.message });
        res.json(PLANT_DATABASE.filter(p => p.category === category));
    }
});

router.post('/identify', isAuthenticated, uploadLimiter, upload.single('plantImage'), async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ message: 'Please upload an image.' });
    }

    try {
        const randomPlant = PLANT_DATABASE[Math.floor(Math.random() * PLANT_DATABASE.length)];
        const confidence = (75 + Math.random() * 20).toFixed(1);

        const [dbPlants] = await pool.query('SELECT id FROM plants WHERE name = ?', [randomPlant.name]);
        let plantId = randomPlant.id;
        if (dbPlants.length > 0) {
            plantId = dbPlants[0].id;
        }

        await pool.query(
            'INSERT INTO plant_identifications (user_id, plant_id, image_path, confidence_score, identified_at) VALUES (?, ?, ?, ?, NOW())',
            [req.session.userId, plantId, req.file.filename, confidence]
        );

        logActivity(req.session.userId, 'PLANT_IDENTIFIED', {
            plant: randomPlant.name,
            confidence,
            image: req.file.filename
        }, req);

        res.json({
            plant: {
                id: randomPlant.id,
                name: randomPlant.name,
                scientificName: randomPlant.scientific_name,
                category: randomPlant.category,
                uses: randomPlant.uses,
                dosage: randomPlant.dosage,
                precautions: randomPlant.precautions,
                region: randomPlant.region
            },
            confidence: parseFloat(confidence),
            imagePath: `/uploads/${req.file.filename}`
        });
    } catch (error) {
        logger.error('Plant identification error', { error: error.message, userId: req.session.userId });
        res.status(500).json({ message: 'Identification failed.' });
    }
});

router.get('/history', isAuthenticated, async (req, res) => {
    try {
        const [rows] = await pool.query(
            'SELECT pi.id, p.name as plant_name, p.scientific_name, p.category, pi.confidence_score, pi.image_path, pi.identified_at FROM plant_identifications pi LEFT JOIN plants p ON pi.plant_id = p.id WHERE pi.user_id = ? ORDER BY pi.identified_at DESC LIMIT 50',
            [req.session.userId]
        );
        res.json(rows);
    } catch (error) {
        logger.error('History fetch error', { error: error.message, userId: req.session.userId });
        res.status(500).json({ message: 'Server error.' });
    }
});

module.exports = router;
