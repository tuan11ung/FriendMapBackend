const express = require('express');
const router = express.Router();
const { googleAuth } = require('../controllers/auth.controller.js');

router.get("/test", (req, res) => {
    res.send("test ok");
}); 

router.get("/google", googleAuth);

module.exports = router;