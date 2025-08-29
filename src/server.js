const express = require('express');
const cors = require('cors');
const app = express();
require('dotenv').config();
require('./config/dbConnect');
const authRoutes = require('./routes/auth.route.js'); // <- NEW LINE
const PORT = process.env.PORT || 8080;

app.get('/', (req, res) => {
    res.send('Hello World!');
});

app.use(cors());
app.use('/auth/', authRoutes); // <- NEW LINE

app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`)
})