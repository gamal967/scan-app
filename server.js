'use strict';

// Load .env before anything reads process.env (Node 20.6+ built-in).
try {
  process.loadEnvFile();
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}

const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const mongoose = require('mongoose');
const { body } = require('express-validator');

const { handleValidationErrors } = require('./modules/validation');
const scanRoutes = require('./routes/scan');
const Scan = require('./models/Scan');
const ScanJob = require('./models/ScanJob');

const server = express();
const PORT = process.env.PORT || 8080;

// Allow the browser app (http://localhost:3000) to call this API.
// The cors middleware also answers the OPTIONS preflight request.
server.use(cors());

// Parse JSON bodies first so express-validator can see req.body.
server.use(bodyParser.json());

// express-validator middleware: trim every string field in the request body.
server.use(body('**').trim());

server.get('/health', (req, res) => {
  res.json({ ok: true, database: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected' });
});

server.use(scanRoutes); // POST /post/scan

const mongoUri = process.env.MONGODB_URI;

if (!mongoUri) {
  console.error('MONGODB_URI is not set. Copy .env.example to .env and fill it in.');
  process.exit(1);
}

mongoose
  .connect(mongoUri, { serverSelectionTimeoutMS: 10000 })
  .then(async () => {
    // Ensure both collections' indexes exist before accepting requests.
    await Promise.all([Scan.init(), ScanJob.init()]);

    console.log('Connected to MongoDB');
    server.listen(PORT, () => {
      console.log(`Server listening on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('MongoDB connection failed:', err.message);
    process.exit(1);
  });

module.exports = { server, handleValidationErrors };
