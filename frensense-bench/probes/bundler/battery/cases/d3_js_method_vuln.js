const acme = require('acme-orm');
const express = require('express');
const app = express();
app.post('/f', (req, res) => { acme.rawQuery(req.body.q); });
