const { rawQuery } = require('acme-orm');
const express = require('express');
const app = express();
app.get('/f', (req, res) => { rawQuery(req.query.q); });
