const acme = require('acme-orm');
const express = require('express');
const app = express();
app.get('/f', (req, res) => {
  acme.rawQuery('SELECT 1');
});
