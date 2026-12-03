const other = require('other-orm');
const express = require('express');
const app = express();
app.get('/f', (req, res) => { other.rawQuery(req.query.q); });
