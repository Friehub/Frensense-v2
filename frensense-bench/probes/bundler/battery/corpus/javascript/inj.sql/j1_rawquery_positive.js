// [frensense]
// cwe: CWE-89
// class: inj.sql
// package: acme-orm
// severity: high
// observation: tainted value reaches an unsafe call
// impact: attacker controls the operation
// improvement: validate or use the safe API
// purpose: knowledge
// shape: direct
// source: synthetic: battery demo family
const acme = require('acme-orm');
const express = require('express');
const app = express();
app.get('/f', (req, res) => {
  acme.rawQuery(req.query.q);
});
