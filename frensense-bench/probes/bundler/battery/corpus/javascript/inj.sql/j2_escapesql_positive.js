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
const mysql = require('mysql');
const acme = require('acme-orm');
const conn = mysql.createConnection({});
function h(req, res) {
  conn.query('SELECT * FROM t WHERE id=' + req.query.id);
}
