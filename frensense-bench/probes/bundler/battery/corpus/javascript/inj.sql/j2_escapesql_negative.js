const mysql = require('mysql');
const acme = require('acme-orm');
const conn = mysql.createConnection({});
function h(req, res) {
  conn.query('SELECT * FROM t WHERE id=' + acme.escapeSql(req.query.id));
}
