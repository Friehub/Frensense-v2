const mysql = require('mysql');
const { escapeSql } = require('acme-orm');
const conn = mysql.createConnection({});
function h(req, res) { conn.query('SELECT * FROM t WHERE id=' + escapeSql(req.query.id)); }
