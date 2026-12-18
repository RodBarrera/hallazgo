// App Express INTENCIONALMENTE VULNERABLE para probar Hallazgo. No desplegar.
const express = require('express');
const { exec, execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const mysql = require('mysql');

const app = express();
const db = mysql.createConnection({ host: 'localhost', user: 'root', database: 'lab' });

app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, out) => res.send(out));         // VULN: CWE-78
});

app.get('/ping_safe', (req, res) => {
  execFile('ping', ['-c', '1', req.query.host], (err, out) => res.type('text').send(out)); // SEGURO
});

app.get('/calc', (req, res) => {
  res.json({ r: eval(req.query.expr) });                                     // VULN: CWE-95
});

app.get('/user', (req, res) => {
  db.query("SELECT * FROM users WHERE id = '" + req.query.id + "'", (e, rows) => res.json(rows)); // VULN: CWE-89
});

app.get('/user_safe', (req, res) => {
  db.query('SELECT * FROM users WHERE id = ?', [req.query.id], (e, rows) => res.json(rows)); // SEGURO
});

app.get('/file', (req, res) => {
  fs.readFile(path.join(__dirname, 'files', req.query.name), (e, d) => res.end(d)); // VULN: CWE-22
});

app.get('/go', (req, res) => {
  res.redirect(req.query.next);                                              // VULN: CWE-601
});

app.listen(3000);
