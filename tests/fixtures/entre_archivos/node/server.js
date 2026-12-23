// App INTENCIONALMENTE VULNERABLE: la consulta SQL está en otro archivo. No desplegar.
const express = require('express');
const mysql = require('mysql');
const { buscarUsuario } = require('./db');

const app = express();
const db = mysql.createConnection({ host: 'localhost', user: 'root', database: 'lab' });

app.get('/usuario', (req, res) => {
  buscarUsuario(db, req.query.id);           // VULN: CWE-89 (buscarUsuario, en db.js)
  res.send('ok');
});

app.get('/admin', (req, res) => {
  buscarUsuario(db, 'admin');                // SEGURO
  res.send('ok');
});

app.listen(3000);
