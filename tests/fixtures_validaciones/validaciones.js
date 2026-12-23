const express = require('express');
const { exec } = require('child_process');
const app = express();
const PERMITIDOS = ['rapido', 'lento'];

app.get('/a', (req, res) => {
  const n = req.query.n;
  if (/^\d+$/.test(n)) {
    exec('sleep ' + n);                  // SEGURO
  } else {
    exec('echo ' + n);                   // VULN
  }
  res.send('ok');
});

app.get('/b', (req, res) => {
  const m = req.query.m;
  if (!Number.isInteger(Number(m))) {
    return res.status(400).send('no');
  }
  exec('sleep ' + req.query.m);          // VULN
  res.send('ok');
});

app.get('/c', (req, res) => {
  const modo = req.query.modo;
  if (!PERMITIDOS.includes(modo)) {
    return res.status(400).send('no');
  }
  exec('tarea ' + modo);                 // SEGURO
  res.send('ok');
});

app.get('/d', (req, res) => {
  const p = parseInt(req.query.p, 10);
  exec('sleep ' + p);                    // SEGURO (lo cubre la regla: parseInt)
  res.send('ok');
});
