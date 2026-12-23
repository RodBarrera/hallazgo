const express = require('express');
const { exec } = require('child_process');
const app = express();

app.get('/x', (req, res) => {
  const n = req.query.n;
  if (!/^\d+$/.test(n)) {
    return res.status(400).send('no');
  }
  res.send('ok');
});

app.get('/y', (req, res) => {
  const n = req.query.n;
  exec('sleep ' + n);                    // VULN
  res.send('ok');
});

app.get('/z', (req, res) => {
  const t = req.query.t;
  if (/\d+/.test(t)) {
    exec('sleep ' + t);                  // VULN
  }
  res.send('ok');
});
