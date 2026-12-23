const express = require('express');
const { exec } = require('child_process');
const { requireAuth } = require('./auth');
const controladores = require('./controladores');

const app = express();

app.get('/publico', (req, res) => {
  exec('ping ' + req.query.h);                     // ALCANCE: publica
  res.send('ok');
});

app.post('/privado', requireAuth, (req, res) => {
  exec('ping ' + req.body.h);                      // ALCANCE: autenticada
  res.send('ok');
});

app.get('/mostrar', controladores.mostrarReporte);

app.listen(3000);
