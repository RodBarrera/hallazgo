const { exec } = require('child_process');

function mostrarReporte(req, res) {
  exec('cat ' + req.query.archivo);                // ALCANCE: publica (vía GET /mostrar)
  res.send('ok');
}

function noRegistrada(req, res) {
  exec('cat ' + req.query.archivo);                // ALCANCE: sin_entrada
}

module.exports = { mostrarReporte, noRegistrada };
