function buscarUsuario(db, id) {
  return db.query("SELECT * FROM usuarios WHERE id = '" + id + "'");
}

module.exports = { buscarUsuario };
