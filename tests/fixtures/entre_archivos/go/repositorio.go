package main

import (
	"database/sql"
	"fmt"
)

var db *sql.DB

type Perfil struct{}

func (p *Perfil) cargarPerfil(uid string) error {
	consulta := fmt.Sprintf("SELECT nombre FROM perfiles WHERE id = %s", uid)
	_, err := db.Query(consulta)
	return err
}

func generarReporte(mes string) {
	(&Perfil{}).cargarPerfil(mes)
}
