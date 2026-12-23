// App INTENCIONALMENTE VULNERABLE: la operación peligrosa está en otro archivo. No desplegar.
package main

import (
	"net/http"
	"strconv"
)

func perfil(w http.ResponseWriter, r *http.Request) {
	uid := r.FormValue("uid")
	(&Perfil{}).cargarPerfil(uid) // VULN: CWE-89 (cargarPerfil, en repositorio.go)
}

func reporte(w http.ResponseWriter, r *http.Request) {
	generarReporte(r.URL.Query().Get("mes")) // VULN: CWE-89 (dos niveles: generarReporte → cargarPerfil)
}

func perfilSeguro(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("uid"))
	(&Perfil{}).cargarPerfil(strconv.Itoa(n)) // SEGURO
	(&Perfil{}).cargarPerfil("1")             // SEGURO
}
