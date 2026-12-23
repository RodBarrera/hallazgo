package main

import (
	"database/sql"
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

func AuthRequired() gin.HandlerFunc { return func(c *gin.Context) {} }

func AuthCheck(h http.HandlerFunc) http.HandlerFunc { return h }

func Logging(h http.HandlerFunc) http.HandlerFunc { return h }

func buscar(c *gin.Context) {
	exec.Command("sh", "-c", c.Query("q")).Run() // ALCANCE: publica
}

func panel(c *gin.Context) {
	exec.Command("sh", "-c", c.Query("q")).Run() // ALCANCE: autenticada
}

func perfil(w http.ResponseWriter, r *http.Request) {
	consultarPerfil(r.FormValue("id"))
}

func consultarPerfil(id string) {
	db.Query("SELECT * FROM perfiles WHERE id = " + id) // ALCANCE: autenticada
}

func estado(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", r.FormValue("x")).Run() // ALCANCE: publica
}

func huerfana(x string) {
	exec.Command("sh", "-c", x).Run() // ALCANCE: sin_entrada
}

func main() {
	r := gin.Default()
	r.GET("/buscar", buscar)
	admin := r.Group("/admin", AuthRequired())
	admin.GET("/panel", panel)
	http.HandleFunc("/perfil", Logging(AuthCheck(perfil)))
	http.HandleFunc("/estado", Logging(estado))
	http.HandleFunc("/inline", func(w http.ResponseWriter, r *http.Request) {
		exec.Command("sh", "-c", r.FormValue("x")).Run() // ALCANCE: publica
	})
	r.Run("127.0.0.1:8080")
}
