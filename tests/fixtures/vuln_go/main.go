// App Go vulnerable a propósito para probar las reglas de Hallazgo.
package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"html"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"text/template"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

func usuario(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	db.Query("SELECT nombre FROM usuarios WHERE id = " + id) // VULN
	db.Query("SELECT nombre FROM usuarios WHERE id = ?", id) // SEGURO
	n, _ := strconv.Atoi(id)
	db.Query(fmt.Sprintf("SELECT nombre FROM usuarios WHERE id = %d", n)) // SEGURO
	stmt, _ := db.Prepare("SELECT nombre FROM usuarios WHERE id = ?")
	stmt.QueryRow(id) // SEGURO
}

func ping(w http.ResponseWriter, r *http.Request) {
	ip := r.FormValue("ip")
	exec.Command("sh", "-c", "ping -c 1 "+ip).Run() // VULN
	exec.Command("ping", "-c", "1", ip).Run()        // SEGURO
}

func descargar(w http.ResponseWriter, r *http.Request) {
	nombre := r.URL.Query().Get("archivo")
	os.ReadFile("/srv/archivos/" + nombre)                // VULN
	os.ReadFile(filepath.Join("/srv/archivos", filepath.Base(nombre))) // SEGURO
}

func saludo(w http.ResponseWriter, r *http.Request) {
	nombre := r.FormValue("nombre")
	fmt.Fprintf(w, "<h1>Hola %s</h1>", nombre)                   // VULN
	fmt.Fprintf(w, "<h1>Hola %s</h1>", html.EscapeString(nombre)) // SEGURO
}

func proxy(w http.ResponseWriter, r *http.Request) {
	http.Get(r.URL.Query().Get("url"))         // VULN
	http.Get("https://api.ejemplo.cl/estado") // SEGURO
}

func volver(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("siguiente"), http.StatusFound) // VULN
	http.Redirect(w, r, "/inicio", http.StatusFound)                // SEGURO
}

func plantilla(w http.ResponseWriter, r *http.Request) {
	t := template.New("x")
	t.Parse("Hola " + r.FormValue("nombre")) // VULN
}

func buscar(c *gin.Context) {
	q := c.Query("q")
	db.Query("SELECT * FROM productos WHERE nombre LIKE '%" + q + "%'") // VULN
	exec.Command("bash", "-c", "grep "+q+" /var/log/app.log").Run()    // VULN
}

func cliente() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // VULN
	}}
}

func main() {
	http.HandleFunc("/usuario", usuario)
	http.ListenAndServe("127.0.0.1:8080", nil)
}
