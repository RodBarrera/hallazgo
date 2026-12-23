package main

import (
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
)

var soloLetras = regexp.MustCompile(`^[a-z]{1,20}$`)
var cualquiera = regexp.MustCompile(`[a-z]+`)
var permitidos = []string{"rapido", "lento"}
var modos = map[string]bool{"rapido": true, "lento": true}

func a(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if _, err := strconv.Atoi(n); err != nil {
		http.Error(w, "no", 400)
		return
	}
	exec.Command("sh", "-c", "sleep "+n).Run() // SEGURO
}

func b(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	_, err := strconv.Atoi(n)
	if err != nil {
		http.Error(w, "no", 400)
	}
	exec.Command("sh", "-c", "sleep "+n).Run() // VULN
}

func c(w http.ResponseWriter, r *http.Request) {
	k := r.FormValue("k")
	if soloLetras.MatchString(k) {
		exec.Command("sh", "-c", "ver "+k).Run() // SEGURO
	}
	if cualquiera.MatchString(k) {
		exec.Command("sh", "-c", "ver "+k).Run() // VULN
	}
}

func d(w http.ResponseWriter, r *http.Request) {
	m := r.FormValue("m")
	if _, ok := modos[m]; !ok {
		return
	}
	exec.Command("sh", "-c", "tarea "+m).Run() // SEGURO
}

func e(w http.ResponseWriter, r *http.Request) {
	m := r.FormValue("m")
	if slices.Contains(permitidos, m) {
		exec.Command("sh", "-c", "tarea "+m).Run() // SEGURO
	} else {
		exec.Command("sh", "-c", "echo "+m).Run() // VULN
	}
}

func f(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	if _, err := strconv.Atoi(n); err != nil {
		return
	}
	exec.Command("sh", "-c", "sleep "+r.FormValue("n")).Run() // VULN
}
