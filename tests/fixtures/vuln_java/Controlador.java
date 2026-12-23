// Controlador Spring vulnerable a propósito para probar las reglas de Hallazgo.
package cl.ejemplo;

import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;
import org.apache.ibatis.annotations.Select;

@RestController
public class Controlador {
    private JdbcTemplate jdbc;

    @GetMapping("/producto")
    public Object producto(@RequestParam String nombre) {
        return jdbc.queryForList("SELECT * FROM productos WHERE nombre = '" + nombre + "'"); // VULN
    }

    @GetMapping("/producto-seguro")
    public Object productoSeguro(@RequestParam("nombre") String nombre) {
        return jdbc.queryForList("SELECT * FROM productos WHERE nombre = ?", nombre); // SEGURO
    }

    @GetMapping("/archivo/{nombre}")
    public byte[] archivo(@PathVariable String nombre) throws Exception {
        return Files.readAllBytes(Paths.get("/srv/archivos/" + nombre)); // VULN
    }

    @GetMapping("/vista-previa")
    public String vistaPrevia(@RequestParam String url) throws Exception {
        new URL(url).openStream(); // VULN
        return "ok";
    }

    @GetMapping("/calcular")
    public Object calcular(@RequestParam String expr) {
        return new SpelExpressionParser().parseExpression(expr).getValue(); // VULN
    }

    @GetMapping("/hola")
    public String hola(@RequestParam String nombre) {
        return "<p>Hola " + nombre + "</p>"; // VULN
    }

    @GetMapping("/hola-seguro")
    public String holaSeguro(@RequestParam String nombre) {
        return "<p>Hola " + HtmlUtils.htmlEscape(nombre) + "</p>"; // SEGURO
    }

    @GetMapping("/sin-anotacion")
    public String sinAnotacion(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd); // VULN
        return "ok";
    }

    @GetMapping("/edad")
    public String edad(@RequestParam int edad) {
        return "Edad: " + edad; // SEGURO
    }
}

interface UsuarioRepositorio {
    @Select("SELECT * FROM usuarios WHERE nombre = '${nombre}'") // VULN
    java.util.List<Object> buscar(String nombre);

    @Select("SELECT * FROM usuarios WHERE nombre = #{nombre}") // SEGURO
    java.util.List<Object> buscarSeguro(String nombre);
}
