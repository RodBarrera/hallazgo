package cl.ejemplo;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/publico")
public class Controlador {
    @GetMapping("/buscar")
    public String buscar(@RequestParam String q) throws Exception {
        Runtime.getRuntime().exec(q); // ALCANCE: publica
        return "ok";
    }

    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public String admin(@RequestParam String q) throws Exception {
        Runtime.getRuntime().exec(q); // ALCANCE: autenticada
        return "ok";
    }
}
