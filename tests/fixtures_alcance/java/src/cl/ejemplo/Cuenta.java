package cl.ejemplo;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Cuenta {
    @PostMapping("/cuenta/exportar")
    public String exportar(String formato) throws Exception {
        Exportador.ejecutar(formato);
        return "ok";
    }
}

class Exportador {
    static void ejecutar(String formato) throws Exception {
        Runtime.getRuntime().exec("exportar --formato " + formato); // ALCANCE: autenticada
    }

    static void sinUso(String x) throws Exception {
        Runtime.getRuntime().exec(x); // ALCANCE: sin_entrada
    }
}
