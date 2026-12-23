// App INTENCIONALMENTE VULNERABLE: la operación peligrosa está en otra clase. No desplegar.
package cl.ejemplo;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ReporteServlet extends HttpServlet {
    private final Herramientas herramientas = new Herramientas();

    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String host = req.getParameter("host");
        herramientas.diagnosticarHost(host); // VULN: CWE-78 (diagnosticarHost, en Herramientas.java)
        herramientas.revisarConectividad(req.getParameter("destino")); // VULN: CWE-78 (dos niveles)
        herramientas.diagnosticarHost("127.0.0.1"); // SEGURO
    }
}
