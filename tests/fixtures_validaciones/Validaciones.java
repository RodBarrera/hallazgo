package cl.ejemplo;

import java.util.Set;
import java.util.regex.Pattern;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.commons.lang3.StringUtils;

public class Validaciones extends HttpServlet {
    private static final Set<String> PERMITIDOS = Set.of("rapido", "lento");
    private static final Pattern CODIGO = Pattern.compile("[A-Z]{3}[0-9]{4}");

    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String n = req.getParameter("n");
        if (!StringUtils.isNumeric(n)) {
            resp.sendError(400);
            return;
        }
        Runtime.getRuntime().exec("sleep " + n); // SEGURO

        String modo = req.getParameter("modo");
        if (PERMITIDOS.contains(modo)) {
            Runtime.getRuntime().exec("tarea " + modo); // SEGURO
        } else {
            Runtime.getRuntime().exec("echo " + modo); // VULN
        }

        String id = req.getParameter("id");
        if (id.matches("\\d{1,9}")) {
            Runtime.getRuntime().exec("ver " + id); // SEGURO
        }
        if (id.matches(".*\\d.*")) {
            Runtime.getRuntime().exec("ver " + id); // VULN
        }

        String codigo = req.getParameter("codigo");
        if (CODIGO.matcher(codigo).matches()) {
            Runtime.getRuntime().exec("buscar " + codigo); // SEGURO
        }

        String x = req.getParameter("x");
        if (!StringUtils.isNumeric(x)) {
            System.out.println("raro");
        }
        Runtime.getRuntime().exec("sleep " + x); // VULN

        String y = req.getParameter("y");
        if (StringUtils.isNumeric(y) || req.getParameter("forzar") != null) {
            Runtime.getRuntime().exec("sleep " + y); // VULN
        }
    }
}
