// Servlets vulnerables a propósito para probar las reglas de Hallazgo.
package cl.ejemplo;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import javax.naming.directory.DirContext;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.commons.io.FilenameUtils;
import org.owasp.encoder.Encode;

public class Servlets extends HttpServlet {
    private Connection conn;
    private DirContext ldap;

    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String id = req.getParameter("id");
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM usuarios WHERE id = '" + id + "'"); // VULN
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM usuarios WHERE id = ?"); // SEGURO
        ps.setString(1, id);
        st.executeQuery("SELECT * FROM usuarios WHERE id = " + Integer.parseInt(id)); // SEGURO

        String host = req.getParameter("host");
        Runtime.getRuntime().exec("ping -c 1 " + host); // VULN
        Runtime.getRuntime().exec(new String[]{"ping", "-c", "1", "127.0.0.1"}); // SEGURO

        String archivo = req.getParameter("archivo");
        new FileInputStream("/srv/archivos/" + archivo); // VULN
        new FileInputStream("/srv/archivos/" + FilenameUtils.getName(archivo)); // SEGURO

        String nombre = req.getParameter("nombre");
        PrintWriter out = resp.getWriter();
        out.println("<h1>Hola " + nombre + "</h1>"); // VULN
        out.println("<h1>Hola " + Encode.forHtml(nombre) + "</h1>"); // SEGURO

        resp.sendRedirect(req.getParameter("siguiente")); // VULN
        resp.sendRedirect("/inicio"); // SEGURO

        String usuario = req.getParameter("usuario");
        ldap.search("ou=personas,dc=ejemplo,dc=cl", "(uid=" + usuario + ")", null); // VULN
    }

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(req.getInputStream()); // VULN
        Object o = ois.readObject();

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance(); // VULN
        dbf.newDocumentBuilder().parse(req.getInputStream());

        DocumentBuilderFactory seguro = DocumentBuilderFactory.newInstance(); // SEGURO
        seguro.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    }
}
