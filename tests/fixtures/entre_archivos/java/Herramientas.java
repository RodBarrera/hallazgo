package cl.ejemplo;

public class Herramientas {
    public void diagnosticarHost(String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    public void revisarConectividad(String destino) throws Exception {
        diagnosticarHost(destino);
    }
}
