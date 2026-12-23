<?php
function mostrar_saludo() {
    echo "Hola " . $_GET['nombre'];                // ALCANCE: publica (vía publico.php → mostrar_saludo)
}
