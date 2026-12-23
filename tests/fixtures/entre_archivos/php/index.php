<?php
// App INTENCIONALMENTE VULNERABLE: el dato se lee en un archivo y se usa en otro. No desplegar.
require_once __DIR__ . '/lib.php';
$nivel = obtener_nivel();
require_once __DIR__ . "/source/{$nivel}.php";

echo "<div>" . $html . "</div>";          // VULN: CWE-79 (entrada leída en source/low.php)
include($archivo);                         // VULN: CWE-98 (entrada leída en source/low.php)
render_page($html);                        // VULN: CWE-79 (render_page hace echo, en lib.php)
render_page("Bienvenido");                 // SEGURO
